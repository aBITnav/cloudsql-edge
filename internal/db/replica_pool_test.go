package db

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"
)

func TestMultiReplicaPoolLagWeightedSelectionBreakerAndRYOW(t *testing.T) {
	ctx := context.Background()
	primary := NewMockEngine()
	repSlow := NewMockEngine()
	repSlow.SetReplicaLagMS(400)
	repFast := NewMockEngine()
	repFast.SetReplicaLagMS(20)

	router := NewRouter(primary, 1000, 3*time.Second)
	defer router.Close()
	router.RegisterReplica("default", "rep-slow", repSlow)
	router.RegisterReplica("default", "rep-fast", repFast)

	// 1. Selects lowest-lag healthy replica
	node, reason := router.SelectReplicaPool(ctx, "default", "u1", "")
	if node == nil || node.Name != "rep-fast" || !strings.Contains(reason, "rep-fast") {
		t.Fatalf("expected rep-fast, got node=%v reason=%q", node, reason)
	}

	// 2. Trip circuit breaker on rep-fast (3 errors) -> traffic drains to rep-slow
	for range 3 {
		node.RecordResult(5*time.Millisecond, errors.New("connection reset"))
	}
	node2, reason2 := router.SelectReplicaPool(ctx, "default", "u1", "")
	if node2 == nil || node2.Name != "rep-slow" {
		t.Fatalf("expected failover to rep-slow, got node=%v reason=%q", node2, reason2)
	}

	// 3. All remaining replicas exceed maxLagMS -> primary fallback (nil node)
	repSlow.SetReplicaLagMS(5000)
	node3, reason3 := router.SelectReplicaPool(ctx, "default", "u1", "")
	if node3 != nil || !strings.Contains(reason3, "fallback") {
		t.Fatalf("expected primary fallback when all replicas lag/unhealthy, got node=%v reason=%q", node3, reason3)
	}

	// 4. RYOW bookmark forces primary even when replicas recover
	repSlow.SetReplicaLagMS(10)
	bm := router.RecordWrite("default", "u2")
	node4, reason4 := router.SelectReplicaPool(ctx, "default", "u3", bm)
	if node4 != nil || reason4 != "ryow_bookmark" {
		t.Fatalf("expected ryow_bookmark primary pin, got node=%v reason=%q", node4, reason4)
	}
}
