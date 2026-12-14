package db

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"
)

func TestRouterMultiDBRYOWAndLagBreaker(t *testing.T) {
	ctx := context.Background()
	primary := NewMockEngine()
	analytics := NewMockEngine()
	analytics.hasReplica = false

	r := NewRouter(primary, 1000, 3*time.Second)
	r.Register("analytics", analytics)
	defer r.Close()

	if names := r.Names(); len(names) != 2 || names[0] != "analytics" || names[1] != "default" {
		t.Fatalf("unexpected registered db names: %v", names)
	}
	if _, err := r.Resolve("missing"); !errors.Is(err, ErrDatabaseNotFound) {
		t.Fatalf("expected ErrDatabaseNotFound, got %v", err)
	}

	// Healthy replica routes to replica
	primary.SetReplicaLagMS(50)
	useRep, reason := r.ShouldRouteReplica(ctx, "default", primary, "user-1", "")
	if !useRep || reason != "replica_healthy" {
		t.Fatalf("expected healthy replica routing, got useRep=%v reason=%q", useRep, reason)
	}

	// High replica lag triggers primary fallback
	primary.SetReplicaLagMS(2500)
	useRep, reason = r.ShouldRouteReplica(ctx, "default", primary, "user-1", "")
	if useRep || !strings.HasPrefix(reason, "replica_lag_") {
		t.Fatalf("expected replica lag fallback, got useRep=%v reason=%q", useRep, reason)
	}

	// Reset lag, then test RYOW bookmark & recent-write stickiness
	primary.SetReplicaLagMS(20)
	bm := r.RecordWrite("default", "user-2")
	if !strings.HasPrefix(bm, "ryow_") {
		t.Fatalf("unexpected bookmark: %q", bm)
	}
	useRep, reason = r.ShouldRouteReplica(ctx, "default", primary, "user-other", bm)
	if useRep || reason != "ryow_bookmark" {
		t.Fatalf("expected ryow_bookmark fallback, got useRep=%v reason=%q", useRep, reason)
	}
	useRep, reason = r.ShouldRouteReplica(ctx, "default", primary, "user-2", "")
	if useRep || reason != "ryow_recent_write" {
		t.Fatalf("expected ryow_recent_write fallback, got useRep=%v reason=%q", useRep, reason)
	}

	// Database without replica always routes to primary
	useRep, reason = r.ShouldRouteReplica(ctx, "analytics", analytics, "user-1", "")
	if useRep || reason != "no_replica" {
		t.Fatalf("expected no_replica, got useRep=%v reason=%q", useRep, reason)
	}
}
