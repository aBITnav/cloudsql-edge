package realtime

import (
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/aBITnav/cloudsql-edge/internal/config"
)

func TestBrokerTenantIsolationAllowlistAndCapacity(t *testing.T) {
	b := NewBroker(config.RealtimeConfig{
		Enabled:           true,
		AllowedChannels:   []string{"orders_changed", "approvals"},
		MaxSubscribers:    2,
		HeartbeatInterval: 10 * time.Second,
	})

	if _, _, err := b.Subscribe("disallowed_chan", "t1"); !errors.Is(err, ErrChannelNotAllowed) {
		t.Fatalf("expected ErrChannelNotAllowed, got %v", err)
	}

	chA, unsubA, err := b.Subscribe("orders_changed", "tenant-a")
	if err != nil {
		t.Fatalf("subscribe A: %v", err)
	}
	defer unsubA()

	chB, unsubB, err := b.Subscribe("orders_changed", "tenant-b")
	if err != nil {
		t.Fatalf("subscribe B: %v", err)
	}
	defer unsubB()

	// Capacity hit
	if _, _, err := b.Subscribe("approvals", "tenant-a"); !errors.Is(err, ErrSubscriberCapacity) {
		t.Fatalf("expected ErrSubscriberCapacity, got %v", err)
	}
	if b.SubscriberCount() != 2 {
		t.Fatalf("expected 2 subscribers, got %d", b.SubscriberCount())
	}

	// Publish scoped to tenant-a must NOT reach tenant-b
	msg, delivered := b.Publish("orders_changed", "tenant-a", map[string]any{"order_id": 42})
	if delivered != 1 {
		t.Fatalf("expected 1 delivery for tenant-a, got %d", delivered)
	}
	select {
	case got := <-chA:
		if got.ID != msg.ID {
			t.Fatalf("unexpected msg id %q", got.ID)
		}
		sse := FormatSSE(got)
		if !strings.Contains(sse, "event: orders_changed") || !strings.Contains(sse, `"order_id":42`) {
			t.Fatalf("unexpected SSE wire format: %s", sse)
		}
	case <-time.After(time.Second):
		t.Fatal("timed out waiting for tenant-a message")
	}

	select {
	case leaked := <-chB:
		t.Fatalf("tenant isolation violated: tenant-b received %+v", leaked)
	default:
	}

	unsubA()
	if b.SubscriberCount() != 1 {
		t.Fatalf("expected 1 subscriber after unsubA, got %d", b.SubscriberCount())
	}
}
