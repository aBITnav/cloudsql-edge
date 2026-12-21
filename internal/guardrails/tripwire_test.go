package guardrails

import (
	"context"
	"errors"
	"net"
	"testing"
	"time"

	"github.com/aBITnav/cloudsql-edge/internal/config"
	"github.com/aBITnav/cloudsql-edge/internal/sharedstate"
	"github.com/aBITnav/cloudsql-edge/internal/sharedstate/resptest"
)

func TestTripwireQuarantineDowngradeAndUnblock(t *testing.T) {
	tw := NewTripwire(config.TripwireConfig{
		Enabled:             true,
		Window:              time.Minute,
		MaxGuardrailDenials: 3,
		MaxPIIRedactions:    50,
		Action:              "quarantine",
		QuarantineTTL:       10 * time.Minute,
	})

	if blocked, _, _ := tw.Check("rogue-agent"); blocked {
		t.Fatal("should not be blocked initially")
	}
	tw.RecordDenial("rogue-agent", "acme", "KV_TENANT_VIOLATION")
	tw.RecordDenial("rogue-agent", "acme", "NOSQL_INJECTION")
	if blocked, _, _ := tw.Check("rogue-agent"); blocked {
		t.Fatal("should not trip before threshold 3")
	}
	alert := tw.RecordDenial("rogue-agent", "acme", "DDL_BLOCKED")
	if alert == nil {
		t.Fatal("expected tripwire alert on 3rd denial")
	}
	if blocked, _, reason := tw.Check("rogue-agent"); !blocked || reason == "" {
		t.Fatalf("expected rogue-agent quarantined, got blocked=%v reason=%q", blocked, reason)
	}
	if !tw.Unblock("rogue-agent") {
		t.Fatal("expected Unblock to return true")
	}
	if blocked, _, _ := tw.Check("rogue-agent"); blocked {
		t.Fatal("expected rogue-agent cleared after Unblock")
	}

	// Test downgrade_readonly mode on PII scraping spike
	twRO := NewTripwire(config.TripwireConfig{
		Enabled:          true,
		MaxPIIRedactions: 10,
		Action:           "downgrade_readonly",
	})
	twRO.RecordActivity("scraper-agent", "acme", 100, 12)
	blocked, ro, _ := twRO.Check("scraper-agent")
	if blocked || !ro {
		t.Fatalf("expected downgrade_readonly without full block, got blocked=%v ro=%v", blocked, ro)
	}
}

func TestTripwireQuarantineAcrossReplicasAndFailClosed(t *testing.T) {
	fake := resptest.New()
	newReplica := func() *Tripwire {
		tw := NewTripwire(config.TripwireConfig{
			Enabled:             true,
			Window:              time.Minute,
			MaxGuardrailDenials: 3,
			QuarantineTTL:       10 * time.Minute,
			Action:              "quarantine",
		})
		tw.SetSharedStore(sharedstate.NewRedis(config.SharedStateConfig{Backend: "redis", Addr: "fake:6379"}, fake.Dial))
		return tw
	}
	r1, r2 := newReplica(), newReplica()

	// Spread 3 denials across two replicas: must still trip!
	r1.RecordDenial("agent-x", "acme", "DENY1")
	r2.RecordDenial("agent-x", "acme", "DENY2")
	if alert := r1.RecordDenial("agent-x", "acme", "DENY3"); alert == nil {
		t.Fatal("expected tripwire alert on 3rd cross-replica denial")
	}
	if blocked, _, _ := r2.Check("agent-x"); !blocked {
		t.Fatal("replica 2 must observe quarantine triggered on replica 1")
	}
	if !r2.Unblock("agent-x") {
		t.Fatal("replica 2 should be able to unblock")
	}
	if blocked, _, _ := r1.Check("agent-x"); blocked {
		t.Fatal("replica 1 must observe unblock performed on replica 2")
	}

	// Fail closed when shared store is unreachable.
	rDown := NewTripwire(config.TripwireConfig{Enabled: true})
	rDown.SetSharedStore(sharedstate.NewRedis(config.SharedStateConfig{Backend: "redis", Addr: "down:6379"},
		func(context.Context) (net.Conn, error) { return nil, errors.New("dial refused") }))
	if blocked, _, _ := rDown.Check("agent-x"); !blocked {
		t.Fatal("tripwire must fail closed when shared store is unreachable")
	}
}
