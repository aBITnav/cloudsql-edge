package guardrails

import (
	"testing"
	"time"

	"github.com/aBITnav/cloudsql-edge/internal/config"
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
