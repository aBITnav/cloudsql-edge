package guardrails

import (
	"testing"
	"time"

	"github.com/aBITnav/cloudsql-edge/internal/auth"
	"github.com/aBITnav/cloudsql-edge/internal/config"
)

func TestQuotaTrackerCostAndRowBudgets(t *testing.T) {
	now := time.Date(2026, 12, 14, 10, 0, 0, 0, time.UTC)
	qt := NewQuotaTracker(config.QuotaConfig{
		Enabled:              true,
		MaxExplainCostPerMin: 100,
		MaxRowsPerHour:       50,
	})
	qt.nowFunc = func() time.Time { return now }

	if err := qt.CheckAndConsumeCost("agent-1", 60); err != nil {
		t.Fatalf("expected 60 cost allowed, got %+v", err)
	}
	if err := qt.CheckAndConsumeCost("agent-1", 50); err == nil || err.Code != "AGENT_QUOTA_EXCEEDED" {
		t.Fatalf("expected AGENT_QUOTA_EXCEEDED on 60+50>100, got %+v", err)
	}

	// Advance 61s -> cost window resets cleanly.
	now = now.Add(61 * time.Second)
	if err := qt.CheckAndConsumeCost("agent-1", 50); err != nil {
		t.Fatalf("expected reset after 1m, got %+v", err)
	}

	// Row budget test
	if err := qt.CheckAndConsumeRows("agent-1", 40); err != nil {
		t.Fatalf("expected 40 rows allowed, got %+v", err)
	}
	if err := qt.CheckAndConsumeRows("agent-1", 15); err == nil || err.Code != "AGENT_QUOTA_EXCEEDED" {
		t.Fatalf("expected hourly row quota exceeded, got %+v", err)
	}
}

func TestABACPolicyChangeWindowsAndAttributes(t *testing.T) {
	rules := []config.ABACRule{
		{
			Name:       "business-hours-prod-writes",
			Effect:     "deny",
			Expression: `kind == "write" && attr.env == "prod" && (hour_utc < 9 || hour_utc > 17)`,
			Message:    "Production writes are restricted to 09:00-17:59 UTC",
		},
		{
			Name:       "billing-db-requires-approval",
			Effect:     "require_approval",
			Expression: `kind == "write" && database == "billing"`,
			Message:    "Billing DB writes require human approval",
		},
	}

	p := auth.Principal{Subject: "deploy-bot", Attributes: map[string]string{"env": "prod"}}

	// 03:00 UTC write to prod -> DENIED
	dec := EvaluateABAC(rules, ABACContext{
		Principal: p,
		Kind:      KindWrite,
		Database:  "default",
		Now:       time.Date(2026, 12, 14, 3, 0, 0, 0, time.UTC),
	})
	if dec.Allowed || dec.RuleName != "business-hours-prod-writes" {
		t.Fatalf("expected off-hours prod write denied, got %+v", dec)
	}

	// 12:00 UTC write to default -> ALLOWED
	dec = EvaluateABAC(rules, ABACContext{
		Principal: p,
		Kind:      KindWrite,
		Database:  "default",
		Now:       time.Date(2026, 12, 14, 12, 0, 0, 0, time.UTC),
	})
	if !dec.Allowed {
		t.Fatalf("expected business-hours prod write allowed, got %+v", dec)
	}

	// 12:00 UTC write to billing -> REQUIRE_APPROVAL
	dec = EvaluateABAC(rules, ABACContext{
		Principal: p,
		Kind:      KindWrite,
		Database:  "billing",
		Now:       time.Date(2026, 12, 14, 12, 0, 0, 0, time.UTC),
	})
	if dec.Allowed || !dec.RequireApproval || dec.RuleName != "billing-db-requires-approval" {
		t.Fatalf("expected require_approval on billing DB, got %+v", dec)
	}
}
