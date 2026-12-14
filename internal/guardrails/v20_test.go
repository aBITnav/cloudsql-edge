package guardrails

import (
	"testing"

	"github.com/aBITnav/cloudsql-edge/internal/auth"
	"github.com/aBITnav/cloudsql-edge/internal/config"
	"github.com/aBITnav/cloudsql-edge/internal/db"
)

func TestConditionalDynamicDataMaskingAndPlanMonitor(t *testing.T) {
	redactor := NewRedactor(config.PIIConfig{
		Enabled:     true,
		ApplyToHTTP: true,
		ApplyToMCP:  true,
		Columns: []config.ColumnPolicy{
			{Column: "users.ssn", Action: "deny"},
			{Column: "users.email", Action: "allow", When: "attr.role == 'billing_admin' && channel == 'http'"},
			{Column: "users.email", Action: "mask"},
		},
	})

	makeRes := func() *db.QueryResult {
		return &db.QueryResult{
			Columns: []db.Column{{Name: "email"}, {Name: "ssn"}},
			Rows:    []map[string]any{{"email": "alice@example.com", "ssn": "123-45-6789"}},
		}
	}

	// Billing admin on HTTP sees raw email, but SSN stays denied
	rAdmin := makeRes()
	redactor.RedactResultWithContext(rAdmin, false, ABACContext{
		Principal: auth.Principal{Subject: "u1", Attributes: map[string]string{"role": "billing_admin"}},
		Channel:   "http",
	})
	if rAdmin.Rows[0]["email"] != "alice@example.com" || rAdmin.Rows[0]["ssn"] != "[REDACTED]" {
		t.Fatalf("unexpected billing_admin HTTP DDM result: %+v", rAdmin.Rows[0])
	}

	// Same billing admin over MCP still gets masked email (channel != 'http')
	rMCP := makeRes()
	redactor.RedactResultWithContext(rMCP, true, ABACContext{
		Principal: auth.Principal{Subject: "u1", Attributes: map[string]string{"role": "billing_admin"}},
		Channel:   "mcp",
	})
	if rMCP.Rows[0]["email"] != "a***@example.com" {
		t.Fatalf("expected MCP email masked even for billing_admin, got %+v", rMCP.Rows[0])
	}

	// PlanMonitor: establish baseline -> detect cost spike + Seq Scan regression
	pm := NewPlanMonitor(config.PlanMonitorConfig{
		Enabled:               true,
		CostRegressionFactor:  2.5,
		AlertOnSeqScanRegress: true,
	})
	if reg := pm.Observe("fp_123", "SELECT * FROM orders WHERE user_id = ?", 12.0, 50, false, "Index Scan"); reg != nil {
		t.Fatalf("baseline observation should not alert: %+v", reg)
	}
	reg := pm.Observe("fp_123", "SELECT * FROM orders WHERE user_id = ?", 450.0, 10000, true, "Seq Scan")
	if reg == nil || reg.Severity != "critical" {
		t.Fatalf("expected critical plan regression alert, got %+v", reg)
	}
	if len(pm.Regressions()) != 1 || len(pm.Baselines()) != 1 {
		t.Fatalf("expected 1 regression and 1 baseline, got %d / %d", len(pm.Regressions()), len(pm.Baselines()))
	}
}
