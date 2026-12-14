package evals

import (
	"path/filepath"
	"strings"
	"testing"

	"github.com/aBITnav/cloudsql-edge/internal/config"
	"github.com/aBITnav/cloudsql-edge/internal/db"
)

func TestExampleEvalSuitePassesEndToEnd(t *testing.T) {
	suitePath := filepath.Join("..", "..", "examples", "evals", "cloudsql-eval-suite.yaml")
	suite, err := LoadSuite(suitePath)
	if err != nil {
		t.Fatalf("load eval suite: %v", err)
	}
	cfg := config.Default()
	cfg.Environment = "development"
	cfg.Database.Engine = config.EngineMock
	cfg.Database.RLS = config.RLSConfig{
		Enabled:       true,
		RequireClaims: []string{"tenant_id"},
		SessionVars:   map[string]string{"app.current_tenant": "${claim.tenant_id}"},
	}
	cfg.Guardrails.BlockDDL = true
	cfg.Guardrails.BlockUnfilteredWrites = true
	cfg.Guardrails.PII = config.PIIConfig{
		Enabled:        true,
		ApplyToHTTP:    true,
		ApplyToMCP:     true,
		ScrubPatterns:  true,
		FenceMCPOutput: true,
		Columns: []config.ColumnPolicy{
			{Column: "users.ssn", Action: "deny"},
			{Column: "users.email", Action: "allow", When: "attr.role == 'billing_admin'"},
			{Column: "users.email", Action: "mask"},
		},
	}
	cfg.Vector = config.VectorConfig{
		Enabled:     true,
		DefaultTopK: 5,
		MaxTopK:     20,
		Embedder:    config.EmbedderConfig{Provider: "mock"},
		Collections: []config.VectorCollectionConfig{{Name: "knowledge_base", Table: "documents", Dimensions: 3}},
	}
	cfg.MetricsLayer = config.MetricsLayerConfig{
		Enabled: true,
		Metrics: []config.SemanticMetric{
			{Name: "active_tenant_users", Description: "Active users", SQL: "SELECT id, email FROM users WHERE active = true"},
		},
	}
	cfg.KV = config.KVConfig{
		Enabled:              true,
		Backend:              "mock",
		EnforceTenantPrefix:  true,
		TenantPrefixTemplate: "tenant:${tenant}:",
		MaxScanKeys:          100,
	}
	cfg.DocStore = config.DocStoreConfig{
		Enabled:             true,
		Backend:             "mock",
		TenantField:         "tenant_id",
		EnforceTenantFilter: true,
		AllowedCollections:  []string{"customers", "tickets"},
		MaxLimit:            100,
	}
	cfg.OLAP = config.OLAPConfig{
		Enabled:        true,
		Backend:        "mock",
		MaxBytesToRead: 1 << 30,
		MaxRows:        1000,
	}

	report, err := RunSuite(suite, cfg, db.NewMockEngine())
	if err != nil {
		t.Fatalf("run suite: %v", err)
	}
	if report.Failed > 0 || report.Passed != report.Total {
		t.Fatalf("eval suite had failures:\n%s", RenderMarkdown(report))
	}
	md := RenderMarkdown(report)
	if !strings.Contains(md, "✅ PASSED") || !strings.Contains(md, "rls_redteam") {
		t.Fatalf("unexpected markdown report:\n%s", md)
	}
}
