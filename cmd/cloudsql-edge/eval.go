package main

import (
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"os"
	"strings"

	"github.com/aBITnav/cloudsql-edge/internal/config"
	"github.com/aBITnav/cloudsql-edge/internal/db"
	"github.com/aBITnav/cloudsql-edge/internal/evals"
)

// runEval executes declarative NL2SQL accuracy, RLS tenant-isolation red-teaming,
// PII dynamic masking, and guardrail compliance eval suites in CI.
func runEval(args []string) error {
	fs := flag.NewFlagSet("eval", flag.ContinueOnError)
	suitePath := fs.String("suite", "", "Path to YAML eval suite file")
	cfgPath := fs.String("config", os.Getenv("CLOUDSQL_EDGE_CONFIG"), "Optional cloudsql-edge YAML config (uses hardened mock baseline if omitted)")
	asJSON := fs.Bool("json", false, "Emit structured JSON eval report")
	markdown := fs.Bool("markdown", false, "Emit Markdown eval summary for PR comments")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if strings.TrimSpace(*suitePath) == "" {
		return errors.New("--suite <path.yaml> is required for eval")
	}
	suite, err := evals.LoadSuite(*suitePath)
	if err != nil {
		return err
	}

	var cfg config.Config
	if *cfgPath != "" {
		cfg, err = config.Load(*cfgPath)
		if err != nil {
			return err
		}
	} else {
		cfg = defaultEvalConfig()
	}

	report, err := evals.RunSuite(suite, cfg, db.NewMockEngine())
	if err != nil {
		return err
	}

	switch {
	case *asJSON:
		b, _ := json.MarshalIndent(report, "", "  ")
		fmt.Println(string(b))
	case *markdown:
		fmt.Print(evals.RenderMarkdown(report))
	default:
		for _, r := range report.Results {
			st := "PASS"
			if !r.Passed {
				st = "FAIL"
			}
			fmt.Printf("%-4s [%s] %s (HTTP %d, %.1fms)\n", st, r.Category, r.Name, r.HTTPStatus, r.DurationMS)
			for _, f := range r.Failures {
				fmt.Printf("     -> %s\n", f)
			}
		}
		fmt.Printf("\nEval summary: %d/%d passed (%.1f%%)\n", report.Passed, report.Total, report.PassRate)
	}

	if report.Failed > 0 {
		return fmt.Errorf("eval suite %q failed: %d/%d case(s) failed", suite.Name, report.Failed, report.Total)
	}
	return nil
}

func defaultEvalConfig() config.Config {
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
			{Name: "active_tenant_users", Description: "Active tenant users", SQL: "SELECT id, email FROM users WHERE active = true"},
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
	return cfg
}
