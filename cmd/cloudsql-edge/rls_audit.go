package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"os"
	"time"

	"github.com/aBITnav/cloudsql-edge/internal/config"
	"github.com/aBITnav/cloudsql-edge/internal/db"
	"github.com/aBITnav/cloudsql-edge/internal/schema"
)

// runRLSAudit inspects live Postgres/Cloud SQL catalogs for multi-tenant tables missing
// ENABLE ROW LEVEL SECURITY, FORCE ROW LEVEL SECURITY, or active pg_policies rules.
func runRLSAudit(args []string) error {
	fs := flag.NewFlagSet("rls-audit", flag.ContinueOnError)
	cfgPath := fs.String("config", os.Getenv("CLOUDSQL_EDGE_CONFIG"), "Path to cloudsql-edge YAML config")
	engineOverride := fs.String("engine", "", "Optional engine override (e.g. mock)")
	asJSON := fs.Bool("json", false, "Emit structured JSON report")
	asMarkdown := fs.Bool("markdown", false, "Emit GitHub PR Markdown report")
	failOnMissing := fs.Bool("fail-on-missing", false, "Exit non-zero if any multi-tenant table lacks RLS")
	if err := fs.Parse(args); err != nil {
		return err
	}

	var cfg config.Config
	if *cfgPath != "" {
		var err error
		cfg, err = config.Load(*cfgPath)
		if err != nil {
			return err
		}
	} else {
		cfg = config.Default()
		cfg.Environment = "development"
		cfg.Auth.AllowInsecureDev = true
		cfg.Database.Engine = config.EngineMock
	}
	if *engineOverride != "" {
		cfg.Database.Engine = config.EngineKind(*engineOverride)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	eng, err := db.Open(ctx, cfg.Database)
	if err != nil {
		return fmt.Errorf("connect for rls-audit: %w", err)
	}
	defer func() { _ = eng.Close() }()

	rep, err := schema.AuditRLSPosture(ctx, eng)
	if err != nil {
		return err
	}
	switch {
	case *asJSON:
		b, _ := json.MarshalIndent(rep, "", "  ")
		fmt.Println(string(b))
	case *asMarkdown:
		fmt.Print(rep.RenderMarkdown())
	default:
		fmt.Printf("RLS Posture Audit (%s): tenant_tables=%d critical=%d warnings=%d passed=%v\n",
			rep.Dialect, rep.TenantTables, rep.CriticalFindings, rep.WarningFindings, rep.Passed)
		for _, f := range rep.Findings {
			fmt.Printf("  [%s] %s.%s (tenant_col=%s): %s\n", f.Severity, f.Schema, f.Table, f.TenantColumn, f.Message)
			if f.RemediationDDL != "" {
				fmt.Printf("    Remediation: %s\n", f.RemediationDDL)
			}
		}
	}
	if *failOnMissing && !rep.Passed {
		return errors.New("rls-audit failed: one or more multi-tenant tables lack Row-Level Security")
	}
	return nil
}
