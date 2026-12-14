package main

import (
	"context"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"time"

	"github.com/aBITnav/cloudsql-edge/internal/config"
	"github.com/aBITnav/cloudsql-edge/internal/db"
	"github.com/aBITnav/cloudsql-edge/internal/seed"
)

// runSeed implements `cloudsql-edge seed` (FK-topologically-ordered, PII-free synthetic fixture generator).
func runSeed(args []string) error {
	fs := flag.NewFlagSet("seed", flag.ContinueOnError)
	cfgPath := fs.String("config", os.Getenv("CLOUDSQL_EDGE_CONFIG"), "Optional cloudsql-edge YAML config")
	engineOverride := fs.String("engine", "", "Optional database engine override (e.g. mock)")
	rows := fs.Int("rows", 10, "Number of synthetic rows per table")
	rngSeed := fs.Int64("seed", 42, "Deterministic RNG seed for reproducible CI fixtures")
	tenant := fs.String("tenant", "sandbox-tenant", "Synthetic tenant_id value")
	outPath := fs.String("out", "", "Output SQL file path (prints to stdout if omitted)")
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
		return err
	}
	defer func() { _ = eng.Close() }()

	sqlOut, tables, err := seed.GenerateSQL(ctx, eng, seed.Options{
		RowsPerTable: *rows,
		Seed:         *rngSeed,
		TenantID:     *tenant,
	})
	if err != nil {
		return err
	}
	if *outPath == "" {
		fmt.Print(sqlOut)
		return nil
	}
	if err := os.MkdirAll(filepath.Dir(*outPath), 0o755); err != nil {
		return err
	}
	if err := os.WriteFile(*outPath, []byte(sqlOut), 0o644); err != nil {
		return err
	}
	fmt.Printf("Generated PII-free synthetic fixtures -> %s (%d tables in FK topological order: %v)\n", *outPath, len(tables), tables)
	return nil
}
