package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/aBITnav/cloudsql-edge/internal/config"
	"github.com/aBITnav/cloudsql-edge/internal/db"
	"github.com/aBITnav/cloudsql-edge/internal/migrate"
)

// runMigrate implements `cloudsql-edge migrate` (Backup-Verified, Lock-Timeout-Bounded Online Schema Migrations).
func runMigrate(args []string) error {
	fs := flag.NewFlagSet("migrate", flag.ContinueOnError)
	cfgPath := fs.String("config", os.Getenv("CLOUDSQL_EDGE_CONFIG"), "Path to cloudsql-edge YAML config")
	filesPattern := fs.String("files", "", "Glob pattern or comma-separated SQL migration files")
	engineOverride := fs.String("engine", "", "Optional engine override (e.g. mock)")
	verifyBackup := fs.Bool("verify-backup", true, "Verify automated backups & PITR via Cloud SQL Admin API before migrating")
	takeBackup := fs.Bool("take-backup", false, "Trigger an on-demand Cloud SQL backup snapshot before migrating")
	lockTimeout := fs.Duration("lock-timeout", 3*time.Second, "PostgreSQL SET LOCAL lock_timeout to prevent lock pile-ups")
	dryRun := fs.Bool("dry-run", false, "Verify backups & lint lock hazards without executing statements")
	mockBackup := fs.Bool("mock-backup", false, "Use offline mock Cloud SQL backup verifier for local testing")
	asJSON := fs.Bool("json", false, "Emit structured JSON report")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if strings.TrimSpace(*filesPattern) == "" && fs.NArg() == 0 {
		return errors.New("provide --files '<glob>' or positional SQL migration paths")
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
	if *mockBackup || cfg.Database.Engine == config.EngineMock {
		cfg.Migrations.MockBackupMode = true
	}
	cfg.Migrations.Enabled = true
	cfg.Migrations.LockTimeout = *lockTimeout

	var files []string
	if strings.TrimSpace(*filesPattern) != "" {
		for _, p := range strings.Split(*filesPattern, ",") {
			matches, err := filepath.Glob(strings.TrimSpace(p))
			if err != nil {
				return err
			}
			files = append(files, matches...)
		}
	}
	files = append(files, fs.Args()...)
	if len(files) == 0 {
		return errors.New("no migration SQL files matched")
	}

	var stmts []string
	for _, f := range files {
		raw, err := os.ReadFile(f)
		if err != nil {
			return err
		}
		stmts = append(stmts, splitSQLStatements(string(raw))...)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	eng, err := db.Open(ctx, cfg.Database)
	if err != nil {
		return err
	}
	defer func() { _ = eng.Close() }()

	runner := migrate.NewRunner(cfg.Migrations, nil)
	res, err := runner.Run(ctx, eng, migrate.RunRequest{
		Statements:   stmts,
		VerifyBackup: *verifyBackup,
		TakeBackup:   *takeBackup,
		DryRun:       *dryRun,
	})
	if *asJSON {
		b, _ := json.MarshalIndent(res, "", "  ")
		fmt.Println(string(b))
	} else if res != nil {
		fmt.Printf("Backup verified: enabled=%v pitr=%v last=%s (id=%s)\n",
			res.Backup.BackupsEnabled, res.Backup.PITREnabled, res.Backup.LastBackupTime.Format(time.RFC3339), res.Backup.LastBackupID)
		fmt.Printf("Lock timeout: %s | Statements run: %d | Dry-run: %v | Lint issues: %d\n",
			res.LockTimeoutApplied, res.StatementsRun, res.DryRun, len(res.LintIssues))
	}
	return err
}
