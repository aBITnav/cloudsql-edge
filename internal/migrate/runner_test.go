package migrate

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/aBITnav/cloudsql-edge/internal/config"
	"github.com/aBITnav/cloudsql-edge/internal/db"
)

func TestBackupVerifiedOnlineMigrationRunner(t *testing.T) {
	ctx := context.Background()
	eng := db.NewMockEngine()

	// 1. Fails fast when backup is stale (>24h)
	staleVerifier := &MockBackupVerifier{
		Status: BackupStatus{
			BackupsEnabled: true,
			PITREnabled:    true,
			LastBackupTime: time.Now().UTC().Add(-48 * time.Hour),
		},
	}
	runner := NewRunner(config.MigrationsConfig{
		Enabled:      true,
		Project:      "demo",
		Instance:     "prod-pg",
		MaxBackupAge: 24 * time.Hour,
		LockTimeout:  3 * time.Second,
		RequirePITR:  true,
	}, staleVerifier)

	if _, err := runner.Run(ctx, eng, RunRequest{
		Statements:   []string{"CREATE INDEX CONCURRENTLY idx_orders_uid ON orders (user_id)"},
		VerifyBackup: true,
		DryRun:       true,
	}); !errors.Is(err, ErrBackupVerificationFailed) {
		t.Fatalf("expected ErrBackupVerificationFailed for stale backup, got %v", err)
	}

	// 2. Blocks CREATE INDEX without CONCURRENTLY (lock hazard!)
	if _, err := runner.Run(ctx, eng, RunRequest{
		Statements:   []string{"CREATE INDEX idx_orders_uid ON orders (user_id)"},
		VerifyBackup: true,
		TakeBackup:   true,
		DryRun:       true,
	}); !errors.Is(err, ErrMigrationLockHazard) {
		t.Fatalf("expected ErrMigrationLockHazard for non-CONCURRENTLY index, got %v", err)
	}

	// 3. Succeeds with TakeBackup + safe CONCURRENTLY DDL + lock_timeout
	res, err := runner.Run(ctx, eng, RunRequest{
		Statements:   []string{"CREATE INDEX CONCURRENTLY idx_orders_uid ON orders (user_id)"},
		VerifyBackup: true,
		TakeBackup:   true,
		DryRun:       true,
	})
	if err != nil {
		t.Fatalf("expected safe migration dry-run to succeed, got %v", err)
	}
	if !res.Backup.TriggeredNew || res.LockTimeoutApplied != "3s" {
		t.Fatalf("unexpected migration result: %+v", res)
	}
}
