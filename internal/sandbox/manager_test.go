package sandbox

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/aBITnav/cloudsql-edge/internal/config"
)

func TestSandboxManagerLifecycleCapacityAndReap(t *testing.T) {
	ctx := context.Background()
	cloner := &MockCloner{}
	mgr := NewManager(config.SandboxConfig{
		Enabled:        true,
		Project:        "my-proj",
		SourceInstance: "prod-pg",
		DefaultTTL:     15 * time.Minute,
		MaxTTL:         1 * time.Hour,
		MaxActive:      2,
		MockMode:       true,
	}, cloner)
	defer mgr.Close()

	s1, err := mgr.Create(ctx, "agent-1", "2026-12-13T12:00:00Z", 5*time.Hour) // clamped to MaxTTL
	if err != nil {
		t.Fatalf("create s1: %v", err)
	}
	if s1.ExpiresAt.Sub(s1.CreatedAt) > time.Hour+time.Second {
		t.Fatalf("expected TTL clamped to MaxTTL, got %v", s1.ExpiresAt.Sub(s1.CreatedAt))
	}

	s2, err := mgr.Create(ctx, "agent-2", "", 0)
	if err != nil {
		t.Fatalf("create s2: %v", err)
	}

	// Capacity exceeded
	if _, err := mgr.Create(ctx, "agent-3", "", 0); !errors.Is(err, ErrSandboxCapacity) {
		t.Fatalf("expected ErrSandboxCapacity, got %v", err)
	}

	if got := len(mgr.List()); got != 2 {
		t.Fatalf("expected 2 listed sandboxes, got %d", got)
	}

	// Delete s1 frees capacity
	deleted, err := mgr.Delete(ctx, s1.ID)
	if err != nil || deleted.Status != "deleted" {
		t.Fatalf("delete s1 failed: %+v err=%v", deleted, err)
	}
	if _, err := mgr.Delete(ctx, "sbx_missing"); !errors.Is(err, ErrSandboxNotFound) {
		t.Fatalf("expected ErrSandboxNotFound, got %v", err)
	}

	// Expire s2 and verify reapExpired deletes clone via Cloner
	mgr.mu.Lock()
	mgr.sandboxes[s2.ID].ExpiresAt = time.Now().UTC().Add(-1 * time.Minute)
	mgr.mu.Unlock()
	mgr.reapExpired()

	cloner.mu.Lock()
	deletedCount := len(cloner.Deleted)
	cloner.mu.Unlock()
	if deletedCount != 2 {
		t.Fatalf("expected 2 deleted clones (manual + reaped), got %d", deletedCount)
	}
}

func TestSandboxDisabled(t *testing.T) {
	mgr := NewManager(config.SandboxConfig{Enabled: false, MockMode: true}, &MockCloner{})
	defer mgr.Close()
	if _, err := mgr.Create(context.Background(), "agent", "", 0); !errors.Is(err, ErrSandboxDisabled) {
		t.Fatalf("expected ErrSandboxDisabled, got %v", err)
	}
}
