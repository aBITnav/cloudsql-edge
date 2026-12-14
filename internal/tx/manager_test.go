package tx

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/aBITnav/cloudsql-edge/internal/config"
	"github.com/aBITnav/cloudsql-edge/internal/db"
)

func TestManagerLifecyclePrincipalIsolationAndIdleReaping(t *testing.T) {
	eng := db.NewMockEngine()
	mgr := NewManager(config.TxConfig{
		Enabled:     true,
		MaxActive:   4,
		IdleTimeout: 120 * time.Millisecond,
		MaxLifetime: 5 * time.Second,
	}, eng)
	defer mgr.Close(context.Background())

	sess, err := mgr.Begin(context.Background(), "alice", db.TxOptions{})
	if err != nil {
		t.Fatalf("Begin failed: %v", err)
	}
	if mgr.ActiveCount() != 1 {
		t.Fatalf("expected 1 active tx, got %d", mgr.ActiveCount())
	}

	// Cross-principal access must be rejected.
	if _, err := mgr.Query(context.Background(), sess.ID, "bob", "SELECT 1", nil, db.QueryOptions{}); !errors.Is(err, ErrTxForbidden) {
		t.Fatalf("expected ErrTxForbidden for wrong principal, got %v", err)
	}

	// Wait for janitor to reap idle transaction.
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		if mgr.ActiveCount() == 0 {
			break
		}
		time.Sleep(30 * time.Millisecond)
	}
	if mgr.ActiveCount() != 0 {
		t.Fatalf("expected idle transaction to be reaped, still active: %d", mgr.ActiveCount())
	}
}
