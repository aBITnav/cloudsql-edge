package schema

import (
	"context"
	"strings"
	"testing"

	"github.com/aBITnav/cloudsql-edge/internal/db"
)

func TestAuditRLSPostureAndDriftDetection(t *testing.T) {
	eng := db.NewMockEngine()
	rep, err := AuditRLSPosture(context.Background(), eng)
	if err != nil {
		t.Fatalf("AuditRLSPosture failed: %v", err)
	}
	if rep.TenantTables < 2 || rep.CriticalFindings == 0 || rep.Passed {
		t.Fatalf("expected mock schema to flag missing RLS on documents table: %+v", rep)
	}
	md := rep.RenderMarkdown()
	if !strings.Contains(md, "cloudsql-edge rls-audit") || !strings.Contains(md, "documents") {
		t.Fatalf("unexpected RLS audit markdown:\n%s", md)
	}

	// Drift detection: baseline -> identical (no drift) -> simulated RLS drop + dropped column (critical drift!)
	dd := NewDriftDetector()
	snap1, err := dd.Snapshot(context.Background(), eng)
	if err != nil {
		t.Fatal(err)
	}
	dd.SetBaseline(snap1)

	clean := dd.Compare(snap1)
	if clean.HasDrift {
		t.Fatalf("expected zero drift against identical snapshot, got %+v", clean.Events)
	}

	// Simulate RLS disabled + column dropped on users table
	drifted := &SchemaSnapshot{
		SchemaHash: "changed",
		Tables:     make(map[string]TableFingerprint, len(snap1.Tables)),
	}
	for k, v := range snap1.Tables {
		cp := v
		cp.Columns = make(map[string]string, len(v.Columns))
		for cn, ct := range v.Columns {
			cp.Columns[cn] = ct
		}
		if strings.HasSuffix(k, ".users") {
			cp.RLSEnabled = false
			delete(cp.Columns, "email")
		}
		drifted.Tables[k] = cp
	}
	diff := dd.Compare(drifted)
	if !diff.HasDrift || len(diff.Events) < 2 {
		t.Fatalf("expected RLS regression + column drop drift events, got %+v", diff.Events)
	}
}
