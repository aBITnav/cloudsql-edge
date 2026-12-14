package adk_test

import (
	"context"
	"strings"
	"testing"

	"github.com/aBITnav/cloudsql-edge/pkg/adk"
	"github.com/aBITnav/cloudsql-edge/pkg/edge"
)

func TestZeroCLIGoADKToolsetEmbedded(t *testing.T) {
	ctx := context.Background()
	gw, err := edge.OpenEmbeddedMock(ctx)
	if err != nil {
		t.Fatalf("OpenEmbeddedMock failed: %v", err)
	}
	defer func() { _ = gw.Close(ctx) }()

	caller := edge.Caller{Subject: "go-adk-agent", TenantID: "acme", Role: "analyst"}

	// Direct in-process SQL + Guardrails (no CLI, no HTTP!)
	qRes, err := gw.Query(ctx, caller, "SELECT id, email FROM users WHERE active = true", nil)
	if err != nil || qRes.RowCount == 0 {
		t.Fatalf("embedded SQL query failed: %+v err=%v", qRes, err)
	}
	if _, err := gw.Query(ctx, caller, "DROP TABLE users", nil); err == nil {
		t.Fatal("expected DDL DROP TABLE blocked in embedded mode")
	}

	// Direct in-process ADK Toolset covering SQL, Redis/KV, DocStore, OLAP & Memory
	ts := adk.NewToolset(gw, adk.WithDefaultCaller(caller))
	tools := ts.Tools()
	if len(tools) < 10 {
		t.Fatalf("expected >= 10 ADK tools, got %d", len(tools))
	}

	// Invoke Redis/KV tool via ADK Toolset (PII redacted, tenant scoped!)
	kvRes, err := ts.Invoke(ctx, caller, "cloudsql_kv_get", map[string]any{"key": "session:u1"})
	if err != nil || kvRes.IsError || strings.Contains(kvRes.Text, "123-45-6789") {
		t.Fatalf("ADK KV tool failed or leaked SSN: %+v err=%v", kvRes, err)
	}

	// Cross-tenant KV escape blocked
	kvEsc, _ := ts.Invoke(ctx, caller, "cloudsql_kv_get", map[string]any{"key": "tenant:globex:secret:key"})
	if !kvEsc.IsError {
		t.Fatalf("expected cross-tenant KV escape error, got: %+v", kvEsc)
	}

	// Invoke DocStore tool via ADK Toolset (server-side tenant overwrite)
	docRes, err := ts.Invoke(ctx, caller, "cloudsql_doc_find", map[string]any{
		"collection": "customers",
		"filter":     map[string]any{"tenant_id": "globex"},
	})
	if err != nil || docRes.IsError || strings.Contains(docRes.Text, "Mallory") {
		t.Fatalf("ADK DocStore tool failed or leaked globex: %+v err=%v", docRes, err)
	}

	// Invoke ClickHouse OLAP tool via ADK Toolset
	olapRes, err := ts.Invoke(ctx, caller, "cloudsql_olap_query", map[string]any{"sql": "SELECT count() FROM events"})
	if err != nil || olapRes.IsError || !strings.Contains(olapRes.Text, "acme") {
		t.Fatalf("ADK OLAP tool failed: %+v err=%v", olapRes, err)
	}

	// Verify Gemini function declarations exported cleanly
	decls := ts.GeminiFunctionDeclarations()
	if len(decls) != len(tools) {
		t.Fatalf("expected %d declarations, got %d", len(tools), len(decls))
	}

	// Self-healing SafeQuery auto-fixes trailing ';', '?' -> '$1', appends LIMIT 100 & builds chart summary!
	sq, err := ts.SafeQuery(ctx, caller, "SELECT id, email FROM users WHERE active = ?;", []any{true})
	if err != nil || !sq.Repaired || !strings.Contains(sq.ExecutedSQL, "$1") || !strings.Contains(sq.ExecutedSQL, "LIMIT 100") {
		t.Fatalf("SafeQuery self-healing failed: %+v err=%v", sq, err)
	}

	// RLS Posture Audit & Polyglot Join directly via embedded Go library
	rlsRep, err := gw.RLSAudit(ctx)
	if err != nil || rlsRep.TenantTables == 0 {
		t.Fatalf("embedded RLSAudit failed: %+v err=%v", rlsRep, err)
	}
}
