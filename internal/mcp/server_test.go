package mcp

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/aBITnav/cloudsql-edge/internal/approvals"
	"github.com/aBITnav/cloudsql-edge/internal/audit"
	"github.com/aBITnav/cloudsql-edge/internal/auth"
	"github.com/aBITnav/cloudsql-edge/internal/config"
	"github.com/aBITnav/cloudsql-edge/internal/db"
	"github.com/aBITnav/cloudsql-edge/internal/guardrails"
	"github.com/aBITnav/cloudsql-edge/internal/metricslayer"
	"github.com/aBITnav/cloudsql-edge/internal/observability"
	"github.com/aBITnav/cloudsql-edge/internal/sandbox"
	"github.com/aBITnav/cloudsql-edge/internal/schema"
	"github.com/aBITnav/cloudsql-edge/internal/vector"
)

func newTestMCPServer(t *testing.T) (*Server, *approvals.Store, *sandbox.Manager) {
	t.Helper()
	cfg := config.Default()
	cfg.Database.Engine = config.EngineMock
	cfg.Database.RLS = config.RLSConfig{
		Enabled:       true,
		RequireClaims: []string{"tenant_id"},
		SessionVars:   map[string]string{"app.current_tenant": "${claim.tenant_id}"},
	}
	cfg.Guardrails.PII = config.PIIConfig{
		Enabled:        true,
		ApplyToMCP:     true,
		ScrubPatterns:  true,
		FenceMCPOutput: true,
	}
	cfg.Vector = config.VectorConfig{
		Enabled:     true,
		DefaultTopK: 5,
		MaxTopK:     20,
		Embedder:    config.EmbedderConfig{Provider: "mock"},
		Collections: []config.VectorCollectionConfig{{Name: "docs", Table: "documents", Dimensions: 3}},
	}
	cfg.MetricsLayer = config.MetricsLayerConfig{
		Enabled: true,
		Metrics: []config.SemanticMetric{
			{
				Name:        "active_users",
				Description: "Active tenant users",
				SQL:         "SELECT id, email FROM users WHERE active = true",
			},
		},
	}
	cfg.Sandbox = config.SandboxConfig{
		Enabled:        true,
		Project:        "demo-proj",
		SourceInstance: "prod-pg",
		DefaultTTL:     15 * time.Minute,
		MaxTTL:         1 * time.Hour,
		MaxActive:      3,
		MockMode:       true,
	}
	cfg.MCP.Enabled = true
	cfg.MCP.EnableSchemaTools = true
	cfg.MCP.EnableVectorTool = true
	cfg.MCP.EnableAdvisorTools = true
	cfg.MCP.EnableDryRunTool = true
	cfg.MCP.CompactOutput = true

	eng := db.NewMockEngine()
	schemaIdx := schema.NewIndex(eng, time.Minute)
	redactor := guardrails.NewRedactor(cfg.Guardrails.PII)
	appStore := approvals.NewStore(cfg.Approvals, eng, "0123456789abcdef0123456789abcdef")
	auditLog := audit.NewLogger(100, "")
	metrics := observability.NewRegistry()
	emb := vector.NewEmbedder(cfg.Vector.Embedder)
	metricsCat := metricslayer.NewCatalog(cfg.MetricsLayer)
	sbxMgr := sandbox.NewManager(cfg.Sandbox, &sandbox.MockCloner{})
	t.Cleanup(sbxMgr.Close)

	srv := NewServer(cfg, eng, schemaIdx, redactor, appStore, auditLog, metrics, emb, metricsCat, sbxMgr)
	return srv, appStore, sbxMgr
}

func callMCP(t *testing.T, srv *Server, method string, params any) map[string]any {
	t.Helper()
	body, _ := json.Marshal(map[string]any{
		"jsonrpc": "2.0",
		"id":      1,
		"method":  method,
		"params":  params,
	})
	req := httptest.NewRequest(http.MethodPost, "/mcp", bytes.NewReader(body))
	ctx := auth.WithPrincipal(context.Background(), auth.Principal{
		Subject:    "agent-test",
		Scopes:     []string{auth.ScopeMCP, auth.ScopeQueryRead, auth.ScopeQueryWrite, auth.ScopeApprove},
		Attributes: map[string]string{"tenant_id": "acme"},
	})
	req = req.WithContext(ctx)
	rec := httptest.NewRecorder()
	srv.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("MCP %s returned HTTP %d: %s", method, rec.Code, rec.Body.String())
	}
	var out map[string]any
	if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil {
		t.Fatalf("decode MCP response: %v (%s)", err, rec.Body.String())
	}
	return out
}

func TestMCPv10ToolsEndToEnd(t *testing.T) {
	srv, appStore, _ := newTestMCPServer(t)

	// 1. initialize + tools/list
	initRes := callMCP(t, srv, "initialize", map[string]any{})
	if initRes["error"] != nil {
		t.Fatalf("initialize error: %+v", initRes["error"])
	}
	listRes := callMCP(t, srv, "tools/list", map[string]any{})
	rawList, _ := json.Marshal(listRes)
	for _, want := range []string{"cloudsql_search_schema", "cloudsql_query_metric", "cloudsql_create_sandbox", "cloudsql_delete_sandbox", "cloudsql_revert_approval"} {
		if !strings.Contains(string(rawList), want) {
			t.Fatalf("tools/list missing expected tool %q", want)
		}
	}

	// 2. cloudsql_query_metric (with XML prompt-injection fence)
	metricRes := callMCP(t, srv, "tools/call", map[string]any{
		"name":      "cloudsql_query_metric",
		"arguments": map[string]any{"metric": "active_users"},
	})
	rawMetric, _ := json.Marshal(metricRes)
	if !strings.Contains(string(rawMetric), "untrusted_database_rows") || !strings.Contains(string(rawMetric), "alice@example.com") {
		t.Fatalf("unexpected cloudsql_query_metric output: %s", string(rawMetric))
	}

	// 3. cloudsql_semantic_search via raw query_text
	ragRes := callMCP(t, srv, "tools/call", map[string]any{
		"name":      "cloudsql_semantic_search",
		"arguments": map[string]any{"collection": "docs", "query_text": "invoice refund", "top_k": 2},
	})
	rawRag, _ := json.Marshal(ragRes)
	if !strings.Contains(string(rawRag), "refund") || strings.Contains(string(rawRag), "Globex") {
		t.Fatalf("unexpected RAG result (or RLS leak): %s", string(rawRag))
	}

	// 4. cloudsql_create_sandbox + cloudsql_delete_sandbox
	sbxCreate := callMCP(t, srv, "tools/call", map[string]any{
		"name":      "cloudsql_create_sandbox",
		"arguments": map[string]any{"ttl_minutes": 10},
	})
	resultMap := sbxCreate["result"].(map[string]any)
	sc := resultMap["structuredContent"].(map[string]any)
	sbxID := sc["sandbox_id"].(string)
	if !strings.HasPrefix(sbxID, "sbx_") {
		t.Fatalf("unexpected sandbox_id: %q", sbxID)
	}
	sbxDel := callMCP(t, srv, "tools/call", map[string]any{
		"name":      "cloudsql_delete_sandbox",
		"arguments": map[string]any{"sandbox_id": sbxID},
	})
	if sbxDel["error"] != nil {
		t.Fatalf("delete sandbox failed: %+v", sbxDel["error"])
	}

	// 5. cloudsql_revert_approval
	prop, err := appStore.ProposeWithRevert(
		context.Background(),
		"agent-test", "update_user",
		"UPDATE users SET name = $1 WHERE id = $2",
		"SELECT id, name FROM users WHERE id = $2",
		"UPDATE users SET name = $1 WHERE id = $2",
		[]any{"Alicia", 1}, []any{"Alice Chen", 1}, map[string]string{"app.current_tenant": "acme"}, nil,
	)
	if err != nil {
		t.Fatalf("propose: %v", err)
	}
	if _, err := appStore.Approve(context.Background(), prop.ID, "reviewer", prop.ApprovalToken, srv.engine, 100); err != nil {
		t.Fatalf("approve: %v", err)
	}
	revRes := callMCP(t, srv, "tools/call", map[string]any{
		"name":      "cloudsql_revert_approval",
		"arguments": map[string]any{"approval_id": prop.ID, "reason": "rollback test"},
	})
	rawRev, _ := json.Marshal(revRes)
	if !strings.Contains(string(rawRev), "reverted") {
		t.Fatalf("expected reverted status from MCP revert tool, got: %s", string(rawRev))
	}
}
