package httpapi

import (
	"context"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/aBITnav/cloudsql-edge/internal/auth"
	"github.com/aBITnav/cloudsql-edge/internal/config"
	"github.com/aBITnav/cloudsql-edge/internal/db"
)

func newV10TestHarness(t *testing.T) (*testHarness, *db.MockEngine, string, string) {
	t.Helper()
	cfg := config.Default()
	cfg.Environment = "development"
	cfg.Database.Engine = config.EngineMock
	cfg.Database.MaxReplicaLagMS = 5000
	cfg.Database.RYOWWindow = 5 * time.Second
	cfg.Database.RLS = config.RLSConfig{
		Enabled:       true,
		RequireClaims: []string{"tenant_id"},
		SessionVars: map[string]string{
			"app.current_tenant": "${claim.tenant_id}",
		},
	}
	cfg.Guardrails.Quota = config.QuotaConfig{
		Enabled:        true,
		MaxRowsPerHour: 100,
	}
	cfg.Guardrails.ABACRules = []config.ABACRule{
		{
			Name:       "deny-readonly-env-writes",
			Effect:     "deny",
			Expression: `kind == "write" && attr.env == "frozen"`,
			Message:    "Writes are frozen for env=frozen",
		},
	}
	cfg.Vector = config.VectorConfig{
		Enabled:     true,
		DefaultTopK: 5,
		Embedder:    config.EmbedderConfig{Provider: "mock"},
		Collections: []config.VectorCollectionConfig{
			{Name: "docs", Table: "public.documents", MetadataColumns: []string{"category"}, Dimensions: 3},
		},
	}
	cfg.MetricsLayer = config.MetricsLayerConfig{
		Enabled: true,
		Metrics: []config.SemanticMetric{
			{
				Name:        "active_users",
				Description: "Verified active users in caller tenant",
				SQL:         "SELECT id, email, name FROM users WHERE active = $1",
				Dimensions:  []string{"role"},
				TimeGrain:   "day",
				Params:      []config.MCPToolParamSpec{{Name: "active", Type: "boolean", Default: true}},
			},
		},
	}
	cfg.Sandbox = config.SandboxConfig{
		Enabled:        true,
		Project:        "demo-proj",
		SourceInstance: "prod-pg",
		DefaultTTL:     10 * time.Minute,
		MaxActive:      3,
		MockMode:       true,
	}
	cfg.Realtime = config.RealtimeConfig{
		Enabled:         true,
		AllowedChannels: []string{"orders", "alerts"},
	}
	cfg.REST = config.RESTConfig{
		Enabled: true,
		Entities: []config.RESTEntityConfig{
			{
				Name:           "users",
				Table:          "users",
				PrimaryKey:     "id",
				Columns:        []string{"id", "email", "name", "active"},
				WritableFields: []string{"email", "name", "active"},
				AllowMethods:   []string{"GET", "POST", "PATCH", "DELETE"},
				DefaultLimit:   20,
				MaxLimit:       100,
			},
		},
	}
	cfg.Auth.SigningKeys = []config.SigningKey{{KeyID: "k1", Secret: strings.Repeat("v", 40)}}
	cfg.MCP.Enabled = true
	cfg.MCP.Tools = []config.MCPToolSpec{
		{
			Name:            "rename_user_reversible",
			Description:     "Rename user with pre-image capture and 1-click revert",
			SQL:             "UPDATE users SET name = $1 WHERE id = $2 RETURNING id, name",
			PreImageSQL:     "SELECT id, name FROM users WHERE id = $2",
			RevertSQL:       "UPDATE users SET name = $1 WHERE id = $2 RETURNING id, name",
			ReadOnly:        false,
			RequireApproval: true,
			Params: []config.MCPToolParamSpec{
				{Name: "name", Type: "string", Required: true},
				{Name: "id", Type: "integer", Required: true},
			},
		},
	}

	authenticator, err := auth.NewAuthenticator(cfg.Auth, nil)
	if err != nil {
		t.Fatal(err)
	}
	acmeTok, err := authenticator.MintToken("k1", auth.Claims{
		Subject:          "acme-admin",
		Scopes:           []string{auth.ScopeQueryRead, auth.ScopeQueryWrite, auth.ScopeMCP, auth.ScopeApprove},
		Attributes:       map[string]string{"tenant_id": "acme", "env": "prod"},
		AllowedDatabases: []string{"default", "analytics"},
	})
	if err != nil {
		t.Fatal(err)
	}
	frozenTok, err := authenticator.MintToken("k1", auth.Claims{
		Subject:          "frozen-bot",
		Scopes:           []string{auth.ScopeQueryRead, auth.ScopeQueryWrite},
		Attributes:       map[string]string{"tenant_id": "acme", "env": "frozen"},
		AllowedDatabases: []string{"default"},
	})
	if err != nil {
		t.Fatal(err)
	}

	primary := db.NewMockEngine()
	analytics := db.NewMockEngine()
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	api := NewServer(cfg, primary, authenticator, logger)
	api.RegisterDatabase("analytics", analytics)
	t.Cleanup(func() { api.Close(context.Background()) })

	h := &testHarness{
		handler:       api.Handler(),
		api:           api,
		engine:        primary,
		authenticator: authenticator,
		rwToken:       acmeTok,
	}
	return h, analytics, acmeTok, frozenTok
}

func TestV10_Revert_Sandboxes_SemanticMetrics_TextRAG_REST_Realtime_RYOW_MultiDB_ABAC(t *testing.T) {
	h, analyticsEng, acmeTok, frozenTok := newV10TestHarness(t)

	// 1. Post-Approval 1-Click Revert
	_, propResp := h.doJSON(t, http.MethodPost, "/mcp", acmeTok, map[string]any{
		"jsonrpc": "2.0", "id": 1, "method": "tools/call",
		"params": map[string]any{"name": "rename_user_reversible", "arguments": map[string]any{"name": "Alice Renamed", "id": 1}},
	})
	sc := propResp["result"].(map[string]any)["structuredContent"].(map[string]any)
	aprID := sc["approval_id"].(string)
	aprTok := sc["approval_token"].(string)

	rec, _ := h.doJSON(t, http.MethodPost, "/v1/approvals/"+aprID+"/approve", acmeTok, map[string]any{"approval_token": aprTok})
	if rec.Code != http.StatusOK {
		t.Fatalf("approve failed: %d", rec.Code)
	}
	rec, rev := h.doJSON(t, http.MethodPost, "/v1/approvals/"+aprID+"/revert", acmeTok, map[string]any{
		"revert_sql":    "UPDATE users SET name = $1 WHERE id = $2 RETURNING id, name",
		"revert_params": []any{"Alice Chen", 1},
	})
	if rec.Code != http.StatusOK || rev["status"] != "reverted" {
		t.Fatalf("expected 1-click revert success, got %d %+v", rec.Code, rev)
	}
	// Replay revert -> 409
	rec, _ = h.doJSON(t, http.MethodPost, "/v1/approvals/"+aprID+"/revert", acmeTok, nil)
	if rec.Code != http.StatusConflict {
		t.Fatalf("expected 409 on second revert, got %d", rec.Code)
	}

	// 2. Ephemeral Cloud SQL PITR Sandboxes (HTTP + MCP)
	rec, sbx := h.doJSON(t, http.MethodPost, "/v1/sandboxes", acmeTok, map[string]any{
		"point_in_time": "2026-12-13T18:00:00Z",
		"ttl_seconds":   600,
	})
	if rec.Code != http.StatusCreated || sbx["status"] != "ready" {
		t.Fatalf("sandbox create failed: %d %+v", rec.Code, sbx)
	}
	sbxID := sbx["sandbox_id"].(string)
	rec, sbxList := h.doJSON(t, http.MethodGet, "/v1/sandboxes", acmeTok, nil)
	if rec.Code != http.StatusOK || int(sbxList["count"].(float64)) != 1 {
		t.Fatalf("sandbox list failed: %d %+v", rec.Code, sbxList)
	}
	rec, _ = h.doJSON(t, http.MethodDelete, "/v1/sandboxes/"+sbxID, acmeTok, nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("sandbox delete failed: %d", rec.Code)
	}

	// 3. Server-Side Text-to-Hybrid-RAG (query_text without raw embedding array!)
	rec, rag := h.doJSON(t, http.MethodPost, "/v1/vector/search", acmeTok, map[string]any{
		"collection": "docs",
		"query_text": "invoice refund policy",
		"top_k":      3,
	})
	if rec.Code != http.StatusOK || len(rag["matches"].([]any)) == 0 {
		t.Fatalf("server-side text RAG failed: %d %+v", rec.Code, rag)
	}
	topDoc := rag["matches"].([]any)[0].(map[string]any)
	if topDoc["metadata"].(map[string]any)["tenant_id"] != "acme" {
		t.Fatalf("RLS failed in text-to-RAG: %+v", topDoc)
	}

	// 4. Verified Semantic Layer (metrics-catalog + MCP cloudsql_query_metric)
	rec, cat := h.doJSON(t, http.MethodGet, "/v1/metrics-catalog", acmeTok, nil)
	if rec.Code != http.StatusOK || int(cat["count"].(float64)) != 1 {
		t.Fatalf("metrics catalog failed: %d %+v", rec.Code, cat)
	}
	rec, mRes := h.doJSON(t, http.MethodPost, "/v1/metrics-catalog/active_users/query", acmeTok, map[string]any{})
	if rec.Code != http.StatusOK || int(mRes["result"].(map[string]any)["row_count"].(float64)) != 2 {
		t.Fatalf("metric execution failed: %d %+v", rec.Code, mRes)
	}

	// 5. Multi-Database Routing + allowed_databases enforcement
	rec, _ = h.doJSON(t, http.MethodPost, "/v1/query", acmeTok, map[string]any{
		"database": "analytics",
		"sql":      "SELECT * FROM users",
	})
	if rec.Code != http.StatusOK || analyticsEng.QueryCount() == 0 {
		t.Fatalf("expected query routed to analytics DB, code=%d analyticsCount=%d", rec.Code, analyticsEng.QueryCount())
	}
	rec, dbForb := h.doJSON(t, http.MethodPost, "/v1/query", frozenTok, map[string]any{
		"database": "analytics",
		"sql":      "SELECT * FROM users",
	})
	if rec.Code != http.StatusForbidden || dbForb["error"].(map[string]any)["code"] != "DATABASE_FORBIDDEN" {
		t.Fatalf("expected 403 DATABASE_FORBIDDEN for frozenTok on analytics DB, got %d %+v", rec.Code, dbForb)
	}

	// 6. ABAC Policy-as-Code blocks frozen-env write while allowing read
	rec, abacErr := h.doJSON(t, http.MethodPost, "/v1/query", frozenTok, map[string]any{
		"sql":    "UPDATE users SET name = $1 WHERE id = $2",
		"params": []any{"No", 1},
	})
	if rec.Code != http.StatusForbidden || abacErr["error"].(map[string]any)["code"] != "ABAC_POLICY_DENIED" {
		t.Fatalf("expected 403 ABAC_POLICY_DENIED, got %d %+v", rec.Code, abacErr)
	}

	// 7. RYOW Bookmark & Replica-Lag-Aware Routing
	recW, _ := h.doJSON(t, http.MethodPost, "/v1/query", acmeTok, map[string]any{
		"sql":    "UPDATE users SET name = $1 WHERE id = $2",
		"params": []any{"Alice RYOW", 1},
	})
	bm := recW.Header().Get("X-CloudSQL-Bookmark")
	if !strings.HasPrefix(bm, "ryow_") {
		t.Fatalf("expected RYOW bookmark header on write, got %q", bm)
	}
	recR, bodyR := h.doJSON(t, http.MethodPost, "/v1/query", acmeTok, map[string]any{
		"sql":      "SELECT * FROM users WHERE id = $1",
		"params":   []any{1},
		"bookmark": bm,
	})
	if bodyR["target"] != "primary" || recR.Header().Get("X-CloudSQL-Route-Reason") != "ryow_bookmark" {
		t.Fatalf("expected RYOW read pinned to primary, got target=%v reason=%q", bodyR["target"], recR.Header().Get("X-CloudSQL-Route-Reason"))
	}

	// Replica lag circuit breaker (lag 9000ms > 5000ms threshold -> falls back to primary!)
	h.engine.SetReplicaLagMS(9000)
	recLag, bodyLag := h.doJSON(t, http.MethodPost, "/v1/query", frozenTok, map[string]any{"sql": "SELECT * FROM users"})
	if bodyLag["target"] != "primary" || !strings.Contains(recLag.Header().Get("X-CloudSQL-Route-Reason"), "replica_lag_") {
		t.Fatalf("expected replica lag fallback to primary, got target=%v reason=%q", bodyLag["target"], recLag.Header().Get("X-CloudSQL-Route-Reason"))
	}
	h.engine.SetReplicaLagMS(0)

	// 8. Declarative Auto-REST CRUD (/v1/rest/users) + non-writable field rejection
	rec, restList := h.doJSON(t, http.MethodGet, "/v1/rest/users?filter.active=true", acmeTok, nil)
	if rec.Code != http.StatusOK || int(restList["count"].(float64)) != 2 {
		t.Fatalf("GET /v1/rest/users failed: %d %+v", rec.Code, restList)
	}
	rec, _ = h.doJSON(t, http.MethodPost, "/v1/rest/users", acmeTok, map[string]any{"ssn": "999"})
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 FIELD_NOT_WRITABLE for non-writable ssn, got %d", rec.Code)
	}
	rec, restCreated := h.doJSON(t, http.MethodPost, "/v1/rest/users", acmeTok, map[string]any{"email": "rest@acme.com", "name": "Rest User", "active": true})
	if rec.Code != http.StatusCreated || int(restCreated["rows_affected"].(float64)) != 1 {
		t.Fatalf("POST /v1/rest/users failed: %d %+v", rec.Code, restCreated)
	}

	// 9. Realtime SSE Push (GET /v1/events?channel=orders&once=true + POST /v1/events/publish)
	sseCtx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	sseReq := httptest.NewRequest(http.MethodGet, "http://cloudsql-edge.local/v1/events?channel=orders&once=true", nil).WithContext(sseCtx)
	sseReq.Header.Set("Authorization", "Bearer "+acmeTok)
	sseRec := httptest.NewRecorder()
	doneCh := make(chan struct{})
	go func() {
		defer close(doneCh)
		h.handler.ServeHTTP(sseRec, sseReq)
	}()
	time.Sleep(30 * time.Millisecond)
	recPub, pubBody := h.doJSON(t, http.MethodPost, "/v1/events/publish", acmeTok, map[string]any{
		"channel": "orders",
		"payload": map[string]any{"order_id": 101, "status": "paid"},
	})
	if recPub.Code != http.StatusOK || int(pubBody["delivered"].(float64)) != 1 {
		t.Fatalf("expected 1 SSE subscriber delivered, got %d %+v", recPub.Code, pubBody)
	}
	<-doneCh
	if !strings.Contains(sseRec.Body.String(), "event: orders") || !strings.Contains(sseRec.Body.String(), `"order_id":101`) {
		t.Fatalf("unexpected SSE stream body:\n%s", sseRec.Body.String())
	}

	// 10. OpenTelemetry W3C traceparent header propagation
	trReq := httptest.NewRequest(http.MethodGet, "http://cloudsql-edge.local/v1/capabilities", nil)
	trReq.Header.Set("Authorization", "Bearer "+acmeTok)
	trReq.Header.Set("traceparent", "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01")
	trRec := httptest.NewRecorder()
	h.handler.ServeHTTP(trRec, trReq)
	if trRec.Code != http.StatusOK || trRec.Header().Get("traceparent") == "" {
		t.Fatalf("expected traceparent propagation, got code=%d hdr=%q", trRec.Code, trRec.Header().Get("traceparent"))
	}
}
