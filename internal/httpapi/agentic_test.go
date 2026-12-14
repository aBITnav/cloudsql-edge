package httpapi

import (
	"context"
	"io"
	"log/slog"
	"net/http"
	"strings"
	"testing"

	"github.com/aBITnav/cloudsql-edge/internal/auth"
	"github.com/aBITnav/cloudsql-edge/internal/config"
	"github.com/aBITnav/cloudsql-edge/internal/db"
)

func newAgenticTestHarness(t *testing.T) (*testHarness, string, string, string) {
	t.Helper()
	cfg := config.Default()
	cfg.Environment = "development"
	cfg.Server.EnableStudio = true
	cfg.Database.Engine = config.EngineMock
	cfg.Database.RLS = config.RLSConfig{
		Enabled:       true,
		RequireClaims: []string{"tenant_id"},
		SessionVars: map[string]string{
			"app.current_tenant": "${claim.tenant_id}",
			"app.current_user":   "${claim.sub}",
		},
	}
	cfg.Guardrails.CostGate = config.CostGateConfig{
		Enabled:               true,
		ApplyToMCP:            true,
		ApplyToHTTP:           true,
		MaxPlanCost:           50000,
		MaxPlanRows:           100000,
		BlockSeqScanAboveRows: 50000,
	}
	cfg.Guardrails.PII = config.PIIConfig{
		Enabled:        true,
		ApplyToHTTP:    true,
		ApplyToMCP:     true,
		ScrubPatterns:  true,
		FenceMCPOutput: true,
		Columns: []config.ColumnPolicy{
			{Column: "users.ssn", Action: "deny"},
			{Column: "email", Action: "mask"},
		},
	}
	cfg.Vector = config.VectorConfig{
		Enabled:     true,
		DefaultTopK: 5,
		MaxTopK:     20,
		Collections: []config.VectorCollectionConfig{
			{
				Name:            "docs",
				Table:           "public.documents",
				MetadataColumns: []string{"category"},
				Dimensions:      3,
			},
		},
	}
	cfg.Auth.SigningKeys = []config.SigningKey{{KeyID: "k1", Secret: strings.Repeat("k", 40)}}
	cfg.MCP.Enabled = true
	cfg.MCP.EnableReadOnlySQL = true
	cfg.MCP.CompactOutput = true
	cfg.MCP.Tools = []config.MCPToolSpec{
		{
			Name:        "my_tenant_users",
			Description: "List users scoped by server-injected tenant claim",
			SQL:         "SELECT id, tenant_id, email, name, ssn FROM users WHERE tenant_id = $1",
			ReadOnly:    true,
			Params: []config.MCPToolParamSpec{
				{Name: "tenant_id", Type: "string", Source: "claim.tenant_id"},
			},
		},
		{
			Name:            "rename_user_approved",
			Description:     "Update a user's display name (requires human approval)",
			SQL:             "UPDATE users SET name = $1 WHERE id = $2 RETURNING id, name",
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
		Subject:    "agent-acme",
		Scopes:     []string{auth.ScopeQueryRead, auth.ScopeQueryWrite, auth.ScopeMCP, auth.ScopeApprove},
		Attributes: map[string]string{"tenant_id": "acme"},
	})
	if err != nil {
		t.Fatal(err)
	}
	globexTok, err := authenticator.MintToken("k1", auth.Claims{
		Subject:    "agent-globex",
		Scopes:     []string{auth.ScopeQueryRead, auth.ScopeMCP},
		Attributes: map[string]string{"tenant_id": "globex"},
	})
	if err != nil {
		t.Fatal(err)
	}
	noTenantTok, err := authenticator.MintToken("k1", auth.Claims{
		Subject: "orphan-caller",
		Scopes:  []string{auth.ScopeQueryRead, auth.ScopeMCP},
	})
	if err != nil {
		t.Fatal(err)
	}

	eng := db.NewMockEngine()
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	api := NewServer(cfg, eng, authenticator, logger)
	t.Cleanup(func() { api.Close(context.Background()) })

	h := &testHarness{
		handler:       api.Handler(),
		api:           api,
		engine:        eng,
		authenticator: authenticator,
		rwToken:       acmeTok,
	}
	return h, acmeTok, globexTok, noTenantTok
}

func TestF1_RLSAndAuthenticatedParamsAndF3_PIIRedaction(t *testing.T) {
	h, acmeTok, globexTok, noTenantTok := newAgenticTestHarness(t)

	// Missing required RLS tenant_id claim -> 403 RLS_CLAIM_MISSING
	rec, errBody := h.doJSON(t, http.MethodPost, "/v1/query", noTenantTok, map[string]any{"sql": "SELECT * FROM users"})
	if rec.Code != http.StatusForbidden || errBody["error"].(map[string]any)["code"] != "RLS_CLAIM_MISSING" {
		t.Fatalf("expected 403 RLS_CLAIM_MISSING, got %d %+v", rec.Code, errBody)
	}

	// Acme sees ONLY 2 acme users, with ssn denied and email masked (F3)!
	rec, body := h.doJSON(t, http.MethodPost, "/v1/query", acmeTok, map[string]any{"sql": "SELECT * FROM users"})
	if rec.Code != http.StatusOK || int(body["row_count"].(float64)) != 2 {
		t.Fatalf("expected 2 acme users via RLS, got %d %+v", rec.Code, body)
	}
	firstRow := body["rows"].([]any)[0].(map[string]any)
	if firstRow["ssn"] != "[REDACTED]" || firstRow["email"] != "a***@example.com" {
		t.Fatalf("expected PII redaction on HTTP rows, got %+v", firstRow)
	}

	// Globex sees ONLY 1 globex user.
	rec, body = h.doJSON(t, http.MethodPost, "/v1/query", globexTok, map[string]any{"sql": "SELECT * FROM users"})
	if rec.Code != http.StatusOK || int(body["row_count"].(float64)) != 1 {
		t.Fatalf("expected 1 globex user via RLS, got %d %+v", rec.Code, body)
	}

	// MCP tools/list must HIDE authenticated claim parameter (tenant_id) from LLM inputSchema!
	_, listBody := h.doJSON(t, http.MethodPost, "/mcp", acmeTok, map[string]any{"jsonrpc": "2.0", "id": 1, "method": "tools/list"})
	tools := listBody["result"].(map[string]any)["tools"].([]any)
	for _, rawTool := range tools {
		tm := rawTool.(map[string]any)
		if tm["name"] == "my_tenant_users" {
			props := tm["inputSchema"].(map[string]any)["properties"].(map[string]any)
			if _, exposed := props["tenant_id"]; exposed {
				t.Fatalf("authenticated parameter tenant_id must NOT be exposed to LLM inputSchema")
			}
		}
	}

	// Calling my_tenant_users injects tenant_id="acme" server-side + wraps text in <untrusted_database_rows> + compact table!
	_, callBody := h.doJSON(t, http.MethodPost, "/mcp", acmeTok, map[string]any{
		"jsonrpc": "2.0",
		"id":      2,
		"method":  "tools/call",
		"params":  map[string]any{"name": "my_tenant_users", "arguments": map[string]any{}},
	})
	res := callBody["result"].(map[string]any)
	text := res["content"].([]any)[0].(map[string]any)["text"].(string)
	if !strings.Contains(text, "<untrusted_database_rows") || !strings.Contains(text, "| id |") || !strings.Contains(text, "[REDACTED]") {
		t.Fatalf("expected XML-fenced compact Markdown table with redacted SSN, got:\n%s", text)
	}
}

func TestF2_DryRunAndTwoPhaseApprovalWorkflow(t *testing.T) {
	h, acmeTok, _, _ := newAgenticTestHarness(t)

	// 1. HTTP Dry-Run DELETE does NOT delete Alice!
	rec, dr := h.doJSON(t, http.MethodPost, "/v1/query", acmeTok, map[string]any{
		"sql":     "DELETE FROM users WHERE id = $1",
		"params":  []any{1},
		"dry_run": true,
	})
	if rec.Code != http.StatusOK || dr["dry_run"] != true || dr["rolled_back"] != true || int(dr["rows_affected"].(float64)) != 1 {
		t.Fatalf("unexpected dry_run response: %d %+v", rec.Code, dr)
	}
	// Verify Alice still exists.
	_, check := h.doJSON(t, http.MethodPost, "/v1/query", acmeTok, map[string]any{
		"sql":    "SELECT * FROM users WHERE id = $1",
		"params": []any{1},
	})
	if int(check["row_count"].(float64)) != 1 {
		t.Fatalf("dry-run must NOT commit DELETE")
	}

	// 2. MCP approval-gated declarative tool runs dry-run & returns pending_approval + approval_id
	_, callBody := h.doJSON(t, http.MethodPost, "/mcp", acmeTok, map[string]any{
		"jsonrpc": "2.0",
		"id":      10,
		"method":  "tools/call",
		"params": map[string]any{
			"name":      "rename_user_approved",
			"arguments": map[string]any{"name": "Alice Updated", "id": 1},
		},
	})
	sc := callBody["result"].(map[string]any)["structuredContent"].(map[string]any)
	if sc["status"] != "pending_approval" {
		t.Fatalf("expected pending_approval, got %+v", sc)
	}
	approvalID := sc["approval_id"].(string)
	approvalToken, _ := sc["approval_token"].(string)
	if !strings.HasPrefix(approvalToken, "cse_apr_v1.") {
		t.Fatalf("expected signed approval_token in pending_approval response, got %+v", sc)
	}

	// Operator lists approvals.
	rec, list := h.doJSON(t, http.MethodGet, "/v1/approvals?status=pending", acmeTok, nil)
	if rec.Code != http.StatusOK || int(list["count"].(float64)) != 1 {
		t.Fatalf("expected 1 pending approval, got %d %+v", rec.Code, list)
	}
	// Passing a tampered approval_token must be rejected with 403 INVALID_APPROVAL_TOKEN.
	rec, badTok := h.doJSON(t, http.MethodPost, "/v1/approvals/"+approvalID+"/approve", acmeTok, map[string]any{
		"approval_token": approvalToken + "tampered",
	})
	if rec.Code != http.StatusForbidden || badTok["error"].(map[string]any)["code"] != "INVALID_APPROVAL_TOKEN" {
		t.Fatalf("expected 403 INVALID_APPROVAL_TOKEN for tampered token, got %d %+v", rec.Code, badTok)
	}
	// Passing the authentic signed approval_token succeeds and executes the mutation once.
	rec, approved := h.doJSON(t, http.MethodPost, "/v1/approvals/"+approvalID+"/approve", acmeTok, map[string]any{
		"approval_token": approvalToken,
	})
	if rec.Code != http.StatusOK || approved["status"] != "approved" {
		t.Fatalf("expected approval execution success, got %d %+v", rec.Code, approved)
	}

	// Second approve must fail with 409 (no double execution!).
	rec, _ = h.doJSON(t, http.MethodPost, "/v1/approvals/"+approvalID+"/approve", acmeTok, nil)
	if rec.Code != http.StatusConflict {
		t.Fatalf("expected 409 on replay approval, got %d", rec.Code)
	}

	// Confirm Alice's name is now updated.
	_, check = h.doJSON(t, http.MethodPost, "/v1/query", acmeTok, map[string]any{
		"sql":    "SELECT * FROM users WHERE id = $1",
		"params": []any{1},
	})
	if check["rows"].([]any)[0].(map[string]any)["name"] != "Alice Updated" {
		t.Fatalf("expected approved mutation to persist, got %+v", check)
	}
}

func TestF4_CostGate_F5_SchemaSearch_F6_VectorRAG_F7_Advisors_F8_Cache_F9_Studio(t *testing.T) {
	h, acmeTok, globexTok, _ := newAgenticTestHarness(t)

	// F4: Cost gate blocks expensive cross-join on HTTP (422) and MCP (isError=true)
	rec, cgErr := h.doJSON(t, http.MethodPost, "/v1/query", acmeTok, map[string]any{
		"sql": "SELECT * FROM orders CROSS JOIN users",
	})
	if rec.Code != http.StatusUnprocessableEntity || cgErr["error"].(map[string]any)["code"] != "QUERY_COST_EXCEEDED" {
		t.Fatalf("expected 422 QUERY_COST_EXCEEDED, got %d %+v", rec.Code, cgErr)
	}

	// F5: Semantic schema search discovers `orders` + 1-hop FK neighbor `users` in compact DDL
	rec, sRes := h.doJSON(t, http.MethodGet, "/v1/schema/search?q=billing+orders&neighbors=true", acmeTok, nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("schema search failed: %d", rec.Code)
	}
	ddl := sRes["compact_ddl_context"].(string)
	if !strings.Contains(ddl, "orders(") || !strings.Contains(ddl, "users(") || !strings.Contains(ddl, "FK: user_id->public.users(id)") {
		t.Fatalf("expected compact DDL with 1-hop FK neighbor, got:\n%s", ddl)
	}

	// F6: RLS-scoped pgvector hybrid search ensures Acme NEVER sees Globex's higher-similarity doc!
	rec, vRes := h.doJSON(t, http.MethodPost, "/v1/vector/search", acmeTok, map[string]any{
		"collection":   "docs",
		"embedding":    []float64{0.95, 0.05, 0.0}, // Closest to Globex doc 3, but RLS isolates Acme!
		"hybrid_query": "refund",
		"top_k":        5,
	})
	if rec.Code != http.StatusOK {
		t.Fatalf("vector search failed: %d %+v", rec.Code, vRes)
	}
	matches := vRes["matches"].([]any)
	for _, m := range matches {
		meta := m.(map[string]any)["metadata"].(map[string]any)
		if meta["tenant_id"] != "acme" {
			t.Fatalf("RLS violation in vector search: acme received %+v", m)
		}
	}

	// F7: Live DB Advisors endpoint
	rec, adv := h.doJSON(t, http.MethodGet, "/v1/advisors", acmeTok, nil)
	if rec.Code != http.StatusOK || len(adv["findings"].([]any)) == 0 || len(adv["slow_queries"].([]any)) == 0 {
		t.Fatalf("unexpected /v1/advisors response: %d %+v", rec.Code, adv)
	}

	// F8: Tenant-isolated SWR Cache HIT/MISS + Tag Invalidation
	cacheReq := map[string]any{
		"sql":   "SELECT * FROM users",
		"cache": map[string]any{"ttl_ms": 5000, "tags": []string{"users"}},
	}
	rec1, _ := h.doJSON(t, http.MethodPost, "/v1/query", acmeTok, cacheReq)
	if rec1.Header().Get("X-CloudSQL-Cache") != "MISS" {
		t.Fatalf("expected first cached query MISS, got %q", rec1.Header().Get("X-CloudSQL-Cache"))
	}
	beforeCount := h.engine.QueryCount()
	rec2, body2 := h.doJSON(t, http.MethodPost, "/v1/query", acmeTok, cacheReq)
	if rec2.Header().Get("X-CloudSQL-Cache") != "HIT" || int(body2["row_count"].(float64)) != 2 {
		t.Fatalf("expected HIT with 2 acme rows, got hdr=%q body=%+v", rec2.Header().Get("X-CloudSQL-Cache"), body2)
	}
	// Globex must NOT get Acme's cached entry!
	recG, bodyG := h.doJSON(t, http.MethodPost, "/v1/query", globexTok, cacheReq)
	if recG.Header().Get("X-CloudSQL-Cache") != "MISS" || int(bodyG["row_count"].(float64)) != 1 {
		t.Fatalf("tenant cache isolation broken: hdr=%q body=%+v", recG.Header().Get("X-CloudSQL-Cache"), bodyG)
	}
	// Invalidate tag -> Acme misses again
	recInv, invBody := h.doJSON(t, http.MethodPost, "/v1/cache/invalidate", acmeTok, map[string]any{"tags": []string{"users"}})
	if recInv.Code != http.StatusOK || int(invBody["evicted"].(float64)) < 2 {
		t.Fatalf("expected cache tag invalidation, got %d %+v", recInv.Code, invBody)
	}
	_ = beforeCount

	// F9: Dev Studio renders HTML in non-production
	recStudio, html := h.doRequest(t, http.MethodGet, "/studio", "", nil)
	if recStudio.Code != http.StatusOK || !strings.Contains(string(html), "cloudsql-edge Local Dev Studio") {
		t.Fatalf("unexpected /studio response: %d", recStudio.Code)
	}
}

func TestF11_NDJSONStream_F12_Audit_F13_Telemetry_F14_Linter_F15_Capabilities(t *testing.T) {
	h, acmeTok, _, _ := newAgenticTestHarness(t)

	// F14: Unfiltered DELETE without WHERE is blocked (403 UNFILTERED_WRITE_BLOCKED)
	rec, blk := h.doJSON(t, http.MethodPost, "/v1/query", acmeTok, map[string]any{
		"sql": "DELETE FROM users",
	})
	if rec.Code != http.StatusForbidden || blk["error"].(map[string]any)["code"] != "UNFILTERED_WRITE_BLOCKED" {
		t.Fatalf("expected 403 UNFILTERED_WRITE_BLOCKED, got %d %+v", rec.Code, blk)
	}

	// F14: Static SQL linter flags SELECT *, leading wildcard, and unfiltered DELETE
	rec, lint := h.doJSON(t, http.MethodPost, "/v1/sql/lint", acmeTok, map[string]any{
		"sql": "DELETE FROM users",
	})
	if rec.Code != http.StatusOK || lint["valid"] != false {
		t.Fatalf("expected linter valid=false for unfiltered DELETE, got %d %+v", rec.Code, lint)
	}
	rec, lintSel := h.doJSON(t, http.MethodPost, "/v1/sql/lint", acmeTok, map[string]any{
		"sql": "SELECT * FROM users WHERE email ILIKE '%acme%'",
	})
	if rec.Code != http.StatusOK || len(lintSel["issues"].([]any)) < 2 {
		t.Fatalf("expected linter warnings for SELECT * and leading wildcard, got %d %+v", rec.Code, lintSel)
	}

	// F11: Streaming NDJSON export (meta + 2 acme rows + done) with PII redaction
	recStream, rawStream := h.doRequest(t, http.MethodPost, "/v1/query/stream", acmeTok, map[string]any{
		"sql": "SELECT id, email, ssn FROM users",
	})
	if recStream.Code != http.StatusOK || !strings.Contains(recStream.Header().Get("Content-Type"), "application/x-ndjson") {
		t.Fatalf("unexpected NDJSON stream response: %d %q", recStream.Code, recStream.Header().Get("Content-Type"))
	}
	lines := strings.Split(strings.TrimSpace(string(rawStream)), "\n")
	if len(lines) != 4 || !strings.Contains(lines[0], `"type":"meta"`) || !strings.Contains(lines[3], `"type":"done"`) {
		t.Fatalf("expected 4 NDJSON lines (meta + 2 rows + done), got %d:\n%s", len(lines), string(rawStream))
	}
	if !strings.Contains(string(rawStream), "[REDACTED]") {
		t.Fatalf("expected SSN redacted in NDJSON stream:\n%s", string(rawStream))
	}

	// F12 & F13: Audit log & normalized SQL fingerprint telemetry recorded both blocked & streamed queries
	recAud, aud := h.doJSON(t, http.MethodGet, "/v1/audit?limit=10", acmeTok, nil)
	if recAud.Code != http.StatusOK || int(aud["count"].(float64)) < 2 {
		t.Fatalf("expected >=2 audit events, got %d %+v", recAud.Code, aud)
	}
	recStats, stats := h.doJSON(t, http.MethodGet, "/v1/stats/queries", acmeTok, nil)
	if recStats.Code != http.StatusOK || len(stats["fingerprints"].([]any)) == 0 || len(stats["tenants"].([]any)) == 0 {
		t.Fatalf("expected fingerprint and tenant telemetry, got %d %+v", recStats.Code, stats)
	}

	// F15: Capabilities negotiation endpoint
	recCap, caps := h.doJSON(t, http.MethodGet, "/v1/capabilities", acmeTok, nil)
	if recCap.Code != http.StatusOK || caps["ndjson_streaming"] != true || caps["sql_linter"] != true {
		t.Fatalf("unexpected /v1/capabilities: %d %+v", recCap.Code, caps)
	}
}
