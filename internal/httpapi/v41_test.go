package httpapi

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/aBITnav/cloudsql-edge/internal/auth"
	"github.com/aBITnav/cloudsql-edge/internal/config"
	"github.com/aBITnav/cloudsql-edge/internal/db"
)

func TestV41RLSAuditDriftTripwireJITPolyglotJoinSummarizerAndApprovals(t *testing.T) {
	cfg := config.Default()
	cfg.Environment = "development"
	cfg.Database.Engine = config.EngineMock
	cfg.Database.RLS = config.RLSConfig{
		Enabled:     true,
		SessionVars: map[string]string{"app.current_tenant": "${claim.tenant_id}"},
	}
	cfg.Auth.SigningKeys = []config.SigningKey{{KeyID: "k1", Secret: "0123456789abcdef0123456789abcdef"}}
	cfg.Auth.JIT = config.JITConfig{Enabled: true, DefaultTTL: 5 * time.Minute, MaxTTL: 30 * time.Minute, RequireTicketID: true}
	cfg.Guardrails.PII = config.PIIConfig{Enabled: true, ApplyToHTTP: true, ApplyToMCP: true, ScrubPatterns: true}
	cfg.Guardrails.Tripwire = config.TripwireConfig{
		Enabled:             true,
		Window:              time.Minute,
		MaxGuardrailDenials: 2,
		Action:              "quarantine",
		QuarantineTTL:       10 * time.Minute,
	}
	cfg.KV = config.KVConfig{
		Enabled:               true,
		Backend:               "mock",
		EnforceTenantPrefix:   true,
		RequireApprovalWrites: true,
	}
	cfg.DocStore = config.DocStoreConfig{
		Enabled:               true,
		Backend:               "mock",
		EnforceTenantFilter:   true,
		AllowedCollections:    []string{"customers", "tickets"},
		RequireApprovalWrites: true,
	}
	cfg.OLAP = config.OLAPConfig{Enabled: true, Backend: "mock"}
	cfg.A2A.Enabled = true
	cfg.FinOps.Enabled = true

	authenticator, err := auth.NewAuthenticator(cfg.Auth, nil)
	if err != nil {
		t.Fatal(err)
	}
	adminTok, err := authenticator.MintToken("k1", auth.Claims{
		Subject:    "admin-sre",
		Scopes:     []string{auth.ScopeAdmin, auth.ScopeQueryRead, auth.ScopeQueryWrite, auth.ScopeMCP, auth.ScopeApprove},
		Attributes: map[string]string{"tenant_id": "acme"},
	})
	if err != nil {
		t.Fatal(err)
	}
	rogueTok, err := authenticator.MintToken("k1", auth.Claims{
		Subject:    "rogue-agent",
		Scopes:     []string{auth.ScopeQueryRead, auth.ScopeQueryWrite, auth.ScopeMCP},
		Attributes: map[string]string{"tenant_id": "acme"},
	})
	if err != nil {
		t.Fatal(err)
	}

	srv := NewServer(cfg, db.NewMockEngine(), authenticator, nil)
	handler := srv.Handler()

	doReq := func(method, path, tok string, body any) *httptest.ResponseRecorder {
		var buf bytes.Buffer
		if body != nil {
			_ = json.NewEncoder(&buf).Encode(body)
		}
		req := httptest.NewRequest(method, path, &buf)
		req.Header.Set("Authorization", "Bearer "+tok)
		req.Header.Set("Content-Type", "application/json")
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req)
		return rec
	}

	// 1. RLS Posture Audit & Schema Drift
	recRLS := doReq(http.MethodGet, "/v1/schema/rls-audit", adminTok, nil)
	if recRLS.Code != http.StatusOK || !strings.Contains(recRLS.Body.String(), "ENABLE ROW LEVEL SECURITY") {
		t.Fatalf("RLS audit failed: %d %s", recRLS.Code, recRLS.Body.String())
	}
	recBase := doReq(http.MethodPost, "/v1/schema/drift/baseline", adminTok, nil)
	if recBase.Code != http.StatusCreated {
		t.Fatalf("drift baseline failed: %d %s", recBase.Code, recBase.Body.String())
	}
	recDrift := doReq(http.MethodGet, "/v1/schema/drift", adminTok, nil)
	if recDrift.Code != http.StatusOK || !strings.Contains(recDrift.Body.String(), `"has_drift":false`) {
		t.Fatalf("drift check failed: %d %s", recDrift.Code, recDrift.Body.String())
	}

	// 2. 2-Phase Human Approval on KV SET & DocStore DELETE when require_approval_writes=true
	recKVAppr := doReq(http.MethodPost, "/v1/kv/set", adminTok, map[string]any{"key": "flag:billing", "value": "v2"})
	if recKVAppr.Code != http.StatusAccepted || !strings.Contains(recKVAppr.Body.String(), `"pending_approval"`) {
		t.Fatalf("expected 202 pending_approval on KV SET, got %d %s", recKVAppr.Code, recKVAppr.Body.String())
	}
	recDocAppr := doReq(http.MethodPost, "/v1/docs/delete", adminTok, map[string]any{"collection": "tickets", "filter": map[string]any{"_id": "tkt_1"}})
	if recDocAppr.Code != http.StatusAccepted || !strings.Contains(recDocAppr.Body.String(), `"pending_approval"`) {
		t.Fatalf("expected 202 pending_approval on DocStore DELETE, got %d %s", recDocAppr.Code, recDocAppr.Body.String())
	}

	// 3. Cross-Engine Polyglot Enrichment Join (SQL + Redis/KV + DocStore in one call)
	recJoin := doReq(http.MethodPost, "/v1/polyglot/join", adminTok, map[string]any{
		"sql":       "SELECT id, name, email FROM users WHERE active = true",
		"kv_joins":  []map[string]any{{"key_template": "session:u{id}", "target_field": "redis_session", "parse_json": true}},
		"doc_joins": []map[string]any{{"collection": "tickets", "target_field": "tickets", "limit_per_row": 5}},
	})
	if recJoin.Code != http.StatusOK || !strings.Contains(recJoin.Body.String(), "redis_session") || strings.Contains(recJoin.Body.String(), "123-45-6789") {
		t.Fatalf("polyglot join failed or leaked PII: %d %s", recJoin.Code, recJoin.Body.String())
	}

	// 4. Adaptive Result Summarizer + Vega-Lite v5 + Mermaid chart spec
	recSum := doReq(http.MethodPost, "/v1/results/summarize", adminTok, map[string]any{
		"rows": []map[string]any{
			{"status": "paid", "total_cents": 25000},
			{"status": "pending", "total_cents": 12000},
		},
	})
	if recSum.Code != http.StatusOK || !strings.Contains(recSum.Body.String(), "vega-lite") || !strings.Contains(recSum.Body.String(), "xychart-beta") {
		t.Fatalf("result summarizer failed: %d %s", recSum.Code, recSum.Body.String())
	}

	// 5. Zero-Trust Single-Use JIT Break-Glass Token (max_uses=1 -> 1st succeeds, 2nd returns 401 TOKEN_EXHAUSTED_OR_REVOKED!)
	recMint := doReq(http.MethodPost, "/v1/tokens/jit", adminTok, map[string]any{
		"sub":         "oncall-engineer",
		"ticket_id":   "INC-901",
		"reason":      "Check billing outage",
		"ttl_seconds": 120,
		"max_uses":    1,
		"scopes":      []string{auth.ScopeQueryRead},
		"attributes":  map[string]string{"tenant_id": "acme"},
	})
	if recMint.Code != http.StatusCreated {
		t.Fatalf("JIT mint failed: %d %s", recMint.Code, recMint.Body.String())
	}
	var minted struct {
		Token string `json:"token"`
	}
	_ = json.Unmarshal(recMint.Body.Bytes(), &minted)
	if r1 := doReq(http.MethodGet, "/v1/capabilities", minted.Token, nil); r1.Code != http.StatusOK {
		t.Fatalf("1st JIT token use failed: %d %s", r1.Code, r1.Body.String())
	}
	if r2 := doReq(http.MethodGet, "/v1/capabilities", minted.Token, nil); r2.Code != http.StatusUnauthorized || !strings.Contains(r2.Body.String(), "TOKEN_EXHAUSTED_OR_REVOKED") {
		t.Fatalf("2nd JIT token use must be exhausted, got %d %s", r2.Code, r2.Body.String())
	}

	// 6. Behavioral Tripwire Firewall: 2 blocked calls quarantine rogue-agent -> 3rd call returns 403 AGENT_QUARANTINED -> admin unblocks!
	_ = doReq(http.MethodPost, "/v1/kv/get", rogueTok, map[string]any{"key": "tenant:globex:secret:key"})
	_ = doReq(http.MethodPost, "/v1/kv/command", rogueTok, map[string]any{"command": "FLUSHALL", "args": []string{"*"}})
	recQuar := doReq(http.MethodGet, "/v1/capabilities", rogueTok, nil)
	if recQuar.Code != http.StatusForbidden || !strings.Contains(recQuar.Body.String(), "AGENT_QUARANTINED") {
		t.Fatalf("expected rogue-agent quarantined after 2 denials, got %d %s", recQuar.Code, recQuar.Body.String())
	}
	recUnb := doReq(http.MethodPost, "/v1/security/tripwire/unblock", adminTok, map[string]any{"subject": "rogue-agent"})
	if recUnb.Code != http.StatusOK {
		t.Fatalf("tripwire unblock failed: %d %s", recUnb.Code, recUnb.Body.String())
	}
	if recAfter := doReq(http.MethodGet, "/v1/capabilities", rogueTok, nil); recAfter.Code != http.StatusOK {
		t.Fatalf("expected rogue-agent unblocked, got %d %s", recAfter.Code, recAfter.Body.String())
	}

	// 7. A2A Polyglot Skill (kv_inspector)
	recA2A := doReq(http.MethodPost, "/a2a", adminTok, map[string]any{
		"jsonrpc": "2.0", "id": 9, "method": "tasks/send",
		"params": map[string]any{
			"message": map[string]any{
				"role":  "user",
				"parts": []map[string]any{{"type": "text", "text": "Inspect Redis keys for my tenant"}},
			},
		},
	})
	if recA2A.Code != http.StatusOK || !strings.Contains(recA2A.Body.String(), "tenant:acme:") {
		t.Fatalf("A2A kv_inspector skill failed: %d %s", recA2A.Code, recA2A.Body.String())
	}
}
