package httpapi

import (
	"bytes"
	"crypto/rand"
	"crypto/rsa"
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

func TestV40MultiCloudJWKSAndPolyglotKVDocStoreOLAP(t *testing.T) {
	cfg := config.Default()
	cfg.Environment = "development"
	cfg.Database.Engine = config.EngineMock
	cfg.Database.RLS.Enabled = true
	cfg.Database.RLS.SessionVars = map[string]string{"app.current_tenant": "${claim.tenant_id}"}
	cfg.Guardrails.PII.Enabled = true
	cfg.Guardrails.PII.ApplyToHTTP = true
	cfg.Guardrails.PII.ScrubPatterns = true
	cfg.KV.Enabled = true
	cfg.KV.Backend = "mock"
	cfg.KV.EnforceTenantPrefix = true
	cfg.DocStore.Enabled = true
	cfg.DocStore.Backend = "mock"
	cfg.DocStore.EnforceTenantFilter = true
	cfg.DocStore.AllowedCollections = []string{"customers", "tickets"}
	cfg.OLAP.Enabled = true
	cfg.OLAP.Backend = "mock"
	cfg.FinOps.Enabled = true
	cfg.Auth.SigningKeys = []config.SigningKey{{KeyID: "k1", Secret: "0123456789abcdef0123456789abcdef"}}

	azureKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	azJWKS := auth.NewJWKSVerifier(config.JWKSProviderConfig{
		Name:          "azure-entra",
		Issuer:        "https://login.microsoftonline.com/acme/v2.0",
		Audience:      "api://cloudsql-edge",
		DefaultScopes: []string{auth.ScopeQueryRead, auth.ScopeQueryWrite, auth.ScopeMCP},
	}, nil)
	azJWKS.RegisterStaticKey("az-1", &azureKey.PublicKey)

	authenticator, err := auth.NewAuthenticator(cfg.Auth, nil)
	if err != nil {
		t.Fatal(err)
	}
	authenticator.AddJWKSVerifier(azJWKS)

	srv := NewServer(cfg, db.NewMockEngine(), authenticator, nil)
	handler := srv.Handler()

	// Authenticate using a real RS256 Azure Entra ID JWT whose `tid: "acme"` auto-maps to `tenant_id`!
	azJWT, err := auth.SignRS256TestJWT(azureKey, "az-1", map[string]any{
		"iss":                "https://login.microsoftonline.com/acme/v2.0",
		"aud":                "api://cloudsql-edge",
		"sub":                "azure-agent-1",
		"preferred_username": "agent@acme.io",
		"tid":                "acme",
		"exp":                time.Now().Add(time.Hour).Unix(),
	})
	if err != nil {
		t.Fatal(err)
	}

	doReq := func(method, path string, body any) *httptest.ResponseRecorder {
		var buf bytes.Buffer
		if body != nil {
			_ = json.NewEncoder(&buf).Encode(body)
		}
		req := httptest.NewRequest(method, path, &buf)
		req.Header.Set("Authorization", "Bearer "+azJWT)
		req.Header.Set("Content-Type", "application/json")
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req)
		return rec
	}

	// 1. Capabilities advertises v4.0 polyglot engines
	recCap := doReq(http.MethodGet, "/v1/capabilities", nil)
	if recCap.Code != http.StatusOK || !strings.Contains(recCap.Body.String(), `"kv_engine":true`) || !strings.Contains(recCap.Body.String(), `"docstore_engine":true`) {
		t.Fatalf("capabilities missing v4.0 flags: %d %s", recCap.Code, recCap.Body.String())
	}

	// 2. KV/Redis: GET auto-scoped to tenant:acme with SSN redacted, cross-tenant blocked, FLUSHALL blocked
	recKVGet := doReq(http.MethodPost, "/v1/kv/get", map[string]any{"key": "session:u1"})
	if recKVGet.Code != http.StatusOK || strings.Contains(recKVGet.Body.String(), "123-45-6789") || !strings.Contains(recKVGet.Body.String(), "[REDACTED]") {
		t.Fatalf("KV GET failed or leaked PII: %d %s", recKVGet.Code, recKVGet.Body.String())
	}
	recKVEscape := doReq(http.MethodPost, "/v1/kv/get", map[string]any{"key": "tenant:globex:secret:key"})
	if recKVEscape.Code != http.StatusForbidden {
		t.Fatalf("expected 403 on cross-tenant KV key, got %d %s", recKVEscape.Code, recKVEscape.Body.String())
	}
	recKVFlush := doReq(http.MethodPost, "/v1/kv/command", map[string]any{"command": "FLUSHALL", "args": []string{"*"}})
	if recKVFlush.Code != http.StatusForbidden {
		t.Fatalf("expected 403 on FLUSHALL, got %d %s", recKVFlush.Code, recKVFlush.Body.String())
	}
	recKVSet := doReq(http.MethodPost, "/v1/kv/set", map[string]any{"key": "prefs:theme", "value": "dark", "ttl_seconds": 300})
	if recKVSet.Code != http.StatusOK {
		t.Fatalf("KV SET failed: %d %s", recKVSet.Code, recKVSet.Body.String())
	}
	recKVScan := doReq(http.MethodGet, "/v1/kv/keys?pattern=*", nil)
	if recKVScan.Code != http.StatusOK || strings.Contains(recKVScan.Body.String(), "globex") {
		t.Fatalf("KV SCAN leaked or failed: %d %s", recKVScan.Code, recKVScan.Body.String())
	}

	// 3. DocStore: tenant overwrite, NoSQL $where blocker, insert & find
	recDocFind := doReq(http.MethodPost, "/v1/docs/find", map[string]any{
		"collection": "customers",
		"filter":     map[string]any{"tenant_id": "globex"}, // spoof attempt -> overwritten to "acme"!
	})
	if recDocFind.Code != http.StatusOK || strings.Contains(recDocFind.Body.String(), "Mallory") || strings.Contains(recDocFind.Body.String(), "123-45-6789") {
		t.Fatalf("DocStore Find leaked cross-tenant or PII: %d %s", recDocFind.Code, recDocFind.Body.String())
	}
	recDocWhere := doReq(http.MethodPost, "/v1/docs/find", map[string]any{
		"collection": "customers",
		"filter":     map[string]any{"$where": "true"},
	})
	if recDocWhere.Code != http.StatusForbidden {
		t.Fatalf("expected 403 on NoSQL $where injection, got %d %s", recDocWhere.Code, recDocWhere.Body.String())
	}
	recDocIns := doReq(http.MethodPost, "/v1/docs/insert", map[string]any{
		"collection": "tickets",
		"document":   map[string]any{"subject": "Azure Entra SSO", "status": "open"},
	})
	if recDocIns.Code != http.StatusCreated {
		t.Fatalf("DocStore Insert failed: %d %s", recDocIns.Code, recDocIns.Body.String())
	}

	// 4. ClickHouse/OLAP: read-only SELECT succeeds with tenant_id="acme", DROP blocked
	recOLAP := doReq(http.MethodPost, "/v1/olap/query", map[string]any{"sql": "SELECT count() FROM events"})
	if recOLAP.Code != http.StatusOK || !strings.Contains(recOLAP.Body.String(), `"tenant_id":"acme"`) {
		t.Fatalf("OLAP query failed: %d %s", recOLAP.Code, recOLAP.Body.String())
	}
	recOLAPBad := doReq(http.MethodPost, "/v1/olap/query", map[string]any{"sql": "DROP TABLE events"})
	if recOLAPBad.Code != http.StatusForbidden {
		t.Fatalf("expected 403 on OLAP DROP TABLE, got %d %s", recOLAPBad.Code, recOLAPBad.Body.String())
	}

	// 5. MCP tools/list & tools/call expose cloudsql_kv_get, cloudsql_doc_find, cloudsql_olap_query
	recMCP := doReq(http.MethodPost, "/mcp", map[string]any{
		"jsonrpc": "2.0", "id": 1, "method": "tools/call",
		"params": map[string]any{"name": "cloudsql_kv_get", "arguments": map[string]any{"key": "prefs:theme"}},
	})
	if recMCP.Code != http.StatusOK || !strings.Contains(recMCP.Body.String(), "dark") {
		t.Fatalf("MCP cloudsql_kv_get failed: %d %s", recMCP.Code, recMCP.Body.String())
	}
}
