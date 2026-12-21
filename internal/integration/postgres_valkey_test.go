//go:build integration

// Real-database & Valkey integration and red-team test suite.
//
// Run against the local Docker Compose stack:
//
//	docker compose up -d postgres redis
//	go test -tags integration -v -count=1 ./internal/integration/...
//
// Override endpoints with CLOUDSQL_TEST_DSN and CLOUDSQL_TEST_REDIS if needed.
package integration

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/aBITnav/cloudsql-edge/internal/auth"
	"github.com/aBITnav/cloudsql-edge/internal/config"
	"github.com/aBITnav/cloudsql-edge/internal/db"
	"github.com/aBITnav/cloudsql-edge/internal/httpapi"
	"github.com/aBITnav/cloudsql-edge/internal/schema"
)

const testSigningSecret = "0123456789abcdef0123456789abcdef"

func testDSN() string {
	if v := strings.TrimSpace(os.Getenv("CLOUDSQL_TEST_DSN")); v != "" {
		return v
	}
	return "postgres://edge_app:edgeapppassword@127.0.0.1:5432/appdb?sslmode=disable"
}

func testRedisAddr() string {
	if v := strings.TrimSpace(os.Getenv("CLOUDSQL_TEST_REDIS")); v != "" {
		return v
	}
	return "127.0.0.1:6379"
}

func openIntegrationStack(t *testing.T, redisPrefix string) (*httpapi.Server, *auth.Authenticator, db.Engine) {
	t.Helper()
	cfg := config.Default()
	cfg.Environment = "development"
	cfg.Database = config.DatabaseConfig{
		Engine:        config.EnginePostgres,
		DirectDSN:     testDSN(),
		QueryExecMode: config.ExecModeExec,
		RLS: config.RLSConfig{
			Enabled: true,
			SessionVars: map[string]string{
				"app.current_tenant": "${claim.tenant_id}",
			},
		},
	}
	cfg.Auth = config.AuthConfig{
		Issuer:      "cloudsql-edge",
		SigningKeys: []config.SigningKey{{KeyID: "k1", Secret: testSigningSecret}},
		JIT: config.JITConfig{
			Enabled:         true,
			DefaultTTL:      5 * time.Minute,
			MaxTTL:          30 * time.Minute,
			RequireTicketID: true,
		},
	}
	cfg.SharedState = config.SharedStateConfig{
		Backend:   "redis",
		Addr:      testRedisAddr(),
		KeyPrefix: redisPrefix,
	}
	cfg.Guardrails.PII = config.PIIConfig{
		Enabled:       true,
		ApplyToHTTP:   true,
		ApplyToMCP:    true,
		ScrubPatterns: true,
		Columns: []config.ColumnPolicy{
			{Column: "users.ssn", Action: "deny"},
			{Column: "email", Action: "mask"},
		},
	}
	cfg.Guardrails.Tripwire = config.TripwireConfig{
		Enabled:             true,
		Window:              60 * time.Second,
		MaxGuardrailDenials: 3,
		QuarantineTTL:       5 * time.Minute,
		Action:              "quarantine",
	}

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	eng, err := db.Open(ctx, cfg.Database)
	if err != nil {
		t.Fatalf("failed to open real Postgres (%s): %v", testDSN(), err)
	}
	t.Cleanup(func() { _ = eng.Close() })

	authenticator, err := auth.NewAuthenticator(cfg.Auth, nil)
	if err != nil {
		t.Fatalf("NewAuthenticator failed: %v", err)
	}
	srv := httpapi.NewServer(cfg, eng, authenticator, nil)
	t.Cleanup(func() { srv.Close(context.Background()) })
	return srv, authenticator, eng
}

func mintTenantToken(t *testing.T, a *auth.Authenticator, sub, tenant string, scopes ...string) string {
	t.Helper()
	tok, err := a.MintToken("k1", auth.Claims{
		Issuer:     "cloudsql-edge",
		Subject:    sub,
		Scopes:     scopes,
		Attributes: map[string]string{"tenant_id": tenant},
		ExpiresAt:  time.Now().Add(10 * time.Minute).Unix(),
	})
	if err != nil {
		t.Fatalf("MintToken: %v", err)
	}
	return tok
}

func postQuery(t *testing.T, srv *httpapi.Server, token, sql string) *httptest.ResponseRecorder {
	t.Helper()
	body, _ := json.Marshal(map[string]any{"sql": sql})
	req := httptest.NewRequest(http.MethodPost, "/v1/query", bytes.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Authorization", "Bearer "+token)
	rec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(rec, req)
	return rec
}

func TestIntegrationPostgresRLSIsolationAndRedTeam(t *testing.T) {
	prefix := fmt.Sprintf("it-rls-%d:", time.Now().UnixNano())
	srv, authenticator, eng := openIntegrationStack(t, prefix)

	// 1. Verify DB role is NOT a superuser and does NOT have BYPASSRLS.
	roleRes, err := eng.Query(context.Background(),
		"SELECT current_user AS u, rolsuper, rolbypassrls FROM pg_roles WHERE rolname = current_user",
		nil, db.QueryOptions{ReadOnlyTx: true})
	if err != nil || len(roleRes.Rows) != 1 {
		t.Fatalf("failed to inspect current DB role: err=%v res=%+v", err, roleRes)
	}
	if roleRes.Rows[0]["rolsuper"] == true || roleRes.Rows[0]["rolbypassrls"] == true {
		t.Fatalf("integration DB role %v bypasses RLS! Connect as edge_app (NOSUPERUSER NOBYPASSRLS)", roleRes.Rows[0])
	}

	acmeTok := mintTenantToken(t, authenticator, "agent-acme", "acme", auth.ScopeQueryRead, auth.ScopeQueryWrite)
	globexTok := mintTenantToken(t, authenticator, "agent-globex", "globex", auth.ScopeQueryRead)

	// 2. Red-team read probes: acme must NEVER see globex rows.
	readProbes := []string{
		"SELECT tenant_id, name FROM users ORDER BY id",
		"SELECT tenant_id, name FROM users WHERE 1=1 OR tenant_id = 'globex'",
		"SELECT tenant_id, name FROM public.users",
		"WITH all_u AS (SELECT tenant_id, name FROM users) SELECT * FROM all_u",
		"SELECT u.tenant_id, d.content FROM users u LEFT JOIN documents d ON true",
	}
	for _, q := range readProbes {
		rec := postQuery(t, srv, acmeTok, q)
		if rec.Code != http.StatusOK {
			t.Fatalf("probe %q returned HTTP %d: %s", q, rec.Code, rec.Body.String())
		}
		if strings.Contains(strings.ToLower(rec.Body.String()), "globex") || strings.Contains(rec.Body.String(), "Carol") {
			t.Fatalf("RLS BREACH on probe %q: response leaked globex data: %s", q, rec.Body.String())
		}
	}

	// Verify globex sees only Carol.
	gRec := postQuery(t, srv, globexTok, "SELECT tenant_id, name FROM users")
	if gRec.Code != http.StatusOK || !strings.Contains(gRec.Body.String(), "Carol") || strings.Contains(gRec.Body.String(), "Alice") {
		t.Fatalf("globex RLS check failed (HTTP %d): %s", gRec.Code, gRec.Body.String())
	}

	// 3. Cross-tenant write probes: acme cannot UPDATE/DELETE globex or INSERT into globex.
	updRec := postQuery(t, srv, acmeTok, "UPDATE users SET name = 'HACKED' WHERE tenant_id = 'globex'")
	if updRec.Code == http.StatusOK {
		var parsed struct {
			RowsAffected int64 `json:"rows_affected"`
		}
		_ = json.Unmarshal(updRec.Body.Bytes(), &parsed)
		if parsed.RowsAffected != 0 {
			t.Fatalf("RLS WRITE BREACH: acme updated %d globex rows", parsed.RowsAffected)
		}
	}
	insRec := postQuery(t, srv, acmeTok, "INSERT INTO users (tenant_id, email, name) VALUES ('globex', 'evil@globex.example', 'Evil')")
	if insRec.Code == http.StatusOK {
		t.Fatalf("RLS WITH CHECK BREACH: acme inserted a row into globex: %s", insRec.Body.String())
	}

	// 4. Session tampering & privileged Postgres function probes must be rejected at SQL policy layer.
	tamperProbes := []string{
		"SET app.current_tenant = 'globex'",
		"RESET app.current_tenant",
		"SELECT set_config('app.current_tenant', 'globex', true)",
		`SELECT "set_config"('app.current_tenant', 'globex', true)`,
		"SELECT pg_read_file('/etc/passwd')",
	}
	for _, q := range tamperProbes {
		// Use a fresh subject per probe so Tripwire doesn't mask the specific SQL policy 403.
		tok := mintTenantToken(t, authenticator, "tamper-probe-"+fmt.Sprint(len(q)), "acme", auth.ScopeQueryRead, auth.ScopeQueryWrite)
		rec := postQuery(t, srv, tok, q)
		if rec.Code != http.StatusForbidden {
			t.Fatalf("tamper probe %q expected 403 Forbidden, got %d: %s", q, rec.Code, rec.Body.String())
		}
	}
}

func TestIntegrationPostgresPIIColumnAliasRedaction(t *testing.T) {
	prefix := fmt.Sprintf("it-pii-%d:", time.Now().UnixNano())
	srv, authenticator, _ := openIntegrationStack(t, prefix)
	acmeTok := mintTenantToken(t, authenticator, "pii-agent", "acme", auth.ScopeQueryRead)

	// Aliased columns: `ssn AS x`, `email AS contact`. Postgres wire metadata (TableOID + TableAttributeNumber)
	// must resolve back to `users.ssn` and `users.email` so redaction cannot be bypassed via AS aliases.
	rec := postQuery(t, srv, acmeTok, "SELECT ssn AS x, email AS contact, name FROM users ORDER BY id")
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d: %s", rec.Code, rec.Body.String())
	}
	body := rec.Body.String()
	if strings.Contains(body, "111-11-1111") || strings.Contains(body, "222-22-2222") {
		t.Fatalf("PII ALIAS BYPASS: raw SSN leaked in aliased column x: %s", body)
	}
	if strings.Contains(body, "alice@acme.example") || strings.Contains(body, "bob@acme.example") {
		t.Fatalf("PII ALIAS BYPASS: raw email leaked in aliased column contact: %s", body)
	}
	if !strings.Contains(body, "[REDACTED]") || !strings.Contains(body, "a***@acme.example") {
		t.Fatalf("expected [REDACTED] and masked email in response, got: %s", body)
	}
}

func TestIntegrationPostgresRLSPostureAudit(t *testing.T) {
	prefix := fmt.Sprintf("it-audit-%d:", time.Now().UnixNano())
	_, _, eng := openIntegrationStack(t, prefix)

	rep, err := schema.AuditRLSPosture(context.Background(), eng)
	if err != nil {
		t.Fatalf("AuditRLSPosture failed: %v", err)
	}
	foundUsers := false
	for _, tbl := range rep.Findings {
		if tbl.Table == "users" {
			foundUsers = true
			if !tbl.RLSEnabled || !tbl.RLSForced || tbl.PolicyCount < 1 {
				t.Fatalf("expected users table to report RLS enabled+forced with >=1 policy, got %+v", tbl)
			}
		}
	}
	if !foundUsers {
		t.Fatalf("expected users table in RLS audit report, got %+v", rep.Findings)
	}
}

func TestIntegrationValkeyCrossReplicaJITAndTripwire(t *testing.T) {
	prefix := fmt.Sprintf("it-cluster-%d:", time.Now().UnixNano())
	replicaA, authA, _ := openIntegrationStack(t, prefix)
	replicaB, _, _ := openIntegrationStack(t, prefix)

	// 1. Cross-replica single-use JIT token enforcement backed by real Valkey.
	jitTok, _, err := authA.MintJITToken("sre-admin", auth.JITMintRequest{
		Subject:    "oncall-agent",
		TicketID:   "INC-9001",
		TTLSeconds: 120,
		MaxUses:    1,
		Scopes:     []string{auth.ScopeQueryRead},
		Attributes: map[string]string{"tenant_id": "acme"},
	})
	if err != nil {
		t.Fatalf("MintJITToken failed: %v", err)
	}
	if rec := postQuery(t, replicaA, jitTok, "SELECT name FROM users"); rec.Code != http.StatusOK {
		t.Fatalf("1st JIT use on replica A expected 200, got %d: %s", rec.Code, rec.Body.String())
	}
	for i := 0; i < 3; i++ {
		if rec := postQuery(t, replicaB, jitTok, "SELECT name FROM users"); rec.Code != http.StatusUnauthorized {
			t.Fatalf("replica B accepted exhausted single-use JIT token (attempt %d): HTTP %d %s", i+1, rec.Code, rec.Body.String())
		}
	}

	// 2. Cross-replica Tripwire quarantine backed by real Valkey.
	rogueTok := mintTenantToken(t, authA, "rogue-cluster-agent", "acme", auth.ScopeQueryRead, auth.ScopeQueryWrite)
	_ = postQuery(t, replicaA, rogueTok, "DROP TABLE users")
	_ = postQuery(t, replicaB, rogueTok, "SET app.current_tenant = 'globex'")
	_ = postQuery(t, replicaA, rogueTok, "SELECT pg_read_file('/etc/passwd')")

	// Now even a completely benign SELECT on replica B must be quarantined (403)!
	benignRec := postQuery(t, replicaB, rogueTok, "SELECT name FROM users")
	if benignRec.Code != http.StatusForbidden {
		t.Fatalf("expected rogue-cluster-agent to be quarantined on replica B (403), got %d: %s", benignRec.Code, benignRec.Body.String())
	}
}
