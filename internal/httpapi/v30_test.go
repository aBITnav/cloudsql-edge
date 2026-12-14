package httpapi

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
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

func TestV30A2AMemorySemanticCacheIAPReplicaPoolEventsMigrationsBigQueryFinOpsAndIndexes(t *testing.T) {
	const secret = "0123456789abcdef0123456789abcdef"
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	const iapAud = "/projects/99/global/backendServices/77"

	cfg := config.Default()
	cfg.Environment = "development"
	cfg.Database.Engine = config.EngineMock
	cfg.Database.AutoReadSplit = true
	cfg.Database.MaxReplicaLagMS = 1000
	cfg.Database.RLS = config.RLSConfig{
		Enabled:       true,
		RequireClaims: []string{"tenant_id"},
		SessionVars:   map[string]string{"app.current_tenant": "${claim.tenant_id}"},
	}
	cfg.Auth.SigningKeys = []config.SigningKey{{KeyID: "k1", Secret: secret}}
	cfg.Auth.IAP = config.IAPConfig{
		Enabled:        true,
		Audience:       iapAud,
		AllowedDomains: []string{"acme"},
		DefaultScopes:  []string{auth.ScopeQueryRead, auth.ScopeMCP},
	}
	cfg.Cache.Semantic = config.SemanticCacheConfig{Enabled: true, MinSimilarity: 0.95, TTL: time.Minute}
	cfg.Vector = config.VectorConfig{
		Enabled:     true,
		DefaultTopK: 5,
		MaxTopK:     20,
		Embedder:    config.EmbedderConfig{Provider: "mock"},
		Collections: []config.VectorCollectionConfig{{Name: "docs", Table: "documents", Dimensions: 3}},
	}
	cfg.MetricsLayer = config.MetricsLayerConfig{
		Enabled: true,
		Metrics: []config.SemanticMetric{{Name: "active_users", SQL: "SELECT id, email FROM users WHERE active = true"}},
	}
	cfg.A2A = config.A2AConfig{Enabled: true, AgentName: "CloudSQL Edge Agent"}
	cfg.Memory = config.MemoryConfig{Enabled: true, ScrubPoisoning: true}
	cfg.CloudTasks = config.CloudTasksConfig{Enabled: true, Project: "p", Location: "us-central1", Queue: "q", TargetBaseURL: "https://edge.example", MockMode: true}
	cfg.Migrations = config.MigrationsConfig{Enabled: true, Project: "p", Instance: "pg", MockBackupMode: true, RequirePITR: true}
	cfg.BigQuery = config.BigQueryFederatedConfig{Enabled: true, Project: "p", MockMode: true}
	cfg.FinOps = config.FinOpsConfig{Enabled: true}
	cfg.Sandbox = config.SandboxConfig{Enabled: true, Project: "p", SourceInstance: "pg", MockMode: true}

	authenticator, err := auth.NewAuthenticator(cfg.Auth, nil)
	if err != nil {
		t.Fatal(err)
	}
	authenticator.SetIAPVerifier(auth.NewIAPVerifier(cfg.Auth.IAP, auth.StaticIAPKeySource{"iap-1": &priv.PublicKey}))

	srv := NewServer(cfg, db.NewMockEngine(), authenticator, nil)
	defer srv.Close(nil)
	// Attach 2 read replicas to verify Multi-Read-Replica lag-weighted pool
	repSlow := db.NewMockEngine()
	repSlow.SetReplicaLagMS(500)
	repFast := db.NewMockEngine()
	repFast.SetReplicaLagMS(15)
	srv.Router().RegisterReplica("default", "rep-slow", repSlow)
	srv.Router().RegisterReplica("default", "rep-fast", repFast)

	handler := srv.Handler()

	adminTok, err := authenticator.MintToken("k1", auth.Claims{
		Issuer:     cfg.Auth.Issuer,
		Subject:    "admin-agent",
		Scopes:     []string{auth.ScopeAdmin, auth.ScopeQueryRead, auth.ScopeQueryWrite, auth.ScopeMCP},
		Attributes: map[string]string{"tenant_id": "acme"},
	})
	if err != nil {
		t.Fatal(err)
	}

	doReq := func(method, path, tok string, body any, hdrs map[string]string) *httptest.ResponseRecorder {
		var rdr *bytes.Reader
		if body != nil {
			b, _ := json.Marshal(body)
			rdr = bytes.NewReader(b)
		} else {
			rdr = bytes.NewReader(nil)
		}
		req := httptest.NewRequest(method, path, rdr)
		if tok != "" {
			req.Header.Set("Authorization", "Bearer "+tok)
		}
		req.Header.Set("Content-Type", "application/json")
		for k, v := range hdrs {
			req.Header.Set(k, v)
		}
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req)
		return rec
	}

	// 1. Google A2A Agent Card + POST /a2a tasks/send
	recCard := doReq(http.MethodGet, "/.well-known/agent.json", "", nil, nil)
	if recCard.Code != http.StatusOK || !strings.Contains(recCard.Body.String(), "semantic_kpi_analyst") {
		t.Fatalf("unexpected A2A agent card: %d %s", recCard.Code, recCard.Body.String())
	}
	recA2A := doReq(http.MethodPost, "/a2a", adminTok, map[string]any{
		"jsonrpc": "2.0", "id": 1, "method": "tasks/send",
		"params": map[string]any{"message": map[string]any{"role": "user", "parts": []map[string]any{{"type": "text", "text": "Run KPI metric active_users"}}}},
	}, nil)
	if recA2A.Code != http.StatusOK || !strings.Contains(recA2A.Body.String(), `"state":"completed"`) {
		t.Fatalf("A2A tasks/send failed: %d %s", recA2A.Code, recA2A.Body.String())
	}

	// 2. Managed Agent Memory Bank + ADK Session lifecycle
	recMem := doReq(http.MethodPost, "/v1/memory", adminTok, map[string]any{"content": "Customer prefers PDF receipts; SSN 123-45-6789", "tier": "semantic"}, nil)
	if recMem.Code != http.StatusCreated || strings.Contains(recMem.Body.String(), "123-45-6789") {
		t.Fatalf("unexpected memory put: %d %s", recMem.Code, recMem.Body.String())
	}
	recMemSearch := doReq(http.MethodPost, "/v1/memory/search", adminTok, map[string]any{"query": "PDF receipts"}, nil)
	if recMemSearch.Code != http.StatusOK || !strings.Contains(recMemSearch.Body.String(), "PDF receipts") {
		t.Fatalf("memory search failed: %d %s", recMemSearch.Code, recMemSearch.Body.String())
	}
	recSess := doReq(http.MethodPost, "/v1/sessions", adminTok, map[string]any{"app_name": "adk-demo", "state": map[string]any{"step": 1}}, nil)
	if recSess.Code != http.StatusCreated || !strings.Contains(recSess.Body.String(), "sess_") {
		t.Fatalf("session create failed: %d %s", recSess.Code, recSess.Body.String())
	}

	// 3. Tenant-isolated Vector Semantic Cache (1st call MISS, 2nd rephrased call SEMANTIC_HIT!)
	recV1 := doReq(http.MethodPost, "/v1/vector/search", adminTok, map[string]any{"collection": "docs", "query_text": "invoice refund"}, map[string]string{"X-CloudSQL-Workflow-Id": "wf-rag"})
	if recV1.Code != http.StatusOK || recV1.Header().Get("X-CloudSQL-Cache") != "MISS" {
		t.Fatalf("expected vector MISS on first call, got %d hdr=%q", recV1.Code, recV1.Header().Get("X-CloudSQL-Cache"))
	}
	recV2 := doReq(http.MethodPost, "/v1/vector/search", adminTok, map[string]any{"collection": "docs", "query_text": "billing refund policy"}, map[string]string{"X-CloudSQL-Workflow-Id": "wf-rag"})
	if recV2.Code != http.StatusOK || recV2.Header().Get("X-CloudSQL-Cache") != "SEMANTIC_HIT" {
		t.Fatalf("expected SEMANTIC_HIT on conceptually matching rephrased query, got %d hdr=%q", recV2.Code, recV2.Header().Get("X-CloudSQL-Cache"))
	}

	// 4. Google Cloud IAP ES256 Header Auth -> Multi-Replica Pool Selection (rep-fast!)
	iapTok, _ := auth.SignES256IAPToken(priv, "iap-1", iapAud, "google-sub-1", "alice@acme", "acme", time.Hour)
	recIAP := doReq(http.MethodPost, "/v1/query", "", map[string]any{"sql": "SELECT id, email FROM users WHERE active = true"}, map[string]string{
		"X-Goog-IAP-JWT-Assertion": iapTok,
		"X-CloudSQL-Workflow-Id":   "wf-iap",
	})
	if recIAP.Code != http.StatusOK || !strings.Contains(recIAP.Header().Get("X-CloudSQL-Route-Reason"), "rep-fast") {
		t.Fatalf("expected IAP auth + rep-fast pool routing, got %d route=%q body=%s",
			recIAP.Code, recIAP.Header().Get("X-CloudSQL-Route-Reason"), recIAP.Body.String())
	}

	// 5. CloudEvents v1.0 receiver + Cloud Tasks dispatcher
	recCE := doReq(http.MethodPost, "/v1/cloudevents", adminTok, map[string]any{"tags": []string{"docs"}}, map[string]string{
		"ce-specversion": "1.0",
		"ce-id":          "evt-1",
		"ce-source":      "//eventarc/test",
		"ce-type":        "com.cloudsql.edge.cache.invalidate",
	})
	if recCE.Code != http.StatusAccepted || !strings.Contains(recCE.Body.String(), `"evicted":1`) {
		t.Fatalf("unexpected CloudEvents response: %d %s", recCE.Code, recCE.Body.String())
	}
	recJob := doReq(http.MethodPost, "/v1/jobs/dispatch", adminTok, map[string]any{"path": "/v1/query", "payload": map[string]any{"sql": "SELECT 1"}}, nil)
	if recJob.Code != http.StatusAccepted || !strings.Contains(recJob.Body.String(), "mock_") {
		t.Fatalf("unexpected Cloud Tasks dispatch response: %d %s", recJob.Code, recJob.Body.String())
	}

	// 6. Backup-Verified Online Migration endpoint
	recMig := doReq(http.MethodPost, "/v1/migrations/run", adminTok, map[string]any{
		"statements":    []string{"CREATE INDEX CONCURRENTLY idx_orders_user ON orders (user_id)"},
		"verify_backup": true,
		"dry_run":       true,
	}, nil)
	if recMig.Code != http.StatusOK || !strings.Contains(recMig.Body.String(), `"backups_enabled":true`) {
		t.Fatalf("unexpected migration response: %d %s", recMig.Code, recMig.Body.String())
	}

	// 7. Federated BigQuery bridge + FinOps Attribution CSV + Index Advisor
	recBQ := doReq(http.MethodPost, "/v1/federated/query", adminTok, map[string]any{"sql": "SELECT * FROM analytics.orders WHERE tenant_id = @tenant_id"}, nil)
	if recBQ.Code != http.StatusOK || !strings.Contains(recBQ.Body.String(), `"tenant_id":"acme"`) {
		t.Fatalf("unexpected federated BigQuery response: %d %s", recBQ.Code, recBQ.Body.String())
	}
	recFinOps := doReq(http.MethodGet, "/v1/finops/attribution?group_by=workflow&format=csv", adminTok, nil, nil)
	if recFinOps.Code != http.StatusOK || !strings.Contains(recFinOps.Body.String(), "wf-rag") {
		t.Fatalf("unexpected FinOps CSV response: %d %s", recFinOps.Code, recFinOps.Body.String())
	}
	recIdx := doReq(http.MethodGet, "/v1/advisors/indexes", adminTok, nil, nil)
	if recIdx.Code != http.StatusOK || !strings.Contains(recIdx.Body.String(), "CREATE INDEX CONCURRENTLY") {
		t.Fatalf("unexpected Index Advisor response: %d %s", recIdx.Code, recIdx.Body.String())
	}

	// 8. Sandbox Anonymizer: rejects prod, succeeds on created sbx_*
	recBadAnon := doReq(http.MethodPost, "/v1/sandboxes/prod-db/anonymize", adminTok, map[string]any{}, nil)
	if recBadAnon.Code != http.StatusForbidden {
		t.Fatalf("expected 403 PRODUCTION_ANONYMIZE_FORBIDDEN, got %d %s", recBadAnon.Code, recBadAnon.Body.String())
	}
	recSbx := doReq(http.MethodPost, "/v1/sandboxes", adminTok, map[string]any{"ttl_seconds": 300}, nil)
	var sbx struct {
		ID string `json:"sandbox_id"`
	}
	_ = json.Unmarshal(recSbx.Body.Bytes(), &sbx)
	recAnon := doReq(http.MethodPost, "/v1/sandboxes/"+sbx.ID+"/anonymize", adminTok, map[string]any{}, nil)
	if recAnon.Code != http.StatusOK || !strings.Contains(recAnon.Body.String(), "users.email") {
		t.Fatalf("sandbox anonymize failed: %d %s", recAnon.Code, recAnon.Body.String())
	}

	// 9. Zero-downtime Admin Signing-Key Rotation
	recRot := doReq(http.MethodPost, "/v1/admin/reload", adminTok, map[string]any{
		"rotate_key": map[string]any{"key_id": "k2", "secret": "fedcba9876543210fedcba9876543210"},
	}, nil)
	if recRot.Code != http.StatusOK || !strings.Contains(recRot.Body.String(), `"rotated_kid":"k2"`) {
		t.Fatalf("admin key rotation failed: %d %s", recRot.Code, recRot.Body.String())
	}
}
