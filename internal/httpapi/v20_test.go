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

func TestV20OAuth21MCP2026GraphQLChatOpsPlanMonitorAndBulkheads(t *testing.T) {
	const secret = "0123456789abcdef0123456789abcdef"
	const resourceURL = "https://edge.acme.example"

	cfg := config.Default()
	cfg.Environment = "development"
	cfg.Server.PublicBaseURL = resourceURL
	cfg.Database.Engine = config.EngineMock
	cfg.Database.RLS = config.RLSConfig{
		Enabled:       true,
		RequireClaims: []string{"tenant_id"},
		SessionVars:   map[string]string{"app.current_tenant": "${claim.tenant_id}"},
	}
	cfg.Auth.SigningKeys = []config.SigningKey{{KeyID: "k1", Secret: secret}}
	cfg.Auth.OAuth21 = config.OAuth21Config{
		Enabled:                 true,
		ResourceURL:             resourceURL,
		AuthorizationServers:    []string{"https://accounts.google.com"},
		RequireResourceAudience: true,
	}
	cfg.Guardrails.Bulkhead = config.BulkheadConfig{
		Enabled:                true,
		MaxConcurrentPerTenant: 1,
		MaxGlobalInFlight:      10,
		RetryAfterSeconds:      3,
	}
	cfg.Guardrails.PlanMonitor = config.PlanMonitorConfig{
		Enabled:               true,
		CostRegressionFactor:  2.0,
		AlertOnSeqScanRegress: true,
	}
	cfg.REST = config.RESTConfig{
		Enabled: true,
		Entities: []config.RESTEntityConfig{
			{
				Name:           "users",
				Table:          "users",
				PrimaryKey:     "id",
				Columns:        []string{"id", "email", "name", "active"},
				WritableFields: []string{"name"},
				AllowMethods:   []string{"GET", "PATCH"},
			},
		},
	}
	cfg.GraphQL = config.GraphQLConfig{
		Enabled:             true,
		MaxDepth:            5,
		MaxComplexity:       50,
		EnableIntrospection: true,
	}
	cfg.MCP.Enabled = true
	cfg.MCP.Tools = []config.MCPToolSpec{
		{
			Name:            "rename_user",
			Description:     "Rename user with approval",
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
	srv := NewServer(cfg, db.NewMockEngine(), authenticator, nil)
	defer srv.Close(nil)
	handler := srv.Handler()

	mint := func(aud string) string {
		tok, err := authenticator.MintToken("k1", auth.Claims{
			Issuer:     cfg.Auth.Issuer,
			Subject:    "agent-v20",
			Audience:   aud,
			IssuedAt:   time.Now().UTC().Unix(),
			ExpiresAt:  time.Now().UTC().Add(time.Hour).Unix(),
			Scopes:     []string{auth.ScopeQueryRead, auth.ScopeQueryWrite, auth.ScopeMCP, auth.ScopeApprove},
			Attributes: map[string]string{"tenant_id": "acme"},
		})
		if err != nil {
			t.Fatal(err)
		}
		return tok
	}

	goodTok := mint(resourceURL)
	wrongAudTok := mint("https://other-service.example")

	// 1. RFC 9728 OAuth 2.1 Protected Resource Metadata discovery
	recMeta := httptest.NewRecorder()
	handler.ServeHTTP(recMeta, httptest.NewRequest(http.MethodGet, "/.well-known/oauth-protected-resource", nil))
	if recMeta.Code != http.StatusOK || !strings.Contains(recMeta.Body.String(), resourceURL) {
		t.Fatalf("unexpected RFC 9728 metadata: %d %s", recMeta.Code, recMeta.Body.String())
	}

	// 2. RFC 8707 strict resource indicator rejection + WWW-Authenticate discovery header
	reqBadAud := httptest.NewRequest(http.MethodGet, "/v1/capabilities", nil)
	reqBadAud.Header.Set("Authorization", "Bearer "+wrongAudTok)
	recBadAud := httptest.NewRecorder()
	handler.ServeHTTP(recBadAud, reqBadAud)
	if recBadAud.Code != http.StatusUnauthorized || !strings.Contains(recBadAud.Body.String(), "INVALID_AUDIENCE") || !strings.Contains(recBadAud.Header().Get("WWW-Authenticate"), "resource_metadata=") {
		t.Fatalf("expected RFC 8707 401 INVALID_AUDIENCE + WWW-Authenticate, got %d hdr=%q body=%s",
			recBadAud.Code, recBadAud.Header().Get("WWW-Authenticate"), recBadAud.Body.String())
	}

	doJSON := func(method, path string, body any) *httptest.ResponseRecorder {
		var rdr *bytes.Reader
		if body != nil {
			b, _ := json.Marshal(body)
			rdr = bytes.NewReader(b)
		} else {
			rdr = bytes.NewReader(nil)
		}
		req := httptest.NewRequest(method, path, rdr)
		req.Header.Set("Authorization", "Bearer "+goodTok)
		req.Header.Set("Content-Type", "application/json")
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req)
		return rec
	}

	// 3. MCP 2026: Prompts, Resource Templates, Async Tasks & Stateless Mcp-Method/Mcp-Name headers
	recPrompt := doJSON(http.MethodPost, "/mcp", map[string]any{
		"jsonrpc": "2.0", "id": 1, "method": "prompts/get",
		"params": map[string]any{"name": "safe_migration_review", "arguments": map[string]string{"sql": "ALTER TABLE users ADD COLUMN bio TEXT"}},
	})
	if recPrompt.Code != http.StatusOK || recPrompt.Header().Get("Mcp-Method") != "prompts/get" || !strings.Contains(recPrompt.Body.String(), "cloudsql_lint_sql") {
		t.Fatalf("unexpected MCP prompt response: %d hdr=%q body=%s", recPrompt.Code, recPrompt.Header().Get("Mcp-Method"), recPrompt.Body.String())
	}

	recRes := doJSON(http.MethodPost, "/mcp", map[string]any{
		"jsonrpc": "2.0", "id": 2, "method": "resources/read",
		"params": map[string]any{"uri": "cloudsql://schema/users"},
	})
	if recRes.Code != http.StatusOK || !strings.Contains(recRes.Body.String(), "email") {
		t.Fatalf("unexpected MCP resource read: %d %s", recRes.Code, recRes.Body.String())
	}

	recTaskCreate := doJSON(http.MethodPost, "/mcp", map[string]any{
		"jsonrpc": "2.0", "id": 3, "method": "tasks/create",
		"params": map[string]any{"name": "cloudsql_search_schema", "arguments": map[string]any{"query": "users"}},
	})
	if recTaskCreate.Code != http.StatusOK || recTaskCreate.Header().Get("Mcp-Name") != "cloudsql_search_schema" {
		t.Fatalf("unexpected MCP tasks/create: %d hdr=%q body=%s", recTaskCreate.Code, recTaskCreate.Header().Get("Mcp-Name"), recTaskCreate.Body.String())
	}
	var taskEnv struct {
		Result struct {
			TaskID string `json:"task_id"`
		} `json:"result"`
	}
	_ = json.Unmarshal(recTaskCreate.Body.Bytes(), &taskEnv)
	if !strings.HasPrefix(taskEnv.Result.TaskID, "task_") {
		t.Fatalf("expected task_id, got %s", recTaskCreate.Body.String())
	}
	// Poll until async task completes
	var taskDone bool
	for range 20 {
		recPoll := doJSON(http.MethodPost, "/mcp", map[string]any{
			"jsonrpc": "2.0", "id": 4, "method": "tasks/get",
			"params": map[string]any{"task_id": taskEnv.Result.TaskID},
		})
		if strings.Contains(recPoll.Body.String(), `"status":"completed"`) {
			taskDone = true
			break
		}
		time.Sleep(15 * time.Millisecond)
	}
	if !taskDone {
		t.Fatal("async MCP task did not reach completed state")
	}

	// 4. Approval proposal -> ChatOps Slack/GitHub/Elicitation cards -> signed callback approve
	recProp := doJSON(http.MethodPost, "/mcp", map[string]any{
		"jsonrpc": "2.0", "id": 5, "method": "tools/call",
		"params": map[string]any{"name": "rename_user", "arguments": map[string]any{"name": "Alice V2", "id": 1}},
	})
	var propEnv struct {
		Result struct {
			StructuredContent struct {
				ApprovalID    string         `json:"approval_id"`
				ApprovalToken string         `json:"approval_token"`
				Elicitation   map[string]any `json:"elicitation"`
			} `json:"structuredContent"`
		} `json:"result"`
	}
	_ = json.Unmarshal(recProp.Body.Bytes(), &propEnv)
	apprID := propEnv.Result.StructuredContent.ApprovalID
	if apprID == "" || propEnv.Result.StructuredContent.Elicitation == nil {
		t.Fatalf("expected pending approval with MCP elicitation, got %s", recProp.Body.String())
	}
	recSlack := doJSON(http.MethodGet, "/v1/approvals/"+apprID+"/card?format=slack", nil)
	if recSlack.Code != http.StatusOK || !strings.Contains(recSlack.Body.String(), "cloudsql_edge_approve") {
		t.Fatalf("unexpected Slack approval card: %d %s", recSlack.Code, recSlack.Body.String())
	}
	recCB := doJSON(http.MethodPost, "/v1/approvals/callback", map[string]any{
		"approval_id":    apprID,
		"approval_token": propEnv.Result.StructuredContent.ApprovalToken,
		"decision":       "approve",
	})
	if recCB.Code != http.StatusOK || !strings.Contains(recCB.Body.String(), `"status":"approved"`) || !strings.Contains(recCB.Body.String(), `"exec_result"`) {
		t.Fatalf("approval callback failed: %d %s", recCB.Code, recCB.Body.String())
	}

	// 5. Auto-GraphQL query + mutation with RYOW bookmark
	recGQL := doJSON(http.MethodPost, "/v1/graphql", map[string]any{
		"query": `{ users(limit: 5) { id email name } }`,
	})
	if recGQL.Code != http.StatusOK || !strings.Contains(recGQL.Body.String(), "alice@example.com") {
		t.Fatalf("unexpected /v1/graphql query response: %d %s", recGQL.Code, recGQL.Body.String())
	}
	recGQLMut := doJSON(http.MethodPost, "/v1/graphql", map[string]any{
		"query": `mutation { updateUser(id: 1, input: { name: "Alice GraphQL" }) { id name } }`,
	})
	if recGQLMut.Code != http.StatusOK || !strings.HasPrefix(recGQLMut.Header().Get("X-CloudSQL-Bookmark"), "ryow_") {
		t.Fatalf("expected GraphQL mutation with RYOW bookmark, got %d bm=%q body=%s",
			recGQLMut.Code, recGQLMut.Header().Get("X-CloudSQL-Bookmark"), recGQLMut.Body.String())
	}

	// 6. Plan Regression Monitor API
	srv.PlanMonitor().Observe("fp_test", "SELECT * FROM users", 10.0, 5, false, "Index Scan")
	srv.PlanMonitor().Observe("fp_test", "SELECT * FROM users", 90.0, 500, true, "Seq Scan")
	recPlans := doJSON(http.MethodGet, "/v1/plans/regressions", nil)
	if recPlans.Code != http.StatusOK || !strings.Contains(recPlans.Body.String(), "fp_test") {
		t.Fatalf("expected fp_test in /v1/plans/regressions, got %d %s", recPlans.Code, recPlans.Body.String())
	}

	// 7. Per-Tenant Bulkhead load shedding (hold slot -> next concurrent request gets 503 + Retry-After)
	release, err := srv.Bulkhead().Acquire("acme")
	if err != nil {
		t.Fatalf("acquire bulkhead: %v", err)
	}
	recShed := doJSON(http.MethodPost, "/v1/query", map[string]any{"sql": "SELECT id FROM users"})
	release()
	if recShed.Code != http.StatusServiceUnavailable || recShed.Header().Get("Retry-After") != "3" || !strings.Contains(recShed.Body.String(), "BULKHEAD_EXHAUSTED") {
		t.Fatalf("expected 503 BULKHEAD_EXHAUSTED with Retry-After=3, got %d ra=%q body=%s",
			recShed.Code, recShed.Header().Get("Retry-After"), recShed.Body.String())
	}
}
