package httpapi

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"

	"github.com/aBITnav/cloudsql-edge/internal/auth"
	"github.com/aBITnav/cloudsql-edge/internal/config"
	"github.com/aBITnav/cloudsql-edge/internal/db"
	"github.com/aBITnav/cloudsql-edge/internal/ws"
	"golang.org/x/net/websocket"
)

type testHarness struct {
	handler       http.Handler
	api           *Server
	engine        *db.MockEngine
	authenticator *auth.Authenticator
	rwToken       string
	roToken       string
	otherRWToken  string
}

func newTestHarness(t *testing.T) *testHarness {
	t.Helper()
	cfg := config.Default()
	cfg.Environment = "development"
	cfg.Database.Engine = config.EngineMock
	cfg.Server.AllowedOrigins = []string{"https://app.example.com"}
	cfg.Auth.SigningKeys = []config.SigningKey{
		{KeyID: "k1", Secret: strings.Repeat("s", 40)},
	}
	cfg.MCP.Enabled = true
	cfg.MCP.EnableReadOnlySQL = true
	cfg.MCP.Tools = []config.MCPToolSpec{
		{
			Name:        "find_user_by_email",
			Description: "Look up a user record by email address",
			SQL:         "SELECT * FROM users WHERE email = $1",
			ReadOnly:    true,
			MaxRows:     10,
			Params: []config.MCPToolParamSpec{
				{Name: "email", Type: "string", Description: "User email", Required: true},
			},
		},
	}

	authenticator, err := auth.NewAuthenticator(cfg.Auth, nil)
	if err != nil {
		t.Fatal(err)
	}
	rwToken, err := authenticator.MintToken("k1", auth.Claims{
		Subject: "worker-rw",
		Scopes:  []string{auth.ScopeQueryRead, auth.ScopeQueryWrite, auth.ScopeTx, auth.ScopeWS, auth.ScopeMCP},
	})
	if err != nil {
		t.Fatal(err)
	}
	roToken, err := authenticator.MintToken("k1", auth.Claims{
		Subject:  "agent-ro",
		Scopes:   []string{auth.ScopeQueryRead, auth.ScopeMCP},
		ReadOnly: true,
		MaxRows:  2,
	})
	if err != nil {
		t.Fatal(err)
	}
	otherRWToken, err := authenticator.MintToken("k1", auth.Claims{
		Subject: "worker-other",
		Scopes:  []string{auth.ScopeQueryRead, auth.ScopeQueryWrite, auth.ScopeTx},
	})
	if err != nil {
		t.Fatal(err)
	}

	eng := db.NewMockEngine()
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	api := NewServer(cfg, eng, authenticator, logger)
	t.Cleanup(func() {
		api.Close(context.Background())
	})

	return &testHarness{
		handler:       api.Handler(),
		api:           api,
		engine:        eng,
		authenticator: authenticator,
		rwToken:       rwToken,
		roToken:       roToken,
		otherRWToken:  otherRWToken,
	}
}

func (h *testHarness) doRequest(t *testing.T, method, path, token string, body any) (*httptest.ResponseRecorder, []byte) {
	t.Helper()
	var rdr io.Reader
	if body != nil {
		b, err := json.Marshal(body)
		if err != nil {
			t.Fatal(err)
		}
		rdr = bytes.NewReader(b)
	}
	req := httptest.NewRequest(method, "http://cloudsql-edge.local"+path, rdr)
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	rec := httptest.NewRecorder()
	h.handler.ServeHTTP(rec, req)
	return rec, rec.Body.Bytes()
}

func (h *testHarness) doJSON(t *testing.T, method, path, token string, body any) (*httptest.ResponseRecorder, map[string]any) {
	t.Helper()
	rec, raw := h.doRequest(t, method, path, token, body)
	var out map[string]any
	_ = json.Unmarshal(raw, &out)
	return rec, out
}

func TestHealthReadyMetricsOpenAPIAndLLMsTxt(t *testing.T) {
	h := newTestHarness(t)

	rec, body := h.doJSON(t, http.MethodGet, "/healthz", "", nil)
	if rec.Code != http.StatusOK || body["status"] != "ok" {
		t.Fatalf("unexpected /healthz: %d %+v", rec.Code, body)
	}
	if rec.Header().Get("X-Request-Id") == "" {
		t.Fatalf("expected X-Request-Id header")
	}

	rec, body = h.doJSON(t, http.MethodGet, "/readyz", "", nil)
	if rec.Code != http.StatusOK || body["status"] != "ready" {
		t.Fatalf("unexpected /readyz: %d %+v", rec.Code, body)
	}

	// Simulate DB failure -> 503
	h.engine.SetPingError(errors.New("dial timeout"))
	rec, _ = h.doJSON(t, http.MethodGet, "/readyz", "", nil)
	if rec.Code != http.StatusServiceUnavailable {
		t.Fatalf("expected 503 when DB ping fails, got %d", rec.Code)
	}
	h.engine.SetPingError(nil)

	// OpenAPI 3.1
	rec, spec := h.doJSON(t, http.MethodGet, "/openapi.json", "", nil)
	if rec.Code != http.StatusOK || spec["openapi"] != "3.1.0" {
		t.Fatalf("unexpected /openapi.json: %d %+v", rec.Code, spec)
	}

	// /llms.txt
	rec, txt := h.doRequest(t, http.MethodGet, "/llms.txt", "", nil)
	if rec.Code != http.StatusOK || !strings.Contains(string(txt), "find_user_by_email") {
		t.Fatalf("unexpected /llms.txt: %d %s", rec.Code, string(txt))
	}

	// /metrics
	rec, prom := h.doRequest(t, http.MethodGet, "/metrics", "", nil)
	if rec.Code != http.StatusOK || !strings.Contains(string(prom), "cloudsql_edge_http_requests_total") {
		t.Fatalf("unexpected /metrics: %d", rec.Code)
	}
}

func TestQueryAuthGuardrailsReplicaSplitAndRowFormat(t *testing.T) {
	h := newTestHarness(t)

	// Missing auth -> 401
	rec, _ := h.doJSON(t, http.MethodPost, "/v1/query", "", map[string]any{"sql": "SELECT 1"})
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401, got %d", rec.Code)
	}

	// Object format + automatic read-replica routing
	rec, body := h.doJSON(t, http.MethodPost, "/v1/query", h.rwToken, map[string]any{
		"sql":    "SELECT * FROM users WHERE active = $1",
		"params": []any{true},
	})
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d: %+v", rec.Code, body)
	}
	if body["target"] != "replica" {
		t.Fatalf("expected auto read-split to replica, got %v", body["target"])
	}
	if int(body["row_count"].(float64)) != 2 {
		t.Fatalf("expected 2 active users, got %v", body["row_count"])
	}

	// Array row_format + per-token max_rows truncation (roToken has max_rows=2, table has 3 users)
	rec, body = h.doJSON(t, http.MethodPost, "/v1/query", h.roToken, map[string]any{
		"sql":        "SELECT * FROM users",
		"row_format": "array",
		"max_rows":   100, // token cap of 2 must win!
	})
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d: %+v", rec.Code, body)
	}
	if body["truncated"] != true || int(body["row_count"].(float64)) != 2 {
		t.Fatalf("expected truncation at token max_rows=2, got %+v", body)
	}
	if _, ok := body["array_rows"].([]any); !ok {
		t.Fatalf("expected array_rows in array mode, got %+v", body)
	}

	// Read-only token attempting INSERT -> 403 READ_ONLY_VIOLATION
	rec, body = h.doJSON(t, http.MethodPost, "/v1/query", h.roToken, map[string]any{
		"sql":    "INSERT INTO users (email, name) VALUES ($1, $2)",
		"params": []any{"mallory@example.com", "Mallory"},
	})
	if rec.Code != http.StatusForbidden {
		t.Fatalf("expected 403 for read-only INSERT, got %d: %+v", rec.Code, body)
	}

	// Stacked query rejected even for RW token
	rec, body = h.doJSON(t, http.MethodPost, "/v1/query", h.rwToken, map[string]any{
		"sql": "SELECT 1; DELETE FROM users WHERE id = 1",
	})
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for multi-statement, got %d: %+v", rec.Code, body)
	}
}

func TestAtomicBatchRollbackAndInteractiveTransactions(t *testing.T) {
	h := newTestHarness(t)

	// Atomic batch that fails on statement 2 must roll back statement 1.
	rec, _ := h.doJSON(t, http.MethodPost, "/v1/batch", h.rwToken, map[string]any{
		"atomic": true,
		"statements": []map[string]any{
			{"sql": "INSERT INTO users (email, name) VALUES ($1, $2)", "params": []any{"temp@example.com", "Temp"}},
			{"sql": "SELECT RAISE_ERROR FROM users"},
		},
	})
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 on failed atomic batch, got %d", rec.Code)
	}
	// Verify temp@example.com was rolled back.
	_, check := h.doJSON(t, http.MethodPost, "/v1/query", h.rwToken, map[string]any{
		"sql":    "SELECT * FROM users WHERE email = $1",
		"params": []any{"temp@example.com"},
	})
	if int(check["row_count"].(float64)) != 0 {
		t.Fatalf("expected atomic rollback of INSERT, found row_count=%v", check["row_count"])
	}

	// Interactive HTTP transaction: begin -> insert -> cross-principal blocked -> commit -> visible
	rec, txBody := h.doJSON(t, http.MethodPost, "/v1/tx/begin", h.rwToken, map[string]any{
		"isolation": "serializable",
	})
	if rec.Code != http.StatusCreated {
		t.Fatalf("expected 201 from /v1/tx/begin, got %d: %+v", rec.Code, txBody)
	}
	txID := txBody["tx_id"].(string)

	// Different principal cannot hijack txID
	rec, _ = h.doJSON(t, http.MethodPost, "/v1/tx/"+txID+"/query", h.otherRWToken, map[string]any{"sql": "SELECT 1"})
	if rec.Code != http.StatusForbidden {
		t.Fatalf("expected 403 for cross-principal tx query, got %d", rec.Code)
	}

	// Insert inside tx
	rec, ins := h.doJSON(t, http.MethodPost, "/v1/tx/"+txID+"/query", h.rwToken, map[string]any{
		"sql":    "INSERT INTO users (email, name) VALUES ($1, $2) RETURNING id, email",
		"params": []any{"dave@example.com", "Dave"},
	})
	if rec.Code != http.StatusOK || int(ins["rows_affected"].(float64)) != 1 {
		t.Fatalf("unexpected tx insert: %d %+v", rec.Code, ins)
	}

	// Commit
	rec, _ = h.doJSON(t, http.MethodPost, "/v1/tx/"+txID+"/commit", h.rwToken, nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200 on commit, got %d", rec.Code)
	}

	// Verify Dave persisted after commit
	_, check = h.doJSON(t, http.MethodPost, "/v1/query", h.rwToken, map[string]any{
		"sql":    "SELECT * FROM users WHERE email = $1",
		"params": []any{"dave@example.com"},
	})
	if int(check["row_count"].(float64)) != 1 {
		t.Fatalf("expected committed user dave@example.com, got %+v", check)
	}
}

func TestSchemaAndMCPEndpointToolsAndResources(t *testing.T) {
	h := newTestHarness(t)

	// REST Schema overview + describe
	rec, schemaBody := h.doJSON(t, http.MethodGet, "/v1/schema", h.roToken, nil)
	if rec.Code != http.StatusOK || len(schemaBody["tables"].([]any)) != 3 {
		t.Fatalf("unexpected /v1/schema: %d %+v", rec.Code, schemaBody)
	}
	rec, descBody := h.doJSON(t, http.MethodGet, "/v1/schema/users", h.roToken, nil)
	if rec.Code != http.StatusOK || len(descBody["columns"].([]any)) != 7 {
		t.Fatalf("unexpected /v1/schema/users: %d %+v", rec.Code, descBody)
	}

	// 1. MCP initialize
	rec, initBody := h.doJSON(t, http.MethodPost, "/mcp", h.roToken, map[string]any{
		"jsonrpc": "2.0",
		"id":      1,
		"method":  "initialize",
		"params":  map[string]any{},
	})
	if rec.Code != http.StatusOK || initBody["error"] != nil {
		t.Fatalf("MCP initialize failed: %d %+v", rec.Code, initBody)
	}

	// 2. notifications/initialized -> 202
	rec, _ = h.doJSON(t, http.MethodPost, "/mcp", h.roToken, map[string]any{
		"jsonrpc": "2.0",
		"method":  "notifications/initialized",
	})
	if rec.Code != http.StatusAccepted {
		t.Fatalf("expected 202 for MCP notification, got %d", rec.Code)
	}

	// 3. tools/list includes built-ins + declarative tool
	rec, listBody := h.doJSON(t, http.MethodPost, "/mcp", h.roToken, map[string]any{
		"jsonrpc": "2.0",
		"id":      2,
		"method":  "tools/list",
	})
	if rec.Code != http.StatusOK {
		t.Fatalf("tools/list failed: %d", rec.Code)
	}
	tools := listBody["result"].(map[string]any)["tools"].([]any)
	if len(tools) < 5 {
		t.Fatalf("expected >=5 MCP tools (4 built-in + 1 custom), got %d", len(tools))
	}

	// 4. Call declarative tool find_user_by_email
	rec, callBody := h.doJSON(t, http.MethodPost, "/mcp", h.roToken, map[string]any{
		"jsonrpc": "2.0",
		"id":      3,
		"method":  "tools/call",
		"params": map[string]any{
			"name":      "find_user_by_email",
			"arguments": map[string]any{"email": "alice@example.com"},
		},
	})
	if rec.Code != http.StatusOK {
		t.Fatalf("tools/call failed: %d", rec.Code)
	}
	toolRes := callBody["result"].(map[string]any)
	if toolRes["isError"] == true {
		t.Fatalf("unexpected tool error: %+v", toolRes)
	}
	sc := toolRes["structuredContent"].(map[string]any)
	if int(sc["row_count"].(float64)) != 1 {
		t.Fatalf("expected 1 row from find_user_by_email, got %+v", sc)
	}

	// 5. Attempt mutating SQL via cloudsql_query_readonly -> must return isError=true
	_, mutBody := h.doJSON(t, http.MethodPost, "/mcp", h.roToken, map[string]any{
		"jsonrpc": "2.0",
		"id":      4,
		"method":  "tools/call",
		"params": map[string]any{
			"name":      "cloudsql_query_readonly",
			"arguments": map[string]any{"sql": "DELETE FROM users WHERE id = 1"},
		},
	})
	if mutBody["result"].(map[string]any)["isError"] != true {
		t.Fatalf("expected isError=true when attempting DELETE in MCP readonly tool: %+v", mutBody)
	}

	// 6. resources/read
	_, resBody := h.doJSON(t, http.MethodPost, "/mcp", h.roToken, map[string]any{
		"jsonrpc": "2.0",
		"id":      5,
		"method":  "resources/read",
		"params":  map[string]any{"uri": "cloudsql://schema/overview"},
	})
	if resBody["error"] != nil {
		t.Fatalf("resources/read failed: %+v", resBody)
	}
}

func TestRateLimitingAndCORS(t *testing.T) {
	h := newTestHarness(t)

	// CORS preflight for allowed origin
	req := httptest.NewRequest(http.MethodOptions, "http://cloudsql-edge.local/v1/query", nil)
	req.Header.Set("Origin", "https://app.example.com")
	rec := httptest.NewRecorder()
	h.handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusNoContent || rec.Header().Get("Access-Control-Allow-Origin") != "https://app.example.com" {
		t.Fatalf("unexpected CORS preflight response: %d %v", rec.Code, rec.Header())
	}

	// Token with strict 1 RPS limit triggers 429 after burst (2)
	tightTok, err := h.authenticator.MintToken("k1", auth.Claims{
		Subject:      "tight-client",
		Scopes:       []string{auth.ScopeQueryRead},
		RateLimitRPS: 1,
	})
	if err != nil {
		t.Fatal(err)
	}
	hit429 := false
	for i := 0; i < 6; i++ {
		r, _ := h.doJSON(t, http.MethodPost, "/v1/query", tightTok, map[string]any{"sql": "SELECT 1"})
		if r.Code == http.StatusTooManyRequests {
			hit429 = true
			if r.Header().Get("Retry-After") == "" {
				t.Fatalf("expected Retry-After header on 429")
			}
			break
		}
	}
	if !hit429 {
		t.Fatalf("expected 429 rate limit to trigger for tight-client")
	}
}

// pipeListener allows running a full RFC 6455 HTTP/WebSocket upgrade in-memory with zero TCP sockets.
type pipeListener struct {
	ch     chan net.Conn
	closed chan struct{}
	once   sync.Once
}

func newPipeListener() *pipeListener {
	return &pipeListener{ch: make(chan net.Conn, 4), closed: make(chan struct{})}
}

func (p *pipeListener) Accept() (net.Conn, error) {
	select {
	case c := <-p.ch:
		return c, nil
	case <-p.closed:
		return nil, net.ErrClosed
	}
}

func (p *pipeListener) Close() error {
	p.once.Do(func() { close(p.closed) })
	return nil
}

func (p *pipeListener) Addr() net.Addr { return &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 8080} }

func TestWebSocketWireTunnelSubprotocolAuth(t *testing.T) {
	h := newTestHarness(t)
	ln := newPipeListener()
	srv := &http.Server{Handler: h.handler}
	go func() { _ = srv.Serve(ln) }()
	defer srv.Close()

	clientConn, serverConn := net.Pipe()
	ln.ch <- serverConn

	wsCfg, err := websocket.NewConfig("ws://cloudsql-edge.local/v1/ws", "http://cloudsql-edge.local")
	if err != nil {
		t.Fatal(err)
	}
	wsCfg.Protocol = []string{ws.Subprotocol, "bearer." + h.rwToken}

	wsConn, err := websocket.NewClient(wsCfg, clientConn)
	if err != nil {
		t.Fatalf("WebSocket handshake failed: %v", err)
	}
	defer wsConn.Close()

	payload := []byte("PG_WIRE_FRAME_TEST_12345")
	if err := websocket.Message.Send(wsConn, payload); err != nil {
		t.Fatalf("WS send failed: %v", err)
	}
	var echoed []byte
	if err := websocket.Message.Receive(wsConn, &echoed); err != nil {
		t.Fatalf("WS receive failed: %v", err)
	}
	if !bytes.Equal(echoed, payload) {
		t.Fatalf("expected echoed %q, got %q", payload, echoed)
	}
}
