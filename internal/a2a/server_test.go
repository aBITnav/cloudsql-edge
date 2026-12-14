package a2a

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/aBITnav/cloudsql-edge/internal/auth"
	"github.com/aBITnav/cloudsql-edge/internal/config"
	"github.com/aBITnav/cloudsql-edge/internal/db"
	"github.com/aBITnav/cloudsql-edge/internal/guardrails"
	"github.com/aBITnav/cloudsql-edge/internal/metricslayer"
	"github.com/aBITnav/cloudsql-edge/internal/schema"
	"github.com/aBITnav/cloudsql-edge/internal/vector"
)

func TestA2AAgentCardSendSubscribeAndOwnerIsolation(t *testing.T) {
	cfg := config.Default()
	cfg.A2A = config.A2AConfig{Enabled: true, AgentName: "CloudSQL Specialist"}
	cfg.Database.RLS = config.RLSConfig{
		Enabled:       true,
		RequireClaims: []string{"tenant_id"},
		SessionVars:   map[string]string{"app.current_tenant": "${claim.tenant_id}"},
	}
	cfg.Vector = config.VectorConfig{
		Enabled:     true,
		Embedder:    config.EmbedderConfig{Provider: "mock"},
		Collections: []config.VectorCollectionConfig{{Name: "docs", Table: "documents", Dimensions: 3}},
	}
	cfg.MetricsLayer = config.MetricsLayerConfig{
		Enabled: true,
		Metrics: []config.SemanticMetric{{Name: "active_users", SQL: "SELECT id, email FROM users WHERE active = true"}},
	}

	eng := db.NewMockEngine()
	srv := NewServer(cfg, eng, schema.NewIndex(eng, time.Minute), metricslayer.NewCatalog(cfg.MetricsLayer), vector.NewEmbedder(cfg.Vector.Embedder), guardrails.NewRedactor(cfg.Guardrails.PII))

	card := srv.AgentCard("https://edge.example.com")
	if card["url"] != "https://edge.example.com/a2a" {
		t.Fatalf("unexpected AgentCard URL: %+v", card)
	}

	callA2A := func(sub string, payload map[string]any) *httptest.ResponseRecorder {
		raw, _ := json.Marshal(payload)
		req := httptest.NewRequest(http.MethodPost, "/a2a", bytes.NewReader(raw))
		req = req.WithContext(auth.WithPrincipal(context.Background(), auth.Principal{
			Subject:    sub,
			Scopes:     []string{auth.ScopeMCP, auth.ScopeQueryRead},
			Attributes: map[string]string{"tenant_id": "acme"},
		}))
		rec := httptest.NewRecorder()
		srv.ServeHTTP(rec, req)
		return rec
	}

	// 1. tasks/send -> KPI skill
	rec := callA2A("peer-agent-1", map[string]any{
		"jsonrpc": "2.0", "id": 1, "method": "tasks/send",
		"params": map[string]any{
			"message": Message{Role: "user", Parts: []Part{{Type: "text", Text: "Run KPI metric active_users"}}},
		},
	})
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `"state":"completed"`) || !strings.Contains(rec.Body.String(), "alice@example.com") {
		t.Fatalf("unexpected A2A KPI task response: %d %s", rec.Code, rec.Body.String())
	}
	var env struct {
		Result Task `json:"result"`
	}
	_ = json.Unmarshal(rec.Body.Bytes(), &env)

	// 2. Owner isolation: peer-agent-2 cannot read peer-agent-1's task
	recOther := callA2A("peer-agent-2", map[string]any{
		"jsonrpc": "2.0", "id": 2, "method": "tasks/get",
		"params": map[string]any{"id": env.Result.ID},
	})
	if !strings.Contains(recOther.Body.String(), "not found") {
		t.Fatalf("expected task isolation error for other agent, got: %s", recOther.Body.String())
	}

	// 3. tasks/sendSubscribe -> SSE stream with final:true
	recSSE := callA2A("peer-agent-1", map[string]any{
		"jsonrpc": "2.0", "id": 3, "method": "tasks/sendSubscribe",
		"params": map[string]any{
			"message": Message{Role: "user", Parts: []Part{{Type: "text", Text: "Lint SQL migration: DELETE FROM users"}}},
		},
	})
	if ct := recSSE.Header().Get("Content-Type"); !strings.Contains(ct, "text/event-stream") {
		t.Fatalf("expected text/event-stream, got %q", ct)
	}
	if !strings.Contains(recSSE.Body.String(), "UNFILTERED_WRITE") || !strings.Contains(recSSE.Body.String(), `"final":true`) {
		t.Fatalf("unexpected A2A SSE output: %s", recSSE.Body.String())
	}
}
