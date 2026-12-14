package observability

import (
	"bytes"
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/aBITnav/cloudsql-edge/internal/db"
	"go.opentelemetry.io/otel/attribute"
)

func TestTracingInitPropagationAndChildSpans(t *testing.T) {
	shutdown := InitTracing("cloudsql-edge-test")
	defer func() { _ = shutdown(context.Background()) }()

	req := httptest.NewRequest(http.MethodPost, "/v1/query", nil)
	ctx, rootSpan := StartHTTPSpan(req, "POST /v1/query")
	_, childSpan := StartChildSpan(ctx, "db.query", attribute.String("db.system", "postgresql"))
	childSpan.End()

	hdrs := make(http.Header)
	InjectTraceHeaders(ctx, hdrs)
	rootSpan.End()

	tp := hdrs.Get("Traceparent")
	if !strings.HasPrefix(tp, "00-") || len(strings.Split(tp, "-")) != 4 {
		t.Fatalf("expected valid W3C traceparent header, got %q", tp)
	}
}

func TestPrometheusRegistryExposition(t *testing.T) {
	reg := NewRegistry()
	reg.ObserveHTTP("POST /v1/query", 200, 12*time.Millisecond)
	reg.ObserveQuery(db.TargetReplica, true, 5)
	reg.ObserveMCP("cloudsql_search_schema", true)
	reg.ObserveCache("HIT")
	reg.ObserveCostGateBlocked()
	reg.ObservePIIRedacted(2)
	reg.ObserveDryRun()

	var buf bytes.Buffer
	reg.WritePrometheus(&buf, db.PoolStats{PrimaryOpen: 4, PrimaryIdle: 2, PrimaryInUse: 2, PrimaryMax: 20}, 1, 2, 3, 10)
	out := buf.String()
	for _, metric := range []string{
		"cloudsql_edge_http_requests_total",
		"cloudsql_edge_queries_total",
		"cloudsql_edge_mcp_calls_total",
		"cloudsql_edge_cache_requests_total",
		"cloudsql_edge_cost_gate_blocked_total",
		"cloudsql_edge_pii_redacted_cells_total",
		"cloudsql_edge_dry_runs_total",
	} {
		if !strings.Contains(out, metric) {
			t.Fatalf("missing Prometheus metric %q in output:\n%s", metric, out)
		}
	}
}
