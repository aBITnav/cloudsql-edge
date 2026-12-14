package observability

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/aBITnav/cloudsql-edge/internal/config"
)

type otlpRTFunc func(*http.Request) (*http.Response, error)

func (f otlpRTFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func TestOTLPHTTPSpanExporterSendsValidJSON(t *testing.T) {
	received := make(chan string, 2)
	client := &http.Client{
		Transport: otlpRTFunc(func(r *http.Request) (*http.Response, error) {
			if r.Header.Get("X-OTLP-Auth") != "secret-token" {
				t.Errorf("missing custom OTLP header")
			}
			b, _ := io.ReadAll(r.Body)
			received <- string(b)
			return &http.Response{
				StatusCode: http.StatusOK,
				Body:       io.NopCloser(strings.NewReader(`{}`)),
				Header:     make(http.Header),
			}, nil
		}),
	}

	shutdown := InitTracingWithConfig(config.TracingConfig{
		Enabled:      true,
		ServiceName:  "cloudsql-edge-otlp-test",
		OTLPEndpoint: "https://otel.example.invalid",
		OTLPHeaders:  map[string]string{"X-OTLP-Auth": "secret-token"},
	}, client)

	req := httptest.NewRequest(http.MethodPost, "/v1/query", nil)
	_, sp := StartHTTPSpan(req, "POST /v1/query")
	sp.End()

	if err := shutdown(context.Background()); err != nil {
		t.Fatalf("shutdown OTLP tracer provider: %v", err)
	}

	select {
	case payload := <-received:
		if !strings.Contains(payload, `"resourceSpans"`) || !strings.Contains(payload, `"cloudsql-edge-otlp-test"`) || !strings.Contains(payload, `"POST /v1/query"`) {
			t.Fatalf("unexpected OTLP JSON payload: %s", payload)
		}
	default:
		t.Fatal("expected OTLP exporter to send span batch on shutdown")
	}
}
