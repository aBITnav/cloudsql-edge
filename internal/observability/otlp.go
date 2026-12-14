package observability

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
	"time"

	"github.com/aBITnav/cloudsql-edge/internal/config"
	"go.opentelemetry.io/otel/attribute"
	sdktrace "go.opentelemetry.io/otel/sdk/trace"
)

// OTLPHTTPSpanExporter implements sdktrace.SpanExporter using only the Go stdlib HTTP client,
// posting official OTLP/HTTP JSON (ExportTraceServiceRequest) payloads to Google Cloud Trace,
// OTel Collector, Datadog, Grafana Tempo, or Honeycomb.
type OTLPHTTPSpanExporter struct {
	endpoint string
	headers  map[string]string
	client   *http.Client
}

// NewOTLPHTTPSpanExporter creates an OTLP/HTTP JSON exporter targeting endpoint (appending /v1/traces if needed).
func NewOTLPHTTPSpanExporter(endpoint string, headers map[string]string, client *http.Client) *OTLPHTTPSpanExporter {
	ep := strings.TrimRight(strings.TrimSpace(endpoint), "/")
	if ep != "" && !strings.HasSuffix(ep, "/v1/traces") {
		ep += "/v1/traces"
	}
	if client == nil {
		client = &http.Client{Timeout: 5 * time.Second}
	}
	return &OTLPHTTPSpanExporter{
		endpoint: ep,
		headers:  headers,
		client:   client,
	}
}

// ExportSpans encodes completed OpenTelemetry spans into OTLP JSON and posts them to the configured endpoint.
func (e *OTLPHTTPSpanExporter) ExportSpans(ctx context.Context, spans []sdktrace.ReadOnlySpan) error {
	if len(spans) == 0 || e.endpoint == "" {
		return nil
	}
	otlpSpans := make([]map[string]any, 0, len(spans))
	svcName := "cloudsql-edge"
	for _, sp := range spans {
		if res := sp.Resource(); res != nil {
			for _, kv := range res.Attributes() {
				if kv.Key == "service.name" && kv.Value.AsString() != "" {
					svcName = kv.Value.AsString()
				}
			}
		}
		sc := sp.SpanContext()
		parentID := ""
		if sp.Parent().IsValid() {
			parentID = sp.Parent().SpanID().String()
		}
		otlpSpans = append(otlpSpans, map[string]any{
			"traceId":           sc.TraceID().String(),
			"spanId":            sc.SpanID().String(),
			"parentSpanId":      parentID,
			"name":              sp.Name(),
			"kind":              int(sp.SpanKind()),
			"startTimeUnixNano": fmt.Sprintf("%d", sp.StartTime().UnixNano()),
			"endTimeUnixNano":   fmt.Sprintf("%d", sp.EndTime().UnixNano()),
			"attributes":        encodeOTLPAttrs(sp.Attributes()),
		})
	}

	payload := map[string]any{
		"resourceSpans": []map[string]any{
			{
				"resource": map[string]any{
					"attributes": []map[string]any{
						{"key": "service.name", "value": map[string]any{"stringValue": svcName}},
					},
				},
				"scopeSpans": []map[string]any{
					{
						"scope": map[string]any{"name": tracerName},
						"spans": otlpSpans,
					},
				},
			},
		},
	}

	raw, err := json.Marshal(payload)
	if err != nil {
		return err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, e.endpoint, bytes.NewReader(raw))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	for k, v := range e.headers {
		req.Header.Set(k, v)
	}
	resp, err := e.client.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode >= 400 {
		return fmt.Errorf("OTLP export failed with HTTP %d", resp.StatusCode)
	}
	return nil
}

// Shutdown implements sdktrace.SpanExporter.
func (e *OTLPHTTPSpanExporter) Shutdown(_ context.Context) error { return nil }

// InitTracingWithConfig initializes the OTel SDK TracerProvider and attaches an OTLP/HTTP batcher when configured.
func InitTracingWithConfig(cfg config.TracingConfig, client *http.Client) func(context.Context) error {
	var opts []sdktrace.TracerProviderOption
	if strings.TrimSpace(cfg.OTLPEndpoint) != "" {
		exp := NewOTLPHTTPSpanExporter(cfg.OTLPEndpoint, cfg.OTLPHeaders, client)
		opts = append(opts, sdktrace.WithBatcher(exp))
	}
	return InitTracing(cfg.ServiceName, opts...)
}

func encodeOTLPAttrs(attrs []attribute.KeyValue) []map[string]any {
	out := make([]map[string]any, 0, len(attrs))
	for _, kv := range attrs {
		val := map[string]any{"stringValue": kv.Value.Emit()}
		switch kv.Value.Type() {
		case attribute.BOOL:
			val = map[string]any{"boolValue": kv.Value.AsBool()}
		case attribute.INT64:
			val = map[string]any{"intValue": fmt.Sprintf("%d", kv.Value.AsInt64())}
		case attribute.FLOAT64:
			val = map[string]any{"doubleValue": kv.Value.AsFloat64()}
		}
		out = append(out, map[string]any{"key": string(kv.Key), "value": val})
	}
	return out
}
