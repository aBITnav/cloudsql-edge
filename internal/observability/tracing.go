package observability

import (
	"context"
	"net/http"

	"go.opentelemetry.io/otel"
	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/propagation"
	"go.opentelemetry.io/otel/sdk/resource"
	sdktrace "go.opentelemetry.io/otel/sdk/trace"
	"go.opentelemetry.io/otel/trace"
)

const tracerName = "github.com/aBITnav/cloudsql-edge"

var propagator = propagation.NewCompositeTextMapPropagator(
	propagation.TraceContext{},
	propagation.Baggage{},
)

// InitTracing registers an OpenTelemetry SDK TracerProvider and W3C TraceContext propagator so
// every request gets real 128-bit TraceIDs / 64-bit SpanIDs propagated via traceparent headers.
func InitTracing(serviceName string, opts ...sdktrace.TracerProviderOption) func(context.Context) error {
	if serviceName == "" {
		serviceName = "cloudsql-edge"
	}
	res := resource.NewSchemaless(attribute.String("service.name", serviceName))
	providerOpts := append([]sdktrace.TracerProviderOption{
		sdktrace.WithResource(res),
		sdktrace.WithSampler(sdktrace.AlwaysSample()),
	}, opts...)
	tp := sdktrace.NewTracerProvider(providerOpts...)
	otel.SetTracerProvider(tp)
	otel.SetTextMapPropagator(propagator)
	return tp.Shutdown
}

// StartHTTPSpan extracts incoming W3C traceparent context and starts a root OpenTelemetry HTTP span.
func StartHTTPSpan(r *http.Request, spanName string) (context.Context, trace.Span) {
	ctx := propagator.Extract(r.Context(), propagation.HeaderCarrier(r.Header))
	ctx, span := otel.Tracer(tracerName).Start(ctx, spanName,
		trace.WithSpanKind(trace.SpanKindServer),
		trace.WithAttributes(
			attribute.String("http.method", r.Method),
			attribute.String("url.path", r.URL.Path),
		),
	)
	return ctx, span
}

// InjectTraceHeaders writes the active span's W3C traceparent onto an outgoing HTTP response/request header.
func InjectTraceHeaders(ctx context.Context, h http.Header) {
	propagator.Inject(ctx, propagation.HeaderCarrier(h))
}

// StartChildSpan starts an internal OpenTelemetry span (e.g., cost_gate, db.query, mcp.tool).
func StartChildSpan(ctx context.Context, name string, attrs ...attribute.KeyValue) (context.Context, trace.Span) {
	return otel.Tracer(tracerName).Start(ctx, name, trace.WithAttributes(attrs...))
}
