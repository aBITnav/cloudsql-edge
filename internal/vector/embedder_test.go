package vector

import (
	"context"
	"io"
	"net/http"
	"strings"
	"testing"

	"github.com/aBITnav/cloudsql-edge/internal/config"
)

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func TestMockAndGeminiEmbedders(t *testing.T) {
	ctx := context.Background()

	mock := NewEmbedder(config.EmbedderConfig{Provider: "mock"})
	vec, err := mock.Embed(ctx, "customer refund billing", 3)
	if err != nil || len(vec) != 3 || vec[0] < 0.9 {
		t.Fatalf("unexpected mock refund vector: %v err=%v", vec, err)
	}
	vec8, err := mock.Embed(ctx, "arbitrary query text", 8)
	if err != nil || len(vec8) != 8 {
		t.Fatalf("unexpected 8-dim mock vector: %v err=%v", vec8, err)
	}

	gem := NewEmbedder(config.EmbedderConfig{
		Provider: "gemini",
		Model:    "text-embedding-004",
		APIKey:   "test-key",
		Endpoint: "https://example.invalid/embed",
	}).(*GeminiEmbedder)
	gem.client = &http.Client{
		Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
			if !strings.Contains(r.URL.RawQuery, "key=test-key") {
				t.Errorf("expected key query param, got %q", r.URL.RawQuery)
			}
			return &http.Response{
				StatusCode: http.StatusOK,
				Body:       io.NopCloser(strings.NewReader(`{"embedding":{"values":[0.25,0.5,0.75]}}`)),
				Header:     make(http.Header),
			}, nil
		}),
	}
	got, err := gem.Embed(ctx, "hello world", 3)
	if err != nil || len(got) != 3 || got[1] != 0.5 {
		t.Fatalf("unexpected Gemini embedding: %v err=%v", got, err)
	}
}
