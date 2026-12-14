package vector

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"net/http"
	"strings"
	"time"

	"github.com/aBITnav/cloudsql-edge/internal/config"
)

// Embedder converts raw text into dense float64 vectors for server-side 1-call text-to-hybrid-RAG.
type Embedder interface {
	Embed(ctx context.Context, text string, dimensions int) ([]float64, error)
}

// NewEmbedder creates an Embedder from config (returns nil if server-side embedding is disabled).
func NewEmbedder(cfg config.EmbedderConfig) Embedder {
	switch strings.ToLower(strings.TrimSpace(cfg.Provider)) {
	case "gemini":
		model := cfg.Model
		if model == "" {
			model = "text-embedding-004"
		}
		endpoint := cfg.Endpoint
		if endpoint == "" {
			endpoint = fmt.Sprintf("https://generativelanguage.googleapis.com/v1beta/models/%s:embedContent", model)
		}
		return &GeminiEmbedder{
			apiKey:   cfg.APIKey,
			model:    model,
			endpoint: endpoint,
			client:   &http.Client{Timeout: 10 * time.Second},
		}
	case "mock":
		return MockEmbedder{}
	default:
		return nil
	}
}

// GeminiEmbedder calls the public Gemini Embeddings REST API (`text-embedding-004`).
type GeminiEmbedder struct {
	apiKey   string
	model    string
	endpoint string
	client   *http.Client
}

func (g *GeminiEmbedder) Embed(ctx context.Context, text string, dimensions int) ([]float64, error) {
	if strings.TrimSpace(g.apiKey) == "" {
		return nil, errors.New("vector.embedder.api_key is required for Gemini embeddings")
	}
	body := map[string]any{
		"model":   "models/" + g.model,
		"content": map[string]any{"parts": []map[string]string{{"text": text}}},
	}
	if dimensions > 0 {
		body["outputDimensionality"] = dimensions
	}
	raw, _ := json.Marshal(body)
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, g.endpoint+"?key="+g.apiKey, bytes.NewReader(raw))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := g.client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode >= 400 {
		return nil, fmt.Errorf("gemini embedContent failed with HTTP %d", resp.StatusCode)
	}
	var parsed struct {
		Embedding struct {
			Values []float64 `json:"values"`
		} `json:"embedding"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&parsed); err != nil {
		return nil, err
	}
	if len(parsed.Embedding.Values) == 0 {
		return nil, errors.New("empty embedding returned by Gemini API")
	}
	return parsed.Embedding.Values, nil
}

// MockEmbedder produces deterministic, normalized keyword-sensitive vectors for offline testing.
type MockEmbedder struct{}

func (MockEmbedder) Embed(_ context.Context, text string, dimensions int) ([]float64, error) {
	if strings.TrimSpace(text) == "" {
		return nil, errors.New("query_text must not be empty")
	}
	if dimensions <= 0 {
		dimensions = 3
	}
	low := strings.ToLower(text)
	// Match our mock docs fixture semantics when dimensions == 3.
	if dimensions == 3 {
		if strings.Contains(low, "refund") || strings.Contains(low, "invoice") || strings.Contains(low, "billing") {
			return []float64{0.92, 0.08, 0.0}, nil
		}
		if strings.Contains(low, "security") || strings.Contains(low, "iam") || strings.Contains(low, "private") {
			return []float64{0.1, 0.9, 0.0}, nil
		}
	}
	sum := sha256.Sum256([]byte(low))
	vec := make([]float64, dimensions)
	var norm float64
	for i := 0; i < dimensions; i++ {
		v := float64(sum[i%len(sum)]) / 255.0
		vec[i] = v
		norm += v * v
	}
	if norm > 0 {
		scale := math.Sqrt(norm)
		for i := range vec {
			vec[i] /= scale
		}
	}
	return vec, nil
}
