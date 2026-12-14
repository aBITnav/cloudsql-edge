package cache

import (
	"testing"
	"time"

	"github.com/aBITnav/cloudsql-edge/internal/config"
)

func TestSemanticCacheSimilarityTenantIsolationAndInvalidation(t *testing.T) {
	sc := NewSemanticCache(config.SemanticCacheConfig{
		Enabled:       true,
		MinSimilarity: 0.95,
		MaxEntries:    32,
		TTL:           time.Minute,
	})

	sc.Put("tenant:acme", "docs", []float64{0.92, 0.08, 0.0}, map[string]any{"hit": "acme-refund"}, []string{"docs"})

	// Conceptually near-identical vector for same tenant hits
	val, sim, hit := sc.Lookup("tenant:acme", "docs", []float64{0.90, 0.10, 0.0})
	if !hit || sim < 0.95 || val.(map[string]any)["hit"] != "acme-refund" {
		t.Fatalf("expected semantic cache hit >=0.95, got hit=%v sim=%.4f val=%+v", hit, sim, val)
	}

	// Same vector for DIFFERENT tenant MUST MISS (strict tenant boundary)
	if _, _, leaked := sc.Lookup("tenant:globex", "docs", []float64{0.92, 0.08, 0.0}); leaked {
		t.Fatal("semantic cache leaked across tenants!")
	}

	// Unrelated vector misses
	if _, _, hitOther := sc.Lookup("tenant:acme", "docs", []float64{0.0, 1.0, 0.0}); hitOther {
		t.Fatal("orthogonal vector should not hit semantic cache")
	}

	// Tag invalidation evicts entry
	if evicted := sc.InvalidateTags([]string{"docs"}); evicted != 1 {
		t.Fatalf("expected 1 evicted semantic entry, got %d", evicted)
	}
	if _, _, stillHit := sc.Lookup("tenant:acme", "docs", []float64{0.92, 0.08, 0.0}); stillHit {
		t.Fatal("expected miss after tag invalidation")
	}
}
