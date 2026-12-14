package cache

import (
	"math"
	"sync"
	"time"

	"github.com/aBITnav/cloudsql-edge/internal/config"
)

type semanticEntry struct {
	tenantScope string
	collection  string
	vector      []float64
	payload     any
	tags        []string
	expiresAt   time.Time
	createdAt   time.Time
}

// SemanticCache caches tenant-scoped RAG / NL vector results by cosine similarity
// so rephrased repeat agent queries return in <2ms without re-hitting Cloud SQL.
type SemanticCache struct {
	cfg     config.SemanticCacheConfig
	nowFunc func() time.Time

	mu      sync.RWMutex
	entries []*semanticEntry
}

// NewSemanticCache constructs a tenant-isolated vector semantic cache.
func NewSemanticCache(cfg config.SemanticCacheConfig) *SemanticCache {
	if cfg.MinSimilarity <= 0 || cfg.MinSimilarity > 1 {
		cfg.MinSimilarity = 0.95
	}
	if cfg.MaxEntries <= 0 {
		cfg.MaxEntries = 1024
	}
	if cfg.TTL <= 0 {
		cfg.TTL = 60 * time.Second
	}
	return &SemanticCache{
		cfg:     cfg,
		nowFunc: time.Now,
	}
}

// Lookup finds the highest-similarity non-expired cached entry strictly within (tenantScope, collection).
func (sc *SemanticCache) Lookup(tenantScope, collection string, vec []float64) (any, float64, bool) {
	if sc == nil || !sc.cfg.Enabled || len(vec) == 0 {
		return nil, 0, false
	}
	now := sc.nowFunc()
	sc.mu.RLock()
	defer sc.mu.RUnlock()

	var best any
	bestSim := -1.0
	for _, e := range sc.entries {
		if now.After(e.expiresAt) {
			continue
		}
		// Hard tenant & collection boundary — NEVER match across tenants!
		if e.tenantScope != tenantScope || e.collection != collection {
			continue
		}
		sim := cosineSim(vec, e.vector)
		if sim >= sc.cfg.MinSimilarity && sim > bestSim {
			bestSim = sim
			best = e.payload
		}
	}
	if bestSim >= sc.cfg.MinSimilarity {
		return best, bestSim, true
	}
	return nil, 0, false
}

// Put stores a tenant-scoped vector result into the semantic cache.
func (sc *SemanticCache) Put(tenantScope, collection string, vec []float64, payload any, tags []string) {
	if sc == nil || !sc.cfg.Enabled || len(vec) == 0 {
		return
	}
	now := sc.nowFunc()
	cpVec := append([]float64(nil), vec...)
	sc.mu.Lock()
	defer sc.mu.Unlock()
	if len(sc.entries) >= sc.cfg.MaxEntries {
		// Evict oldest 10%
		drop := max(1, sc.cfg.MaxEntries/10)
		sc.entries = append([]*semanticEntry(nil), sc.entries[drop:]...)
	}
	sc.entries = append(sc.entries, &semanticEntry{
		tenantScope: tenantScope,
		collection:  collection,
		vector:      cpVec,
		payload:     payload,
		tags:        append([]string(nil), tags...),
		expiresAt:   now.Add(sc.cfg.TTL),
		createdAt:   now,
	})
}

// InvalidateTags evicts all semantic cache entries matching any tag.
func (sc *SemanticCache) InvalidateTags(tags []string) int {
	if sc == nil || len(tags) == 0 {
		return 0
	}
	tagSet := make(map[string]struct{}, len(tags))
	for _, t := range tags {
		tagSet[t] = struct{}{}
	}
	sc.mu.Lock()
	defer sc.mu.Unlock()
	kept := sc.entries[:0]
	evicted := 0
	for _, e := range sc.entries {
		hit := false
		for _, et := range e.tags {
			if _, ok := tagSet[et]; ok {
				hit = true
				break
			}
		}
		if hit {
			evicted++
		} else {
			kept = append(kept, e)
		}
	}
	sc.entries = kept
	return evicted
}

func cosineSim(a, b []float64) float64 {
	if len(a) == 0 || len(a) != len(b) {
		return 0
	}
	var dot, na, nb float64
	for i := range a {
		dot += a[i] * b[i]
		na += a[i] * a[i]
		nb += b[i] * b[i]
	}
	if na == 0 || nb == 0 {
		return 0
	}
	return dot / (math.Sqrt(na) * math.Sqrt(nb))
}
