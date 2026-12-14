package finops

import (
	"bytes"
	"encoding/csv"
	"fmt"
	"math"
	"sort"
	"strconv"
	"sync"

	"github.com/aBITnav/cloudsql-edge/internal/config"
)

// UsageEvent captures resource consumption for a single gateway query, RAG call, or cache hit.
type UsageEvent struct {
	Tenant           string
	Principal        string
	WorkflowID       string
	DurationMS       float64
	ExplainCostUnits float64
	RowsScanned      int64
	EmbeddingCalls   int64
	CacheHit         bool
	SemanticCacheHit bool
}

// AttributionBucket aggregates FinOps telemetry and estimated USD cost/savings for one chargeback key.
type AttributionBucket struct {
	Key                 string  `json:"key"`
	GroupBy             string  `json:"group_by"`
	Queries             int64   `json:"queries"`
	TotalDurationMS     float64 `json:"total_duration_ms"`
	ExplainCostUnits    float64 `json:"explain_cost_units"`
	RowsScanned         int64   `json:"rows_scanned"`
	EmbeddingCalls      int64   `json:"embedding_calls"`
	CacheHits           int64   `json:"cache_hits"`
	SemanticCacheHits   int64   `json:"semantic_cache_hits"`
	CacheHitRatePct     float64 `json:"cache_hit_rate_pct"`
	EstimatedUSD        float64 `json:"estimated_usd"`
	EstimatedSavingsUSD float64 `json:"estimated_savings_usd"`
}

// Tracker aggregates Agentic AI FinOps attribution across tenant, principal, and workflow dimensions.
type Tracker struct {
	cfg config.FinOpsConfig

	mu          sync.RWMutex
	byTenant    map[string]*AttributionBucket
	byPrincipal map[string]*AttributionBucket
	byWorkflow  map[string]*AttributionBucket
}

// NewTracker creates a FinOps Tracker with default GCP Cloud SQL + Vertex/Gemini unit estimates.
func NewTracker(cfg config.FinOpsConfig) *Tracker {
	if cfg.USDPerDBSecond <= 0 {
		cfg.USDPerDBSecond = 0.00012 // ~0.43 USD/vCPU-hr Cloud SQL Enterprise Plus baseline
	}
	if cfg.USDPerMillionRows <= 0 {
		cfg.USDPerMillionRows = 0.05
	}
	if cfg.USDPer1KEmbeddings <= 0 {
		cfg.USDPer1KEmbeddings = 0.025
	}
	return &Tracker{
		cfg:         cfg,
		byTenant:    make(map[string]*AttributionBucket),
		byPrincipal: make(map[string]*AttributionBucket),
		byWorkflow:  make(map[string]*AttributionBucket),
	}
}

// Record attributes a single query/RAG execution across tenant, principal, and workflow buckets.
func (t *Tracker) Record(ev UsageEvent) {
	if t == nil || !t.cfg.Enabled {
		return
	}
	tenant := nonEmpty(ev.Tenant, "_default")
	principal := nonEmpty(ev.Principal, "_anonymous")
	workflow := nonEmpty(ev.WorkflowID, "_unassigned")

	costUSD := (ev.DurationMS/1000.0)*t.cfg.USDPerDBSecond +
		(float64(ev.RowsScanned)/1_000_000.0)*t.cfg.USDPerMillionRows +
		(float64(ev.EmbeddingCalls)/1000.0)*t.cfg.USDPer1KEmbeddings
	savingsUSD := 0.0
	if ev.CacheHit || ev.SemanticCacheHit {
		// Estimated avoided DB + embedding roundtrip cost
		savingsUSD = 0.015*t.cfg.USDPerDBSecond + 0.001*t.cfg.USDPer1KEmbeddings
	}

	t.mu.Lock()
	t.addLocked(t.byTenant, "tenant", tenant, ev, costUSD, savingsUSD)
	t.addLocked(t.byPrincipal, "principal", principal, ev, costUSD, savingsUSD)
	t.addLocked(t.byWorkflow, "workflow", workflow, ev, costUSD, savingsUSD)
	t.mu.Unlock()
}

func (t *Tracker) addLocked(m map[string]*AttributionBucket, groupBy, key string, ev UsageEvent, costUSD, savingsUSD float64) {
	b, ok := m[key]
	if !ok {
		b = &AttributionBucket{Key: key, GroupBy: groupBy}
		m[key] = b
	}
	b.Queries++
	b.TotalDurationMS += ev.DurationMS
	b.ExplainCostUnits += ev.ExplainCostUnits
	b.RowsScanned += ev.RowsScanned
	b.EmbeddingCalls += ev.EmbeddingCalls
	if ev.CacheHit {
		b.CacheHits++
	}
	if ev.SemanticCacheHit {
		b.SemanticCacheHits++
	}
	b.EstimatedUSD += costUSD
	b.EstimatedSavingsUSD += savingsUSD
}

// Report returns FinOps attribution buckets sorted by EstimatedUSD descending.
func (t *Tracker) Report(groupBy string) []AttributionBucket {
	if t == nil {
		return nil
	}
	t.mu.RLock()
	var src map[string]*AttributionBucket
	switch groupBy {
	case "principal":
		src = t.byPrincipal
	case "workflow":
		src = t.byWorkflow
	default:
		src = t.byTenant
	}
	out := make([]AttributionBucket, 0, len(src))
	for _, b := range src {
		cp := *b
		if cp.Queries > 0 {
			cp.CacheHitRatePct = round4(float64(cp.CacheHits+cp.SemanticCacheHits) / float64(cp.Queries) * 100.0)
		}
		cp.TotalDurationMS = round4(cp.TotalDurationMS)
		cp.EstimatedUSD = round6(cp.EstimatedUSD)
		cp.EstimatedSavingsUSD = round6(cp.EstimatedSavingsUSD)
		out = append(out, cp)
	}
	t.mu.RUnlock()

	sort.Slice(out, func(i, j int) bool {
		if out[i].EstimatedUSD != out[j].EstimatedUSD {
			return out[i].EstimatedUSD > out[j].EstimatedUSD
		}
		return out[i].Queries > out[j].Queries
	})
	return out
}

// RenderCSV serializes attribution buckets to RFC 4180 CSV for BigQuery/Looker FinOps chargeback imports.
func RenderCSV(buckets []AttributionBucket) string {
	var buf bytes.Buffer
	w := csv.NewWriter(&buf)
	_ = w.Write([]string{"group_by", "key", "queries", "total_duration_ms", "explain_cost_units", "rows_scanned", "embedding_calls", "cache_hits", "semantic_cache_hits", "cache_hit_rate_pct", "estimated_usd", "estimated_savings_usd"})
	for _, b := range buckets {
		_ = w.Write([]string{
			b.GroupBy,
			b.Key,
			strconv.FormatInt(b.Queries, 10),
			fmt.Sprintf("%.4f", b.TotalDurationMS),
			fmt.Sprintf("%.2f", b.ExplainCostUnits),
			strconv.FormatInt(b.RowsScanned, 10),
			strconv.FormatInt(b.EmbeddingCalls, 10),
			strconv.FormatInt(b.CacheHits, 10),
			strconv.FormatInt(b.SemanticCacheHits, 10),
			fmt.Sprintf("%.2f", b.CacheHitRatePct),
			fmt.Sprintf("%.6f", b.EstimatedUSD),
			fmt.Sprintf("%.6f", b.EstimatedSavingsUSD),
		})
	}
	w.Flush()
	return buf.String()
}

func nonEmpty(v, fallback string) string {
	if v == "" {
		return fallback
	}
	return v
}

func round4(x float64) float64 { return math.Round(x*10000) / 10000 }
func round6(x float64) float64 { return math.Round(x*1000000) / 1000000 }
