package audit

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"os"
	"regexp"
	"sort"
	"strings"
	"sync"
	"time"
)

// Event is a structured, secret-free audit record for every SQL/MCP/Approval action.
type Event struct {
	Timestamp      time.Time `json:"timestamp"`
	RequestID      string    `json:"request_id,omitempty"`
	Principal      string    `json:"principal"`
	Tenant         string    `json:"tenant,omitempty"`
	Channel        string    `json:"channel"` // "http", "batch", "tx", "mcp", "vector", "approval", "stream"
	Action         string    `json:"action"`  // e.g. "query", "dry_run", "tools/call:cloudsql_search_schema", "approve"
	SQLFingerprint string    `json:"sql_fingerprint,omitempty"`
	FingerprintID  string    `json:"fingerprint_id,omitempty"`
	Target         string    `json:"target,omitempty"` // "primary", "replica", "cache"
	Status         string    `json:"status"`           // "ok", "blocked", "error"
	ErrorCode      string    `json:"error_code,omitempty"`
	DurationMS     float64   `json:"duration_ms"`
	RowCount       int       `json:"row_count,omitempty"`
	RowsAffected   int64     `json:"rows_affected,omitempty"`
	PIIRedacted    int       `json:"pii_redacted,omitempty"`
	DryRun         bool      `json:"dry_run,omitempty"`
	CacheStatus    string    `json:"cache_status,omitempty"`
}

// FingerprintStats aggregates live execution telemetry per normalized SQL fingerprint.
type FingerprintStats struct {
	FingerprintID string    `json:"fingerprint_id"`
	SQLTemplate   string    `json:"sql_template"`
	Calls         int64     `json:"calls"`
	Errors        int64     `json:"errors"`
	Blocked       int64     `json:"blocked"`
	CacheHits     int64     `json:"cache_hits"`
	TotalMS       float64   `json:"total_ms"`
	AvgMS         float64   `json:"avg_ms"`
	MaxMS         float64   `json:"max_ms"`
	TotalRows     int64     `json:"total_rows"`
	LastSeen      time.Time `json:"last_seen"`
}

// TenantStats aggregates per-tenant request volume and safety events for cost attribution.
type TenantStats struct {
	Tenant      string  `json:"tenant"`
	Queries     int64   `json:"queries"`
	Blocked     int64   `json:"blocked"`
	PIIRedacted int64   `json:"pii_redacted"`
	TotalMS     float64 `json:"total_ms"`
	TotalRows   int64   `json:"total_rows"`
}

// Filter scopes audit log queries.
type Filter struct {
	Principal string
	Tenant    string
	Channel   string
	Status    string
	Limit     int
}

// Logger maintains an in-memory ring buffer of recent audit events, optional JSONL file sink,
// and live SQL fingerprint & per-tenant telemetry.
type Logger struct {
	mu           sync.RWMutex
	capacity     int
	events       []Event
	fingerprints map[string]*FingerprintStats
	tenants      map[string]*TenantStats
	sinkPath     string
	webhookURL   string
	bqSink       *BatchedBigQuerySink
	httpClient   *http.Client
}

// NewLogger creates an audit Logger with ring-buffer capacity, optional JSONL sink, and optional SIEM webhook.
func NewLogger(capacity int, sinkPath string) *Logger {
	if capacity <= 0 {
		capacity = 2000
	}
	return &Logger{
		capacity:     capacity,
		events:       make([]Event, 0, min(capacity, 256)),
		fingerprints: make(map[string]*FingerprintStats),
		tenants:      make(map[string]*TenantStats),
		sinkPath:     strings.TrimSpace(sinkPath),
		httpClient:   &http.Client{Timeout: 5 * time.Second},
	}
}

// SetWebhookURL configures an asynchronous SIEM / BigQuery HTTP collector webhook.
func (l *Logger) SetWebhookURL(url string) {
	l.mu.Lock()
	l.webhookURL = strings.TrimSpace(url)
	l.mu.Unlock()
}

// SetBigQuerySink attaches a batched BigQuery tabledata.insertAll sink.
func (l *Logger) SetBigQuerySink(sink *BatchedBigQuerySink) {
	l.mu.Lock()
	l.bqSink = sink
	l.mu.Unlock()
}

// Close flushes any attached batched audit sink cleanly.
func (l *Logger) Close(ctx context.Context) error {
	l.mu.RLock()
	bq := l.bqSink
	l.mu.RUnlock()
	if bq != nil {
		return bq.Close(ctx)
	}
	return nil
}

// Record stores an audit event, updates fingerprint & tenant telemetry, and optionally appends to JSONL sink.
func (l *Logger) Record(ev Event) {
	if ev.Timestamp.IsZero() {
		ev.Timestamp = time.Now().UTC()
	}
	if ev.SQLFingerprint != "" && ev.FingerprintID == "" {
		ev.FingerprintID = FingerprintHash(ev.SQLFingerprint)
	}

	l.mu.Lock()
	if len(l.events) >= l.capacity {
		// Drop oldest 10% to amortize slice shifts.
		drop := max(1, l.capacity/10)
		l.events = append([]Event(nil), l.events[drop:]...)
	}
	l.events = append(l.events, ev)

	if ev.FingerprintID != "" {
		fp, ok := l.fingerprints[ev.FingerprintID]
		if !ok {
			fp = &FingerprintStats{
				FingerprintID: ev.FingerprintID,
				SQLTemplate:   ev.SQLFingerprint,
			}
			l.fingerprints[ev.FingerprintID] = fp
		}
		fp.Calls++
		fp.TotalMS += ev.DurationMS
		fp.AvgMS = fp.TotalMS / float64(fp.Calls)
		if ev.DurationMS > fp.MaxMS {
			fp.MaxMS = ev.DurationMS
		}
		fp.TotalRows += int64(ev.RowCount)
		if ev.Status == "error" {
			fp.Errors++
		}
		if ev.Status == "blocked" {
			fp.Blocked++
		}
		if ev.CacheStatus == "HIT" || ev.CacheStatus == "STALE" {
			fp.CacheHits++
		}
		fp.LastSeen = ev.Timestamp
	}

	tenantKey := ev.Tenant
	if tenantKey == "" {
		tenantKey = "_default"
	}
	ts, ok := l.tenants[tenantKey]
	if !ok {
		ts = &TenantStats{Tenant: tenantKey}
		l.tenants[tenantKey] = ts
	}
	ts.Queries++
	ts.TotalMS += ev.DurationMS
	ts.TotalRows += int64(ev.RowCount)
	ts.PIIRedacted += int64(ev.PIIRedacted)
	if ev.Status == "blocked" {
		ts.Blocked++
	}
	sink := l.sinkPath
	webhook := l.webhookURL
	bq := l.bqSink
	l.mu.Unlock()

	if bq != nil {
		bq.Enqueue(ev)
	}

	if sink != "" {
		if b, err := json.Marshal(ev); err == nil {
			if f, err := os.OpenFile(sink, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600); err == nil {
				_, _ = f.Write(append(b, '\n'))
				_ = f.Close()
			}
		}
	}
	if webhook != "" {
		go func(e Event) {
			if b, err := json.Marshal(e); err == nil {
				req, err := http.NewRequest(http.MethodPost, webhook, bytes.NewReader(b))
				if err == nil {
					req.Header.Set("Content-Type", "application/json")
					if resp, err := l.httpClient.Do(req); err == nil {
						_ = resp.Body.Close()
					}
				}
			}
		}(ev)
	}
}

// Query returns matching audit events newest-first.
func (l *Logger) Query(f Filter) []Event {
	limit := f.Limit
	if limit <= 0 || limit > 500 {
		limit = 100
	}
	l.mu.RLock()
	defer l.mu.RUnlock()

	out := make([]Event, 0, min(limit, len(l.events)))
	for i := len(l.events) - 1; i >= 0 && len(out) < limit; i-- {
		ev := l.events[i]
		if f.Principal != "" && ev.Principal != f.Principal {
			continue
		}
		if f.Tenant != "" && ev.Tenant != f.Tenant {
			continue
		}
		if f.Channel != "" && ev.Channel != f.Channel {
			continue
		}
		if f.Status != "" && ev.Status != f.Status {
			continue
		}
		out = append(out, ev)
	}
	return out
}

// TopFingerprints returns normalized SQL fingerprints sorted by total execution time descending.
func (l *Logger) TopFingerprints(limit int) []FingerprintStats {
	if limit <= 0 || limit > 100 {
		limit = 25
	}
	l.mu.RLock()
	out := make([]FingerprintStats, 0, len(l.fingerprints))
	for _, fp := range l.fingerprints {
		out = append(out, *fp)
	}
	l.mu.RUnlock()

	sort.Slice(out, func(i, j int) bool {
		if out[i].TotalMS != out[j].TotalMS {
			return out[i].TotalMS > out[j].TotalMS
		}
		return out[i].Calls > out[j].Calls
	})
	if len(out) > limit {
		out = out[:limit]
	}
	return out
}

// TenantBreakdown returns per-tenant query & guardrail attribution stats.
func (l *Logger) TenantBreakdown() []TenantStats {
	l.mu.RLock()
	out := make([]TenantStats, 0, len(l.tenants))
	for _, ts := range l.tenants {
		out = append(out, *ts)
	}
	l.mu.RUnlock()

	sort.Slice(out, func(i, j int) bool { return out[i].Queries > out[j].Queries })
	return out
}

var (
	reSingleQuoted = regexp.MustCompile(`'(?:''|[^'])*'`)
	reDollarParam  = regexp.MustCompile(`\$\d+`)
	reNumberLit    = regexp.MustCompile(`\b\d+(?:\.\d+)?\b`)
	reMultiSpace   = regexp.MustCompile(`\s+`)
)

// FingerprintSQL normalizes a SQL statement by stripping literal values and collapsing whitespace
// so secrets/PII in SQL literals are never stored in audit logs or telemetry.
func FingerprintSQL(sql string) string {
	s := strings.TrimSpace(sql)
	if s == "" {
		return ""
	}
	s = reSingleQuoted.ReplaceAllString(s, "?")
	s = reDollarParam.ReplaceAllString(s, "?")
	s = reNumberLit.ReplaceAllString(s, "?")
	s = reMultiSpace.ReplaceAllString(s, " ")
	if len(s) > 300 {
		s = s[:297] + "..."
	}
	return s
}

// FingerprintHash returns a short deterministic ID for a normalized SQL fingerprint.
func FingerprintHash(fp string) string {
	sum := sha256.Sum256([]byte(strings.ToLower(fp)))
	return "fp_" + hex.EncodeToString(sum[:6])
}
