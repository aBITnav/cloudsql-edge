package observability

import (
	"fmt"
	"io"
	"sort"
	"sync"
	"sync/atomic"
	"time"

	"github.com/aBITnav/cloudsql-edge/internal/db"
)

var latencyBuckets = []float64{0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1.0, 2.5, 5.0, 15.0}

// Registry is a lightweight, zero-dependency Prometheus exposition metrics collector.
type Registry struct {
	mu           sync.RWMutex
	httpReqs     map[string]int64
	queryCounts  map[string]int64
	mcpCalls     map[string]int64
	cacheCounts  map[string]int64
	bucketCounts []int64
	latSum       float64
	latCount     int64

	rowsReturned     atomic.Int64
	costGateBlocked  atomic.Int64
	piiRedactedCells atomic.Int64
	dryRuns          atomic.Int64
	bulkheadRejected atomic.Int64
	startedAt        time.Time
}

// NewRegistry creates a new metrics Registry.
func NewRegistry() *Registry {
	return &Registry{
		httpReqs:     make(map[string]int64),
		queryCounts:  make(map[string]int64),
		mcpCalls:     make(map[string]int64),
		cacheCounts:  make(map[string]int64),
		bucketCounts: make([]int64, len(latencyBuckets)+1),
		startedAt:    time.Now(),
	}
}

// ObserveHTTP records a completed HTTP request.
func (r *Registry) ObserveHTTP(route string, statusCode int, d time.Duration) {
	key := fmt.Sprintf(`route=%q,status="%d"`, route, statusCode)
	secs := d.Seconds()

	r.mu.Lock()
	r.httpReqs[key]++
	r.latSum += secs
	r.latCount++
	for i, upper := range latencyBuckets {
		if secs <= upper {
			r.bucketCounts[i]++
		}
	}
	r.bucketCounts[len(latencyBuckets)]++
	r.mu.Unlock()
}

// ObserveQuery records a SQL query execution.
func (r *Registry) ObserveQuery(target db.QueryTarget, ok bool, rows int) {
	status := "ok"
	if !ok {
		status = "error"
	}
	if target == "" {
		target = db.TargetPrimary
	}
	key := fmt.Sprintf(`target=%q,status=%q`, target, status)
	r.mu.Lock()
	r.queryCounts[key]++
	r.mu.Unlock()
	if rows > 0 {
		r.rowsReturned.Add(int64(rows))
	}
}

// ObserveMCP records an MCP tool invocation.
func (r *Registry) ObserveMCP(tool string, ok bool) {
	status := "ok"
	if !ok {
		status = "error"
	}
	key := fmt.Sprintf(`tool=%q,status=%q`, tool, status)
	r.mu.Lock()
	r.mcpCalls[key]++
	r.mu.Unlock()
}

// ObserveCache records a cache HIT, STALE, or MISS event.
func (r *Registry) ObserveCache(status string) {
	key := fmt.Sprintf(`status=%q`, status)
	r.mu.Lock()
	r.cacheCounts[key]++
	r.mu.Unlock()
}

// ObserveCostGateBlocked increments the EXPLAIN cost circuit-breaker counter.
func (r *Registry) ObserveCostGateBlocked() { r.costGateBlocked.Add(1) }

// ObservePIIRedacted increments the count of redacted/masked PII cells.
func (r *Registry) ObservePIIRedacted(n int) {
	if n > 0 {
		r.piiRedactedCells.Add(int64(n))
	}
}

// ObserveDryRun increments the transactional dry-run execution counter.
func (r *Registry) ObserveDryRun() { r.dryRuns.Add(1) }

// ObserveBulkheadRejected increments the per-tenant / global bulkhead load-shedding counter.
func (r *Registry) ObserveBulkheadRejected() { r.bulkheadRejected.Add(1) }

// WritePrometheus writes all metrics in Prometheus text exposition format (0.0.4).
func (r *Registry) WritePrometheus(w io.Writer, poolStats db.PoolStats, activeTxs int, activeWS int64, pendingApprovals int, cacheEntries int) {
	r.mu.RLock()
	httpKeys := sortedKeys(r.httpReqs)
	httpSnap := copyMap(r.httpReqs)
	qKeys := sortedKeys(r.queryCounts)
	qSnap := copyMap(r.queryCounts)
	mcpKeys := sortedKeys(r.mcpCalls)
	mcpSnap := copyMap(r.mcpCalls)
	cacheKeys := sortedKeys(r.cacheCounts)
	cacheSnap := copyMap(r.cacheCounts)
	buckets := append([]int64(nil), r.bucketCounts...)
	latSum := r.latSum
	latCount := r.latCount
	r.mu.RUnlock()

	fmt.Fprintf(w, "# HELP cloudsql_edge_uptime_seconds Gateway process uptime in seconds.\n")
	fmt.Fprintf(w, "# TYPE cloudsql_edge_uptime_seconds gauge\n")
	fmt.Fprintf(w, "cloudsql_edge_uptime_seconds %.3f\n", time.Since(r.startedAt).Seconds())

	fmt.Fprintf(w, "# HELP cloudsql_edge_http_requests_total Total HTTP requests handled by route and status.\n")
	fmt.Fprintf(w, "# TYPE cloudsql_edge_http_requests_total counter\n")
	for _, k := range httpKeys {
		fmt.Fprintf(w, "cloudsql_edge_http_requests_total{%s} %d\n", k, httpSnap[k])
	}

	fmt.Fprintf(w, "# HELP cloudsql_edge_http_request_duration_seconds HTTP request latency histogram.\n")
	fmt.Fprintf(w, "# TYPE cloudsql_edge_http_request_duration_seconds histogram\n")
	for i, upper := range latencyBuckets {
		fmt.Fprintf(w, "cloudsql_edge_http_request_duration_seconds_bucket{le=\"%.3f\"} %d\n", upper, buckets[i])
	}
	fmt.Fprintf(w, "cloudsql_edge_http_request_duration_seconds_bucket{le=\"+Inf\"} %d\n", buckets[len(latencyBuckets)])
	fmt.Fprintf(w, "cloudsql_edge_http_request_duration_seconds_sum %.6f\n", latSum)
	fmt.Fprintf(w, "cloudsql_edge_http_request_duration_seconds_count %d\n", latCount)

	fmt.Fprintf(w, "# HELP cloudsql_edge_queries_total Total SQL queries executed by target and status.\n")
	fmt.Fprintf(w, "# TYPE cloudsql_edge_queries_total counter\n")
	for _, k := range qKeys {
		fmt.Fprintf(w, "cloudsql_edge_queries_total{%s} %d\n", k, qSnap[k])
	}

	fmt.Fprintf(w, "# HELP cloudsql_edge_query_rows_returned_total Total SQL rows returned.\n")
	fmt.Fprintf(w, "# TYPE cloudsql_edge_query_rows_returned_total counter\n")
	fmt.Fprintf(w, "cloudsql_edge_query_rows_returned_total %d\n", r.rowsReturned.Load())

	fmt.Fprintf(w, "# HELP cloudsql_edge_mcp_calls_total Total MCP tool invocations.\n")
	fmt.Fprintf(w, "# TYPE cloudsql_edge_mcp_calls_total counter\n")
	for _, k := range mcpKeys {
		fmt.Fprintf(w, "cloudsql_edge_mcp_calls_total{%s} %d\n", k, mcpSnap[k])
	}

	fmt.Fprintf(w, "# HELP cloudsql_edge_cache_requests_total Regional SWR cache lookups by status.\n")
	fmt.Fprintf(w, "# TYPE cloudsql_edge_cache_requests_total counter\n")
	for _, k := range cacheKeys {
		fmt.Fprintf(w, "cloudsql_edge_cache_requests_total{%s} %d\n", k, cacheSnap[k])
	}

	fmt.Fprintf(w, "# HELP cloudsql_edge_cost_gate_blocked_total Queries blocked by the EXPLAIN cost circuit breaker.\n")
	fmt.Fprintf(w, "# TYPE cloudsql_edge_cost_gate_blocked_total counter\n")
	fmt.Fprintf(w, "cloudsql_edge_cost_gate_blocked_total %d\n", r.costGateBlocked.Load())

	fmt.Fprintf(w, "# HELP cloudsql_edge_pii_redacted_cells_total Cells masked or redacted by PII middleware.\n")
	fmt.Fprintf(w, "# TYPE cloudsql_edge_pii_redacted_cells_total counter\n")
	fmt.Fprintf(w, "cloudsql_edge_pii_redacted_cells_total %d\n", r.piiRedactedCells.Load())

	fmt.Fprintf(w, "# HELP cloudsql_edge_dry_runs_total Transactional dry-run mutations executed and rolled back.\n")
	fmt.Fprintf(w, "# TYPE cloudsql_edge_dry_runs_total counter\n")
	fmt.Fprintf(w, "cloudsql_edge_dry_runs_total %d\n", r.dryRuns.Load())

	fmt.Fprintf(w, "# HELP cloudsql_edge_bulkhead_rejected_total Requests load-shed by per-tenant or global concurrency bulkheads.\n")
	fmt.Fprintf(w, "# TYPE cloudsql_edge_bulkhead_rejected_total counter\n")
	fmt.Fprintf(w, "cloudsql_edge_bulkhead_rejected_total %d\n", r.bulkheadRejected.Load())

	fmt.Fprintf(w, "# HELP cloudsql_edge_pending_approvals Pending human-in-the-loop mutation approvals.\n")
	fmt.Fprintf(w, "# TYPE cloudsql_edge_pending_approvals gauge\n")
	fmt.Fprintf(w, "cloudsql_edge_pending_approvals %d\n", pendingApprovals)

	fmt.Fprintf(w, "# HELP cloudsql_edge_cache_entries Active entries stored in regional SWR cache.\n")
	fmt.Fprintf(w, "# TYPE cloudsql_edge_cache_entries gauge\n")
	fmt.Fprintf(w, "cloudsql_edge_cache_entries %d\n", cacheEntries)

	fmt.Fprintf(w, "# HELP cloudsql_edge_active_transactions Currently open pinned HTTP transactions.\n")
	fmt.Fprintf(w, "# TYPE cloudsql_edge_active_transactions gauge\n")
	fmt.Fprintf(w, "cloudsql_edge_active_transactions %d\n", activeTxs)

	fmt.Fprintf(w, "# HELP cloudsql_edge_active_ws_tunnels Currently open WebSocket wire tunnels.\n")
	fmt.Fprintf(w, "# TYPE cloudsql_edge_active_ws_tunnels gauge\n")
	fmt.Fprintf(w, "cloudsql_edge_active_ws_tunnels %d\n", activeWS)

	fmt.Fprintf(w, "# HELP cloudsql_edge_db_pool_connections Database connection pool gauge.\n")
	fmt.Fprintf(w, "# TYPE cloudsql_edge_db_pool_connections gauge\n")
	fmt.Fprintf(w, "cloudsql_edge_db_pool_connections{pool=\"primary\",state=\"open\"} %d\n", poolStats.PrimaryOpen)
	fmt.Fprintf(w, "cloudsql_edge_db_pool_connections{pool=\"primary\",state=\"idle\"} %d\n", poolStats.PrimaryIdle)
	fmt.Fprintf(w, "cloudsql_edge_db_pool_connections{pool=\"primary\",state=\"in_use\"} %d\n", poolStats.PrimaryInUse)
	fmt.Fprintf(w, "cloudsql_edge_db_pool_connections{pool=\"primary\",state=\"max\"} %d\n", poolStats.PrimaryMax)
	if poolStats.ReplicaMax > 0 || poolStats.ReplicaOpen > 0 {
		fmt.Fprintf(w, "cloudsql_edge_db_pool_connections{pool=\"replica\",state=\"open\"} %d\n", poolStats.ReplicaOpen)
		fmt.Fprintf(w, "cloudsql_edge_db_pool_connections{pool=\"replica\",state=\"idle\"} %d\n", poolStats.ReplicaIdle)
		fmt.Fprintf(w, "cloudsql_edge_db_pool_connections{pool=\"replica\",state=\"in_use\"} %d\n", poolStats.ReplicaInUse)
		fmt.Fprintf(w, "cloudsql_edge_db_pool_connections{pool=\"replica\",state=\"max\"} %d\n", poolStats.ReplicaMax)
	}
}

func sortedKeys(m map[string]int64) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return keys
}

func copyMap(m map[string]int64) map[string]int64 {
	out := make(map[string]int64, len(m))
	for k, v := range m {
		out[k] = v
	}
	return out
}
