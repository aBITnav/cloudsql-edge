package db

import (
	"context"
	"errors"
	"fmt"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/aBITnav/cloudsql-edge/internal/config"
)

var ErrDatabaseNotFound = errors.New("requested database profile not configured")

// LagReporter is optionally implemented by engines that can measure live read-replica lag.
type LagReporter interface {
	ReplicaLagMS(ctx context.Context) (int64, error)
}

// Router manages multi-database / multi-instance routing, Read-Your-Own-Writes (RYOW) bookmarks,
// and replica-lag-aware primary fallback.
type Router struct {
	mu              sync.RWMutex
	engines         map[string]Engine
	replicaPools    map[string]*ReplicaPool
	maxReplicaLagMS int64
	ryowWindow      time.Duration
	writeSeq        atomic.Int64
	lastWriteByKey  map[string]writeStamp
}

type writeStamp struct {
	seq int64
	at  time.Time
}

// NewRouter creates a multi-DB Router seeded with the primary default Engine.
func NewRouter(defaultEngine Engine, maxReplicaLagMS int64, ryowWindow time.Duration) *Router {
	if ryowWindow <= 0 {
		ryowWindow = 5 * time.Second
	}
	return &Router{
		engines:         map[string]Engine{"default": defaultEngine},
		replicaPools:    make(map[string]*ReplicaPool),
		maxReplicaLagMS: maxReplicaLagMS,
		ryowWindow:      ryowWindow,
		lastWriteByKey:  make(map[string]writeStamp),
	}
}

// RegisterReplica adds a read replica Engine into the lag-weighted ReplicaPool for dbName.
func (r *Router) RegisterReplica(dbName, replicaName string, eng Engine) {
	if dbName == "" {
		dbName = "default"
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	pool := r.replicaPools[dbName]
	if pool == nil {
		pool = NewReplicaPool()
		r.replicaPools[dbName] = pool
	}
	pool.Add(replicaName, eng)
}

// SelectReplicaPool picks the healthiest, lowest-lag replica node for dbName while enforcing RYOW stickiness.
func (r *Router) SelectReplicaPool(ctx context.Context, dbName, principalKey, bookmark string) (*ReplicaNode, string) {
	if dbName == "" {
		dbName = "default"
	}
	now := time.Now().UTC()
	if ts, ok := parseBookmarkTime(bookmark); ok && now.Sub(ts) < r.ryowWindow {
		return nil, "ryow_bookmark"
	}
	key := dbName + "|" + principalKey
	r.mu.RLock()
	stamp, exists := r.lastWriteByKey[key]
	pool := r.replicaPools[dbName]
	r.mu.RUnlock()
	if exists && now.Sub(stamp.at) < r.ryowWindow {
		return nil, "ryow_recent_write"
	}
	if pool == nil || pool.Len() == 0 {
		return nil, "no_replica_pool"
	}
	return pool.Select(ctx, r.maxReplicaLagMS)
}

// ReplicaPoolStatus returns per-database replica pool telemetry.
func (r *Router) ReplicaPoolStatus(dbName string) []ReplicaPoolStatus {
	if dbName == "" {
		dbName = "default"
	}
	r.mu.RLock()
	pool := r.replicaPools[dbName]
	r.mu.RUnlock()
	if pool == nil {
		return nil
	}
	return pool.Status()
}

// Register adds a named database Engine (e.g., "analytics", "billing_mysql").
func (r *Router) Register(name string, eng Engine) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.engines[strings.TrimSpace(name)] = eng
}

// Resolve returns the Engine for name (defaulting to "default").
func (r *Router) Resolve(name string) (Engine, error) {
	name = strings.TrimSpace(name)
	if name == "" {
		name = "default"
	}
	r.mu.RLock()
	eng, ok := r.engines[name]
	r.mu.RUnlock()
	if !ok {
		return nil, fmt.Errorf("%w: %q", ErrDatabaseNotFound, name)
	}
	return eng, nil
}

// Names lists all configured logical database profile names.
func (r *Router) Names() []string {
	r.mu.RLock()
	defer r.mu.RUnlock()
	out := make([]string, 0, len(r.engines))
	for k := range r.engines {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

// RecordWrite mints a monotonic RYOW bookmark (`ryow_<seq>_<unix_ms>`) for (dbName, principalKey).
func (r *Router) RecordWrite(dbName, principalKey string) string {
	seq := r.writeSeq.Add(1)
	now := time.Now().UTC()
	key := dbName + "|" + principalKey
	r.mu.Lock()
	r.lastWriteByKey[key] = writeStamp{seq: seq, at: now}
	r.mu.Unlock()
	return fmt.Sprintf("ryow_%d_%d", seq, now.UnixMilli())
}

// ShouldRouteReplica decides whether a read-safe query should hit the read replica or
// stay pinned to the primary due to RYOW consistency bookmark or excessive replica lag.
func (r *Router) ShouldRouteReplica(ctx context.Context, dbName string, eng Engine, principalKey, bookmark string) (bool, string) {
	if !eng.HasReadReplica() {
		return false, "no_replica"
	}
	now := time.Now().UTC()

	// 1. Explicit client RYOW bookmark check
	if ts, ok := parseBookmarkTime(bookmark); ok && now.Sub(ts) < r.ryowWindow {
		return false, "ryow_bookmark"
	}

	// 2. Server-tracked recent write stickiness for the same principal/tenant
	key := dbName + "|" + principalKey
	r.mu.RLock()
	stamp, exists := r.lastWriteByKey[key]
	r.mu.RUnlock()
	if exists && now.Sub(stamp.at) < r.ryowWindow {
		return false, "ryow_recent_write"
	}

	// 3. Live replica lag circuit breaker
	if r.maxReplicaLagMS > 0 {
		if lr, ok := eng.(LagReporter); ok {
			lagCtx, cancel := context.WithTimeout(ctx, 500*time.Millisecond)
			lagMS, err := lr.ReplicaLagMS(lagCtx)
			cancel()
			if err == nil && lagMS > r.maxReplicaLagMS {
				return false, fmt.Sprintf("replica_lag_%dms", lagMS)
			}
		}
	}

	return true, "replica_healthy"
}

// Close closes all registered engines.
func (r *Router) Close() error {
	r.mu.Lock()
	defer r.mu.Unlock()
	var errs []error
	for _, eng := range r.engines {
		if err := eng.Close(); err != nil {
			errs = append(errs, err)
		}
	}
	for _, pool := range r.replicaPools {
		if err := pool.Close(); err != nil {
			errs = append(errs, err)
		}
	}
	return errors.Join(errs...)
}

func parseBookmarkTime(bookmark string) (time.Time, bool) {
	if !strings.HasPrefix(bookmark, "ryow_") {
		return time.Time{}, false
	}
	parts := strings.Split(bookmark, "_")
	if len(parts) != 3 {
		return time.Time{}, false
	}
	ms, err := strconv.ParseInt(parts[2], 10, 64)
	if err != nil {
		return time.Time{}, false
	}
	return time.UnixMilli(ms).UTC(), true
}

// OpenAll opens the primary Database plus any additional named Databases into a Router.
func OpenAll(ctx context.Context, cfg config.Config) (*Router, error) {
	primary, err := Open(ctx, cfg.Database)
	if err != nil {
		return nil, err
	}
	router := NewRouter(primary, cfg.Database.MaxReplicaLagMS, cfg.Database.RYOWWindow)
	for i, repInst := range cfg.Database.ReadReplicaInstances {
		if strings.TrimSpace(repInst) == "" {
			continue
		}
		repCfg := cfg.Database
		repCfg.Instance = repInst
		repCfg.ReadReplicaInstance = ""
		repCfg.ReadReplicaInstances = nil
		repEng, rErr := Open(ctx, repCfg)
		if rErr != nil {
			_ = router.Close()
			return nil, fmt.Errorf("open read replica %q: %w", repInst, rErr)
		}
		router.RegisterReplica("default", fmt.Sprintf("replica-%d:%s", i+1, repInst), repEng)
	}
	for i, repDSN := range cfg.Database.ReadReplicaDSNs {
		if strings.TrimSpace(repDSN) == "" {
			continue
		}
		repCfg := cfg.Database
		repCfg.DirectDSN = repDSN
		repCfg.Instance = ""
		repCfg.ReadReplicaDSN = ""
		repCfg.ReadReplicaDSNs = nil
		repEng, rErr := Open(ctx, repCfg)
		if rErr != nil {
			_ = router.Close()
			return nil, fmt.Errorf("open read replica DSN #%d: %w", i+1, rErr)
		}
		router.RegisterReplica("default", fmt.Sprintf("replica-dsn-%d", i+1), repEng)
	}
	for name, dbCfg := range cfg.Databases {
		if name == "" || name == "default" {
			continue
		}
		eng, err := Open(ctx, dbCfg)
		if err != nil {
			_ = router.Close()
			return nil, fmt.Errorf("open database profile %q: %w", name, err)
		}
		router.Register(name, eng)
	}
	return router, nil
}
