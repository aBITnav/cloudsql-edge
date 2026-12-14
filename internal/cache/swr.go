package cache

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"sync"
	"time"

	"github.com/aBITnav/cloudsql-edge/internal/config"
	"github.com/aBITnav/cloudsql-edge/internal/db"
)

// Status indicates cache outcome for the X-CloudSQL-Cache HTTP response header.
type Status string

const (
	StatusMiss  Status = "MISS"
	StatusHit   Status = "HIT"
	StatusStale Status = "STALE"
)

// EntryOptions configures per-query caching behavior.
type EntryOptions struct {
	TTL  time.Duration
	SWR  time.Duration
	Tags []string
}

type cacheItem struct {
	key        string
	value      *db.QueryResult
	freshUntil time.Time
	staleUntil time.Time
	tags       []string
	lastUsed   time.Time
}

type inflightCall struct {
	done chan struct{}
	res  *db.QueryResult
	err  error
}

// SWRCache is a tenant-isolated Stale-While-Revalidate cache with L1 memory LRU,
// optional L2 Redis/Memorystore distributed backend, singleflight coalescing, and tag invalidation.
type SWRCache struct {
	cfg  config.CacheConfig
	dist DistributedBackend

	mu      sync.RWMutex
	items   map[string]*cacheItem
	byTag   map[string]map[string]struct{}

	sfMu     sync.Mutex
	inflight map[string]*inflightCall
}

// NewSWRCache constructs a new regional SWR cache (automatically enabling Redis L2 when configured).
func NewSWRCache(cfg config.CacheConfig) *SWRCache {
	if cfg.MaxEntries <= 0 {
		cfg.MaxEntries = 2048
	}
	if cfg.DefaultTTL <= 0 {
		cfg.DefaultTTL = 10 * time.Second
	}
	if cfg.DefaultSWR <= 0 {
		cfg.DefaultSWR = 60 * time.Second
	}
	var dist DistributedBackend
	if cfg.Backend == "redis" && cfg.RedisAddr != "" {
		dist = NewRedisBackend(cfg.RedisAddr, cfg.RedisPassword, cfg.RedisDB)
	}
	return &SWRCache{
		cfg:      cfg,
		dist:     dist,
		items:    make(map[string]*cacheItem),
		byTag:    make(map[string]map[string]struct{}),
		inflight: make(map[string]*inflightCall),
	}
}

// SetDistributedBackend attaches a custom L2 distributed cache backend (e.g. Memorystore Redis or test double).
func (c *SWRCache) SetDistributedBackend(b DistributedBackend) {
	c.mu.Lock()
	c.dist = b
	c.mu.Unlock()
}

// BuildKey computes a strictly tenant-scoped deterministic cache key.
func BuildKey(tenantScope, dialect, sql string, params []any, rowFormat db.RowFormat, maxRows int) string {
	b, _ := json.Marshal(map[string]any{
		"tenant":  tenantScope,
		"dialect": dialect,
		"sql":     sql,
		"params":  params,
		"fmt":     rowFormat,
		"max":     maxRows,
	})
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}

// GetOrLoad returns a fresh or stale cached result (refreshing stale in the background),
// or coalesces concurrent misses via singleflight so only one DB query runs per key.
func (c *SWRCache) GetOrLoad(
	ctx context.Context,
	key string,
	opts EntryOptions,
	loader func(ctx context.Context) (*db.QueryResult, error),
) (*db.QueryResult, Status, error) {
	if !c.cfg.Enabled {
		res, err := loader(ctx)
		return res, StatusMiss, err
	}

	now := time.Now()
	c.mu.RLock()
	item, ok := c.items[key]
	dist := c.dist
	c.mu.RUnlock()

	if !ok && dist != nil {
		if env, err := dist.Get(ctx, key); err == nil && env != nil && env.Value != nil {
			item = &cacheItem{key: key, value: env.Value, freshUntil: env.FreshUntil, staleUntil: env.StaleUntil, lastUsed: now}
			ok = true
		}
	}

	if ok {
		if now.Before(item.freshUntil) {
			c.touch(key, now)
			return cloneQueryResult(item.value), StatusHit, nil
		}
		if now.Before(item.staleUntil) {
			c.touch(key, now)
			// Trigger asynchronous background singleflight revalidation.
			go func() {
				bgCtx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
				defer cancel()
				_, _ = c.doSingleflight(bgCtx, key, opts, loader)
			}()
			return cloneQueryResult(item.value), StatusStale, nil
		}
	}

	res, err := c.doSingleflight(ctx, key, opts, loader)
	return res, StatusMiss, err
}

func (c *SWRCache) doSingleflight(
	ctx context.Context,
	key string,
	opts EntryOptions,
	loader func(ctx context.Context) (*db.QueryResult, error),
) (*db.QueryResult, error) {
	c.sfMu.Lock()
	if call, exists := c.inflight[key]; exists {
		c.sfMu.Unlock()
		select {
		case <-call.done:
			return cloneQueryResult(call.res), call.err
		case <-ctx.Done():
			return nil, ctx.Err()
		}
	}
	call := &inflightCall{done: make(chan struct{})}
	c.inflight[key] = call
	c.sfMu.Unlock()

	res, err := loader(ctx)
	if err == nil && res != nil {
		c.put(key, res, opts)
	}
	call.res = res
	call.err = err
	close(call.done)

	c.sfMu.Lock()
	delete(c.inflight, key)
	c.sfMu.Unlock()

	return cloneQueryResult(res), err
}

func (c *SWRCache) put(key string, res *db.QueryResult, opts EntryOptions) {
	ttl := opts.TTL
	if ttl <= 0 {
		ttl = c.cfg.DefaultTTL
	}
	swr := opts.SWR
	if swr < 0 {
		swr = 0
	}
	if swr == 0 && opts.TTL == 0 {
		swr = c.cfg.DefaultSWR
	}
	now := time.Now()
	stored := cloneQueryResult(res)

	c.mu.Lock()
	defer c.mu.Unlock()

	if len(c.items) >= c.cfg.MaxEntries {
		c.evictOldestLocked()
	}
	c.items[key] = &cacheItem{
		key:        key,
		value:      stored,
		freshUntil: now.Add(ttl),
		staleUntil: now.Add(ttl + swr),
		tags:       append([]string(nil), opts.Tags...),
		lastUsed:   now,
	}
	for _, tag := range opts.Tags {
		if c.byTag[tag] == nil {
			c.byTag[tag] = make(map[string]struct{})
		}
		c.byTag[tag][key] = struct{}{}
	}
	dist := c.dist
	if dist != nil {
		env := &distributedEnvelope{Value: stored, FreshUntil: now.Add(ttl), StaleUntil: now.Add(ttl + swr)}
		go func() {
			bgCtx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
			defer cancel()
			_ = dist.Set(bgCtx, key, env, ttl+swr, opts.Tags)
		}()
	}
}

// InvalidateTags evicts all cache entries associated with any of the given tags and returns count evicted.
func (c *SWRCache) InvalidateTags(tags []string) int {
	if len(tags) == 0 {
		return 0
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	removed := 0
	for _, tag := range tags {
		keys, ok := c.byTag[tag]
		if !ok {
			continue
		}
		for k := range keys {
			if _, exists := c.items[k]; exists {
				delete(c.items, k)
				removed++
			}
		}
		delete(c.byTag, tag)
	}
	dist := c.dist
	if dist != nil {
		bgCtx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		if n, err := dist.InvalidateTags(bgCtx, tags); err == nil && n > removed {
			removed = n
		}
		cancel()
	}
	return removed
}

// Size returns current number of cached entries.
func (c *SWRCache) Size() int {
	c.mu.RLock()
	defer c.mu.RUnlock()
	return len(c.items)
}

func (c *SWRCache) touch(key string, now time.Time) {
	c.mu.Lock()
	if it, ok := c.items[key]; ok {
		it.lastUsed = now
	}
	c.mu.Unlock()
}

func (c *SWRCache) evictOldestLocked() {
	var oldestKey string
	var oldestTime time.Time
	for k, it := range c.items {
		if oldestKey == "" || it.lastUsed.Before(oldestTime) {
			oldestKey = k
			oldestTime = it.lastUsed
		}
	}
	if oldestKey != "" {
		delete(c.items, oldestKey)
	}
}

func cloneQueryResult(in *db.QueryResult) *db.QueryResult {
	if in == nil {
		return nil
	}
	cp := *in
	if in.Columns != nil {
		cp.Columns = append([]db.Column(nil), in.Columns...)
	}
	if in.Rows != nil {
		cp.Rows = make([]map[string]any, len(in.Rows))
		for i, r := range in.Rows {
			m := make(map[string]any, len(r))
			for k, v := range r {
				m[k] = v
			}
			cp.Rows[i] = m
		}
	}
	if in.ArrayRows != nil {
		cp.ArrayRows = make([][]any, len(in.ArrayRows))
		for i, r := range in.ArrayRows {
			cp.ArrayRows[i] = append([]any(nil), r...)
		}
	}
	return &cp
}
