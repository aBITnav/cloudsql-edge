package httpapi

import (
	"errors"
	"sync"

	"github.com/aBITnav/cloudsql-edge/internal/config"
)

var (
	ErrTenantBulkheadExhausted = errors.New("tenant concurrency bulkhead exhausted; retry shortly")
	ErrGlobalPoolOverloaded    = errors.New("gateway global concurrency limit reached; shedding load")
)

// BulkheadLimiter prevents noisy tenants or runaway agent swarms from starving the shared Cloud SQL pool
// by enforcing per-tenant and global in-flight query concurrency caps with immediate 503 load shedding.
type BulkheadLimiter struct {
	cfg config.BulkheadConfig

	mu          sync.Mutex
	globalCount int
	byTenant    map[string]int
}

// NewBulkheadLimiter creates a BulkheadLimiter from config.
func NewBulkheadLimiter(cfg config.BulkheadConfig) *BulkheadLimiter {
	if cfg.RetryAfterSeconds <= 0 {
		cfg.RetryAfterSeconds = 2
	}
	return &BulkheadLimiter{
		cfg:      cfg,
		byTenant: make(map[string]int),
	}
}

// Acquire reserves an in-flight execution slot for tenant and returns a release callback.
func (b *BulkheadLimiter) Acquire(tenant string) (func(), error) {
	if b == nil || !b.cfg.Enabled {
		return func() {}, nil
	}
	if tenant == "" {
		tenant = "_default"
	}

	b.mu.Lock()
	defer b.mu.Unlock()
	if b.cfg.MaxGlobalInFlight > 0 && b.globalCount >= b.cfg.MaxGlobalInFlight {
		return nil, ErrGlobalPoolOverloaded
	}
	if b.cfg.MaxConcurrentPerTenant > 0 && b.byTenant[tenant] >= b.cfg.MaxConcurrentPerTenant {
		return nil, ErrTenantBulkheadExhausted
	}
	b.globalCount++
	b.byTenant[tenant]++

	var once sync.Once
	return func() {
		once.Do(func() {
			b.mu.Lock()
			b.globalCount--
			b.byTenant[tenant]--
			if b.byTenant[tenant] <= 0 {
				delete(b.byTenant, tenant)
			}
			b.mu.Unlock()
		})
	}, nil
}

// RetryAfterSeconds returns the configured Retry-After backoff in seconds.
func (b *BulkheadLimiter) RetryAfterSeconds() int {
	if b == nil || b.cfg.RetryAfterSeconds <= 0 {
		return 2
	}
	return b.cfg.RetryAfterSeconds
}

// Snapshot returns current global and per-tenant active counts for observability.
func (b *BulkheadLimiter) Snapshot() (int, map[string]int) {
	if b == nil {
		return 0, nil
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	cp := make(map[string]int, len(b.byTenant))
	for k, v := range b.byTenant {
		cp[k] = v
	}
	return b.globalCount, cp
}
