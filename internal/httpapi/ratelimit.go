package httpapi

import (
	"sync"
	"time"

	"golang.org/x/time/rate"
)

type limiterEntry struct {
	limiter  *rate.Limiter
	lastSeen time.Time
}

// PrincipalRateLimiter enforces per-subject token-bucket rate limits with periodic idle cleanup.
type PrincipalRateLimiter struct {
	defaultRPS   float64
	defaultBurst int

	mu      sync.Mutex
	entries map[string]*limiterEntry
}

// NewPrincipalRateLimiter creates a per-principal rate limiter.
func NewPrincipalRateLimiter(rps float64, burst int) *PrincipalRateLimiter {
	if burst <= 0 && rps > 0 {
		burst = max(1, int(rps*2))
	}
	return &PrincipalRateLimiter{
		defaultRPS:   rps,
		defaultBurst: burst,
		entries:      make(map[string]*limiterEntry),
	}
}

// Allow checks whether key may perform one request, optionally overriding RPS per principal.
func (rl *PrincipalRateLimiter) Allow(key string, overrideRPS float64) bool {
	rps := rl.defaultRPS
	burst := rl.defaultBurst
	if overrideRPS > 0 {
		rps = overrideRPS
		burst = max(1, int(overrideRPS*2))
	}
	if rps <= 0 {
		return true
	}

	now := time.Now()
	rl.mu.Lock()
	defer rl.mu.Unlock()

	if len(rl.entries) > 4096 {
		cutoff := now.Add(-10 * time.Minute)
		for k, e := range rl.entries {
			if e.lastSeen.Before(cutoff) {
				delete(rl.entries, k)
			}
		}
	}

	entry, ok := rl.entries[key]
	if !ok {
		entry = &limiterEntry{
			limiter: rate.NewLimiter(rate.Limit(rps), burst),
		}
		rl.entries[key] = entry
	}
	entry.lastSeen = now
	return entry.limiter.Allow()
}
