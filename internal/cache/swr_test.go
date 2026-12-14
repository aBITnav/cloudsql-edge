package cache

import (
	"context"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/aBITnav/cloudsql-edge/internal/config"
	"github.com/aBITnav/cloudsql-edge/internal/db"
)

func TestSWRCacheSingleflightHitStaleAndTagInvalidation(t *testing.T) {
	c := NewSWRCache(config.CacheConfig{
		Enabled:    true,
		MaxEntries: 128,
		DefaultTTL: 50 * time.Millisecond,
		DefaultSWR: 200 * time.Millisecond,
	})

	key := BuildKey("tenant:acme", "postgres", "SELECT * FROM users", nil, db.RowFormatObject, 100)
	var loads atomic.Int32

	// 1. Singleflight coalescing: 20 concurrent callers trigger exactly 1 DB load.
	var wg sync.WaitGroup
	for i := 0; i < 20; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			res, _, err := c.GetOrLoad(context.Background(), key, EntryOptions{
				TTL:  80 * time.Millisecond,
				SWR:  250 * time.Millisecond,
				Tags: []string{"users"},
			}, func(_ context.Context) (*db.QueryResult, error) {
				loads.Add(1)
				time.Sleep(25 * time.Millisecond)
				return &db.QueryResult{RowCount: 2}, nil
			})
			if err != nil || res.RowCount != 2 {
				t.Errorf("unexpected result: res=%+v err=%v", res, err)
			}
		}()
	}
	wg.Wait()
	if loads.Load() != 1 {
		t.Fatalf("expected singleflight to coalesce 20 misses into 1 DB load, got %d", loads.Load())
	}

	// 2. Immediate follow-up is a HIT.
	_, status, err := c.GetOrLoad(context.Background(), key, EntryOptions{}, func(_ context.Context) (*db.QueryResult, error) {
		loads.Add(1)
		return &db.QueryResult{RowCount: 2}, nil
	})
	if err != nil || status != StatusHit {
		t.Fatalf("expected HIT, got status=%s err=%v", status, err)
	}

	// 3. After TTL expires (within SWR window), returns STALE and refreshes asynchronously.
	time.Sleep(95 * time.Millisecond)
	_, status, err = c.GetOrLoad(context.Background(), key, EntryOptions{TTL: 100 * time.Millisecond, SWR: 200 * time.Millisecond, Tags: []string{"users"}}, func(_ context.Context) (*db.QueryResult, error) {
		loads.Add(1)
		return &db.QueryResult{RowCount: 3}, nil
	})
	if err != nil || status != StatusStale {
		t.Fatalf("expected STALE, got status=%s err=%v", status, err)
	}

	// Wait briefly for background SWR refresh.
	time.Sleep(40 * time.Millisecond)
	if loads.Load() < 2 {
		t.Fatalf("expected background SWR refresh load, got %d loads", loads.Load())
	}

	// 4. Tag invalidation clears the entry.
	evicted := c.InvalidateTags([]string{"users"})
	if evicted != 1 {
		t.Fatalf("expected 1 evicted entry, got %d", evicted)
	}
}
