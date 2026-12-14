package cache

import (
	"bufio"
	"context"
	"net"
	"sync"
	"testing"
	"time"

	"github.com/aBITnav/cloudsql-edge/internal/config"
	"github.com/aBITnav/cloudsql-edge/internal/db"
)

type fakeDistributedStore struct {
	mu    sync.RWMutex
	data  map[string]*distributedEnvelope
	byTag map[string]map[string]struct{}
}

func newFakeDistributedStore() *fakeDistributedStore {
	return &fakeDistributedStore{
		data:  make(map[string]*distributedEnvelope),
		byTag: make(map[string]map[string]struct{}),
	}
}

func (f *fakeDistributedStore) Get(_ context.Context, key string) (*distributedEnvelope, error) {
	f.mu.RLock()
	defer f.mu.RUnlock()
	return f.data[key], nil
}

func (f *fakeDistributedStore) Set(_ context.Context, key string, env *distributedEnvelope, _ time.Duration, tags []string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.data[key] = env
	for _, t := range tags {
		if f.byTag[t] == nil {
			f.byTag[t] = make(map[string]struct{})
		}
		f.byTag[t][key] = struct{}{}
	}
	return nil
}

func (f *fakeDistributedStore) InvalidateTags(_ context.Context, tags []string) (int, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	n := 0
	for _, t := range tags {
		for k := range f.byTag[t] {
			delete(f.data, k)
			n++
		}
		delete(f.byTag, t)
	}
	return n, nil
}

func TestDistributedL2CacheCoherenceAcrossReplicas(t *testing.T) {
	sharedL2 := newFakeDistributedStore()
	cfg := config.CacheConfig{Enabled: true, DefaultTTL: 5 * time.Second, DefaultSWR: 10 * time.Second}

	replicaA := NewSWRCache(cfg)
	replicaA.SetDistributedBackend(sharedL2)
	replicaB := NewSWRCache(cfg)
	replicaB.SetDistributedBackend(sharedL2)

	key := BuildKey("tenant:acme", "postgres", "SELECT 1", nil, db.RowFormatObject, 10)

	// Replica A populates L1 + L2
	_, stA, err := replicaA.GetOrLoad(context.Background(), key, EntryOptions{TTL: 5 * time.Second, Tags: []string{"users"}}, func(_ context.Context) (*db.QueryResult, error) {
		return &db.QueryResult{RowCount: 7}, nil
	})
	if err != nil || stA != StatusMiss {
		t.Fatalf("expected MISS on replica A, got %s %v", stA, err)
	}
	time.Sleep(30 * time.Millisecond) // allow async L2 write

	// Replica B gets an immediate HIT from shared L2 without calling DB loader!
	calledB := false
	resB, stB, err := replicaB.GetOrLoad(context.Background(), key, EntryOptions{}, func(_ context.Context) (*db.QueryResult, error) {
		calledB = true
		return &db.QueryResult{RowCount: 99}, nil
	})
	if err != nil || stB != StatusHit || calledB || resB.RowCount != 7 {
		t.Fatalf("expected L2 HIT on replica B (calledB=%v st=%s res=%+v err=%v)", calledB, stB, resB, err)
	}

	// Tag invalidation on Replica A evicts shared L2 entry
	if n := replicaA.InvalidateTags([]string{"users"}); n < 1 {
		t.Fatalf("expected L2 eviction >= 1, got %d", n)
	}
}

func TestRESP2WireProtocolCodec(t *testing.T) {
	client, server := net.Pipe()
	defer client.Close()
	defer server.Close()

	go func() {
		rd := bufio.NewReader(server)
		// Read RESP array request and reply with bulk string "cached-value"
		for i := 0; i < 5; i++ {
			_, _ = rd.ReadString('\n')
		}
		_, _ = server.Write([]byte("$12\r\ncached-value\r\n"))
	}()

	rw := bufio.NewReadWriter(bufio.NewReader(client), bufio.NewWriter(client))
	reply, err := sendRESP(rw, "GET", "cse:q:abc")
	if err != nil || reply != "cached-value" {
		t.Fatalf("expected RESP2 bulk string 'cached-value', got %v err=%v", reply, err)
	}
}
