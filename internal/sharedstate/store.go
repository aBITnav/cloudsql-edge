// Package sharedstate provides a minimal key/value store used for security state that MUST be
// consistent across gateway replicas (JIT token use counts & revocations, tripwire quarantines).
//
// The in-memory backend is only correct for a single process; production deployments must use
// the Redis/Valkey/Memorystore backend (enforced by config validation).
package sharedstate

import (
	"bufio"
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"net"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/aBITnav/cloudsql-edge/internal/config"
)

// Store is a small atomic KV abstraction for cross-replica security state.
type Store interface {
	// IncrBy atomically adds delta to key and returns the new value. ttl is applied when the key is created.
	IncrBy(ctx context.Context, key string, delta int64, ttl time.Duration) (int64, error)
	Get(ctx context.Context, key string) (string, bool, error)
	Set(ctx context.Context, key, val string, ttl time.Duration) error
	Del(ctx context.Context, keys ...string) error
	Keys(ctx context.Context, prefix string, limit int) ([]string, error)
	// Shared reports whether state is visible to all gateway replicas.
	Shared() bool
}

// New builds a Store from config. Redis connections are opened lazily per command.
func New(cfg config.SharedStateConfig) (Store, error) {
	switch strings.ToLower(strings.TrimSpace(cfg.Backend)) {
	case "", "memory":
		return NewMemory(), nil
	case "redis", "valkey", "memorystore":
		if strings.TrimSpace(cfg.Addr) == "" {
			return nil, errors.New("shared_state.addr is required for the redis backend")
		}
		return NewRedis(cfg, nil), nil
	default:
		return nil, fmt.Errorf("unsupported shared_state.backend %q (memory | redis)", cfg.Backend)
	}
}

// ---------------- In-memory (single process only) ----------------

type memEntry struct {
	val     string
	expires time.Time
}

// Memory is a process-local Store. It does NOT protect multi-replica deployments.
type Memory struct {
	mu   sync.Mutex
	data map[string]memEntry
}

func NewMemory() *Memory { return &Memory{data: make(map[string]memEntry)} }

func (m *Memory) Shared() bool { return false }

func (m *Memory) live(key string, now time.Time) (memEntry, bool) {
	e, ok := m.data[key]
	if !ok {
		return memEntry{}, false
	}
	if !e.expires.IsZero() && now.After(e.expires) {
		delete(m.data, key)
		return memEntry{}, false
	}
	return e, true
}

func (m *Memory) IncrBy(_ context.Context, key string, delta int64, ttl time.Duration) (int64, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	now := time.Now()
	e, ok := m.live(key, now)
	var cur int64
	if ok {
		n, err := strconv.ParseInt(e.val, 10, 64)
		if err != nil {
			return 0, fmt.Errorf("key %q is not an integer", key)
		}
		cur = n
	} else if ttl > 0 {
		e.expires = now.Add(ttl)
	}
	cur += delta
	e.val = strconv.FormatInt(cur, 10)
	m.data[key] = e
	return cur, nil
}

func (m *Memory) Get(_ context.Context, key string) (string, bool, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	e, ok := m.live(key, time.Now())
	return e.val, ok, nil
}

func (m *Memory) Set(_ context.Context, key, val string, ttl time.Duration) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	e := memEntry{val: val}
	if ttl > 0 {
		e.expires = time.Now().Add(ttl)
	}
	m.data[key] = e
	return nil
}

func (m *Memory) Del(_ context.Context, keys ...string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	for _, k := range keys {
		delete(m.data, k)
	}
	return nil
}

func (m *Memory) Keys(_ context.Context, prefix string, limit int) ([]string, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	now := time.Now()
	out := make([]string, 0)
	for k := range m.data {
		if strings.HasPrefix(k, prefix) {
			if _, ok := m.live(k, now); ok {
				out = append(out, k)
			}
		}
	}
	sort.Strings(out)
	if limit > 0 && len(out) > limit {
		out = out[:limit]
	}
	return out, nil
}

// ---------------- Redis / Valkey / Memorystore (RESP2) ----------------

// Redis is a cross-replica Store over RESP2 (TCP or TLS). Keys are namespaced with cfg.KeyPrefix.
type Redis struct {
	cfg  config.SharedStateConfig
	dial func(ctx context.Context) (net.Conn, error)
}

// NewRedis builds a Redis Store; dial overrides the network dialer (used by tests).
func NewRedis(cfg config.SharedStateConfig, dial func(ctx context.Context) (net.Conn, error)) *Redis {
	if cfg.Timeout <= 0 {
		cfg.Timeout = 2 * time.Second
	}
	if cfg.KeyPrefix == "" {
		cfg.KeyPrefix = "cse:"
	}
	r := &Redis{cfg: cfg, dial: dial}
	if r.dial == nil {
		r.dial = r.netDial
	}
	return r
}

func (r *Redis) Shared() bool { return true }

func (r *Redis) netDial(ctx context.Context) (net.Conn, error) {
	d := &net.Dialer{Timeout: r.cfg.Timeout}
	if r.cfg.TLS {
		return tls.DialWithDialer(d, "tcp", r.cfg.Addr, &tls.Config{MinVersion: tls.VersionTLS12})
	}
	return d.DialContext(ctx, "tcp", r.cfg.Addr)
}

func (r *Redis) k(key string) string { return r.cfg.KeyPrefix + key }

// do runs one or more commands on a single connection (pipelined) and returns each reply.
func (r *Redis) do(ctx context.Context, cmds ...[]string) ([]any, error) {
	conn, err := r.dial(ctx)
	if err != nil {
		return nil, fmt.Errorf("shared_state redis dial: %w", err)
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(r.cfg.Timeout))
	rw := bufio.NewReadWriter(bufio.NewReader(conn), bufio.NewWriter(conn))

	pre := make([][]string, 0, 2)
	if r.cfg.Password != "" {
		if r.cfg.Username != "" {
			pre = append(pre, []string{"AUTH", r.cfg.Username, r.cfg.Password})
		} else {
			pre = append(pre, []string{"AUTH", r.cfg.Password})
		}
	}
	if r.cfg.DB > 0 {
		pre = append(pre, []string{"SELECT", strconv.Itoa(r.cfg.DB)})
	}
	all := append(pre, cmds...)
	for _, c := range all {
		if err := writeRESP(rw.Writer, c); err != nil {
			return nil, err
		}
	}
	if err := rw.Flush(); err != nil {
		return nil, err
	}
	out := make([]any, 0, len(cmds))
	for i := range all {
		v, err := readRESP(rw.Reader)
		if err != nil {
			return nil, err
		}
		if i >= len(pre) {
			out = append(out, v)
		}
	}
	return out, nil
}

func (r *Redis) IncrBy(ctx context.Context, key string, delta int64, ttl time.Duration) (int64, error) {
	full := r.k(key)
	replies, err := r.do(ctx, []string{"INCRBY", full, strconv.FormatInt(delta, 10)})
	if err != nil {
		return 0, err
	}
	n, ok := replies[0].(int64)
	if !ok {
		return 0, fmt.Errorf("unexpected INCRBY reply %T", replies[0])
	}
	if n == delta && ttl > 0 {
		// Key was just created by this call: attach expiry.
		if _, err := r.do(ctx, []string{"PEXPIRE", full, strconv.FormatInt(ttl.Milliseconds(), 10)}); err != nil {
			return n, err
		}
	}
	return n, nil
}

func (r *Redis) Get(ctx context.Context, key string) (string, bool, error) {
	replies, err := r.do(ctx, []string{"GET", r.k(key)})
	if err != nil {
		return "", false, err
	}
	if replies[0] == nil {
		return "", false, nil
	}
	s, ok := replies[0].(string)
	return s, ok, nil
}

func (r *Redis) Set(ctx context.Context, key, val string, ttl time.Duration) error {
	cmd := []string{"SET", r.k(key), val}
	if ttl > 0 {
		cmd = append(cmd, "PX", strconv.FormatInt(ttl.Milliseconds(), 10))
	}
	_, err := r.do(ctx, cmd)
	return err
}

func (r *Redis) Del(ctx context.Context, keys ...string) error {
	if len(keys) == 0 {
		return nil
	}
	cmd := []string{"DEL"}
	for _, k := range keys {
		cmd = append(cmd, r.k(k))
	}
	_, err := r.do(ctx, cmd)
	return err
}

func (r *Redis) Keys(ctx context.Context, prefix string, limit int) ([]string, error) {
	if limit <= 0 {
		limit = 500
	}
	cursor := "0"
	out := make([]string, 0)
	for i := 0; i < 50; i++ {
		replies, err := r.do(ctx, []string{"SCAN", cursor, "MATCH", r.k(prefix) + "*", "COUNT", "200"})
		if err != nil {
			return nil, err
		}
		arr, ok := replies[0].([]any)
		if !ok || len(arr) != 2 {
			return nil, errors.New("unexpected SCAN reply")
		}
		cursor, _ = arr[0].(string)
		if batch, ok := arr[1].([]any); ok {
			for _, it := range batch {
				if s, ok := it.(string); ok {
					out = append(out, strings.TrimPrefix(s, r.cfg.KeyPrefix))
					if len(out) >= limit {
						sort.Strings(out)
						return out, nil
					}
				}
			}
		}
		if cursor == "0" {
			break
		}
	}
	sort.Strings(out)
	return out, nil
}

func writeRESP(w *bufio.Writer, args []string) error {
	if _, err := fmt.Fprintf(w, "*%d\r\n", len(args)); err != nil {
		return err
	}
	for _, a := range args {
		if _, err := fmt.Fprintf(w, "$%d\r\n%s\r\n", len(a), a); err != nil {
			return err
		}
	}
	return nil
}

func readRESP(rd *bufio.Reader) (any, error) {
	line, err := rd.ReadString('\n')
	if err != nil {
		return nil, err
	}
	line = strings.TrimRight(line, "\r\n")
	if line == "" {
		return nil, errors.New("empty RESP reply")
	}
	switch line[0] {
	case '+':
		return line[1:], nil
	case '-':
		return nil, errors.New("redis: " + line[1:])
	case ':':
		return strconv.ParseInt(line[1:], 10, 64)
	case '$':
		n, err := strconv.Atoi(line[1:])
		if err != nil {
			return nil, err
		}
		if n < 0 {
			return nil, nil
		}
		buf := make([]byte, n+2)
		if _, err := io.ReadFull(rd, buf); err != nil {
			return nil, err
		}
		return string(buf[:n]), nil
	case '*':
		n, err := strconv.Atoi(line[1:])
		if err != nil {
			return nil, err
		}
		if n < 0 {
			return nil, nil
		}
		out := make([]any, 0, n)
		for i := 0; i < n; i++ {
			v, err := readRESP(rd)
			if err != nil {
				return nil, err
			}
			out = append(out, v)
		}
		return out, nil
	}
	return nil, fmt.Errorf("unexpected RESP prefix %q", line[:1])
}
