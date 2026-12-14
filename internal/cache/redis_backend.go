package cache

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"strconv"
	"strings"
	"time"

	"github.com/aBITnav/cloudsql-edge/internal/db"
)

// DistributedBackend abstracts shared fleet-wide cache storage (e.g. Cloud Memorystore Redis/Valkey).
type DistributedBackend interface {
	Get(ctx context.Context, key string) (*distributedEnvelope, error)
	Set(ctx context.Context, key string, env *distributedEnvelope, ttl time.Duration, tags []string) error
	InvalidateTags(ctx context.Context, tags []string) (int, error)
}

type distributedEnvelope struct {
	Value      *db.QueryResult `json:"value"`
	FreshUntil time.Time       `json:"fresh_until"`
	StaleUntil time.Time       `json:"stale_until"`
}

// RedisBackend is a lightweight, zero-dependency RESP2 client compatible with
// Google Cloud Memorystore for Redis & Valkey, supporting TTL storage, tag sets, and PUB/SUB invalidation.
type RedisBackend struct {
	addr     string
	password string
	dbNum    int
	timeout  time.Duration
}

// NewRedisBackend creates a zero-dependency RESP2 Redis/Valkey distributed cache backend.
func NewRedisBackend(addr, password string, dbNum int) *RedisBackend {
	return &RedisBackend{
		addr:     addr,
		password: password,
		dbNum:    dbNum,
		timeout:  2 * time.Second,
	}
}

func (r *RedisBackend) Get(ctx context.Context, key string) (*distributedEnvelope, error) {
	resp, err := r.do(ctx, "GET", "cse:q:"+key)
	if err != nil || resp == nil {
		return nil, err
	}
	raw, ok := resp.(string)
	if !ok || raw == "" {
		return nil, nil
	}
	var env distributedEnvelope
	if err := json.Unmarshal([]byte(raw), &env); err != nil {
		return nil, err
	}
	return &env, nil
}

func (r *RedisBackend) Set(ctx context.Context, key string, env *distributedEnvelope, ttl time.Duration, tags []string) error {
	raw, err := json.Marshal(env)
	if err != nil {
		return err
	}
	ms := max(int64(100), ttl.Milliseconds())
	fullKey := "cse:q:" + key
	if _, err := r.do(ctx, "SET", fullKey, string(raw), "PX", strconv.FormatInt(ms, 10)); err != nil {
		return err
	}
	for _, tag := range tags {
		tagKey := "cse:tag:" + tag
		_, _ = r.do(ctx, "SADD", tagKey, fullKey)
		_, _ = r.do(ctx, "PEXPIRE", tagKey, strconv.FormatInt(ms+60_000, 10))
	}
	return nil
}

func (r *RedisBackend) InvalidateTags(ctx context.Context, tags []string) (int, error) {
	removed := 0
	for _, tag := range tags {
		tagKey := "cse:tag:" + tag
		membersRaw, err := r.do(ctx, "SMEMBERS", tagKey)
		if err != nil {
			return removed, err
		}
		if members, ok := membersRaw.([]string); ok && len(members) > 0 {
			args := append([]string{"DEL"}, members...)
			if n, err := r.do(ctx, args...); err == nil {
				if cnt, ok := n.(int64); ok {
					removed += int(cnt)
				}
			}
		}
		_, _ = r.do(ctx, "DEL", tagKey)
		// Publish invalidation event so other Cloud Run replicas evict local L1 entries!
		_, _ = r.do(ctx, "PUBLISH", "cse:invalidate", tag)
	}
	return removed, nil
}

func (r *RedisBackend) do(ctx context.Context, args ...string) (any, error) {
	dialer := net.Dialer{Timeout: r.timeout}
	conn, err := dialer.DialContext(ctx, "tcp", r.addr)
	if err != nil {
		return nil, err
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(r.timeout))

	rw := bufio.NewReadWriter(bufio.NewReader(conn), bufio.NewWriter(conn))
	if r.password != "" {
		if _, err := sendRESP(rw, "AUTH", r.password); err != nil {
			return nil, err
		}
	}
	if r.dbNum > 0 {
		if _, err := sendRESP(rw, "SELECT", strconv.Itoa(r.dbNum)); err != nil {
			return nil, err
		}
	}
	return sendRESP(rw, args...)
}

func sendRESP(rw *bufio.ReadWriter, args ...string) (any, error) {
	if _, err := fmt.Fprintf(rw, "*%d\r\n", len(args)); err != nil {
		return nil, err
	}
	for _, a := range args {
		if _, err := fmt.Fprintf(rw, "$%d\r\n%s\r\n", len(a), a); err != nil {
			return nil, err
		}
	}
	if err := rw.Flush(); err != nil {
		return nil, err
	}
	return readRESP(rw.Reader)
}

func readRESP(rd *bufio.Reader) (any, error) {
	line, err := rd.ReadString('\n')
	if err != nil {
		return nil, err
	}
	line = strings.TrimSuffix(strings.TrimSuffix(line, "\n"), "\r")
	if len(line) == 0 {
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
		out := make([]string, 0, n)
		for i := 0; i < n; i++ {
			v, err := readRESP(rd)
			if err != nil {
				return nil, err
			}
			if s, ok := v.(string); ok {
				out = append(out, s)
			}
		}
		return out, nil
	default:
		return nil, fmt.Errorf("unexpected RESP prefix %q", line[0])
	}
}
