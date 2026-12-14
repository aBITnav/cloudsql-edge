package kv

import (
	"bufio"
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"path"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/aBITnav/cloudsql-edge/internal/config"
	"github.com/aBITnav/cloudsql-edge/internal/guardrails"
)

var (
	ErrKVDisabled       = errors.New("kv engine is disabled")
	ErrCommandBlocked   = errors.New("redis command blocked by security guardrail")
	ErrTenantViolation  = errors.New("key violates tenant prefix isolation")
	ErrReadOnlyViolation = errors.New("kv write blocked in read-only mode")
)

var blockedCommands = map[string]bool{
	"FLUSHALL": true, "FLUSHDB": true, "CONFIG": true, "SHUTDOWN": true,
	"DEBUG": true, "KEYS": true, "EVAL": true, "EVALSHA": true, "EVAL_RO": true,
	"SCRIPT": true, "ACL": true, "MODULE": true, "SLAVEOF": true, "REPLICAOF": true,
	"MIGRATE": true, "SAVE": true, "BGSAVE": true, "BGREWRITEAOF": true,
	"CLIENT": true, "CLUSTER": true, "SWAPDB": true, "RESTORE": true,
}

var writeCommands = map[string]bool{
	"SET": true, "DEL": true, "UNLINK": true, "HSET": true, "HDEL": true,
	"EXPIRE": true, "PEXPIRE": true, "INCR": true, "DECR": true, "INCRBY": true,
	"LPUSH": true, "RPUSH": true, "SADD": true, "SREM": true, "ZADD": true,
}

var defaultAllowedCommands = map[string]bool{
	"GET": true, "MGET": true, "EXISTS": true, "TTL": true, "TYPE": true,
	"HGET": true, "HGETALL": true, "LRANGE": true, "SMEMBERS": true, "SCAN": true,
	"SET": true, "DEL": true, "HSET": true, "EXPIRE": true, "INCR": true,
}

// CommandResult is returned by governed KV/Redis operations.
type CommandResult struct {
	Command     string `json:"command"`
	Key         string `json:"key,omitempty"`
	TenantScope string `json:"tenant_scope,omitempty"`
	Value       any    `json:"value"`
	DryRun      bool   `json:"dry_run,omitempty"`
	Redacted    int    `json:"redacted_fields,omitempty"`
	DurationMS  int64  `json:"duration_ms"`
}

// ScanResult returns bounded tenant-scoped keys from SCAN.
type ScanResult struct {
	Prefix      string   `json:"prefix"`
	Keys        []string `json:"keys"`
	Count       int      `json:"count"`
	Truncated   bool     `json:"truncated"`
	DurationMS  int64    `json:"duration_ms"`
}

// Engine provides governed multi-tenant Redis / Valkey / Memorystore / ElastiCache / Azure Cache access.
type Engine struct {
	cfg      config.KVConfig
	allowed  map[string]bool
	redactor *guardrails.Redactor
	dialFn   func(ctx context.Context) (net.Conn, error)

	mu      sync.RWMutex
	mockKV  map[string]mockEntry
	mockH   map[string]map[string]string
}

type mockEntry struct {
	val     string
	expires time.Time
}

// NewEngine creates a governed KV engine (real RESP2 TCP/TLS or built-in mock store).
func NewEngine(cfg config.KVConfig, redactor *guardrails.Redactor) *Engine {
	if cfg.Timeout <= 0 {
		cfg.Timeout = 3 * time.Second
	}
	if cfg.MaxScanKeys <= 0 {
		cfg.MaxScanKeys = 100
	}
	if cfg.TenantPrefixTemplate == "" {
		cfg.TenantPrefixTemplate = "tenant:${tenant}:"
	}
	allowed := make(map[string]bool)
	if len(cfg.AllowedCommands) > 0 {
		for _, c := range cfg.AllowedCommands {
			up := strings.ToUpper(strings.TrimSpace(c))
			if up != "" && !blockedCommands[up] {
				allowed[up] = true
			}
		}
	} else {
		for k, v := range defaultAllowedCommands {
			allowed[k] = v
		}
	}

	e := &Engine{
		cfg:      cfg,
		allowed:  allowed,
		redactor: redactor,
		mockKV:   make(map[string]mockEntry),
		mockH:    make(map[string]map[string]string),
	}
	// Pre-seed realistic multi-tenant entries for offline mock mode & agent evals.
	if strings.ToLower(cfg.Backend) == "" || strings.ToLower(cfg.Backend) == "mock" {
		e.mockKV["tenant:acme:feature:dark_mode"] = mockEntry{val: "enabled"}
		e.mockKV["tenant:acme:session:u1"] = mockEntry{val: `{"user":"alice","email":"alice@acme.io","ssn":"123-45-6789","plan":"enterprise"}`}
		e.mockKV["tenant:acme:rate_limit:api"] = mockEntry{val: "42"}
		e.mockKV["tenant:globex:feature:dark_mode"] = mockEntry{val: "disabled"}
		e.mockKV["tenant:globex:secret:key"] = mockEntry{val: "globex-private-data"}
		e.mockH["tenant:acme:profile:u1"] = map[string]string{"name": "Alice", "email": "alice@acme.io", "tier": "pro"}
	}
	return e
}

func (e *Engine) Enabled() bool { return e.cfg.Enabled }

func (e *Engine) tenantPrefix(tenant string) (string, error) {
	if !e.cfg.EnforceTenantPrefix {
		return "", nil
	}
	tenant = strings.TrimSpace(tenant)
	if tenant == "" {
		return "", fmt.Errorf("%w: verified tenant_id claim is required for KV access", ErrTenantViolation)
	}
	if strings.ContainsAny(tenant, "*?[]: \t\r\n") {
		return "", fmt.Errorf("%w: invalid tenant identifier %q", ErrTenantViolation, tenant)
	}
	return strings.ReplaceAll(e.cfg.TenantPrefixTemplate, "${tenant}", tenant), nil
}

// ScopeKey enforces mandatory tenant key-prefix isolation and rejects wildcard/traversal attacks.
func (e *Engine) ScopeKey(tenant, rawKey string) (string, string, error) {
	rawKey = strings.TrimSpace(rawKey)
	if rawKey == "" {
		return "", "", errors.New("key is required")
	}
	if strings.ContainsAny(rawKey, "*?[]\r\n") || strings.Contains(rawKey, "..") {
		return "", "", fmt.Errorf("%w: key %q contains forbidden wildcard or traversal characters", ErrTenantViolation, rawKey)
	}
	prefix, err := e.tenantPrefix(tenant)
	if err != nil {
		return "", "", err
	}
	if prefix == "" {
		return rawKey, "", nil
	}
	// If the caller supplied a tenant-prefixed key, ensure it belongs strictly to THIS tenant!
	if strings.HasPrefix(rawKey, "tenant:") {
		if !strings.HasPrefix(rawKey, prefix) {
			return "", prefix, fmt.Errorf("%w: key %q does not belong to tenant prefix %q", ErrTenantViolation, rawKey, prefix)
		}
		return rawKey, prefix, nil
	}
	return prefix + rawKey, prefix, nil
}

// IsWriteCommand returns true if the Redis command mutates state.
func IsWriteCommand(cmd string) bool {
	return writeCommands[strings.ToUpper(strings.TrimSpace(cmd))]
}

// Get retrieves a tenant-scoped key with automatic PII redaction.
func (e *Engine) Get(ctx context.Context, tenant, key string) (*CommandResult, error) {
	return e.Execute(ctx, tenant, "GET", []string{key}, false, false)
}

// Set writes a tenant-scoped key with optional TTL seconds and dry-run preview.
func (e *Engine) Set(ctx context.Context, tenant, key, value string, ttlSeconds int, dryRun, readOnlyPrincipal bool) (*CommandResult, error) {
	args := []string{key, value}
	if ttlSeconds > 0 {
		args = append(args, "EX", strconv.Itoa(ttlSeconds))
	}
	return e.Execute(ctx, tenant, "SET", args, dryRun, readOnlyPrincipal)
}

// Delete removes a tenant-scoped key with optional dry-run preview.
func (e *Engine) Delete(ctx context.Context, tenant, key string, dryRun, readOnlyPrincipal bool) (*CommandResult, error) {
	return e.Execute(ctx, tenant, "DEL", []string{key}, dryRun, readOnlyPrincipal)
}

// Scan returns a bounded list of keys strictly inside the caller's tenant prefix.
func (e *Engine) Scan(ctx context.Context, tenant, subPattern string, limit int) (*ScanResult, error) {
	if !e.cfg.Enabled {
		return nil, ErrKVDisabled
	}
	start := time.Now()
	prefix, err := e.tenantPrefix(tenant)
	if err != nil {
		return nil, err
	}
	subPattern = strings.TrimSpace(subPattern)
	if subPattern == "" {
		subPattern = "*"
	}
	if strings.HasPrefix(subPattern, "tenant:") && !strings.HasPrefix(subPattern, prefix) {
		return nil, fmt.Errorf("%w: scan pattern %q escapes tenant prefix %q", ErrTenantViolation, subPattern, prefix)
	}
	matchPattern := subPattern
	if prefix != "" && !strings.HasPrefix(matchPattern, prefix) {
		matchPattern = prefix + matchPattern
	}
	if limit <= 0 || limit > e.cfg.MaxScanKeys {
		limit = e.cfg.MaxScanKeys
	}

	var keys []string
	truncated := false
	if strings.EqualFold(e.cfg.Backend, "redis") && e.cfg.Addr != "" {
		cursor := "0"
		for {
			resp, err := e.doRESP(ctx, "SCAN", cursor, "MATCH", matchPattern, "COUNT", strconv.Itoa(limit))
			if err != nil {
				return nil, err
			}
			arr, ok := resp.([]any)
			if !ok || len(arr) != 2 {
				break
			}
			cursor, _ = arr[0].(string)
			if batch, ok := arr[1].([]any); ok {
				for _, item := range batch {
					if ks, ok := item.(string); ok {
						if prefix == "" || strings.HasPrefix(ks, prefix) {
							keys = append(keys, ks)
							if len(keys) >= limit {
								truncated = true
								break
							}
						}
					}
				}
			}
			if cursor == "0" || truncated {
				break
			}
		}
	} else {
		now := time.Now()
		e.mu.RLock()
		for k, entry := range e.mockKV {
			if !entry.expires.IsZero() && now.After(entry.expires) {
				continue
			}
			if prefix != "" && !strings.HasPrefix(k, prefix) {
				continue
			}
			if ok, _ := path.Match(matchPattern, k); ok {
				keys = append(keys, k)
			}
		}
		for k := range e.mockH {
			if prefix != "" && !strings.HasPrefix(k, prefix) {
				continue
			}
			if ok, _ := path.Match(matchPattern, k); ok {
				keys = append(keys, k)
			}
		}
		e.mu.RUnlock()
		sort.Strings(keys)
		if len(keys) > limit {
			keys = keys[:limit]
			truncated = true
		}
	}

	return &ScanResult{
		Prefix:     prefix,
		Keys:       keys,
		Count:      len(keys),
		Truncated:  truncated,
		DurationMS: time.Since(start).Milliseconds(),
	}, nil
}

// Execute runs a governed allowlisted Redis command with tenant key isolation, PII scrubbing, and dry-run support.
func (e *Engine) Execute(ctx context.Context, tenant, command string, args []string, dryRun, readOnlyPrincipal bool) (*CommandResult, error) {
	if !e.cfg.Enabled {
		return nil, ErrKVDisabled
	}
	start := time.Now()
	cmd := strings.ToUpper(strings.TrimSpace(command))
	if cmd == "" {
		return nil, errors.New("command is required")
	}
	if blockedCommands[cmd] || !e.allowed[cmd] {
		return nil, fmt.Errorf("%w: command %q is not permitted (use SCAN instead of KEYS; admin/script commands are disabled)", ErrCommandBlocked, cmd)
	}
	if writeCommands[cmd] && (e.cfg.ReadOnly || readOnlyPrincipal) {
		return nil, fmt.Errorf("%w: %s requires write permission", ErrReadOnlyViolation, cmd)
	}
	if len(args) == 0 {
		return nil, fmt.Errorf("command %s requires a key argument", cmd)
	}

	scopedArgs := append([]string(nil), args...)
	var scopedKey, prefix string
	var err error
	if cmd == "MGET" {
		for i, rawK := range args {
			sk, pfx, kErr := e.ScopeKey(tenant, rawK)
			if kErr != nil {
				return nil, kErr
			}
			scopedArgs[i] = sk
			prefix = pfx
		}
		scopedKey = scopedArgs[0]
	} else {
		scopedKey, prefix, err = e.ScopeKey(tenant, args[0])
		if err != nil {
			return nil, err
		}
		scopedArgs[0] = scopedKey
	}

	if dryRun && writeCommands[cmd] {
		existed := false
		if strings.EqualFold(e.cfg.Backend, "redis") && e.cfg.Addr != "" {
			if n, _ := e.doRESP(ctx, "EXISTS", scopedKey); n != nil {
				if iv, ok := n.(int64); ok && iv > 0 {
					existed = true
				}
			}
		} else {
			e.mu.RLock()
			_, existed = e.mockKV[scopedKey]
			if !existed {
				_, existed = e.mockH[scopedKey]
			}
			e.mu.RUnlock()
		}
		return &CommandResult{
			Command:     cmd,
			Key:         scopedKey,
			TenantScope: prefix,
			Value: map[string]any{
				"would_execute": cmd,
				"key":           scopedKey,
				"key_existed":   existed,
				"mutated":       false,
			},
			DryRun:     true,
			DurationMS: time.Since(start).Milliseconds(),
		}, nil
	}

	var val any
	if strings.EqualFold(e.cfg.Backend, "redis") && e.cfg.Addr != "" {
		respArgs := append([]string{cmd}, scopedArgs...)
		val, err = e.doRESP(ctx, respArgs...)
		if err != nil {
			return nil, err
		}
	} else {
		val, err = e.execMock(cmd, scopedArgs)
		if err != nil {
			return nil, err
		}
	}

	redacted := 0
	val, redacted = e.scrubValue(val)

	return &CommandResult{
		Command:     cmd,
		Key:         scopedKey,
		TenantScope: prefix,
		Value:       val,
		Redacted:    redacted,
		DurationMS:  time.Since(start).Milliseconds(),
	}, nil
}

func (e *Engine) execMock(cmd string, args []string) (any, error) {
	e.mu.Lock()
	defer e.mu.Unlock()
	now := time.Now()
	key := args[0]

	getAlive := func(k string) (string, bool) {
		ent, ok := e.mockKV[k]
		if !ok {
			return "", false
		}
		if !ent.expires.IsZero() && now.After(ent.expires) {
			delete(e.mockKV, k)
			return "", false
		}
		return ent.val, true
	}

	switch cmd {
	case "GET":
		if v, ok := getAlive(key); ok {
			return v, nil
		}
		return nil, nil
	case "MGET":
		out := make([]any, len(args))
		for i, k := range args {
			if v, ok := getAlive(k); ok {
				out[i] = v
			}
		}
		return out, nil
	case "EXISTS":
		if _, ok := getAlive(key); ok {
			return int64(1), nil
		}
		if _, ok := e.mockH[key]; ok {
			return int64(1), nil
		}
		return int64(0), nil
	case "TTL":
		ent, ok := e.mockKV[key]
		if !ok {
			return int64(-2), nil
		}
		if ent.expires.IsZero() {
			return int64(-1), nil
		}
		rem := int64(time.Until(ent.expires).Seconds())
		if rem < 0 {
			delete(e.mockKV, key)
			return int64(-2), nil
		}
		return rem, nil
	case "SET":
		if len(args) < 2 {
			return nil, errors.New("SET requires key and value")
		}
		var exp time.Time
		for i := 2; i+1 < len(args); i += 2 {
			opt := strings.ToUpper(args[i])
			n, _ := strconv.ParseInt(args[i+1], 10, 64)
			if opt == "EX" && n > 0 {
				exp = now.Add(time.Duration(n) * time.Second)
			} else if opt == "PX" && n > 0 {
				exp = now.Add(time.Duration(n) * time.Millisecond)
			}
		}
		e.mockKV[key] = mockEntry{val: args[1], expires: exp}
		return "OK", nil
	case "DEL":
		removed := int64(0)
		if _, ok := e.mockKV[key]; ok {
			delete(e.mockKV, key)
			removed++
		}
		if _, ok := e.mockH[key]; ok {
			delete(e.mockH, key)
			removed++
		}
		return removed, nil
	case "EXPIRE":
		if len(args) < 2 {
			return nil, errors.New("EXPIRE requires key and seconds")
		}
		secs, _ := strconv.ParseInt(args[1], 10, 64)
		ent, ok := e.mockKV[key]
		if !ok {
			return int64(0), nil
		}
		ent.expires = now.Add(time.Duration(secs) * time.Second)
		e.mockKV[key] = ent
		return int64(1), nil
	case "INCR":
		cur := int64(0)
		if v, ok := getAlive(key); ok {
			cur, _ = strconv.ParseInt(v, 10, 64)
		}
		cur++
		e.mockKV[key] = mockEntry{val: strconv.FormatInt(cur, 10)}
		return cur, nil
	case "HGET":
		if len(args) < 2 {
			return nil, errors.New("HGET requires key and field")
		}
		if h, ok := e.mockH[key]; ok {
			if v, ok2 := h[args[1]]; ok2 {
				return v, nil
			}
		}
		return nil, nil
	case "HGETALL":
		out := make(map[string]string)
		if h, ok := e.mockH[key]; ok {
			for k, v := range h {
				out[k] = v
			}
		}
		return out, nil
	case "HSET":
		if len(args) < 3 {
			return nil, errors.New("HSET requires key, field, and value")
		}
		if e.mockH[key] == nil {
			e.mockH[key] = make(map[string]string)
		}
		e.mockH[key][args[1]] = args[2]
		return int64(1), nil
	default:
		return nil, fmt.Errorf("command %q not implemented in mock KV backend", cmd)
	}
}

func (e *Engine) scrubValue(val any) (any, int) {
	if e.redactor == nil || val == nil {
		return val, 0
	}
	count := 0
	switch v := val.(type) {
	case string:
		// If JSON object, scrub sensitive keys & patterns cleanly.
		if strings.HasPrefix(strings.TrimSpace(v), "{") {
			var m map[string]any
			if err := json.Unmarshal([]byte(v), &m); err == nil {
				c := e.scrubMap(m)
				if c > 0 {
					b, _ := json.Marshal(m)
					return string(b), c
				}
			}
		}
		scrubbed, n := e.redactor.ScrubText(v)
		return scrubbed, n
	case map[string]string:
		out := make(map[string]string, len(v))
		for k, s := range v {
			low := strings.ToLower(k)
			if low == "ssn" || low == "password" || low == "secret" {
				out[k] = "[REDACTED]"
				count++
				continue
			}
			sc, n := e.redactor.ScrubText(s)
			out[k] = sc
			count += n
		}
		return out, count
	default:
		return val, 0
	}
}

func (e *Engine) scrubMap(m map[string]any) int {
	count := 0
	for k, v := range m {
		low := strings.ToLower(k)
		if low == "ssn" || low == "password" || low == "password_hash" || low == "api_secret" {
			m[k] = "[REDACTED]"
			count++
			continue
		}
		if s, ok := v.(string); ok {
			sc, n := e.redactor.ScrubText(s)
			if n > 0 {
				m[k] = sc
				count += n
			}
		}
	}
	return count
}

func (e *Engine) doRESP(ctx context.Context, args ...string) (any, error) {
	var (
		conn net.Conn
		err  error
	)
	if e.dialFn != nil {
		conn, err = e.dialFn(ctx)
	} else {
		dialer := &net.Dialer{Timeout: e.cfg.Timeout}
		if e.cfg.TLS {
			conn, err = tls.DialWithDialer(dialer, "tcp", e.cfg.Addr, &tls.Config{MinVersion: tls.VersionTLS12})
		} else {
			conn, err = dialer.DialContext(ctx, "tcp", e.cfg.Addr)
		}
	}
	if err != nil {
		return nil, fmt.Errorf("connect redis %s: %w", e.cfg.Addr, err)
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(e.cfg.Timeout))

	rw := bufio.NewReadWriter(bufio.NewReader(conn), bufio.NewWriter(conn))
	if e.cfg.Password != "" {
		if e.cfg.Username != "" {
			if _, err := writeAndReadRESP(rw, "AUTH", e.cfg.Username, e.cfg.Password); err != nil {
				return nil, err
			}
		} else {
			if _, err := writeAndReadRESP(rw, "AUTH", e.cfg.Password); err != nil {
				return nil, err
			}
		}
	}
	if e.cfg.DB > 0 {
		if _, err := writeAndReadRESP(rw, "SELECT", strconv.Itoa(e.cfg.DB)); err != nil {
			return nil, err
		}
	}
	return writeAndReadRESP(rw, args...)
}

func writeAndReadRESP(rw *bufio.ReadWriter, args ...string) (any, error) {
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
	return readRESPValue(rw.Reader)
}

func readRESPValue(rd *bufio.Reader) (any, error) {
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
		out := make([]any, 0, n)
		for i := 0; i < n; i++ {
			item, err := readRESPValue(rd)
			if err != nil {
				return nil, err
			}
			out = append(out, item)
		}
		return out, nil
	default:
		return nil, fmt.Errorf("unexpected RESP prefix %q", line[:1])
	}
}
