package db

import (
	"context"
	"errors"
	"fmt"
	"io"
	"maps"
	"net"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/aBITnav/cloudsql-edge/internal/config"
)

// MockEngine is a deterministic, thread-safe in-memory database engine for local development,
// CI testing, and offline AI agent experimentation without live GCP credentials.
type MockEngine struct {
	mu           sync.RWMutex
	users        []map[string]any
	orders       []map[string]any
	nextUserID   int64
	hasReplica   bool
	dialRawHook  func(ctx context.Context) (net.Conn, error)
	pingErr      error
	queryCounter int64
}

// NewMockEngine constructs a MockEngine pre-seeded with realistic users & orders data.
func NewMockEngine() *MockEngine {
	return &MockEngine{
		hasReplica: true,
		nextUserID: 4,
		users: []map[string]any{
			{"id": int64(1), "email": "alice@example.com", "name": "Alice Chen", "active": true, "role": "admin"},
			{"id": int64(2), "email": "bob@example.com", "name": "Bob Patel", "active": true, "role": "developer"},
			{"id": int64(3), "email": "carol@example.com", "name": "Carol Gomez", "active": false, "role": "viewer"},
		},
		orders: []map[string]any{
			{"id": int64(101), "user_id": int64(1), "total_cents": int64(4900), "status": "paid"},
			{"id": int64(102), "user_id": int64(2), "total_cents": int64(12500), "status": "pending"},
		},
	}
}

// SetDialRawHook overrides DialRaw for WebSocket wire-tunnel unit tests.
func (m *MockEngine) SetDialRawHook(fn func(ctx context.Context) (net.Conn, error)) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.dialRawHook = fn
}

// SetPingError injects a readiness failure for healthcheck tests.
func (m *MockEngine) SetPingError(err error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.pingErr = err
}

func (m *MockEngine) Dialect() config.EngineKind { return config.EngineMock }
func (m *MockEngine) HasReadReplica() bool       { return m.hasReplica }

func (m *MockEngine) Ping(_ context.Context) error {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return m.pingErr
}

func (m *MockEngine) Stats() PoolStats {
	return PoolStats{
		PrimaryOpen:  4,
		PrimaryIdle:  3,
		PrimaryInUse: 1,
		PrimaryMax:   20,
		ReplicaOpen:  2,
		ReplicaIdle:  2,
		ReplicaInUse: 0,
		ReplicaMax:   20,
	}
}

func (m *MockEngine) Query(ctx context.Context, query string, params []any, opts QueryOptions) (*QueryResult, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	m.queryCounter++
	return m.execLocked(&m.users, &m.orders, &m.nextUserID, query, params, opts)
}

func (m *MockEngine) BeginTx(ctx context.Context, opts TxOptions) (Tx, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	m.mu.RLock()
	defer m.mu.RUnlock()
	target := TargetPrimary
	if opts.ReadOnly && m.hasReplica {
		target = TargetReplica
	}
	return &mockTx{
		parent:     m,
		readOnly:   opts.ReadOnly,
		target:     target,
		usersSnap:  cloneRows(m.users),
		ordersSnap: cloneRows(m.orders),
		nextUserID: m.nextUserID,
	}, nil
}

type mockTx struct {
	mu         sync.Mutex
	parent     *MockEngine
	readOnly   bool
	target     QueryTarget
	usersSnap  []map[string]any
	ordersSnap []map[string]any
	nextUserID int64
	done       bool
}

func (t *mockTx) Query(ctx context.Context, query string, params []any, opts QueryOptions) (*QueryResult, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.done {
		return nil, errors.New("transaction already completed")
	}
	opts.Target = t.target
	if t.readOnly {
		opts.ReadOnlyTx = true
	}
	return t.parent.execLocked(&t.usersSnap, &t.ordersSnap, &t.nextUserID, query, params, opts)
}

func (t *mockTx) Commit(_ context.Context) error {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.done {
		return errors.New("transaction already completed")
	}
	t.done = true
	if !t.readOnly {
		t.parent.mu.Lock()
		t.parent.users = cloneRows(t.usersSnap)
		t.parent.orders = cloneRows(t.ordersSnap)
		t.parent.nextUserID = t.nextUserID
		t.parent.mu.Unlock()
	}
	return nil
}

func (t *mockTx) Rollback(_ context.Context) error {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.done = true
	return nil
}

func (m *MockEngine) execLocked(
	users *[]map[string]any,
	orders *[]map[string]any,
	nextUserID *int64,
	query string,
	params []any,
	opts QueryOptions,
) (*QueryResult, error) {
	start := time.Now()
	target := opts.Target
	if target == "" {
		target = TargetPrimary
	}
	upper := strings.ToUpper(strings.TrimSpace(query))

	// Simulated error trigger for error-handling tests.
	if strings.Contains(upper, "RAISE_ERROR") {
		return nil, errors.New("mock database error: simulated constraint failure")
	}

	// EXPLAIN support
	if strings.HasPrefix(upper, "EXPLAIN") {
		cols := []Column{{Name: "QUERY PLAN", DatabaseType: "json", OID: 114}}
		plan := fmt.Sprintf(`[{"Plan":{"Node Type":"Seq Scan","Relation Name":"users","Plan Rows":%d,"Startup Cost":0.00,"Total Cost":1.05}}]`, len(*users))
		return buildMockResult(cols, []map[string]any{{"QUERY PLAN": plan}}, 0, opts, target, start, "EXPLAIN"), nil
	}

	// SELECT 1 / health-style queries
	if upper == "SELECT 1" || strings.HasPrefix(upper, "SELECT 1 ") {
		cols := []Column{{Name: "ok", DatabaseType: "int4", OID: 23}}
		return buildMockResult(cols, []map[string]any{{"ok": int64(1)}}, 0, opts, target, start, "SELECT 1"), nil
	}

	// SELECT FROM users
	if strings.HasPrefix(upper, "SELECT") && strings.Contains(upper, "USERS") {
		cols := []Column{
			{Name: "id", DatabaseType: "int8", OID: 20},
			{Name: "email", DatabaseType: "text", OID: 25},
			{Name: "name", DatabaseType: "text", OID: 25},
			{Name: "active", DatabaseType: "bool", OID: 16},
			{Name: "role", DatabaseType: "text", OID: 25},
		}
		matched := make([]map[string]any, 0, len(*users))
		for _, u := range *users {
			if strings.Contains(upper, "WHERE") && len(params) > 0 {
				if strings.Contains(upper, "ACTIVE") {
					wantBool, ok := params[0].(bool)
					if ok && u["active"] != wantBool {
						continue
					}
				} else if strings.Contains(upper, "ID") {
					if !sameInt(u["id"], params[0]) {
						continue
					}
				} else if strings.Contains(upper, "EMAIL") {
					if fmt.Sprint(u["email"]) != fmt.Sprint(params[0]) {
						continue
					}
				}
			}
			matched = append(matched, maps.Clone(u))
		}
		return buildMockResult(cols, matched, 0, opts, target, start, fmt.Sprintf("SELECT %d", len(matched))), nil
	}

	// SELECT FROM orders
	if strings.HasPrefix(upper, "SELECT") && strings.Contains(upper, "ORDERS") {
		cols := []Column{
			{Name: "id", DatabaseType: "int8", OID: 20},
			{Name: "user_id", DatabaseType: "int8", OID: 20},
			{Name: "total_cents", DatabaseType: "int8", OID: 20},
			{Name: "status", DatabaseType: "text", OID: 25},
		}
		matched := make([]map[string]any, 0, len(*orders))
		for _, o := range *orders {
			if strings.Contains(upper, "WHERE") && len(params) > 0 {
				if strings.Contains(upper, "USER_ID") && !sameInt(o["user_id"], params[0]) {
					continue
				}
				if strings.Contains(upper, "STATUS") && fmt.Sprint(o["status"]) != fmt.Sprint(params[0]) {
					continue
				}
			}
			matched = append(matched, maps.Clone(o))
		}
		return buildMockResult(cols, matched, 0, opts, target, start, fmt.Sprintf("SELECT %d", len(matched))), nil
	}

	// INSERT INTO users (email, name, active, role) VALUES ($1, $2, ...)
	if strings.HasPrefix(upper, "INSERT") && strings.Contains(upper, "USERS") {
		if opts.ReadOnlyTx {
			return nil, errors.New("cannot execute INSERT in a read-only transaction")
		}
		email := "new@example.com"
		name := "New User"
		active := true
		role := "developer"
		if len(params) >= 1 && params[0] != nil {
			email = fmt.Sprint(params[0])
		}
		if len(params) >= 2 && params[1] != nil {
			name = fmt.Sprint(params[1])
		}
		if len(params) >= 3 {
			if b, ok := params[2].(bool); ok {
				active = b
			}
		}
		if len(params) >= 4 && params[3] != nil {
			role = fmt.Sprint(params[3])
		}
		id := *nextUserID
		*nextUserID++
		row := map[string]any{"id": id, "email": email, "name": name, "active": active, "role": role}
		*users = append(*users, row)

		if strings.Contains(upper, "RETURNING") {
			cols := []Column{
				{Name: "id", DatabaseType: "int8", OID: 20},
				{Name: "email", DatabaseType: "text", OID: 25},
				{Name: "name", DatabaseType: "text", OID: 25},
			}
			return buildMockResult(cols, []map[string]any{row}, 1, opts, TargetPrimary, start, "INSERT 0 1"), nil
		}
		return buildMockResult([]Column{}, nil, 1, opts, TargetPrimary, start, "INSERT 0 1"), nil
	}

	// UPDATE users
	if strings.HasPrefix(upper, "UPDATE") && strings.Contains(upper, "USERS") {
		if opts.ReadOnlyTx {
			return nil, errors.New("cannot execute UPDATE in a read-only transaction")
		}
		var affected int64
		for _, u := range *users {
			if len(params) >= 2 && sameInt(u["id"], params[1]) {
				u["name"] = fmt.Sprint(params[0])
				affected++
			} else if len(params) == 1 {
				u["active"] = params[0]
				affected++
			}
		}
		return buildMockResult([]Column{}, nil, affected, opts, TargetPrimary, start, fmt.Sprintf("UPDATE %d", affected)), nil
	}

	// DELETE FROM users
	if strings.HasPrefix(upper, "DELETE") && strings.Contains(upper, "USERS") {
		if opts.ReadOnlyTx {
			return nil, errors.New("cannot execute DELETE in a read-only transaction")
		}
		var affected int64
		kept := make([]map[string]any, 0, len(*users))
		for _, u := range *users {
			if len(params) >= 1 && sameInt(u["id"], params[0]) {
				affected++
				continue
			}
			kept = append(kept, u)
		}
		*users = kept
		return buildMockResult([]Column{}, nil, affected, opts, TargetPrimary, start, fmt.Sprintf("DELETE %d", affected)), nil
	}

	// Generic fallback for any other SELECT (e.g. SELECT $1 AS val)
	if strings.HasPrefix(upper, "SELECT") || strings.HasPrefix(upper, "WITH") {
		cols := []Column{{Name: "result", DatabaseType: "text", OID: 25}}
		val := any("ok")
		if len(params) > 0 {
			val = params[0]
		}
		return buildMockResult(cols, []map[string]any{{"result": val}}, 0, opts, target, start, "SELECT 1"), nil
	}

	return buildMockResult([]Column{}, nil, 0, opts, target, start, "OK"), nil
}

func buildMockResult(cols []Column, rows []map[string]any, affected int64, opts QueryOptions, target QueryTarget, start time.Time, tag string) *QueryResult {
	maxRows := opts.MaxRows
	if maxRows <= 0 {
		maxRows = 1000
	}
	truncated := false
	if len(rows) > maxRows {
		rows = rows[:maxRows]
		truncated = true
	}

	res := &QueryResult{
		Columns:      cols,
		RowCount:     len(rows),
		RowsAffected: affected,
		Truncated:    truncated,
		DurationMS:   float64(time.Since(start).Microseconds()) / 1000.0,
		Target:       target,
		CommandTag:   tag,
	}
	if opts.RowFormat == RowFormatArray {
		arr := make([][]any, 0, len(rows))
		for _, r := range rows {
			line := make([]any, len(cols))
			for i, c := range cols {
				line[i] = r[c.Name]
			}
			arr = append(arr, line)
		}
		res.ArrayRows = arr
	} else {
		if rows == nil {
			rows = []map[string]any{}
		}
		res.Rows = rows
	}
	return res
}

func (m *MockEngine) SchemaOverview(_ context.Context) ([]SchemaTable, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return []SchemaTable{
		{Schema: "public", Name: "users", Type: "BASE TABLE", EstimatedRows: int64(len(m.users)), Comment: "Application users"},
		{Schema: "public", Name: "orders", Type: "BASE TABLE", EstimatedRows: int64(len(m.orders)), Comment: "Customer orders"},
	}, nil
}

func (m *MockEngine) DescribeTable(_ context.Context, schema, table string) ([]SchemaColumn, error) {
	if schema == "" {
		schema = "public"
	}
	if schema != "public" {
		return nil, fmt.Errorf("schema %q not found", schema)
	}
	switch strings.ToLower(table) {
	case "users":
		return []SchemaColumn{
			{Name: "id", DataType: "bigint", IsNullable: false, IsPrimaryKey: true},
			{Name: "email", DataType: "text", IsNullable: false},
			{Name: "name", DataType: "text", IsNullable: false},
			{Name: "active", DataType: "boolean", IsNullable: false, DefaultValue: "true"},
			{Name: "role", DataType: "text", IsNullable: false, DefaultValue: "'viewer'"},
		}, nil
	case "orders":
		return []SchemaColumn{
			{Name: "id", DataType: "bigint", IsNullable: false, IsPrimaryKey: true},
			{Name: "user_id", DataType: "bigint", IsNullable: false},
			{Name: "total_cents", DataType: "bigint", IsNullable: false},
			{Name: "status", DataType: "text", IsNullable: false},
		}, nil
	default:
		return nil, fmt.Errorf("table %q.%q not found", schema, table)
	}
}

func (m *MockEngine) DialRaw(ctx context.Context) (net.Conn, error) {
	m.mu.RLock()
	hook := m.dialRawHook
	m.mu.RUnlock()
	if hook != nil {
		return hook(ctx)
	}
	// Default echo pipe for offline WS testing.
	client, server := net.Pipe()
	go func() {
		defer server.Close()
		_, _ = io.Copy(server, server)
	}()
	return client, nil
}

func (m *MockEngine) Close() error { return nil }

func cloneRows(in []map[string]any) []map[string]any {
	out := make([]map[string]any, len(in))
	for i, r := range in {
		out[i] = maps.Clone(r)
	}
	return out
}

func sameInt(a, b any) bool {
	return fmt.Sprint(toInt64(a)) == fmt.Sprint(toInt64(b))
}

func toInt64(v any) any {
	switch x := v.(type) {
	case int:
		return int64(x)
	case int32:
		return int64(x)
	case int64:
		return x
	case float64:
		return int64(x)
	default:
		return v
	}
}

// Unused helper guard for slices package consistency if extended later.
var _ = slices.Clone[[]int]
