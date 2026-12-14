package db

import (
	"context"
	"errors"
	"fmt"
	"io"
	"maps"
	"math"
	"net"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/aBITnav/cloudsql-edge/internal/config"
)

type mockDoc struct {
	ID        int64
	TenantID  string
	Content   string
	Category  string
	Embedding []float64
}

// MockEngine is a deterministic, thread-safe in-memory database engine for local development,
// CI testing, and offline AI agent experimentation without live GCP credentials.
type MockEngine struct {
	mu           sync.RWMutex
	users        []map[string]any
	orders       []map[string]any
	docs         []mockDoc
	nextUserID   int64
	hasReplica   bool
	replicaLagMS int64
	dialRawHook  func(ctx context.Context) (net.Conn, error)
	pingErr      error
	queryCounter int64
}

// NewMockEngine constructs a MockEngine pre-seeded with multi-tenant users, orders, and vector docs.
func NewMockEngine() *MockEngine {
	return &MockEngine{
		hasReplica: true,
		nextUserID: 4,
		users: []map[string]any{
			{"id": int64(1), "tenant_id": "acme", "email": "alice@example.com", "name": "Alice Chen", "ssn": "123-45-6789", "active": true, "role": "admin"},
			{"id": int64(2), "tenant_id": "acme", "email": "bob@example.com", "name": "Bob Patel", "ssn": "987-65-4321", "active": true, "role": "developer"},
			{"id": int64(3), "tenant_id": "globex", "email": "carol@globex.com", "name": "Carol Gomez", "ssn": "555-00-1234", "active": false, "role": "viewer"},
		},
		orders: []map[string]any{
			{"id": int64(101), "tenant_id": "acme", "user_id": int64(1), "total_cents": int64(4900), "status": "paid"},
			{"id": int64(102), "tenant_id": "acme", "user_id": int64(2), "total_cents": int64(12500), "status": "pending"},
			{"id": int64(103), "tenant_id": "globex", "user_id": int64(3), "total_cents": int64(8900), "status": "paid"},
		},
		docs: []mockDoc{
			{ID: 1, TenantID: "acme", Category: "billing", Content: "Acme invoice refund policy allows 30-day refunds.", Embedding: []float64{0.9, 0.1, 0.0}},
			{ID: 2, TenantID: "acme", Category: "security", Content: "Acme enforces Cloud SQL IAM auth and Private IP.", Embedding: []float64{0.1, 0.9, 0.0}},
			{ID: 3, TenantID: "globex", Category: "billing", Content: "Globex confidential pricing sheet and refund policy.", Embedding: []float64{0.95, 0.05, 0.0}},
		},
	}
}

func (m *MockEngine) SetDialRawHook(fn func(ctx context.Context) (net.Conn, error)) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.dialRawHook = fn
}

func (m *MockEngine) SetPingError(err error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.pingErr = err
}

func (m *MockEngine) QueryCount() int64 {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return m.queryCounter
}

func (m *MockEngine) SetReplicaLagMS(ms int64) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.replicaLagMS = ms
}

func (m *MockEngine) ReplicaLagMS(_ context.Context) (int64, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return m.replicaLagMS, nil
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

func (m *MockEngine) DryRun(ctx context.Context, query string, params []any, opts QueryOptions) (*QueryResult, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	m.mu.RLock()
	usersCopy := cloneRows(m.users)
	ordersCopy := cloneRows(m.orders)
	nextIDCopy := m.nextUserID
	m.mu.RUnlock()

	res, err := m.execLocked(&usersCopy, &ordersCopy, &nextIDCopy, query, params, opts)
	if err != nil {
		return nil, err
	}
	res.DryRun = true
	res.RolledBack = true
	return res, nil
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
		parent:      m,
		readOnly:    opts.ReadOnly,
		target:      target,
		sessionVars: maps.Clone(opts.SessionVars),
		usersSnap:   cloneRows(m.users),
		ordersSnap:  cloneRows(m.orders),
		nextUserID:  m.nextUserID,
	}, nil
}

type mockTx struct {
	mu          sync.Mutex
	parent      *MockEngine
	readOnly    bool
	target      QueryTarget
	sessionVars map[string]string
	usersSnap   []map[string]any
	ordersSnap  []map[string]any
	nextUserID  int64
	done        bool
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
	if len(opts.SessionVars) == 0 && len(t.sessionVars) > 0 {
		opts.SessionVars = t.sessionVars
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
	tenantFilter := opts.SessionVars["app.current_tenant"]
	upper := strings.ToUpper(strings.TrimSpace(query))

	if strings.Contains(upper, "RAISE_ERROR") {
		return nil, errors.New("mock database error: simulated constraint failure")
	}

	// EXPLAIN support (includes EXPENSIVE_SCAN trigger to deterministically test the Cost Gate!)
	if strings.HasPrefix(upper, "EXPLAIN") {
		cols := []Column{{Name: "QUERY PLAN", DatabaseType: "json", OID: 114}}
		plan := fmt.Sprintf(`[{"Plan":{"Node Type":"Index Scan","Relation Name":"users","Plan Rows":%d,"Startup Cost":0.00,"Total Cost":1.05}}]`, len(*users))
		if strings.Contains(upper, "EXPENSIVE_SCAN") || strings.Contains(upper, "CROSS JOIN") {
			plan = `[{"Plan":{"Node Type":"Seq Scan","Relation Name":"orders","Plan Rows":1500000,"Startup Cost":0.00,"Total Cost":125000.50}}]`
		}
		return buildMockResult(cols, []map[string]any{{"QUERY PLAN": plan}}, 0, opts, target, start, "EXPLAIN"), nil
	}

	if upper == "SELECT 1" || strings.HasPrefix(upper, "SELECT 1 ") {
		cols := []Column{{Name: "ok", DatabaseType: "int4", OID: 23}}
		return buildMockResult(cols, []map[string]any{{"ok": int64(1)}}, 0, opts, target, start, "SELECT 1"), nil
	}

	if strings.HasPrefix(upper, "SELECT") && strings.Contains(upper, "USERS") {
		cols := []Column{
			{Name: "id", DatabaseType: "int8", OID: 20},
			{Name: "tenant_id", DatabaseType: "text", OID: 25},
			{Name: "email", DatabaseType: "text", OID: 25},
			{Name: "name", DatabaseType: "text", OID: 25},
			{Name: "ssn", DatabaseType: "text", OID: 25},
			{Name: "active", DatabaseType: "bool", OID: 16},
			{Name: "role", DatabaseType: "text", OID: 25},
		}
		matched := make([]map[string]any, 0, len(*users))
		for _, u := range *users {
			if tenantFilter != "" && fmt.Sprint(u["tenant_id"]) != tenantFilter {
				continue
			}
			if idx := strings.Index(upper, "WHERE"); idx >= 0 && len(params) > 0 {
				whereClause := upper[idx:]
				if strings.Contains(whereClause, "TENANT_ID") && strings.Contains(whereClause, "EMAIL") && len(params) >= 2 {
					if fmt.Sprint(u["tenant_id"]) != fmt.Sprint(params[0]) || fmt.Sprint(u["email"]) != fmt.Sprint(params[1]) {
						continue
					}
				} else if strings.Contains(whereClause, "TENANT_ID") {
					if fmt.Sprint(u["tenant_id"]) != fmt.Sprint(params[0]) {
						continue
					}
				} else if strings.Contains(whereClause, "ACTIVE") {
					wantBool, ok := params[0].(bool)
					if ok && u["active"] != wantBool {
						continue
					}
				} else if strings.Contains(whereClause, "EMAIL") {
					if fmt.Sprint(u["email"]) != fmt.Sprint(params[0]) {
						continue
					}
				} else if strings.Contains(whereClause, "ID") {
					if !sameInt(u["id"], params[0]) {
						continue
					}
				}
			}
			matched = append(matched, maps.Clone(u))
		}
		return buildMockResult(cols, matched, 0, opts, target, start, fmt.Sprintf("SELECT %d", len(matched))), nil
	}

	if strings.HasPrefix(upper, "SELECT") && strings.Contains(upper, "ORDERS") {
		cols := []Column{
			{Name: "id", DatabaseType: "int8", OID: 20},
			{Name: "tenant_id", DatabaseType: "text", OID: 25},
			{Name: "user_id", DatabaseType: "int8", OID: 20},
			{Name: "total_cents", DatabaseType: "int8", OID: 20},
			{Name: "status", DatabaseType: "text", OID: 25},
		}
		matched := make([]map[string]any, 0, len(*orders))
		for _, o := range *orders {
			if tenantFilter != "" && fmt.Sprint(o["tenant_id"]) != tenantFilter {
				continue
			}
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

	if strings.HasPrefix(upper, "INSERT") && strings.Contains(upper, "USERS") {
		if opts.ReadOnlyTx {
			return nil, errors.New("cannot execute INSERT in a read-only transaction")
		}
		email := "new@example.com"
		name := "New User"
		active := true
		role := "developer"
		tenant := tenantFilter
		if tenant == "" {
			tenant = "acme"
		}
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
		row := map[string]any{"id": id, "tenant_id": tenant, "email": email, "name": name, "ssn": "", "active": active, "role": role}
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

	if strings.HasPrefix(upper, "UPDATE") && strings.Contains(upper, "USERS") {
		if opts.ReadOnlyTx {
			return nil, errors.New("cannot execute UPDATE in a read-only transaction")
		}
		var affected int64
		var updated []map[string]any
		for _, u := range *users {
			if tenantFilter != "" && fmt.Sprint(u["tenant_id"]) != tenantFilter {
				continue
			}
			if len(params) >= 2 && sameInt(u["id"], params[1]) {
				u["name"] = fmt.Sprint(params[0])
				affected++
				updated = append(updated, maps.Clone(u))
			} else if len(params) == 1 {
				u["active"] = params[0]
				affected++
				updated = append(updated, maps.Clone(u))
			}
		}
		if strings.Contains(upper, "RETURNING") {
			cols := []Column{
				{Name: "id", DatabaseType: "int8", OID: 20},
				{Name: "name", DatabaseType: "text", OID: 25},
				{Name: "active", DatabaseType: "bool", OID: 16},
			}
			return buildMockResult(cols, updated, affected, opts, TargetPrimary, start, fmt.Sprintf("UPDATE %d", affected)), nil
		}
		return buildMockResult([]Column{}, nil, affected, opts, TargetPrimary, start, fmt.Sprintf("UPDATE %d", affected)), nil
	}

	if strings.HasPrefix(upper, "DELETE") && strings.Contains(upper, "USERS") {
		if opts.ReadOnlyTx {
			return nil, errors.New("cannot execute DELETE in a read-only transaction")
		}
		var affected int64
		kept := make([]map[string]any, 0, len(*users))
		for _, u := range *users {
			if tenantFilter != "" && fmt.Sprint(u["tenant_id"]) != tenantFilter {
				kept = append(kept, u)
				continue
			}
			if len(params) >= 1 && sameInt(u["id"], params[0]) {
				affected++
				continue
			}
			kept = append(kept, u)
		}
		*users = kept
		return buildMockResult([]Column{}, nil, affected, opts, TargetPrimary, start, fmt.Sprintf("DELETE %d", affected)), nil
	}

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
		{Schema: "public", Name: "users", Type: "BASE TABLE", EstimatedRows: int64(len(m.users)), Comment: "Application users with tenant_id RLS"},
		{Schema: "public", Name: "orders", Type: "BASE TABLE", EstimatedRows: int64(len(m.orders)), Comment: "Customer billing orders"},
		{Schema: "public", Name: "documents", Type: "BASE TABLE", EstimatedRows: int64(len(m.docs)), Comment: "Tenant-scoped pgvector knowledge base"},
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
			{Name: "tenant_id", DataType: "text", IsNullable: false},
			{Name: "email", DataType: "text", IsNullable: false},
			{Name: "name", DataType: "text", IsNullable: false},
			{Name: "ssn", DataType: "text", IsNullable: true},
			{Name: "active", DataType: "boolean", IsNullable: false, DefaultValue: "true"},
			{Name: "role", DataType: "text", IsNullable: false, DefaultValue: "'viewer'"},
		}, nil
	case "orders":
		return []SchemaColumn{
			{Name: "id", DataType: "bigint", IsNullable: false, IsPrimaryKey: true},
			{Name: "tenant_id", DataType: "text", IsNullable: false},
			{Name: "user_id", DataType: "bigint", IsNullable: false},
			{Name: "total_cents", DataType: "bigint", IsNullable: false},
			{Name: "status", DataType: "text", IsNullable: false},
		}, nil
	case "documents":
		return []SchemaColumn{
			{Name: "id", DataType: "bigint", IsNullable: false, IsPrimaryKey: true},
			{Name: "tenant_id", DataType: "text", IsNullable: false},
			{Name: "category", DataType: "text", IsNullable: false},
			{Name: "content", DataType: "text", IsNullable: false},
			{Name: "embedding", DataType: "vector(3)", IsNullable: false},
		}, nil
	default:
		return nil, fmt.Errorf("table %q.%q not found", schema, table)
	}
}

func (m *MockEngine) ForeignKeys(_ context.Context) ([]ForeignKey, error) {
	return []ForeignKey{
		{
			ConstraintName: "orders_user_id_fkey",
			SourceSchema:   "public",
			SourceTable:    "orders",
			SourceColumn:   "user_id",
			TargetSchema:   "public",
			TargetTable:    "users",
			TargetColumn:   "id",
		},
	}, nil
}

func (m *MockEngine) SlowQueries(_ context.Context, limit int) ([]SlowQueryDigest, error) {
	all := []SlowQueryDigest{
		{Query: "SELECT * FROM orders WHERE status = $1 ORDER BY id DESC", Calls: 4120, MeanMS: 48.2, TotalMS: 198584.0, Rows: 82400, HitPercent: 94.2},
		{Query: "SELECT * FROM users WHERE email = $1", Calls: 18500, MeanMS: 1.4, TotalMS: 25900.0, Rows: 18500, HitPercent: 99.8},
	}
	if limit > 0 && limit < len(all) {
		return all[:limit], nil
	}
	return all, nil
}

func (m *MockEngine) HealthAdvisors(_ context.Context) ([]AdvisorFinding, error) {
	return []AdvisorFinding{
		{
			Category:       "performance",
			Severity:       "medium",
			Code:           "UNINDEXED_FOREIGN_KEY",
			Object:         "public.orders(user_id)",
			Title:          "Foreign key column lacks supporting index",
			Detail:         "Foreign key orders.user_id -> users.id has no covering btree index.",
			Recommendation: "CREATE INDEX CONCURRENTLY idx_orders_user_id ON public.orders(user_id);",
		},
	}, nil
}

func (m *MockEngine) VectorSearch(_ context.Context, col config.VectorCollectionConfig, req VectorSearchRequest) ([]VectorMatch, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	if len(req.Embedding) == 0 {
		return nil, errors.New("embedding must not be empty")
	}
	if col.Dimensions > 0 && len(req.Embedding) != col.Dimensions {
		return nil, fmt.Errorf("embedding dimension mismatch: got %d, expected %d", len(req.Embedding), col.Dimensions)
	}
	tenantFilter := req.SessionVars["app.current_tenant"]
	topK := req.TopK
	if topK <= 0 {
		topK = 10
	}

	var matches []VectorMatch
	for _, d := range m.docs {
		if tenantFilter != "" && d.TenantID != tenantFilter {
			continue
		}
		if cat, ok := req.Filter["category"]; ok && fmt.Sprint(cat) != d.Category {
			continue
		}
		sim := cosineSimilarity(req.Embedding, d.Embedding)
		if req.HybridQuery != "" && strings.Contains(strings.ToLower(d.Content), strings.ToLower(req.HybridQuery)) {
			sim = 0.7*sim + 0.3
		}
		matches = append(matches, VectorMatch{
			ID:      d.ID,
			Content: d.Content,
			Score:   math.Round(sim*10000) / 10000,
			Metadata: map[string]any{
				"tenant_id": d.TenantID,
				"category":  d.Category,
			},
		})
	}
	sort.Slice(matches, func(i, j int) bool { return matches[i].Score > matches[j].Score })
	if len(matches) > topK {
		matches = matches[:topK]
	}
	return matches, nil
}

func cosineSimilarity(a, b []float64) float64 {
	n := min(len(a), len(b))
	if n == 0 {
		return 0
	}
	var dot, normA, normB float64
	for i := 0; i < n; i++ {
		dot += a[i] * b[i]
		normA += a[i] * a[i]
		normB += b[i] * b[i]
	}
	if normA == 0 || normB == 0 {
		return 0
	}
	return dot / (math.Sqrt(normA) * math.Sqrt(normB))
}

func (m *MockEngine) DialRaw(ctx context.Context) (net.Conn, error) {
	m.mu.RLock()
	hook := m.dialRawHook
	m.mu.RUnlock()
	if hook != nil {
		return hook(ctx)
	}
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
