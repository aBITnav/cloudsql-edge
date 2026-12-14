package approvals

import (
	"context"
	"errors"
	"fmt"
	"net"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/aBITnav/cloudsql-edge/internal/config"
	"github.com/aBITnav/cloudsql-edge/internal/db"
)

// fakeApprovalSQLEngine simulates a shared Cloud SQL `_cloudsql_edge_approvals` table across
// multiple Cloud Run replicas so SQLBackend is tested end-to-end with zero external DB.
type fakeApprovalSQLEngine struct {
	mu           sync.Mutex
	tableCreated bool
	rows         map[string]map[string]any
	execCount    atomic.Int32
}

func newFakeApprovalSQLEngine() *fakeApprovalSQLEngine {
	return &fakeApprovalSQLEngine{rows: make(map[string]map[string]any)}
}

func (f *fakeApprovalSQLEngine) Dialect() config.EngineKind { return config.EnginePostgres }
func (f *fakeApprovalSQLEngine) HasReadReplica() bool       { return false }
func (f *fakeApprovalSQLEngine) Ping(_ context.Context) error { return nil }
func (f *fakeApprovalSQLEngine) Stats() db.PoolStats        { return db.PoolStats{} }
func (f *fakeApprovalSQLEngine) DialRaw(_ context.Context) (net.Conn, error) { return nil, errors.New("n/a") }
func (f *fakeApprovalSQLEngine) Close() error               { return nil }
func (f *fakeApprovalSQLEngine) BeginTx(_ context.Context, _ db.TxOptions) (db.Tx, error) { return nil, errors.New("n/a") }
func (f *fakeApprovalSQLEngine) DryRun(_ context.Context, _ string, _ []any, _ db.QueryOptions) (*db.QueryResult, error) { return nil, errors.New("n/a") }
func (f *fakeApprovalSQLEngine) SchemaOverview(_ context.Context) ([]db.SchemaTable, error) { return nil, nil }
func (f *fakeApprovalSQLEngine) DescribeTable(_ context.Context, _, _ string) ([]db.SchemaColumn, error) { return nil, nil }
func (f *fakeApprovalSQLEngine) ForeignKeys(_ context.Context) ([]db.ForeignKey, error) { return nil, nil }
func (f *fakeApprovalSQLEngine) SlowQueries(_ context.Context, _ int) ([]db.SlowQueryDigest, error) { return nil, nil }
func (f *fakeApprovalSQLEngine) HealthAdvisors(_ context.Context) ([]db.AdvisorFinding, error) { return nil, nil }
func (f *fakeApprovalSQLEngine) VectorSearch(_ context.Context, _ config.VectorCollectionConfig, _ db.VectorSearchRequest) ([]db.VectorMatch, error) {
	return nil, nil
}

func (f *fakeApprovalSQLEngine) Query(_ context.Context, sql string, params []any, _ db.QueryOptions) (*db.QueryResult, error) {
	f.mu.Lock()
	defer f.mu.Unlock()

	upper := strings.ToUpper(strings.TrimSpace(sql))
	switch {
	case strings.HasPrefix(upper, "CREATE TABLE") || strings.HasPrefix(upper, "CREATE INDEX"):
		f.tableCreated = true
		return &db.QueryResult{}, nil

	case strings.HasPrefix(upper, "SELECT COUNT(*)"):
		status := fmt.Sprint(params[0])
		now := params[1].(time.Time)
		cnt := int64(0)
		for _, r := range f.rows {
			if r["status"] == status && r["expires_at"].(time.Time).After(now) {
				cnt++
			}
		}
		return &db.QueryResult{Rows: []map[string]any{{"cnt": cnt}}, RowCount: 1}, nil

	case strings.HasPrefix(upper, "INSERT INTO"):
		id := fmt.Sprint(params[0])
		f.rows[id] = map[string]any{
			"approval_id":          id,
			"status":               fmt.Sprint(params[1]),
			"tool_name":            fmt.Sprint(params[2]),
			"requested_by":         fmt.Sprint(params[3]),
			"resolved_by":          "",
			"reject_reason":        "",
			"sql_text":             fmt.Sprint(params[4]),
			"params_json":          fmt.Sprint(params[5]),
			"session_vars_json":    fmt.Sprint(params[6]),
			"digest":               fmt.Sprint(params[7]),
			"dry_run_preview_json": fmt.Sprint(params[8]),
			"exec_result_json":     nil,
			"created_at":           params[9].(time.Time),
			"expires_at":           params[10].(time.Time),
			"resolved_at":          nil,
		}
		return &db.QueryResult{RowsAffected: 1}, nil

	case strings.HasPrefix(upper, "SELECT APPROVAL_ID"):
		if strings.Contains(upper, "WHERE APPROVAL_ID") {
			id := fmt.Sprint(params[0])
			r, ok := f.rows[id]
			if !ok {
				return &db.QueryResult{Rows: []map[string]any{}}, nil
			}
			return &db.QueryResult{Rows: []map[string]any{copyRow(r)}, RowCount: 1}, nil
		}
		var out []map[string]any
		for _, r := range f.rows {
			if len(params) == 1 && r["status"] != fmt.Sprint(params[0]) {
				continue
			}
			out = append(out, copyRow(r))
		}
		return &db.QueryResult{Rows: out, RowCount: len(out)}, nil

	case strings.HasPrefix(upper, "UPDATE") && strings.Contains(upper, "WHERE APPROVAL_ID") && strings.Contains(upper, "EXPIRES_AT >"):
		// Atomic ClaimForApprove
		newStatus := fmt.Sprint(params[0])
		approver := fmt.Sprint(params[1])
		resolvedAt := params[2].(time.Time)
		id := fmt.Sprint(params[3])
		wantStatus := fmt.Sprint(params[4])
		now := params[5].(time.Time)
		r, ok := f.rows[id]
		if !ok || r["status"] != wantStatus || !r["expires_at"].(time.Time).After(now) {
			return &db.QueryResult{RowsAffected: 0}, nil
		}
		r["status"] = newStatus
		r["resolved_by"] = approver
		r["resolved_at"] = resolvedAt
		return &db.QueryResult{RowsAffected: 1}, nil

	case strings.HasPrefix(upper, "UPDATE") && strings.Contains(upper, "EXEC_RESULT_JSON"):
		id := fmt.Sprint(params[3])
		if r, ok := f.rows[id]; ok {
			r["status"] = fmt.Sprint(params[0])
			r["reject_reason"] = fmt.Sprint(params[1])
			r["exec_result_json"] = fmt.Sprint(params[2])
		}
		return &db.QueryResult{RowsAffected: 1}, nil

	case strings.HasPrefix(upper, "UPDATE") && strings.Contains(upper, "REJECT_REASON"):
		id := fmt.Sprint(params[4])
		wantStatus := fmt.Sprint(params[5])
		r, ok := f.rows[id]
		if !ok || r["status"] != wantStatus {
			return &db.QueryResult{RowsAffected: 0}, nil
		}
		r["status"] = fmt.Sprint(params[0])
		r["resolved_by"] = fmt.Sprint(params[1])
		r["reject_reason"] = fmt.Sprint(params[2])
		r["resolved_at"] = params[3].(time.Time)
		return &db.QueryResult{RowsAffected: 1}, nil

	default:
		// Simulated target business mutation execution
		f.execCount.Add(1)
		return &db.QueryResult{RowsAffected: 1, CommandTag: "UPDATE 1"}, nil
	}
}

func copyRow(in map[string]any) map[string]any {
	out := make(map[string]any, len(in))
	for k, v := range in {
		out[k] = v
	}
	return out
}

func TestMultiReplicaSQLBackendAndSignedTokenTamperDetection(t *testing.T) {
	sharedDB := newFakeApprovalSQLEngine()
	secret := strings.Repeat("s", 40)
	cfg := config.ApprovalsConfig{
		Enabled:            true,
		Backend:            "database",
		TableName:          "_cloudsql_edge_approvals",
		RequireSignedToken: true,
		TTL:                5 * time.Minute,
		MaxPending:         64,
	}

	// Simulate two separate Cloud Run instances sharing the same Cloud SQL database.
	replicaA := NewStoreWithBackend(cfg, NewSQLBackend(sharedDB, cfg.TableName), secret)
	replicaB := NewStoreWithBackend(cfg, NewSQLBackend(sharedDB, cfg.TableName), secret)

	ctx := context.Background()
	prop, err := replicaA.Propose(ctx, "agent-acme", "rename_user", "UPDATE users SET name = $1 WHERE id = $2", []any{"Alice V2", 1}, map[string]string{"app.current_tenant": "acme"}, &db.QueryResult{RowsAffected: 1, DryRun: true, RolledBack: true})
	if err != nil {
		t.Fatalf("Replica A Propose failed: %v", err)
	}
	if !strings.HasPrefix(prop.ApprovalToken, approvalTokenPrefix) {
		t.Fatalf("expected signed approval_token, got %q", prop.ApprovalToken)
	}

	// Replica B sees the pending proposal immediately from shared Cloud SQL table!
	listed, err := replicaB.List(ctx, StatusPending)
	if err != nil || len(listed) != 1 || listed[0].ID != prop.ID {
		t.Fatalf("Replica B did not observe Replica A's proposal: err=%v list=%+v", err, listed)
	}

	// Missing or tampered approval_token is rejected without consuming the pending proposal.
	if _, err := replicaB.Approve(ctx, prop.ID, "human-ops", "", sharedDB, 100); !errors.Is(err, ErrInvalidApprovalToken) {
		t.Fatalf("expected ErrInvalidApprovalToken when token missing, got %v", err)
	}
	tampered := prop.ApprovalToken[:len(prop.ApprovalToken)-2] + "xx"
	if _, err := replicaB.Approve(ctx, prop.ID, "human-ops", tampered, sharedDB, 100); !errors.Is(err, ErrInvalidApprovalToken) {
		t.Fatalf("expected ErrInvalidApprovalToken for tampered token, got %v", err)
	}

	// Concurrent double-approve race across 20 goroutines hitting both replicas:
	// EXACTLY ONE execution must win!
	var wins atomic.Int32
	var conflicts atomic.Int32
	var wg sync.WaitGroup
	for i := 0; i < 20; i++ {
		wg.Add(1)
		target := replicaA
		if i%2 == 1 {
			target = replicaB
		}
		go func(st *Store) {
			defer wg.Done()
			_, err := st.Approve(ctx, prop.ID, "human-ops", prop.ApprovalToken, sharedDB, 100)
			if err == nil {
				wins.Add(1)
			} else if errors.Is(err, ErrApprovalResolved) {
				conflicts.Add(1)
			} else {
				t.Errorf("unexpected approve error: %v", err)
			}
		}(target)
	}
	wg.Wait()

	if wins.Load() != 1 || sharedDB.execCount.Load() != 1 {
		t.Fatalf("expected exactly 1 atomic approval execution, got wins=%d execCount=%d conflicts=%d",
			wins.Load(), sharedDB.execCount.Load(), conflicts.Load())
	}
}

func TestDBTamperingDetectedByDigestAndHMAC(t *testing.T) {
	sharedDB := newFakeApprovalSQLEngine()
	secret := strings.Repeat("z", 40)
	cfg := config.ApprovalsConfig{
		Enabled:            true,
		Backend:            "database",
		TableName:          "_cloudsql_edge_approvals",
		RequireSignedToken: true,
		TTL:                5 * time.Minute,
	}
	st := NewStoreWithBackend(cfg, NewSQLBackend(sharedDB, cfg.TableName), secret)
	ctx := context.Background()

	prop, err := st.Propose(ctx, "agent-acme", "rename_user", "UPDATE users SET name = $1 WHERE id = $2", []any{"Safe", 1}, nil, nil)
	if err != nil {
		t.Fatal(err)
	}

	// Simulate an attacker mutating sql_text directly in the database table!
	sharedDB.mu.Lock()
	sharedDB.rows[prop.ID]["sql_text"] = "DELETE FROM users"
	sharedDB.mu.Unlock()

	if _, err := st.Approve(ctx, prop.ID, "human-ops", prop.ApprovalToken, sharedDB, 100); !errors.Is(err, ErrInvalidApprovalToken) {
		t.Fatalf("expected DB-level SQL tampering to be caught with ErrInvalidApprovalToken, got %v", err)
	}
	if sharedDB.execCount.Load() != 0 {
		t.Fatalf("tampered SQL must NEVER execute!")
	}
}
