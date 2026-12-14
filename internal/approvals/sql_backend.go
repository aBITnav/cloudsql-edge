package approvals

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"sync"
	"time"

	"github.com/aBITnav/cloudsql-edge/internal/config"
	"github.com/aBITnav/cloudsql-edge/internal/db"
)

// SQLBackend persists 2-phase human approval proposals directly in Cloud SQL
// (`_cloudsql_edge_approvals` by default), enabling race-proof multi-replica Cloud Run
// approval workflows with zero external Redis/Firestore dependencies.
type SQLBackend struct {
	engine    db.Engine
	tableName string
	isMySQL   bool

	initOnce sync.Once
	initErr  error
}

// NewSQLBackend creates a Cloud SQL-backed multi-replica approval store.
func NewSQLBackend(engine db.Engine, tableName string) *SQLBackend {
	if tableName == "" {
		tableName = "_cloudsql_edge_approvals"
	}
	return &SQLBackend{
		engine:    engine,
		tableName: tableName,
		isMySQL:   engine.Dialect() == config.EngineMySQL,
	}
}

// EnsureSchema idempotently creates the `_cloudsql_edge_approvals` table.
func (b *SQLBackend) EnsureSchema(ctx context.Context) error {
	b.initOnce.Do(func() {
		var ddl string
		if b.isMySQL {
			ddl = fmt.Sprintf(`
CREATE TABLE IF NOT EXISTS %s (
  approval_id VARCHAR(64) PRIMARY KEY,
  status VARCHAR(24) NOT NULL,
  tool_name VARCHAR(128) NOT NULL DEFAULT '',
  requested_by VARCHAR(255) NOT NULL,
  resolved_by VARCHAR(255) NOT NULL DEFAULT '',
  reject_reason TEXT,
  sql_text TEXT NOT NULL,
  params_json JSON,
  session_vars_json JSON,
  digest VARCHAR(128) NOT NULL,
  dry_run_preview_json JSON,
  exec_result_json JSON,
  created_at DATETIME(6) NOT NULL,
  expires_at DATETIME(6) NOT NULL,
  resolved_at DATETIME(6) NULL,
  INDEX idx_%s_status_exp (status, expires_at)
)`, b.tableName, sanitizeIndexSuffix(b.tableName))
		} else {
			ddl = fmt.Sprintf(`
CREATE TABLE IF NOT EXISTS %s (
  approval_id TEXT PRIMARY KEY,
  status TEXT NOT NULL,
  tool_name TEXT NOT NULL DEFAULT '',
  requested_by TEXT NOT NULL,
  resolved_by TEXT NOT NULL DEFAULT '',
  reject_reason TEXT NOT NULL DEFAULT '',
  sql_text TEXT NOT NULL,
  params_json JSONB,
  session_vars_json JSONB,
  digest TEXT NOT NULL,
  dry_run_preview_json JSONB,
  exec_result_json JSONB,
  created_at TIMESTAMPTZ NOT NULL,
  expires_at TIMESTAMPTZ NOT NULL,
  resolved_at TIMESTAMPTZ
)`, b.tableName)
		}
		_, b.initErr = b.engine.Query(ctx, ddl, nil, db.QueryOptions{Target: db.TargetPrimary})
		if b.initErr == nil && !b.isMySQL {
			idxSQL := fmt.Sprintf("CREATE INDEX IF NOT EXISTS idx_%s_status_exp ON %s (status, expires_at)", sanitizeIndexSuffix(b.tableName), b.tableName)
			_, _ = b.engine.Query(ctx, idxSQL, nil, db.QueryOptions{Target: db.TargetPrimary})
		}
	})
	return b.initErr
}

func (b *SQLBackend) Insert(ctx context.Context, p *Proposal, maxPending int) error {
	if err := b.EnsureSchema(ctx); err != nil {
		return err
	}
	if maxPending > 0 && b.PendingCount(ctx, time.Now().UTC()) >= maxPending {
		return ErrApprovalCapacity
	}

	paramsJSON, _ := json.Marshal(p.Params)
	varsJSON, _ := json.Marshal(p.SessionVars)
	previewJSON, _ := json.Marshal(p.DryRunPreview)

	query := fmt.Sprintf(`
INSERT INTO %s (
  approval_id, status, tool_name, requested_by, sql_text,
  params_json, session_vars_json, digest, dry_run_preview_json,
  created_at, expires_at
) VALUES (%s)`, b.tableName, b.placeholders(11))

	_, err := b.engine.Query(ctx, query, []any{
		p.ID, string(p.Status), p.ToolName, p.RequestedBy, p.SQL,
		string(paramsJSON), string(varsJSON), p.Digest, string(previewJSON),
		p.CreatedAt.UTC(), p.ExpiresAt.UTC(),
	}, db.QueryOptions{Target: db.TargetPrimary})
	return err
}

func (b *SQLBackend) Get(ctx context.Context, id string, now time.Time) (*Proposal, error) {
	if err := b.EnsureSchema(ctx); err != nil {
		return nil, err
	}
	query := fmt.Sprintf(`
SELECT approval_id, status, tool_name, requested_by, resolved_by, reject_reason,
       sql_text, params_json, session_vars_json, digest, dry_run_preview_json,
       exec_result_json, created_at, expires_at, resolved_at
FROM %s WHERE approval_id = %s`, b.tableName, b.ph(1))

	res, err := b.engine.Query(ctx, query, []any{id}, db.QueryOptions{MaxRows: 1, RowFormat: db.RowFormatObject, Target: db.TargetPrimary})
	if err != nil {
		return nil, err
	}
	if len(res.Rows) == 0 {
		return nil, ErrApprovalNotFound
	}
	p := decodeRowToProposal(res.Rows[0], now)
	return p, nil
}

func (b *SQLBackend) List(ctx context.Context, status Status, now time.Time) ([]*Proposal, error) {
	if err := b.EnsureSchema(ctx); err != nil {
		return nil, err
	}
	var query string
	var args []any
	if status != "" {
		query = fmt.Sprintf(`
SELECT approval_id, status, tool_name, requested_by, resolved_by, reject_reason,
       sql_text, params_json, session_vars_json, digest, dry_run_preview_json,
       exec_result_json, created_at, expires_at, resolved_at
FROM %s WHERE status = %s ORDER BY created_at DESC LIMIT 200`, b.tableName, b.ph(1))
		args = []any{string(status)}
	} else {
		query = fmt.Sprintf(`
SELECT approval_id, status, tool_name, requested_by, resolved_by, reject_reason,
       sql_text, params_json, session_vars_json, digest, dry_run_preview_json,
       exec_result_json, created_at, expires_at, resolved_at
FROM %s ORDER BY created_at DESC LIMIT 200`, b.tableName)
	}

	res, err := b.engine.Query(ctx, query, args, db.QueryOptions{MaxRows: 200, RowFormat: db.RowFormatObject, Target: db.TargetPrimary})
	if err != nil {
		return nil, err
	}
	out := make([]*Proposal, 0, len(res.Rows))
	for _, r := range res.Rows {
		p := decodeRowToProposal(r, now)
		if status != "" && p.Status != status {
			continue
		}
		out = append(out, p)
	}
	return out, nil
}

// ClaimForApprove performs an atomic conditional UPDATE so at most ONE Cloud Run replica
// can ever approve and execute a pending proposal under concurrency.
func (b *SQLBackend) ClaimForApprove(ctx context.Context, id, approver string, now time.Time) (*Proposal, error) {
	if err := b.EnsureSchema(ctx); err != nil {
		return nil, err
	}
	upd := fmt.Sprintf(`
UPDATE %s
SET status = %s, resolved_by = %s, resolved_at = %s
WHERE approval_id = %s AND status = %s AND expires_at > %s`,
		b.tableName, b.ph(1), b.ph(2), b.ph(3), b.ph(4), b.ph(5), b.ph(6))

	res, err := b.engine.Query(ctx, upd, []any{
		string(StatusApproved), approver, now.UTC(), id, string(StatusPending), now.UTC(),
	}, db.QueryOptions{Target: db.TargetPrimary})
	if err != nil {
		return nil, err
	}
	if res.RowsAffected == 0 {
		// Distinguish not-found vs already-resolved/expired.
		existing, gErr := b.Get(ctx, id, now)
		if gErr != nil {
			return nil, ErrApprovalNotFound
		}
		if existing.Status == StatusExpired {
			return nil, ErrApprovalNotFound
		}
		return nil, ErrApprovalResolved
	}
	return b.Get(ctx, id, now)
}

func (b *SQLBackend) ClaimForRevert(ctx context.Context, id, reverter string, now time.Time) (*Proposal, error) {
	if err := b.EnsureSchema(ctx); err != nil {
		return nil, err
	}
	upd := fmt.Sprintf(`
UPDATE %s
SET status = %s, resolved_by = %s, resolved_at = %s
WHERE approval_id = %s AND status = %s`,
		b.tableName, b.ph(1), b.ph(2), b.ph(3), b.ph(4), b.ph(5))
	res, err := b.engine.Query(ctx, upd, []any{
		string(StatusReverted), reverter, now.UTC(), id, string(StatusApproved),
	}, db.QueryOptions{Target: db.TargetPrimary})
	if err != nil {
		return nil, err
	}
	if res.RowsAffected == 0 {
		if _, gErr := b.Get(ctx, id, now); gErr != nil {
			return nil, ErrApprovalNotFound
		}
		return nil, ErrRevertUnsupported
	}
	return b.Get(ctx, id, now)
}

func (b *SQLBackend) SaveOutcome(ctx context.Context, id string, status Status, rejectReason string, res *db.QueryResult) error {
	if err := b.EnsureSchema(ctx); err != nil {
		return err
	}
	resJSON, _ := json.Marshal(res)
	upd := fmt.Sprintf(`
UPDATE %s SET status = %s, reject_reason = %s, exec_result_json = %s WHERE approval_id = %s`,
		b.tableName, b.ph(1), b.ph(2), b.ph(3), b.ph(4))
	_, err := b.engine.Query(ctx, upd, []any{string(status), rejectReason, string(resJSON), id}, db.QueryOptions{Target: db.TargetPrimary})
	return err
}

func (b *SQLBackend) SaveRevertOutcome(_ context.Context, _ string, _, _ *db.QueryResult) error {
	return nil
}

func (b *SQLBackend) Reject(ctx context.Context, id, rejector, reason string, now time.Time) (*Proposal, error) {
	if err := b.EnsureSchema(ctx); err != nil {
		return nil, err
	}
	upd := fmt.Sprintf(`
UPDATE %s
SET status = %s, resolved_by = %s, reject_reason = %s, resolved_at = %s
WHERE approval_id = %s AND status = %s`,
		b.tableName, b.ph(1), b.ph(2), b.ph(3), b.ph(4), b.ph(5), b.ph(6))
	res, err := b.engine.Query(ctx, upd, []any{
		string(StatusRejected), rejector, reason, now.UTC(), id, string(StatusPending),
	}, db.QueryOptions{Target: db.TargetPrimary})
	if err != nil {
		return nil, err
	}
	if res.RowsAffected == 0 {
		if _, gErr := b.Get(ctx, id, now); gErr != nil {
			return nil, ErrApprovalNotFound
		}
		return nil, ErrApprovalResolved
	}
	return b.Get(ctx, id, now)
}

func (b *SQLBackend) PendingCount(ctx context.Context, now time.Time) int {
	if err := b.EnsureSchema(ctx); err != nil {
		return 0
	}
	q := fmt.Sprintf("SELECT COUNT(*) AS cnt FROM %s WHERE status = %s AND expires_at > %s", b.tableName, b.ph(1), b.ph(2))
	res, err := b.engine.Query(ctx, q, []any{string(StatusPending), now.UTC()}, db.QueryOptions{MaxRows: 1, RowFormat: db.RowFormatObject, Target: db.TargetPrimary})
	if err != nil || len(res.Rows) == 0 {
		return 0
	}
	switch v := res.Rows[0]["cnt"].(type) {
	case int64:
		return int(v)
	case int:
		return v
	case float64:
		return int(v)
	default:
		return 0
	}
}

func (b *SQLBackend) ph(n int) string {
	if b.isMySQL {
		return "?"
	}
	return fmt.Sprintf("$%d", n)
}

func (b *SQLBackend) placeholders(count int) string {
	parts := make([]string, count)
	for i := 1; i <= count; i++ {
		parts[i-1] = b.ph(i)
	}
	return strings.Join(parts, ", ")
}

func sanitizeIndexSuffix(table string) string {
	return strings.ReplaceAll(table, ".", "_")
}

func decodeRowToProposal(r map[string]any, now time.Time) *Proposal {
	p := &Proposal{
		ID:           asString(r["approval_id"]),
		Status:       Status(asString(r["status"])),
		ToolName:     asString(r["tool_name"]),
		RequestedBy:  asString(r["requested_by"]),
		ResolvedBy:   asString(r["resolved_by"]),
		RejectReason: asString(r["reject_reason"]),
		SQL:          asString(r["sql_text"]),
		Digest:       asString(r["digest"]),
		CreatedAt:    parseTimeVal(r["created_at"]),
		ExpiresAt:    parseTimeVal(r["expires_at"]),
	}
	if rt := parseTimeVal(r["resolved_at"]); !rt.IsZero() {
		p.ResolvedAt = &rt
	}
	if raw := asJSONBytes(r["params_json"]); len(raw) > 0 {
		_ = json.Unmarshal(raw, &p.Params)
	}
	if raw := asJSONBytes(r["session_vars_json"]); len(raw) > 0 {
		_ = json.Unmarshal(raw, &p.SessionVars)
	}
	if raw := asJSONBytes(r["dry_run_preview_json"]); len(raw) > 0 {
		var dr db.QueryResult
		if json.Unmarshal(raw, &dr) == nil {
			p.DryRunPreview = &dr
		}
	}
	if raw := asJSONBytes(r["exec_result_json"]); len(raw) > 0 {
		var er db.QueryResult
		if json.Unmarshal(raw, &er) == nil && (er.RowCount > 0 || er.RowsAffected > 0 || er.CommandTag != "") {
			p.ExecResult = &er
		}
	}
	if p.Status == StatusPending && !p.ExpiresAt.IsZero() && now.After(p.ExpiresAt) {
		p.Status = StatusExpired
	}
	return p
}

func asString(v any) string {
	if v == nil {
		return ""
	}
	return fmt.Sprint(v)
}

func asJSONBytes(v any) []byte {
	switch x := v.(type) {
	case nil:
		return nil
	case string:
		return []byte(x)
	case []byte:
		return x
	default:
		b, _ := json.Marshal(x)
		return b
	}
}

func parseTimeVal(v any) time.Time {
	switch x := v.(type) {
	case time.Time:
		return x.UTC()
	case string:
		if t, err := time.Parse(time.RFC3339Nano, x); err == nil {
			return t.UTC()
		}
		if t, err := time.Parse(time.RFC3339, x); err == nil {
			return t.UTC()
		}
	}
	return time.Time{}
}
