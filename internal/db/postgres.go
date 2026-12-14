package db

import (
	"context"
	"errors"
	"fmt"
	"net"
	"strings"
	"time"

	"cloud.google.com/go/cloudsqlconn"
	"github.com/aBITnav/cloudsql-edge/internal/config"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

type postgresEngine struct {
	cfg      config.DatabaseConfig
	primary  *pgxpool.Pool
	replica  *pgxpool.Pool
	dialer   *cloudsqlconn.Dialer
}

func openPostgres(ctx context.Context, cfg config.DatabaseConfig) (Engine, error) {
	var dialer *cloudsqlconn.Dialer
	if cfg.DirectDSN == "" || (cfg.ReadReplicaInstance != "" && cfg.ReadReplicaDSN == "") {
		d, err := cloudsqlconn.NewDialer(ctx, cloudSQLDialerOptions(cfg)...)
		if err != nil {
			return nil, fmt.Errorf("create cloudsql postgres dialer: %w", err)
		}
		dialer = d
	}

	primary, err := buildPGPool(ctx, cfg, cfg.DirectDSN, cfg.Instance, dialer)
	if err != nil {
		if dialer != nil {
			_ = dialer.Close()
		}
		return nil, fmt.Errorf("open primary postgres pool: %w", err)
	}

	var replica *pgxpool.Pool
	if cfg.ReadReplicaDSN != "" || cfg.ReadReplicaInstance != "" {
		replica, err = buildPGPool(ctx, cfg, cfg.ReadReplicaDSN, cfg.ReadReplicaInstance, dialer)
		if err != nil {
			primary.Close()
			if dialer != nil {
				_ = dialer.Close()
			}
			return nil, fmt.Errorf("open read-replica postgres pool: %w", err)
		}
	}

	return &postgresEngine{
		cfg:     cfg,
		primary: primary,
		replica: replica,
		dialer:  dialer,
	}, nil
}

func buildPGPool(ctx context.Context, cfg config.DatabaseConfig, directDSN, instance string, dialer *cloudsqlconn.Dialer) (*pgxpool.Pool, error) {
	dsn := directDSN
	if dsn == "" {
		sslMode := cfg.SSLMode
		if sslMode == "" {
			sslMode = "disable"
		}
		parts := []string{
			fmt.Sprintf("user=%s", pgQuoteConnVal(cfg.User)),
			fmt.Sprintf("dbname=%s", pgQuoteConnVal(cfg.Database)),
			fmt.Sprintf("sslmode=%s", sslMode),
		}
		if !cfg.IAMAuth && cfg.Password != "" {
			parts = append(parts, fmt.Sprintf("password=%s", pgQuoteConnVal(cfg.Password)))
		}
		dsn = strings.Join(parts, " ")
	}

	poolCfg, err := pgxpool.ParseConfig(dsn)
	if err != nil {
		return nil, fmt.Errorf("parse postgres config: %w", err)
	}
	if cfg.MaxOpenConns > 0 {
		poolCfg.MaxConns = cfg.MaxOpenConns
	}
	if cfg.MinIdleConns > 0 {
		poolCfg.MinConns = cfg.MinIdleConns
	}
	if cfg.MaxConnLifetime > 0 {
		poolCfg.MaxConnLifetime = cfg.MaxConnLifetime
	}
	if cfg.MaxConnIdleTime > 0 {
		poolCfg.MaxConnIdleTime = cfg.MaxConnIdleTime
	}
	if directDSN == "" && dialer != nil {
		inst := instance
		poolCfg.ConnConfig.DialFunc = func(ctx context.Context, _, _ string) (net.Conn, error) {
			return dialer.Dial(ctx, inst)
		}
	}

	connectCtx := ctx
	if cfg.ConnectTimeout > 0 {
		var cancel context.CancelFunc
		connectCtx, cancel = context.WithTimeout(ctx, cfg.ConnectTimeout)
		defer cancel()
	}
	return pgxpool.NewWithConfig(connectCtx, poolCfg)
}

func pgQuoteConnVal(s string) string {
	escaped := strings.ReplaceAll(s, `\`, `\\`)
	escaped = strings.ReplaceAll(escaped, `'`, `\'`)
	return "'" + escaped + "'"
}

func (e *postgresEngine) Dialect() config.EngineKind { return config.EnginePostgres }

func (e *postgresEngine) HasReadReplica() bool { return e.replica != nil }

func (e *postgresEngine) Query(ctx context.Context, sql string, params []any, opts QueryOptions) (*QueryResult, error) {
	pool := e.primary
	target := TargetPrimary
	if opts.Target == TargetReplica && e.replica != nil {
		pool = e.replica
		target = TargetReplica
	}

	if opts.ReadOnlyTx {
		tx, err := pool.BeginTx(ctx, pgx.TxOptions{AccessMode: pgx.ReadOnly})
		if err != nil {
			return nil, err
		}
		defer func() { _ = tx.Rollback(ctx) }()
		res, err := execPGQuery(ctx, tx, sql, params, opts, target)
		if err != nil {
			return nil, err
		}
		if err := tx.Commit(ctx); err != nil {
			return nil, err
		}
		return res, nil
	}

	return execPGQuery(ctx, pool, sql, params, opts, target)
}

type pgQuerier interface {
	Query(ctx context.Context, sql string, args ...any) (pgx.Rows, error)
}

func execPGQuery(ctx context.Context, q pgQuerier, sql string, params []any, opts QueryOptions, target QueryTarget) (*QueryResult, error) {
	start := time.Now()
	rows, err := q.Query(ctx, sql, params...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	fields := rows.FieldDescriptions()
	cols := make([]Column, len(fields))
	for i, fd := range fields {
		cols[i] = Column{
			Name:         fd.Name,
			OID:          fd.DataTypeOID,
			DatabaseType: pgOIDName(fd.DataTypeOID),
		}
	}

	maxRows := opts.MaxRows
	if maxRows <= 0 {
		maxRows = 1000
	}
	isArray := opts.RowFormat == RowFormatArray

	var objRows []map[string]any
	var arrRows [][]any
	if isArray {
		arrRows = make([][]any, 0)
	} else {
		objRows = make([]map[string]any, 0)
	}

	truncated := false
	rowCount := 0
	for rows.Next() {
		if rowCount >= maxRows {
			truncated = true
			break
		}
		vals, err := rows.Values()
		if err != nil {
			return nil, err
		}
		norm := make([]any, len(vals))
		for i, v := range vals {
			norm[i] = normalizeValue(v)
		}
		if isArray {
			arrRows = append(arrRows, norm)
		} else {
			m := make(map[string]any, len(cols))
			for i, col := range cols {
				m[col.Name] = norm[i]
			}
			objRows = append(objRows, m)
		}
		rowCount++
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}

	tag := rows.CommandTag()
	res := &QueryResult{
		Columns:      cols,
		RowCount:     rowCount,
		RowsAffected: tag.RowsAffected(),
		Truncated:    truncated,
		DurationMS:   float64(time.Since(start).Microseconds()) / 1000.0,
		Target:       target,
		CommandTag:   tag.String(),
	}
	if isArray {
		res.ArrayRows = arrRows
	} else {
		res.Rows = objRows
	}
	return res, nil
}

func (e *postgresEngine) BeginTx(ctx context.Context, opts TxOptions) (Tx, error) {
	pgOpts := pgx.TxOptions{}
	if opts.ReadOnly {
		pgOpts.AccessMode = pgx.ReadOnly
	}
	switch strings.ToLower(opts.Isolation) {
	case "", "read_committed":
		pgOpts.IsoLevel = pgx.ReadCommitted
	case "repeatable_read":
		pgOpts.IsoLevel = pgx.RepeatableRead
	case "serializable":
		pgOpts.IsoLevel = pgx.Serializable
	default:
		return nil, fmt.Errorf("unsupported isolation level %q", opts.Isolation)
	}

	pool := e.primary
	target := TargetPrimary
	if opts.ReadOnly && e.replica != nil {
		pool = e.replica
		target = TargetReplica
	}
	tx, err := pool.BeginTx(ctx, pgOpts)
	if err != nil {
		return nil, err
	}
	return &postgresTx{tx: tx, target: target}, nil
}

type postgresTx struct {
	tx     pgx.Tx
	target QueryTarget
}

func (t *postgresTx) Query(ctx context.Context, sql string, params []any, opts QueryOptions) (*QueryResult, error) {
	return execPGQuery(ctx, t.tx, sql, params, opts, t.target)
}

func (t *postgresTx) Commit(ctx context.Context) error   { return t.tx.Commit(ctx) }
func (t *postgresTx) Rollback(ctx context.Context) error { return t.tx.Rollback(ctx) }

func (e *postgresEngine) SchemaOverview(ctx context.Context) ([]SchemaTable, error) {
	const q = `
SELECT
  t.table_schema,
  t.table_name,
  t.table_type,
  COALESCE(c.reltuples::bigint, 0) AS estimated_rows,
  COALESCE(obj_description(c.oid, 'pg_class'), '') AS comment
FROM information_schema.tables t
LEFT JOIN pg_namespace n ON n.nspname = t.table_schema
LEFT JOIN pg_class c ON c.relnamespace = n.oid AND c.relname = t.table_name
WHERE t.table_schema NOT IN ('pg_catalog', 'information_schema')
ORDER BY t.table_schema, t.table_name
LIMIT 500`
	pool := e.primary
	if e.replica != nil {
		pool = e.replica
	}
	rows, err := pool.Query(ctx, q)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var out []SchemaTable
	for rows.Next() {
		var st SchemaTable
		if err := rows.Scan(&st.Schema, &st.Name, &st.Type, &st.EstimatedRows, &st.Comment); err != nil {
			return nil, err
		}
		out = append(out, st)
	}
	return out, rows.Err()
}

func (e *postgresEngine) DescribeTable(ctx context.Context, schema, table string) ([]SchemaColumn, error) {
	if schema == "" {
		schema = "public"
	}
	const q = `
SELECT
  c.column_name,
  c.data_type,
  (c.is_nullable = 'YES') AS is_nullable,
  COALESCE(c.column_default, '') AS default_value,
  EXISTS (
    SELECT 1
    FROM information_schema.table_constraints tc
    JOIN information_schema.key_column_usage kcu
      ON tc.constraint_name = kcu.constraint_name AND tc.table_schema = kcu.table_schema
    WHERE tc.constraint_type = 'PRIMARY KEY'
      AND tc.table_schema = c.table_schema
      AND tc.table_name = c.table_name
      AND kcu.column_name = c.column_name
  ) AS is_pk
FROM information_schema.columns c
WHERE c.table_schema = $1 AND c.table_name = $2
ORDER BY c.ordinal_position`
	pool := e.primary
	if e.replica != nil {
		pool = e.replica
	}
	rows, err := pool.Query(ctx, q, schema, table)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var cols []SchemaColumn
	for rows.Next() {
		var col SchemaColumn
		if err := rows.Scan(&col.Name, &col.DataType, &col.IsNullable, &col.DefaultValue, &col.IsPrimaryKey); err != nil {
			return nil, err
		}
		cols = append(cols, col)
	}
	return cols, rows.Err()
}

func (e *postgresEngine) Ping(ctx context.Context) error {
	return e.primary.Ping(ctx)
}

func (e *postgresEngine) Stats() PoolStats {
	ps := e.primary.Stat()
	out := PoolStats{
		PrimaryOpen:  ps.TotalConns(),
		PrimaryIdle:  ps.IdleConns(),
		PrimaryInUse: ps.AcquiredConns(),
		PrimaryMax:   ps.MaxConns(),
	}
	if e.replica != nil {
		rs := e.replica.Stat()
		out.ReplicaOpen = rs.TotalConns()
		out.ReplicaIdle = rs.IdleConns()
		out.ReplicaInUse = rs.AcquiredConns()
		out.ReplicaMax = rs.MaxConns()
	}
	return out
}

func (e *postgresEngine) DialRaw(ctx context.Context) (net.Conn, error) {
	if e.dialer != nil && e.cfg.Instance != "" {
		return e.dialer.Dial(ctx, e.cfg.Instance)
	}
	if e.cfg.DirectDSN != "" {
		pc, err := pgx.ParseConfig(e.cfg.DirectDSN)
		if err != nil {
			return nil, err
		}
		addr := net.JoinHostPort(pc.Host, fmt.Sprintf("%d", pc.Port))
		var d net.Dialer
		return d.DialContext(ctx, "tcp", addr)
	}
	return nil, errors.New("no raw dial target configured")
}

func (e *postgresEngine) Close() error {
	e.primary.Close()
	if e.replica != nil {
		e.replica.Close()
	}
	if e.dialer != nil {
		return e.dialer.Close()
	}
	return nil
}

func pgOIDName(oid uint32) string {
	switch oid {
	case 16:
		return "bool"
	case 17:
		return "bytea"
	case 20:
		return "int8"
	case 21:
		return "int2"
	case 23:
		return "int4"
	case 25:
		return "text"
	case 114:
		return "json"
	case 700:
		return "float4"
	case 701:
		return "float8"
	case 1043:
		return "varchar"
	case 1082:
		return "date"
	case 1114:
		return "timestamp"
	case 1184:
		return "timestamptz"
	case 1700:
		return "numeric"
	case 2950:
		return "uuid"
	case 3802:
		return "jsonb"
	default:
		return fmt.Sprintf("oid:%d", oid)
	}
}
