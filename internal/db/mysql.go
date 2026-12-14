package db

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"net"
	"strings"
	"time"

	"cloud.google.com/go/cloudsqlconn"
	"github.com/aBITnav/cloudsql-edge/internal/config"
	"github.com/go-sql-driver/mysql"
	"github.com/google/uuid"
)

type mysqlEngine struct {
	cfg     config.DatabaseConfig
	primary *sql.DB
	replica *sql.DB
	dialer  *cloudsqlconn.Dialer
}

func openMySQL(ctx context.Context, cfg config.DatabaseConfig) (Engine, error) {
	var dialer *cloudsqlconn.Dialer
	if cfg.DirectDSN == "" || (cfg.ReadReplicaInstance != "" && cfg.ReadReplicaDSN == "") {
		d, err := cloudsqlconn.NewDialer(ctx, cloudSQLDialerOptions(cfg)...)
		if err != nil {
			return nil, fmt.Errorf("create cloudsql mysql dialer: %w", err)
		}
		dialer = d
	}

	primary, err := buildMySQLPool(cfg, cfg.DirectDSN, cfg.Instance, dialer)
	if err != nil {
		if dialer != nil {
			_ = dialer.Close()
		}
		return nil, fmt.Errorf("open primary mysql pool: %w", err)
	}

	var replica *sql.DB
	if cfg.ReadReplicaDSN != "" || cfg.ReadReplicaInstance != "" {
		replica, err = buildMySQLPool(cfg, cfg.ReadReplicaDSN, cfg.ReadReplicaInstance, dialer)
		if err != nil {
			_ = primary.Close()
			if dialer != nil {
				_ = dialer.Close()
			}
			return nil, fmt.Errorf("open read-replica mysql pool: %w", err)
		}
	}

	return &mysqlEngine{
		cfg:     cfg,
		primary: primary,
		replica: replica,
		dialer:  dialer,
	}, nil
}

func buildMySQLPool(cfg config.DatabaseConfig, directDSN, instance string, dialer *cloudsqlconn.Dialer) (*sql.DB, error) {
	dsn := directDSN
	if dsn == "" {
		netName := "cloudsql-edge-" + uuid.NewString()
		inst := instance
		mysql.RegisterDialContext(netName, func(ctx context.Context, _ string) (net.Conn, error) {
			return dialer.Dial(ctx, inst)
		})
		mc := mysql.NewConfig()
		mc.User = cfg.User
		if !cfg.IAMAuth {
			mc.Passwd = cfg.Password
		} else {
			mc.AllowCleartextPasswords = true
		}
		mc.Net = netName
		mc.Addr = instance
		mc.DBName = cfg.Database
		mc.ParseTime = true
		mc.MultiStatements = false
		dsn = mc.FormatDSN()
	}

	dbPool, err := sql.Open("mysql", dsn)
	if err != nil {
		return nil, err
	}
	if cfg.MaxOpenConns > 0 {
		dbPool.SetMaxOpenConns(int(cfg.MaxOpenConns))
	}
	if cfg.MinIdleConns > 0 {
		dbPool.SetMaxIdleConns(int(cfg.MinIdleConns))
	}
	if cfg.MaxConnLifetime > 0 {
		dbPool.SetConnMaxLifetime(cfg.MaxConnLifetime)
	}
	if cfg.MaxConnIdleTime > 0 {
		dbPool.SetConnMaxIdleTime(cfg.MaxConnIdleTime)
	}
	return dbPool, nil
}

func (e *mysqlEngine) Dialect() config.EngineKind { return config.EngineMySQL }
func (e *mysqlEngine) HasReadReplica() bool       { return e.replica != nil }

func (e *mysqlEngine) Query(ctx context.Context, query string, params []any, opts QueryOptions) (*QueryResult, error) {
	pool := e.primary
	target := TargetPrimary
	if opts.Target == TargetReplica && e.replica != nil {
		pool = e.replica
		target = TargetReplica
	}
	if opts.ReadOnlyTx {
		tx, err := pool.BeginTx(ctx, &sql.TxOptions{ReadOnly: true})
		if err != nil {
			return nil, err
		}
		defer func() { _ = tx.Rollback() }()
		res, err := execSQLQuery(ctx, tx, query, params, opts, target)
		if err != nil {
			return nil, err
		}
		if err := tx.Commit(); err != nil {
			return nil, err
		}
		return res, nil
	}
	return execSQLQuery(ctx, pool, query, params, opts, target)
}

type stdSQLQuerier interface {
	QueryContext(ctx context.Context, query string, args ...any) (*sql.Rows, error)
	ExecContext(ctx context.Context, query string, args ...any) (sql.Result, error)
}

func execSQLQuery(ctx context.Context, q stdSQLQuerier, query string, params []any, opts QueryOptions, target QueryTarget) (*QueryResult, error) {
	start := time.Now()
	trimmed := strings.ToUpper(strings.TrimSpace(query))
	returnsRows := strings.HasPrefix(trimmed, "SELECT") ||
		strings.HasPrefix(trimmed, "WITH") ||
		strings.HasPrefix(trimmed, "SHOW") ||
		strings.HasPrefix(trimmed, "DESCRIBE") ||
		strings.HasPrefix(trimmed, "DESC") ||
		strings.HasPrefix(trimmed, "EXPLAIN")

	if !returnsRows {
		execRes, err := q.ExecContext(ctx, query, params...)
		if err != nil {
			return nil, err
		}
		affected, _ := execRes.RowsAffected()
		res := &QueryResult{
			Columns:      []Column{},
			RowCount:     0,
			RowsAffected: affected,
			DurationMS:   float64(time.Since(start).Microseconds()) / 1000.0,
			Target:       target,
		}
		if opts.RowFormat == RowFormatArray {
			res.ArrayRows = [][]any{}
		} else {
			res.Rows = []map[string]any{}
		}
		return res, nil
	}

	rows, err := q.QueryContext(ctx, query, params...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	colTypes, err := rows.ColumnTypes()
	if err != nil {
		return nil, err
	}
	cols := make([]Column, len(colTypes))
	for i, ct := range colTypes {
		nullable, ok := ct.Nullable()
		var nullPtr *bool
		if ok {
			nullPtr = &nullable
		}
		cols[i] = Column{
			Name:         ct.Name(),
			DatabaseType: ct.DatabaseTypeName(),
			Nullable:     nullPtr,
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
	rawVals := make([]any, len(cols))
	scanPtrs := make([]any, len(cols))
	for i := range rawVals {
		scanPtrs[i] = &rawVals[i]
	}

	for rows.Next() {
		if rowCount >= maxRows {
			truncated = true
			break
		}
		if err := rows.Scan(scanPtrs...); err != nil {
			return nil, err
		}
		norm := make([]any, len(cols))
		for i, v := range rawVals {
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

	res := &QueryResult{
		Columns:    cols,
		RowCount:   rowCount,
		Truncated:  truncated,
		DurationMS: float64(time.Since(start).Microseconds()) / 1000.0,
		Target:     target,
	}
	if isArray {
		res.ArrayRows = arrRows
	} else {
		res.Rows = objRows
	}
	return res, nil
}

func (e *mysqlEngine) BeginTx(ctx context.Context, opts TxOptions) (Tx, error) {
	sqlOpts := &sql.TxOptions{ReadOnly: opts.ReadOnly}
	switch strings.ToLower(opts.Isolation) {
	case "", "read_committed":
		sqlOpts.Isolation = sql.LevelReadCommitted
	case "repeatable_read":
		sqlOpts.Isolation = sql.LevelRepeatableRead
	case "serializable":
		sqlOpts.Isolation = sql.LevelSerializable
	default:
		return nil, fmt.Errorf("unsupported isolation level %q", opts.Isolation)
	}
	pool := e.primary
	target := TargetPrimary
	if opts.ReadOnly && e.replica != nil {
		pool = e.replica
		target = TargetReplica
	}
	tx, err := pool.BeginTx(ctx, sqlOpts)
	if err != nil {
		return nil, err
	}
	return &mysqlTx{tx: tx, target: target}, nil
}

type mysqlTx struct {
	tx     *sql.Tx
	target QueryTarget
}

func (t *mysqlTx) Query(ctx context.Context, query string, params []any, opts QueryOptions) (*QueryResult, error) {
	return execSQLQuery(ctx, t.tx, query, params, opts, t.target)
}

func (t *mysqlTx) Commit(_ context.Context) error   { return t.tx.Commit() }
func (t *mysqlTx) Rollback(_ context.Context) error { return t.tx.Rollback() }

func (e *mysqlEngine) SchemaOverview(ctx context.Context) ([]SchemaTable, error) {
	const q = `
SELECT table_schema, table_name, table_type, COALESCE(table_rows, 0), COALESCE(table_comment, '')
FROM information_schema.tables
WHERE table_schema = DATABASE()
ORDER BY table_name
LIMIT 500`
	pool := e.primary
	if e.replica != nil {
		pool = e.replica
	}
	rows, err := pool.QueryContext(ctx, q)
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

func (e *mysqlEngine) DescribeTable(ctx context.Context, schema, table string) ([]SchemaColumn, error) {
	const q = `
SELECT column_name, data_type, (is_nullable = 'YES'), COALESCE(column_default, ''), (column_key = 'PRI')
FROM information_schema.columns
WHERE table_schema = COALESCE(NULLIF(?, ''), DATABASE()) AND table_name = ?
ORDER BY ordinal_position`
	pool := e.primary
	if e.replica != nil {
		pool = e.replica
	}
	rows, err := pool.QueryContext(ctx, q, schema, table)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var cols []SchemaColumn
	for rows.Next() {
		var c SchemaColumn
		if err := rows.Scan(&c.Name, &c.DataType, &c.IsNullable, &c.DefaultValue, &c.IsPrimaryKey); err != nil {
			return nil, err
		}
		cols = append(cols, c)
	}
	return cols, rows.Err()
}

func (e *mysqlEngine) Ping(ctx context.Context) error {
	return e.primary.PingContext(ctx)
}

func (e *mysqlEngine) Stats() PoolStats {
	ps := e.primary.Stats()
	out := PoolStats{
		PrimaryOpen:  int32(ps.OpenConnections),
		PrimaryIdle:  int32(ps.Idle),
		PrimaryInUse: int32(ps.InUse),
		PrimaryMax:   int32(ps.MaxOpenConnections),
	}
	if e.replica != nil {
		rs := e.replica.Stats()
		out.ReplicaOpen = int32(rs.OpenConnections)
		out.ReplicaIdle = int32(rs.Idle)
		out.ReplicaInUse = int32(rs.InUse)
		out.ReplicaMax = int32(rs.MaxOpenConnections)
	}
	return out
}

func (e *mysqlEngine) DialRaw(ctx context.Context) (net.Conn, error) {
	if e.dialer != nil && e.cfg.Instance != "" {
		return e.dialer.Dial(ctx, e.cfg.Instance)
	}
	if e.cfg.DirectDSN != "" {
		mc, err := mysql.ParseDSN(e.cfg.DirectDSN)
		if err != nil {
			return nil, err
		}
		var d net.Dialer
		return d.DialContext(ctx, "tcp", mc.Addr)
	}
	return nil, errors.New("no raw dial target configured")
}

func (e *mysqlEngine) Close() error {
	var errs []error
	if err := e.primary.Close(); err != nil {
		errs = append(errs, err)
	}
	if e.replica != nil {
		if err := e.replica.Close(); err != nil {
			errs = append(errs, err)
		}
	}
	if e.dialer != nil {
		if err := e.dialer.Close(); err != nil {
			errs = append(errs, err)
		}
	}
	return errors.Join(errs...)
}
