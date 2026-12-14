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
	"github.com/aBITnav/cloudsql-edge/internal/multicloud"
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
	isMultiCloudHost := (cfg.Provider == config.ProviderAWS || cfg.Provider == config.ProviderAzure) && cfg.Host != ""
	var dialer *cloudsqlconn.Dialer
	if !isMultiCloudHost && (cfg.DirectDSN == "" || (cfg.ReadReplicaInstance != "" && cfg.ReadReplicaDSN == "")) {
		d, err := cloudsqlconn.NewDialer(ctx, cloudSQLDialerOptions(cfg)...)
		if err != nil {
			return nil, fmt.Errorf("create cloudsql mysql dialer: %w", err)
		}
		dialer = d
	}

	primary, err := buildMySQLPool(ctx, cfg, cfg.DirectDSN, cfg.Instance, dialer)
	if err != nil {
		if dialer != nil {
			_ = dialer.Close()
		}
		return nil, fmt.Errorf("open primary mysql pool: %w", err)
	}

	var replica *sql.DB
	if cfg.ReadReplicaDSN != "" || cfg.ReadReplicaInstance != "" {
		replica, err = buildMySQLPool(ctx, cfg, cfg.ReadReplicaDSN, cfg.ReadReplicaInstance, dialer)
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

func buildMySQLPool(ctx context.Context, cfg config.DatabaseConfig, directDSN, instance string, dialer *cloudsqlconn.Dialer) (*sql.DB, error) {
	isMultiCloudHost := (cfg.Provider == config.ProviderAWS || cfg.Provider == config.ProviderAzure) && cfg.Host != ""
	dsn := directDSN
	if dsn == "" && isMultiCloudHost {
		port := cfg.Port
		if port <= 0 {
			port = 3306
		}
		mc := mysql.NewConfig()
		mc.User = cfg.User
		mc.Net = "tcp"
		mc.Addr = fmt.Sprintf("%s:%d", cfg.Host, port)
		mc.DBName = cfg.Database
		mc.ParseTime = true
		mc.MultiStatements = false
		mc.TLSConfig = "true"
		if cfg.IAMAuth {
			mc.AllowCleartextPasswords = true
			if cfg.Provider == config.ProviderAWS {
				creds, err := multicloud.ResolveAWSCredentials(ctx, multicloud.AWSCredentials{
					AccessKeyID:     cfg.AWSAccessKeyID,
					SecretAccessKey: cfg.AWSSecretAccessKey,
					SessionToken:    cfg.AWSSessionToken,
				}, nil)
				if err != nil {
					return nil, err
				}
				tok, err := multicloud.BuildAWSRDSIAMToken(cfg.Host, port, cfg.AWSRegion, cfg.User, creds, time.Now().UTC())
				if err != nil {
					return nil, err
				}
				mc.Passwd = tok
			} else if cfg.Provider == config.ProviderAzure {
				res := cfg.AzureResource
				if res == "" {
					res = multicloud.AzureOSSRDBMSResource
				}
				p := multicloud.NewAzureEntraTokenProvider(multicloud.AzureEntraConfig{
					TenantID:     cfg.AzureTenantID,
					ClientID:     cfg.AzureClientID,
					ClientSecret: cfg.AzureClientSecret,
					Resource:     res,
				}, nil)
				tok, err := p.Token(ctx)
				if err != nil {
					return nil, err
				}
				mc.Passwd = tok
			}
		} else {
			mc.Passwd = cfg.Password
		}
		dsn = mc.FormatDSN()
	} else if dsn == "" {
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

func (e *mysqlEngine) DryRun(ctx context.Context, query string, params []any, opts QueryOptions) (*QueryResult, error) {
	tx, err := e.primary.BeginTx(ctx, &sql.TxOptions{})
	if err != nil {
		return nil, err
	}
	defer func() { _ = tx.Rollback() }()
	res, err := execSQLQuery(ctx, tx, query, params, opts, TargetPrimary)
	if err != nil {
		return nil, err
	}
	_ = tx.Rollback()
	res.DryRun = true
	res.RolledBack = true
	return res, nil
}

func (e *mysqlEngine) ForeignKeys(ctx context.Context) ([]ForeignKey, error) {
	const q = `
SELECT constraint_name, table_schema, table_name, column_name,
       referenced_table_schema, referenced_table_name, referenced_column_name
FROM information_schema.key_column_usage
WHERE table_schema = DATABASE() AND referenced_table_name IS NOT NULL
ORDER BY table_name, column_name
LIMIT 1000`
	pool := e.primary
	if e.replica != nil {
		pool = e.replica
	}
	rows, err := pool.QueryContext(ctx, q)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []ForeignKey
	for rows.Next() {
		var fk ForeignKey
		if err := rows.Scan(&fk.ConstraintName, &fk.SourceSchema, &fk.SourceTable, &fk.SourceColumn, &fk.TargetSchema, &fk.TargetTable, &fk.TargetColumn); err != nil {
			return nil, err
		}
		out = append(out, fk)
	}
	return out, rows.Err()
}

func (e *mysqlEngine) SlowQueries(ctx context.Context, limit int) ([]SlowQueryDigest, error) {
	if limit <= 0 || limit > 50 {
		limit = 15
	}
	const q = `
SELECT LEFT(digest_text, 500), count_star,
       ROUND(avg_timer_wait / 1000000000, 2),
       ROUND(sum_timer_wait / 1000000000, 2),
       sum_rows_sent
FROM performance_schema.events_statements_summary_by_digest
WHERE schema_name = DATABASE()
ORDER BY sum_timer_wait DESC
LIMIT ?`
	rows, err := e.primary.QueryContext(ctx, q, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []SlowQueryDigest
	for rows.Next() {
		var d SlowQueryDigest
		if err := rows.Scan(&d.Query, &d.Calls, &d.MeanMS, &d.TotalMS, &d.Rows); err != nil {
			return nil, err
		}
		out = append(out, d)
	}
	return out, rows.Err()
}

func (e *mysqlEngine) HealthAdvisors(ctx context.Context) ([]AdvisorFinding, error) {
	var findings []AdvisorFinding
	const q = `
SELECT t.table_name
FROM information_schema.tables t
LEFT JOIN information_schema.table_constraints tc
  ON tc.table_schema = t.table_schema AND tc.table_name = t.table_name AND tc.constraint_type = 'PRIMARY KEY'
WHERE t.table_schema = DATABASE() AND t.table_type = 'BASE TABLE' AND tc.constraint_name IS NULL
LIMIT 25`
	if rows, err := e.primary.QueryContext(ctx, q); err == nil {
		for rows.Next() {
			var tbl string
			if rows.Scan(&tbl) == nil {
				findings = append(findings, AdvisorFinding{
					Category:       "schema",
					Severity:       "medium",
					Code:           "MISSING_PRIMARY_KEY",
					Object:         tbl,
					Title:          "Table lacks a PRIMARY KEY",
					Detail:         "InnoDB tables without primary keys hurt replication and clustered index performance.",
					Recommendation: fmt.Sprintf("Add an explicit PRIMARY KEY to `%s`.", tbl),
				})
			}
		}
		rows.Close()
	}
	return findings, nil
}

func (e *mysqlEngine) VectorSearch(_ context.Context, _ config.VectorCollectionConfig, _ VectorSearchRequest) ([]VectorMatch, error) {
	return nil, errors.New("pgvector hybrid search requires PostgreSQL engine")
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
