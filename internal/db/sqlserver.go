package db

import (
	"context"
	"database/sql"
	"database/sql/driver"
	"errors"
	"fmt"
	"net"
	"net/url"
	"strings"

	"cloud.google.com/go/cloudsqlconn"
	"github.com/aBITnav/cloudsql-edge/internal/config"
	"github.com/aBITnav/cloudsql-edge/internal/multicloud"
	mssql "github.com/microsoft/go-mssqldb"
)

type sqlServerEngine struct {
	cfg     config.DatabaseConfig
	primary *sql.DB
	replica *sql.DB
	dialer  *cloudsqlconn.Dialer
}

type cloudSQLMSSQLDialer struct {
	dialer   *cloudsqlconn.Dialer
	instance string
}

func (d cloudSQLMSSQLDialer) DialContext(ctx context.Context, _, _ string) (net.Conn, error) {
	return d.dialer.Dial(ctx, d.instance)
}

func openSQLServer(ctx context.Context, cfg config.DatabaseConfig) (Engine, error) {
	isMultiCloudHost := (cfg.Provider == config.ProviderAWS || cfg.Provider == config.ProviderAzure) && cfg.Host != ""
	var dialer *cloudsqlconn.Dialer
	if !isMultiCloudHost && (cfg.DirectDSN == "" || (cfg.ReadReplicaInstance != "" && cfg.ReadReplicaDSN == "")) {
		d, err := cloudsqlconn.NewDialer(ctx, cloudSQLDialerOptions(cfg)...)
		if err != nil {
			return nil, fmt.Errorf("create cloudsql sqlserver dialer: %w", err)
		}
		dialer = d
	}

	primary, err := buildSQLServerPool(ctx, cfg, cfg.DirectDSN, cfg.Instance, dialer)
	if err != nil {
		if dialer != nil {
			_ = dialer.Close()
		}
		return nil, fmt.Errorf("open primary sqlserver pool: %w", err)
	}

	var replica *sql.DB
	if cfg.ReadReplicaDSN != "" || cfg.ReadReplicaInstance != "" {
		replica, err = buildSQLServerPool(ctx, cfg, cfg.ReadReplicaDSN, cfg.ReadReplicaInstance, dialer)
		if err != nil {
			_ = primary.Close()
			if dialer != nil {
				_ = dialer.Close()
			}
			return nil, fmt.Errorf("open replica sqlserver pool: %w", err)
		}
	}

	return &sqlServerEngine{
		cfg:     cfg,
		primary: primary,
		replica: replica,
		dialer:  dialer,
	}, nil
}

func buildSQLServerPool(ctx context.Context, cfg config.DatabaseConfig, directDSN, instance string, dialer *cloudsqlconn.Dialer) (*sql.DB, error) {
	isMultiCloudHost := (cfg.Provider == config.ProviderAWS || cfg.Provider == config.ProviderAzure) && cfg.Host != ""
	dsn := directDSN
	if dsn == "" {
		port := cfg.Port
		if port <= 0 {
			port = 1433
		}
		host := "localhost"
		encrypt := "disable" // Cloud SQL connector wraps connection in mTLS 1.3
		if isMultiCloudHost {
			host = cfg.Host
			encrypt = "true"
		}
		u := &url.URL{
			Scheme: "sqlserver",
			Host:   fmt.Sprintf("%s:%d", host, port),
		}
		if !isMultiCloudHost || !cfg.IAMAuth {
			u.User = url.UserPassword(cfg.User, cfg.Password)
		}
		q := u.Query()
		q.Set("database", cfg.Database)
		q.Set("encrypt", encrypt)
		u.RawQuery = q.Encode()
		dsn = u.String()
	}

	var (
		connector driver.Connector
		err       error
	)
	if isMultiCloudHost && cfg.Provider == config.ProviderAzure && cfg.IAMAuth {
		res := cfg.AzureResource
		if res == "" {
			res = multicloud.AzureSQLResource
		}
		provider := multicloud.NewAzureEntraTokenProvider(multicloud.AzureEntraConfig{
			TenantID:     cfg.AzureTenantID,
			ClientID:     cfg.AzureClientID,
			ClientSecret: cfg.AzureClientSecret,
			Resource:     res,
		}, nil)
		connector, err = mssql.NewAccessTokenConnector(dsn, func() (string, error) {
			return provider.Token(ctx)
		})
	} else {
		msConn, cErr := mssql.NewConnector(dsn)
		if cErr == nil && directDSN == "" && !isMultiCloudHost && dialer != nil {
			msConn.Dialer = cloudSQLMSSQLDialer{dialer: dialer, instance: instance}
		}
		connector, err = msConn, cErr
	}
	if err != nil {
		return nil, err
	}

	pool := sql.OpenDB(connector)
	if cfg.MaxOpenConns > 0 {
		pool.SetMaxOpenConns(int(cfg.MaxOpenConns))
	}
	if cfg.MinIdleConns > 0 {
		pool.SetMaxIdleConns(int(cfg.MinIdleConns))
	}
	if cfg.MaxConnLifetime > 0 {
		pool.SetConnMaxLifetime(cfg.MaxConnLifetime)
	}
	if cfg.MaxConnIdleTime > 0 {
		pool.SetConnMaxIdleTime(cfg.MaxConnIdleTime)
	}
	return pool, nil
}

func (e *sqlServerEngine) Dialect() config.EngineKind { return config.EngineSQLServer }
func (e *sqlServerEngine) HasReadReplica() bool       { return e.replica != nil }

func (e *sqlServerEngine) Query(ctx context.Context, query string, params []any, opts QueryOptions) (*QueryResult, error) {
	pool := e.primary
	target := TargetPrimary
	if opts.Target == TargetReplica && e.replica != nil {
		pool = e.replica
		target = TargetReplica
	}
	if opts.ReadOnlyTx || len(opts.SessionVars) > 0 {
		tx, err := pool.BeginTx(ctx, &sql.TxOptions{ReadOnly: opts.ReadOnlyTx})
		if err != nil {
			return nil, err
		}
		defer func() { _ = tx.Rollback() }()
		for k, v := range opts.SessionVars {
			_, _ = tx.ExecContext(ctx, "EXEC sp_set_session_context @key = @p1, @value = @p2", k, v)
		}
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

func (e *sqlServerEngine) DryRun(ctx context.Context, query string, params []any, opts QueryOptions) (*QueryResult, error) {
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

func (e *sqlServerEngine) BeginTx(ctx context.Context, opts TxOptions) (Tx, error) {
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
	tx, err := e.primary.BeginTx(ctx, sqlOpts)
	if err != nil {
		return nil, err
	}
	for k, v := range opts.SessionVars {
		_, _ = tx.ExecContext(ctx, "EXEC sp_set_session_context @key = @p1, @value = @p2", k, v)
	}
	return &mysqlTx{tx: tx, target: TargetPrimary}, nil
}

func (e *sqlServerEngine) SchemaOverview(ctx context.Context) ([]SchemaTable, error) {
	const q = `
SELECT TOP 500 s.name, t.name, 'BASE TABLE', COALESCE(SUM(p.rows), 0)
FROM sys.tables t
JOIN sys.schemas s ON t.schema_id = s.schema_id
LEFT JOIN sys.partitions p ON t.object_id = p.object_id AND p.index_id IN (0, 1)
GROUP BY s.name, t.name
ORDER BY s.name, t.name`
	rows, err := e.primary.QueryContext(ctx, q)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []SchemaTable
	for rows.Next() {
		var st SchemaTable
		if err := rows.Scan(&st.Schema, &st.Name, &st.Type, &st.EstimatedRows); err != nil {
			return nil, err
		}
		out = append(out, st)
	}
	return out, rows.Err()
}

func (e *sqlServerEngine) DescribeTable(ctx context.Context, schema, table string) ([]SchemaColumn, error) {
	if schema == "" {
		schema = "dbo"
	}
	const q = `
SELECT c.COLUMN_NAME, c.DATA_TYPE, CASE WHEN c.IS_NULLABLE = 'YES' THEN 1 ELSE 0 END,
       COALESCE(c.COLUMN_DEFAULT, ''),
       CASE WHEN EXISTS (
         SELECT 1 FROM INFORMATION_SCHEMA.TABLE_CONSTRAINTS tc
         JOIN INFORMATION_SCHEMA.KEY_COLUMN_USAGE kcu ON tc.CONSTRAINT_NAME = kcu.CONSTRAINT_NAME
         WHERE tc.CONSTRAINT_TYPE = 'PRIMARY KEY'
           AND tc.TABLE_SCHEMA = c.TABLE_SCHEMA AND tc.TABLE_NAME = c.TABLE_NAME
           AND kcu.COLUMN_NAME = c.COLUMN_NAME
       ) THEN 1 ELSE 0 END
FROM INFORMATION_SCHEMA.COLUMNS c
WHERE c.TABLE_SCHEMA = @p1 AND c.TABLE_NAME = @p2
ORDER BY c.ORDINAL_POSITION`
	rows, err := e.primary.QueryContext(ctx, q, schema, table)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var cols []SchemaColumn
	for rows.Next() {
		var c SchemaColumn
		var isNull, isPK int
		if err := rows.Scan(&c.Name, &c.DataType, &isNull, &c.DefaultValue, &isPK); err != nil {
			return nil, err
		}
		c.IsNullable = isNull == 1
		c.IsPrimaryKey = isPK == 1
		cols = append(cols, c)
	}
	return cols, rows.Err()
}

func (e *sqlServerEngine) ForeignKeys(ctx context.Context) ([]ForeignKey, error) {
	const q = `
SELECT fk.name, OBJECT_SCHEMA_NAME(fk.parent_object_id), OBJECT_NAME(fk.parent_object_id),
       pc.name, OBJECT_SCHEMA_NAME(fk.referenced_object_id), OBJECT_NAME(fk.referenced_object_id), rc.name
FROM sys.foreign_keys fk
JOIN sys.foreign_key_columns fkc ON fk.object_id = fkc.constraint_object_id
JOIN sys.columns pc ON fkc.parent_object_id = pc.object_id AND fkc.parent_column_id = pc.column_id
JOIN sys.columns rc ON fkc.referenced_object_id = rc.object_id AND fkc.referenced_column_id = rc.column_id`
	rows, err := e.primary.QueryContext(ctx, q)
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

func (e *sqlServerEngine) SlowQueries(ctx context.Context, limit int) ([]SlowQueryDigest, error) {
	if limit <= 0 || limit > 50 {
		limit = 15
	}
	q := fmt.Sprintf(`
SELECT TOP %d LEFT(st.text, 500), qs.execution_count,
       CAST((qs.total_elapsed_time / 1000.0) / NULLIF(qs.execution_count, 0) AS FLOAT),
       CAST(qs.total_elapsed_time / 1000.0 AS FLOAT),
       qs.total_rows
FROM sys.dm_exec_query_stats qs
CROSS APPLY sys.dm_exec_sql_text(qs.sql_handle) st
ORDER BY qs.total_elapsed_time DESC`, limit)
	rows, err := e.primary.QueryContext(ctx, q)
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

func (e *sqlServerEngine) HealthAdvisors(ctx context.Context) ([]AdvisorFinding, error) {
	var findings []AdvisorFinding
	const q = `
SELECT TOP 25 s.name + '.' + t.name
FROM sys.tables t
JOIN sys.schemas s ON t.schema_id = s.schema_id
WHERE OBJECTPROPERTY(t.object_id, 'TableHasPrimaryKey') = 0`
	if rows, err := e.primary.QueryContext(ctx, q); err == nil {
		for rows.Next() {
			var obj string
			if rows.Scan(&obj) == nil {
				findings = append(findings, AdvisorFinding{
					Category:       "schema",
					Severity:       "medium",
					Code:           "MISSING_PRIMARY_KEY",
					Object:         obj,
					Title:          "SQL Server table lacks a PRIMARY KEY",
					Detail:         "Heap tables without clustered primary keys cause forwarded records and inefficient scans.",
					Recommendation: fmt.Sprintf("Add a clustered PRIMARY KEY to %s.", obj),
				})
			}
		}
		rows.Close()
	}
	return findings, nil
}

func (e *sqlServerEngine) VectorSearch(_ context.Context, _ config.VectorCollectionConfig, _ VectorSearchRequest) ([]VectorMatch, error) {
	return nil, errors.New("pgvector hybrid search requires PostgreSQL engine")
}

func (e *sqlServerEngine) Ping(ctx context.Context) error { return e.primary.PingContext(ctx) }

func (e *sqlServerEngine) Stats() PoolStats {
	ps := e.primary.Stats()
	return PoolStats{
		PrimaryOpen:  int32(ps.OpenConnections),
		PrimaryIdle:  int32(ps.Idle),
		PrimaryInUse: int32(ps.InUse),
		PrimaryMax:   int32(ps.MaxOpenConnections),
	}
}

func (e *sqlServerEngine) DialRaw(ctx context.Context) (net.Conn, error) {
	if e.dialer != nil && e.cfg.Instance != "" {
		return e.dialer.Dial(ctx, e.cfg.Instance)
	}
	return nil, errors.New("no raw dial target configured for sqlserver")
}

func (e *sqlServerEngine) Close() error {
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
