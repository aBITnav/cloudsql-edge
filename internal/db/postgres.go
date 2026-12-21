package db

import (
	"context"
	"errors"
	"fmt"
	"net"
	"slices"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"cloud.google.com/go/cloudsqlconn"
	"github.com/aBITnav/cloudsql-edge/internal/config"
	"github.com/aBITnav/cloudsql-edge/internal/multicloud"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"
)

type pgColMetaKey struct {
	tableOID uint32
	attNum   uint16
}

type pgColMeta struct {
	table  string
	column string
}

type postgresEngine struct {
	cfg     config.DatabaseConfig
	primary *pgxpool.Pool
	replica *pgxpool.Pool
	dialer  *cloudsqlconn.Dialer

	colMetaMu    sync.RWMutex
	colMetaCache map[pgColMetaKey]pgColMeta
}

func openPostgres(ctx context.Context, cfg config.DatabaseConfig) (Engine, error) {
	isMultiCloudHost := (cfg.Provider == config.ProviderAWS || cfg.Provider == config.ProviderAzure) && cfg.Host != ""
	var dialer *cloudsqlconn.Dialer
	if !isMultiCloudHost && (cfg.DirectDSN == "" || (cfg.ReadReplicaInstance != "" && cfg.ReadReplicaDSN == "")) {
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
		cfg:          cfg,
		primary:      primary,
		replica:      replica,
		dialer:       dialer,
		colMetaCache: make(map[pgColMetaKey]pgColMeta),
	}, nil
}

func buildPGPool(ctx context.Context, cfg config.DatabaseConfig, directDSN, instance string, dialer *cloudsqlconn.Dialer) (*pgxpool.Pool, error) {
	isMultiCloudHost := (cfg.Provider == config.ProviderAWS || cfg.Provider == config.ProviderAzure) && cfg.Host != ""
	dsn := directDSN
	if dsn == "" {
		sslMode := cfg.SSLMode
		if sslMode == "" {
			if isMultiCloudHost {
				sslMode = "require"
			} else {
				sslMode = "disable"
			}
		}
		parts := []string{
			fmt.Sprintf("user=%s", pgQuoteConnVal(cfg.User)),
			fmt.Sprintf("dbname=%s", pgQuoteConnVal(cfg.Database)),
			fmt.Sprintf("sslmode=%s", sslMode),
		}
		if isMultiCloudHost {
			port := cfg.Port
			if port <= 0 {
				port = 5432
			}
			parts = append(parts, fmt.Sprintf("host=%s", pgQuoteConnVal(cfg.Host)), fmt.Sprintf("port=%d", port))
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
	// Multi-cloud passwordless IAM token injection via BeforeConnect (AWS RDS SigV4 or Azure Entra ID).
	if isMultiCloudHost && cfg.IAMAuth {
		switch cfg.Provider {
		case config.ProviderAWS:
			port := cfg.Port
			if port <= 0 {
				port = 5432
			}
			explicit := multicloud.AWSCredentials{
				AccessKeyID:     cfg.AWSAccessKeyID,
				SecretAccessKey: cfg.AWSSecretAccessKey,
				SessionToken:    cfg.AWSSessionToken,
			}
			poolCfg.BeforeConnect = func(cctx context.Context, cc *pgx.ConnConfig) error {
				creds, err := multicloud.ResolveAWSCredentials(cctx, explicit, nil)
				if err != nil {
					return err
				}
				tok, err := multicloud.BuildAWSRDSIAMToken(cfg.Host, port, cfg.AWSRegion, cfg.User, creds, time.Now().UTC())
				if err != nil {
					return err
				}
				cc.Password = tok
				return nil
			}
		case config.ProviderAzure:
			res := cfg.AzureResource
			if res == "" {
				res = multicloud.AzureOSSRDBMSResource
			}
			provider := multicloud.NewAzureEntraTokenProvider(multicloud.AzureEntraConfig{
				TenantID:     cfg.AzureTenantID,
				ClientID:     cfg.AzureClientID,
				ClientSecret: cfg.AzureClientSecret,
				Resource:     res,
			}, nil)
			poolCfg.BeforeConnect = func(cctx context.Context, cc *pgx.ConnConfig) error {
				tok, err := provider.Token(cctx)
				if err != nil {
					return err
				}
				cc.Password = tok
				return nil
			}
		}
	}
	// Configure pool-safe QueryExecMode to prevent PgBouncer/Managed Pooler prepared-statement collisions.
	switch cfg.QueryExecMode {
	case config.ExecModeSimpleProtocol:
		poolCfg.ConnConfig.DefaultQueryExecMode = pgx.QueryExecModeSimpleProtocol
	case config.ExecModeExec:
		poolCfg.ConnConfig.DefaultQueryExecMode = pgx.QueryExecModeExec
	case config.ExecModeCacheStatement:
		poolCfg.ConnConfig.DefaultQueryExecMode = pgx.QueryExecModeCacheStatement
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
func (e *postgresEngine) HasReadReplica() bool       { return e.replica != nil }

func (e *postgresEngine) Query(ctx context.Context, sql string, params []any, opts QueryOptions) (*QueryResult, error) {
	pool := e.primary
	target := TargetPrimary
	if opts.Target == TargetReplica && e.replica != nil {
		pool = e.replica
		target = TargetReplica
	}

	// Any query requiring ReadOnlyTx OR RLS SessionVars runs in an explicit transaction
	// using SELECT set_config($1, $2, true) so session context can never leak across pooled conns.
	if opts.ReadOnlyTx || len(opts.SessionVars) > 0 {
		txOpts := pgx.TxOptions{}
		if opts.ReadOnlyTx {
			txOpts.AccessMode = pgx.ReadOnly
		}
		tx, err := pool.BeginTx(ctx, txOpts)
		if err != nil {
			return nil, err
		}
		defer func() { _ = tx.Rollback(ctx) }()

		if err := applyPGSessionVars(ctx, tx, opts.SessionVars); err != nil {
			return nil, err
		}
		res, err := execPGQuery(ctx, tx, e, sql, params, opts, target)
		if err != nil {
			return nil, err
		}
		if err := tx.Commit(ctx); err != nil {
			return nil, err
		}
		return res, nil
	}

	return execPGQuery(ctx, pool, e, sql, params, opts, target)
}

// DryRun executes a statement inside a real transaction, captures affected/returning rows, and unconditionally rolls back.
func (e *postgresEngine) DryRun(ctx context.Context, sql string, params []any, opts QueryOptions) (*QueryResult, error) {
	tx, err := e.primary.BeginTx(ctx, pgx.TxOptions{})
	if err != nil {
		return nil, err
	}
	defer func() { _ = tx.Rollback(context.Background()) }()

	if err := applyPGSessionVars(ctx, tx, opts.SessionVars); err != nil {
		return nil, err
	}
	res, err := execPGQuery(ctx, tx, e, sql, params, opts, TargetPrimary)
	if err != nil {
		return nil, err
	}
	_ = tx.Rollback(ctx)
	res.DryRun = true
	res.RolledBack = true
	return res, nil
}

func applyPGSessionVars(ctx context.Context, tx pgx.Tx, vars map[string]string) error {
	if len(vars) == 0 {
		return nil
	}
	keys := make([]string, 0, len(vars))
	for k := range vars {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		if _, err := tx.Exec(ctx, "SELECT set_config($1, $2, true)", k, vars[k]); err != nil {
			return fmt.Errorf("apply RLS session var %q: %w", k, err)
		}
	}
	return nil
}

type pgQuerier interface {
	Query(ctx context.Context, sql string, args ...any) (pgx.Rows, error)
}

func (e *postgresEngine) resolveSourceCols(ctx context.Context, fields []pgconn.FieldDescription, cols []Column) {
	if e == nil || e.primary == nil || len(fields) == 0 {
		return
	}
	var missingOIDs []uint32
	seenMissing := make(map[uint32]struct{})
	e.colMetaMu.RLock()
	for i, fd := range fields {
		if fd.TableOID == 0 || fd.TableAttributeNumber == 0 {
			continue
		}
		if meta, ok := e.colMetaCache[pgColMetaKey{tableOID: fd.TableOID, attNum: fd.TableAttributeNumber}]; ok {
			cols[i].SourceTable = meta.table
			cols[i].SourceColumn = meta.column
		} else if _, queued := seenMissing[fd.TableOID]; !queued {
			seenMissing[fd.TableOID] = struct{}{}
			missingOIDs = append(missingOIDs, fd.TableOID)
		}
	}
	e.colMetaMu.RUnlock()

	if len(missingOIDs) == 0 {
		return
	}
	lookupCtx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	const q = `
SELECT c.oid, c.relname, a.attnum, a.attname
FROM pg_catalog.pg_class c
JOIN pg_catalog.pg_attribute a ON a.attrelid = c.oid
WHERE c.oid = ANY($1) AND a.attnum > 0 AND NOT a.attisdropped`
	rows, err := e.primary.Query(lookupCtx, q, missingOIDs)
	if err != nil {
		return
	}
	defer rows.Close()

	fetched := make(map[pgColMetaKey]pgColMeta)
	for rows.Next() {
		var oid uint32
		var relname, attname string
		var attnum int16
		if err := rows.Scan(&oid, &relname, &attnum, &attname); err == nil && attnum > 0 {
			fetched[pgColMetaKey{tableOID: oid, attNum: uint16(attnum)}] = pgColMeta{
				table:  relname,
				column: attname,
			}
		}
	}
	if len(fetched) == 0 {
		return
	}
	e.colMetaMu.Lock()
	for k, v := range fetched {
		e.colMetaCache[k] = v
	}
	for i, fd := range fields {
		if fd.TableOID == 0 || fd.TableAttributeNumber == 0 || cols[i].SourceColumn != "" {
			continue
		}
		if meta, ok := e.colMetaCache[pgColMetaKey{tableOID: fd.TableOID, attNum: fd.TableAttributeNumber}]; ok {
			cols[i].SourceTable = meta.table
			cols[i].SourceColumn = meta.column
		}
	}
	e.colMetaMu.Unlock()
}

func execPGQuery(ctx context.Context, q pgQuerier, eng *postgresEngine, sql string, params []any, opts QueryOptions, target QueryTarget) (*QueryResult, error) {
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
	eng.resolveSourceCols(ctx, fields, cols)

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
	if err := applyPGSessionVars(ctx, tx, opts.SessionVars); err != nil {
		_ = tx.Rollback(context.Background())
		return nil, err
	}
	return &postgresTx{tx: tx, eng: e, target: target}, nil
}

type postgresTx struct {
	tx     pgx.Tx
	eng    *postgresEngine
	target QueryTarget
}

func (t *postgresTx) Query(ctx context.Context, sql string, params []any, opts QueryOptions) (*QueryResult, error) {
	return execPGQuery(ctx, t.tx, t.eng, sql, params, opts, t.target)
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

func (e *postgresEngine) ForeignKeys(ctx context.Context) ([]ForeignKey, error) {
	const q = `
SELECT
  tc.constraint_name,
  tc.table_schema,
  tc.table_name,
  kcu.column_name,
  ccu.table_schema AS target_schema,
  ccu.table_name AS target_table,
  ccu.column_name AS target_column
FROM information_schema.table_constraints tc
JOIN information_schema.key_column_usage kcu
  ON tc.constraint_name = kcu.constraint_name AND tc.table_schema = kcu.table_schema
JOIN information_schema.constraint_column_usage ccu
  ON ccu.constraint_name = tc.constraint_name AND ccu.table_schema = tc.table_schema
WHERE tc.constraint_type = 'FOREIGN KEY'
  AND tc.table_schema NOT IN ('pg_catalog', 'information_schema')
ORDER BY tc.table_schema, tc.table_name, kcu.column_name
LIMIT 1000`
	pool := e.primary
	if e.replica != nil {
		pool = e.replica
	}
	rows, err := pool.Query(ctx, q)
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

func (e *postgresEngine) SlowQueries(ctx context.Context, limit int) ([]SlowQueryDigest, error) {
	if limit <= 0 || limit > 50 {
		limit = 15
	}
	const q = `
SELECT
  LEFT(query, 500) AS query,
  calls,
  ROUND(mean_exec_time::numeric, 2)::float8 AS mean_ms,
  ROUND(total_exec_time::numeric, 2)::float8 AS total_ms,
  rows,
  CASE WHEN (shared_blks_hit + shared_blks_read) > 0
       THEN ROUND((100.0 * shared_blks_hit / (shared_blks_hit + shared_blks_read))::numeric, 2)::float8
       ELSE 100.0 END AS hit_pct
FROM pg_stat_statements
ORDER BY total_exec_time DESC
LIMIT $1`
	rows, err := e.primary.Query(ctx, q, limit)
	if err != nil {
		return nil, fmt.Errorf("query pg_stat_statements (ensure pg_stat_statements extension is enabled): %w", err)
	}
	defer rows.Close()
	var out []SlowQueryDigest
	for rows.Next() {
		var d SlowQueryDigest
		if err := rows.Scan(&d.Query, &d.Calls, &d.MeanMS, &d.TotalMS, &d.Rows, &d.HitPercent); err != nil {
			return nil, err
		}
		out = append(out, d)
	}
	return out, rows.Err()
}

func (e *postgresEngine) HealthAdvisors(ctx context.Context) ([]AdvisorFinding, error) {
	var findings []AdvisorFinding
	pool := e.primary
	if e.replica != nil {
		pool = e.replica
	}

	// 1. Tables missing primary keys
	if rows, err := pool.Query(ctx, `
SELECT n.nspname || '.' || c.relname
FROM pg_class c
JOIN pg_namespace n ON n.oid = c.relnamespace
WHERE c.relkind = 'r'
  AND n.nspname NOT IN ('pg_catalog', 'information_schema')
  AND NOT EXISTS (SELECT 1 FROM pg_index i WHERE i.indrelid = c.oid AND i.indisprimary)
LIMIT 25`); err == nil {
		for rows.Next() {
			var obj string
			if rows.Scan(&obj) == nil {
				findings = append(findings, AdvisorFinding{
					Category:       "schema",
					Severity:       "medium",
					Code:           "MISSING_PRIMARY_KEY",
					Object:         obj,
					Title:          "Table lacks a PRIMARY KEY",
					Detail:         "Tables without primary keys degrade replication, logical decoding, and ORM updates.",
					Recommendation: fmt.Sprintf("Add a surrogate or natural PRIMARY KEY to %s.", obj),
				})
			}
		}
		rows.Close()
	}

	// 2. Tables without Row-Level Security when RLS is enabled on the gateway
	if e.cfg.RLS.Enabled {
		if rows, err := pool.Query(ctx, `
SELECT n.nspname || '.' || c.relname
FROM pg_class c
JOIN pg_namespace n ON n.oid = c.relnamespace
WHERE c.relkind = 'r'
  AND n.nspname NOT IN ('pg_catalog', 'information_schema')
  AND NOT c.relrowsecurity
LIMIT 25`); err == nil {
			for rows.Next() {
				var obj string
				if rows.Scan(&obj) == nil {
					findings = append(findings, AdvisorFinding{
						Category:       "security",
						Severity:       "high",
						Code:           "RLS_NOT_ENABLED",
						Object:         obj,
						Title:          "Row-Level Security is disabled on table",
						Detail:         "Gateway RLS session injection is active, but this table does not enforce ROW LEVEL SECURITY.",
						Recommendation: fmt.Sprintf("Run ALTER TABLE %s ENABLE ROW LEVEL SECURITY; ALTER TABLE %s FORCE ROW LEVEL SECURITY;", obj, obj),
					})
				}
			}
			rows.Close()
		}
	}

	// 3. High dead-tuple bloat
	if rows, err := pool.Query(ctx, `
SELECT schemaname || '.' || relname, n_dead_tup, n_live_tup
FROM pg_stat_user_tables
WHERE n_dead_tup > 10000 AND n_dead_tup > n_live_tup * 0.2
ORDER BY n_dead_tup DESC
LIMIT 15`); err == nil {
		for rows.Next() {
			var obj string
			var dead, live int64
			if rows.Scan(&obj, &dead, &live) == nil {
				findings = append(findings, AdvisorFinding{
					Category:       "performance",
					Severity:       "medium",
					Code:           "HIGH_DEAD_TUPLES",
					Object:         obj,
					Title:          "High dead tuple ratio (table bloat)",
					Detail:         fmt.Sprintf("%d dead tuples vs %d live tuples.", dead, live),
					Recommendation: fmt.Sprintf("Tune autovacuum thresholds or run VACUUM ANALYZE %s.", obj),
				})
			}
		}
		rows.Close()
	}

	// 4. Unused indexes (>1 MB, 0 scans)
	if rows, err := pool.Query(ctx, `
SELECT schemaname || '.' || indexrelname, pg_relation_size(indexrelid)
FROM pg_stat_user_indexes
WHERE idx_scan = 0 AND pg_relation_size(indexrelid) > 1048576
ORDER BY pg_relation_size(indexrelid) DESC
LIMIT 15`); err == nil {
		for rows.Next() {
			var obj string
			var sizeBytes int64
			if rows.Scan(&obj, &sizeBytes) == nil {
				findings = append(findings, AdvisorFinding{
					Category:       "performance",
					Severity:       "low",
					Code:           "UNUSED_INDEX",
					Object:         obj,
					Title:          "Unused index consuming write overhead",
					Detail:         fmt.Sprintf("Index has 0 recorded scans and occupies %.1f MiB.", float64(sizeBytes)/(1024*1024)),
					Recommendation: fmt.Sprintf("Verify workload history before dropping %s CONCURRENTLY.", obj),
				})
			}
		}
		rows.Close()
	}

	return findings, nil
}

// VectorSearch runs an RLS-enforced pgvector cosine similarity + optional FTS RRF hybrid search.
func (e *postgresEngine) VectorSearch(ctx context.Context, col config.VectorCollectionConfig, req VectorSearchRequest) ([]VectorMatch, error) {
	if len(req.Embedding) == 0 {
		return nil, errors.New("embedding vector must not be empty")
	}
	if col.Dimensions > 0 && len(req.Embedding) != col.Dimensions {
		return nil, fmt.Errorf("embedding dimension mismatch: got %d, expected %d", len(req.Embedding), col.Dimensions)
	}
	idCol := defaultCol(col.IDColumn, "id")
	contentCol := defaultCol(col.ContentColumn, "content")
	embCol := defaultCol(col.EmbeddingColumn, "embedding")
	topK := req.TopK
	if topK <= 0 {
		topK = 10
	}

	vecLiteral := formatPGVector(req.Embedding)
	args := []any{vecLiteral}
	whereClauses := []string{fmt.Sprintf("%s IS NOT NULL", embCol)}

	// Only allow metadata filters on explicitly allowlisted columns to prevent SQLi.
	filterKeys := make([]string, 0, len(req.Filter))
	for k := range req.Filter {
		if !slices.Contains(col.MetadataColumns, k) {
			return nil, fmt.Errorf("filter column %q is not allowlisted in vector.collections[%s].metadata_columns", k, col.Name)
		}
		filterKeys = append(filterKeys, k)
	}
	sort.Strings(filterKeys)
	for _, k := range filterKeys {
		args = append(args, req.Filter[k])
		whereClauses = append(whereClauses, fmt.Sprintf("%s = $%d", k, len(args)))
	}

	metaSelect := ""
	for _, mc := range col.MetadataColumns {
		metaSelect += ", " + mc
	}

	scoreExpr := fmt.Sprintf("(1.0 - (%s <=> $1::vector))::float8", embCol)
	if req.HybridQuery != "" && col.FTSColumn != "" {
		args = append(args, req.HybridQuery)
		ftsIdx := len(args)
		scoreExpr = fmt.Sprintf(
			"((0.7 * (1.0 - (%s <=> $1::vector))) + (0.3 * LEAST(1.0, ts_rank_cd(%s, plainto_tsquery('english', $%d)))))::float8",
			embCol, col.FTSColumn, ftsIdx,
		)
	}
	args = append(args, topK)
	limitIdx := len(args)

	query := fmt.Sprintf(
		"SELECT %s, %s, %s AS score%s FROM %s WHERE %s ORDER BY score DESC LIMIT $%d",
		idCol, contentCol, scoreExpr, metaSelect, col.Table, strings.Join(whereClauses, " AND "), limitIdx,
	)

	target := TargetPrimary
	if e.replica != nil {
		target = TargetReplica
	}
	res, err := e.Query(ctx, query, args, QueryOptions{
		MaxRows:     topK,
		RowFormat:   RowFormatObject,
		Target:      target,
		ReadOnlyTx:  true,
		SessionVars: req.SessionVars,
	})
	if err != nil {
		return nil, err
	}

	matches := make([]VectorMatch, 0, len(res.Rows))
	for _, r := range res.Rows {
		meta := make(map[string]any, len(col.MetadataColumns))
		for _, mc := range col.MetadataColumns {
			if v, ok := r[mc]; ok {
				meta[mc] = v
			}
		}
		score, _ := r["score"].(float64)
		matches = append(matches, VectorMatch{
			ID:       r[idCol],
			Content:  fmt.Sprint(r[contentCol]),
			Score:    score,
			Metadata: meta,
		})
	}
	return matches, nil
}

func formatPGVector(v []float64) string {
	var b strings.Builder
	b.WriteByte('[')
	for i, f := range v {
		if i > 0 {
			b.WriteByte(',')
		}
		b.WriteString(strconv.FormatFloat(f, 'f', -1, 64))
	}
	b.WriteByte(']')
	return b.String()
}

func defaultCol(v, fallback string) string {
	if strings.TrimSpace(v) == "" {
		return fallback
	}
	return v
}

// ReplicaLagMS measures live streaming replication lag in milliseconds on Postgres read replicas.
func (e *postgresEngine) ReplicaLagMS(ctx context.Context) (int64, error) {
	if e.replica == nil {
		return 0, nil
	}
	var lagMS float64
	err := e.replica.QueryRow(ctx, `SELECT COALESCE(EXTRACT(EPOCH FROM (now() - pg_last_xact_replay_timestamp())) * 1000, 0)::float8`).Scan(&lagMS)
	if err != nil {
		return 0, err
	}
	return int64(lagMS), nil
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
