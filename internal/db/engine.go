package db

import (
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"net"
	"time"

	"cloud.google.com/go/cloudsqlconn"
	"github.com/aBITnav/cloudsql-edge/internal/config"
	"github.com/go-sql-driver/mysql"
	"github.com/jackc/pgx/v5/pgconn"
)

// RowFormat controls how rows are serialized in QueryResult.
type RowFormat string

const (
	RowFormatObject RowFormat = "object"
	RowFormatArray  RowFormat = "array"
)

// QueryTarget specifies whether a query ran on the primary or read replica.
type QueryTarget string

const (
	TargetPrimary QueryTarget = "primary"
	TargetReplica QueryTarget = "replica"
)

// QueryOptions configures per-query execution behavior.
type QueryOptions struct {
	MaxRows     int
	RowFormat   RowFormat
	Target      QueryTarget
	ReadOnlyTx  bool
}

// Column describes a result column with wire-level type metadata for ORM adapters.
type Column struct {
	Name         string `json:"name"`
	DatabaseType string `json:"database_type,omitempty"`
	OID          uint32 `json:"oid,omitempty"`
	Nullable     *bool  `json:"nullable,omitempty"`
}

// QueryResult is the canonical wire representation of a SQL execution result.
type QueryResult struct {
	Columns      []Column         `json:"columns"`
	Rows         []map[string]any `json:"rows,omitempty"`
	ArrayRows    [][]any          `json:"array_rows,omitempty"`
	RowCount     int              `json:"row_count"`
	RowsAffected int64            `json:"rows_affected"`
	Truncated    bool             `json:"truncated"`
	DurationMS   float64          `json:"duration_ms"`
	Target       QueryTarget      `json:"target"`
	CommandTag   string           `json:"command_tag,omitempty"`
}

// TxOptions configures a database transaction.
type TxOptions struct {
	Isolation string // "read_committed", "repeatable_read", "serializable"
	ReadOnly  bool
}

// PoolStats summarizes connection pool saturation for readiness & Prometheus metrics.
type PoolStats struct {
	PrimaryOpen   int32 `json:"primary_open"`
	PrimaryIdle   int32 `json:"primary_idle"`
	PrimaryInUse  int32 `json:"primary_in_use"`
	PrimaryMax    int32 `json:"primary_max"`
	ReplicaOpen   int32 `json:"replica_open,omitempty"`
	ReplicaIdle   int32 `json:"replica_idle,omitempty"`
	ReplicaInUse  int32 `json:"replica_in_use,omitempty"`
	ReplicaMax    int32 `json:"replica_max,omitempty"`
}

// SchemaTable represents high-level metadata for schema introspection and MCP tools.
type SchemaTable struct {
	Schema        string `json:"schema"`
	Name          string `json:"name"`
	Type          string `json:"type"`
	EstimatedRows int64  `json:"estimated_rows,omitempty"`
	Comment       string `json:"comment,omitempty"`
}

// SchemaColumn describes a table column for MCP/schema introspection.
type SchemaColumn struct {
	Name         string `json:"name"`
	DataType     string `json:"data_type"`
	IsNullable   bool   `json:"is_nullable"`
	DefaultValue string `json:"default_value,omitempty"`
	IsPrimaryKey bool   `json:"is_primary_key"`
}

// Tx represents an active database transaction.
type Tx interface {
	Query(ctx context.Context, sql string, params []any, opts QueryOptions) (*QueryResult, error)
	Commit(ctx context.Context) error
	Rollback(ctx context.Context) error
}

// Engine is the unified database backend interface for Cloud SQL Postgres, MySQL, and Mock.
type Engine interface {
	Dialect() config.EngineKind
	Query(ctx context.Context, sql string, params []any, opts QueryOptions) (*QueryResult, error)
	BeginTx(ctx context.Context, opts TxOptions) (Tx, error)
	SchemaOverview(ctx context.Context) ([]SchemaTable, error)
	DescribeTable(ctx context.Context, schema, table string) ([]SchemaColumn, error)
	Ping(ctx context.Context) error
	Stats() PoolStats
	HasReadReplica() bool
	DialRaw(ctx context.Context) (net.Conn, error)
	Close() error
}

// Open instantiates the configured database Engine.
func Open(ctx context.Context, cfg config.DatabaseConfig) (Engine, error) {
	switch cfg.Engine {
	case config.EnginePostgres:
		return openPostgres(ctx, cfg)
	case config.EngineMySQL:
		return openMySQL(ctx, cfg)
	case config.EngineMock:
		return NewMockEngine(), nil
	default:
		return nil, fmt.Errorf("unsupported database engine %q", cfg.Engine)
	}
}

// ExtractSQLState extracts a portable SQLSTATE or MySQL error number from driver errors.
func ExtractSQLState(err error) string {
	if err == nil {
		return ""
	}
	var pgErr *pgconn.PgError
	if errors.As(err, &pgErr) {
		return pgErr.Code
	}
	var myErr *mysql.MySQLError
	if errors.As(err, &myErr) {
		return fmt.Sprintf("MYSQL_%d", myErr.Number)
	}
	return ""
}

// IsTransientError determines whether a database error is likely retryable.
func IsTransientError(err error) bool {
	if err == nil {
		return false
	}
	if errors.Is(err, context.DeadlineExceeded) {
		return true
	}
	var netErr net.Error
	if errors.As(err, &netErr) && netErr.Timeout() {
		return true
	}
	state := ExtractSQLState(err)
	// Postgres serialization failure (40001), deadlock (40P01), connection errors (08xxx),
	// cannot connect now (57P03).
	if len(state) >= 2 && (state[:2] == "08" || state == "40001" || state == "40P01" || state == "57P03") {
		return true
	}
	// MySQL deadlock (1213), lock wait timeout (1205)
	if state == "MYSQL_1213" || state == "MYSQL_1205" {
		return true
	}
	return false
}

func cloudSQLDialerOptions(cfg config.DatabaseConfig) []cloudsqlconn.Option {
	var opts []cloudsqlconn.Option
	if cfg.IAMAuth {
		opts = append(opts, cloudsqlconn.WithIAMAuthN())
	}
	if cfg.LazyRefresh {
		opts = append(opts, cloudsqlconn.WithLazyRefresh())
	}
	var dialOpts []cloudsqlconn.DialOption
	switch cfg.IPType {
	case config.IPTypePrivate:
		dialOpts = append(dialOpts, cloudsqlconn.WithPrivateIP())
	case config.IPTypePSC:
		dialOpts = append(dialOpts, cloudsqlconn.WithPSC())
	default:
		dialOpts = append(dialOpts, cloudsqlconn.WithPublicIP())
	}
	opts = append(opts, cloudsqlconn.WithDefaultDialOptions(dialOpts...))
	return opts
}

// normalizeValue converts driver-specific Go values into clean JSON-serializable values.
func normalizeValue(v any) any {
	switch val := v.(type) {
	case nil:
		return nil
	case []byte:
		// Preserve valid UTF-8 strings (common in MySQL driver), hex-encode binary blobs.
		if isPrintableUTF8(val) {
			return string(val)
		}
		return "\\x" + hex.EncodeToString(val)
	case [16]byte:
		// pgx UUID byte arrays -> canonical UUID string
		return fmt.Sprintf("%x-%x-%x-%x-%x", val[0:4], val[4:6], val[6:8], val[8:10], val[10:16])
	case time.Time:
		return val.UTC().Format(time.RFC3339Nano)
	default:
		return val
	}
}

func isPrintableUTF8(b []byte) bool {
	for _, c := range b {
		if c == 0 {
			return false
		}
	}
	return true
}
