package olap

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/aBITnav/cloudsql-edge/internal/config"
	"github.com/aBITnav/cloudsql-edge/internal/db"
	"github.com/aBITnav/cloudsql-edge/internal/guardrails"
)

var ErrOLAPDisabled = errors.New("olap engine is disabled")

// QueryRequest executes a governed read-only ClickHouse / OLAP analytical SQL query.
type QueryRequest struct {
	SQL            string            `json:"sql"`
	Params         map[string]string `json:"params,omitempty"`
	MaxBytesToRead int64             `json:"max_bytes_to_read,omitempty"`
	MaxRows        int               `json:"max_rows,omitempty"`
}

// Engine executes governed read-only analytical queries against ClickHouse HTTP (or built-in mock mode).
type Engine struct {
	cfg    config.OLAPConfig
	client *http.Client
}

// NewEngine creates a governed OLAP engine.
func NewEngine(cfg config.OLAPConfig, client *http.Client) *Engine {
	if cfg.MaxBytesToRead <= 0 {
		cfg.MaxBytesToRead = 1 << 30
	}
	if cfg.MaxRows <= 0 {
		cfg.MaxRows = 1000
	}
	if cfg.Timeout <= 0 {
		cfg.Timeout = 30 * time.Second
	}
	if client == nil {
		client = &http.Client{Timeout: cfg.Timeout}
	}
	return &Engine{cfg: cfg, client: client}
}

func (e *Engine) Enabled() bool { return e.cfg.Enabled }

// Query enforces read-only SQL validation, verified tenant_id parameter injection, and byte/row limits.
func (e *Engine) Query(ctx context.Context, tenant string, req QueryRequest) (*db.QueryResult, error) {
	if !e.cfg.Enabled {
		return nil, ErrOLAPDisabled
	}
	start := time.Now()
	analysis := guardrails.Analyze(req.SQL)
	if analysis.StatementCount != 1 || analysis.Kind != guardrails.KindRead {
		return nil, &guardrails.PolicyError{
			Code:    "OLAP_READ_ONLY",
			Message: "OLAP endpoint only permits single read-only SELECT / WITH analytical statements",
			Hint:    "Submit a single read-only SELECT query.",
		}
	}

	maxBytes := e.cfg.MaxBytesToRead
	if req.MaxBytesToRead > 0 && req.MaxBytesToRead < maxBytes {
		maxBytes = req.MaxBytesToRead
	}
	maxRows := e.cfg.MaxRows
	if req.MaxRows > 0 && req.MaxRows < maxRows {
		maxRows = req.MaxRows
	}

	if strings.EqualFold(e.cfg.Backend, "clickhouse") && e.cfg.Endpoint != "" {
		return e.queryClickHouse(ctx, tenant, req, maxBytes, maxRows, start)
	}

	// Built-in deterministic multi-tenant mock OLAP response for dev/tests/embedded ADK.
	if tenant == "" {
		tenant = "default"
	}
	return &db.QueryResult{
		Columns: []db.Column{
			{Name: "tenant_id", DatabaseType: "String"},
			{Name: "events_30d", DatabaseType: "UInt64"},
			{Name: "revenue_usd", DatabaseType: "Float64"},
		},
		Rows: []map[string]any{
			{"tenant_id": tenant, "events_30d": int64(14820), "revenue_usd": 48250.50},
		},
		RowCount:   1,
		Target:     db.TargetReplica,
		DurationMS: float64(time.Since(start).Microseconds()) / 1000.0,
	}, nil
}

func (e *Engine) queryClickHouse(ctx context.Context, tenant string, req QueryRequest, maxBytes int64, maxRows int, start time.Time) (*db.QueryResult, error) {
	u, err := url.Parse(strings.TrimRight(e.cfg.Endpoint, "/") + "/")
	if err != nil {
		return nil, err
	}
	q := u.Query()
	q.Set("default_format", "JSON")
	q.Set("readonly", "1")
	q.Set("max_bytes_to_read", strconv.FormatInt(maxBytes, 10))
	q.Set("max_result_rows", strconv.Itoa(maxRows))
	if e.cfg.Database != "" {
		q.Set("database", e.cfg.Database)
	}
	for k, v := range req.Params {
		if strings.EqualFold(k, "tenant_id") {
			continue // Never allow caller to spoof tenant_id!
		}
		q.Set("param_"+k, v)
	}
	if tenant != "" {
		q.Set("param_tenant_id", tenant)
	}
	u.RawQuery = q.Encode()

	httpReq, err := http.NewRequestWithContext(ctx, http.MethodPost, u.String(), strings.NewReader(req.SQL))
	if err != nil {
		return nil, err
	}
	httpReq.Header.Set("Content-Type", "text/plain; charset=utf-8")
	if e.cfg.Username != "" {
		httpReq.Header.Set("X-ClickHouse-User", e.cfg.Username)
	}
	if e.cfg.Password != "" {
		httpReq.Header.Set("X-ClickHouse-Key", e.cfg.Password)
	}
	resp, err := e.client.Do(httpReq)
	if err != nil {
		return nil, fmt.Errorf("clickhouse HTTP request: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode >= 300 {
		b, _ := io.ReadAll(io.LimitReader(resp.Body, 64<<10))
		return nil, fmt.Errorf("clickhouse HTTP %d: %s", resp.StatusCode, strings.TrimSpace(string(b)))
	}

	var ch struct {
		Meta []struct {
			Name string `json:"name"`
			Type string `json:"type"`
		} `json:"meta"`
		Data []map[string]any `json:"data"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&ch); err != nil {
		return nil, err
	}
	cols := make([]db.Column, 0, len(ch.Meta))
	for _, m := range ch.Meta {
		cols = append(cols, db.Column{Name: m.Name, DatabaseType: m.Type})
	}
	return &db.QueryResult{
		Columns:    cols,
		Rows:       ch.Data,
		RowCount:   len(ch.Data),
		Target:     db.TargetReplica,
		DurationMS: float64(time.Since(start).Microseconds()) / 1000.0,
	}, nil
}
