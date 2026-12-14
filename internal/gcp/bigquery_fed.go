package gcp

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/aBITnav/cloudsql-edge/internal/config"
	"github.com/aBITnav/cloudsql-edge/internal/db"
	"github.com/aBITnav/cloudsql-edge/internal/guardrails"
)

// FederatedQueryRequest runs a governed read-only BigQuery / EXTERNAL_QUERY analytical query
// with automatic verified @tenant_id parameter injection and maximumBytesBilled cost protection.
type FederatedQueryRequest struct {
	SQL             string         `json:"sql"`
	Params          map[string]any `json:"params,omitempty"`
	MaxBytesBilled  int64          `json:"max_bytes_billed,omitempty"`
	MaxRows         int            `json:"max_rows,omitempty"`
}

// BigQueryFederatedClient executes read-only analytical queries via public BigQuery REST v2 jobs.query.
type BigQueryFederatedClient struct {
	cfg         config.BigQueryFederatedConfig
	bearerToken string
	client      *http.Client
}

// NewBigQueryFederatedClient creates a BigQueryFederatedClient.
func NewBigQueryFederatedClient(cfg config.BigQueryFederatedConfig, bearerToken string, client *http.Client) *BigQueryFederatedClient {
	if cfg.MaxBytesBilled <= 0 {
		cfg.MaxBytesBilled = 1 << 30 // 1 GiB default safety cap
	}
	if client == nil {
		client = &http.Client{Timeout: 30 * time.Second}
	}
	return &BigQueryFederatedClient{
		cfg:         cfg,
		bearerToken: bearerToken,
		client:      client,
	}
}

// Query validates SQL as strictly read-only, injects verified @tenant_id, and runs BigQuery REST v2 jobs.query.
func (b *BigQueryFederatedClient) Query(ctx context.Context, tenant string, req FederatedQueryRequest) (*db.QueryResult, error) {
	if !b.cfg.Enabled {
		return nil, errors.New("bigquery federated bridge is disabled")
	}
	if _, pErr := guardrails.Validate(req.SQL, guardrails.Options{
		ReadOnly:            true,
		AllowMultiStatement: false,
		BlockDDL:            true,
	}); pErr != nil {
		return nil, pErr
	}

	maxBytes := req.MaxBytesBilled
	if maxBytes <= 0 || maxBytes > b.cfg.MaxBytesBilled {
		maxBytes = b.cfg.MaxBytesBilled
	}
	maxRows := req.MaxRows
	if maxRows <= 0 || maxRows > 1000 {
		maxRows = 200
	}

	start := time.Now()
	if b.cfg.MockMode {
		return &db.QueryResult{
			Columns: []db.Column{
				{Name: "tenant_id", DatabaseType: "STRING"},
				{Name: "total_orders", DatabaseType: "INT64"},
				{Name: "gross_revenue_usd", DatabaseType: "FLOAT64"},
			},
			Rows: []map[string]any{
				{"tenant_id": tenant, "total_orders": int64(42), "gross_revenue_usd": 19450.75},
			},
			RowCount:   1,
			DurationMS: float64(time.Since(start).Microseconds()) / 1000.0,
			Target:     db.TargetReplica,
		}, nil
	}

	ep := strings.TrimSpace(b.cfg.EndpointOverride)
	if ep == "" {
		ep = fmt.Sprintf("https://bigquery.googleapis.com/bigquery/v2/projects/%s/queries", b.cfg.Project)
	}

	// Build named BigQuery query parameters, always overriding @tenant_id from verified JWT/IAP claim!
	var qParams []map[string]any
	if tenant != "" {
		qParams = append(qParams, map[string]any{
			"name":           "tenant_id",
			"parameterType":  map[string]any{"type": "STRING"},
			"parameterValue": map[string]any{"value": tenant},
		})
	}
	for k, v := range req.Params {
		if strings.EqualFold(k, "tenant_id") {
			continue // Never allow client to spoof @tenant_id
		}
		qParams = append(qParams, map[string]any{
			"name":           k,
			"parameterType":  map[string]any{"type": "STRING"},
			"parameterValue": map[string]any{"value": fmt.Sprint(v)},
		})
	}

	payload := map[string]any{
		"query":              req.SQL,
		"useLegacySql":       false,
		"parameterMode":      "NAMED",
		"queryParameters":    qParams,
		"maximumBytesBilled": strconv.FormatInt(maxBytes, 10),
		"maxResults":         maxRows,
	}
	if b.cfg.Location != "" {
		payload["location"] = b.cfg.Location
	}

	raw, _ := json.Marshal(payload)
	httpReq, err := http.NewRequestWithContext(ctx, http.MethodPost, ep, bytes.NewReader(raw))
	if err != nil {
		return nil, err
	}
	httpReq.Header.Set("Content-Type", "application/json")
	if b.bearerToken != "" {
		httpReq.Header.Set("Authorization", "Bearer "+b.bearerToken)
	}
	resp, err := b.client.Do(httpReq)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode >= 400 {
		return nil, fmt.Errorf("bigquery jobs.query returned HTTP %d", resp.StatusCode)
	}

	var bqResp struct {
		Schema struct {
			Fields []struct {
				Name string `json:"name"`
				Type string `json:"type"`
			} `json:"fields"`
		} `json:"schema"`
		Rows []struct {
			F []struct {
				V any `json:"v"`
			} `json:"f"`
		} `json:"rows"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&bqResp); err != nil {
		return nil, err
	}

	cols := make([]db.Column, len(bqResp.Schema.Fields))
	for i, f := range bqResp.Schema.Fields {
		cols[i] = db.Column{Name: f.Name, DatabaseType: f.Type}
	}
	rows := make([]map[string]any, 0, len(bqResp.Rows))
	for _, r := range bqResp.Rows {
		m := make(map[string]any, len(cols))
		for i, c := range cols {
			if i < len(r.F) {
				m[c.Name] = r.F[i].V
			}
		}
		rows = append(rows, m)
	}

	return &db.QueryResult{
		Columns:    cols,
		Rows:       rows,
		RowCount:   len(rows),
		DurationMS: float64(time.Since(start).Microseconds()) / 1000.0,
		Target:     db.TargetReplica,
	}, nil
}
