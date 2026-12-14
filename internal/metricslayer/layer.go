package metricslayer

import (
	"context"
	"errors"
	"fmt"
	"strings"

	"github.com/aBITnav/cloudsql-edge/internal/auth"
	"github.com/aBITnav/cloudsql-edge/internal/config"
	"github.com/aBITnav/cloudsql-edge/internal/db"
	"github.com/aBITnav/cloudsql-edge/internal/guardrails"
)

var (
	ErrMetricsDisabled = errors.New("semantic metrics layer is disabled")
	ErrMetricNotFound  = errors.New("semantic metric not found")
)

// Catalog exposes vetted business KPI definitions so AI agents query consistent,
// pre-approved SQL rather than inventing ad-hoc JOIN/GROUP BY formulas.
type Catalog struct {
	cfg     config.MetricsLayerConfig
	metrics map[string]config.SemanticMetric
}

// NewCatalog builds a Semantic Metric Catalog from config.
func NewCatalog(cfg config.MetricsLayerConfig) *Catalog {
	m := make(map[string]config.SemanticMetric, len(cfg.Metrics))
	for _, metric := range cfg.Metrics {
		m[metric.Name] = metric
	}
	return &Catalog{cfg: cfg, metrics: m}
}

// List returns public metadata for all configured verified KPIs (omitting server-injected claim params).
func (c *Catalog) List() []map[string]any {
	out := make([]map[string]any, 0, len(c.cfg.Metrics))
	for _, m := range c.cfg.Metrics {
		var publicParams []map[string]any
		for _, p := range m.Params {
			if strings.TrimSpace(p.Source) != "" {
				continue
			}
			publicParams = append(publicParams, map[string]any{
				"name":        p.Name,
				"type":        p.Type,
				"description": p.Description,
				"required":    p.Required,
				"default":     p.Default,
			})
		}
		out = append(out, map[string]any{
			"name":               m.Name,
			"description":        m.Description,
			"dimensions":         m.Dimensions,
			"default_time_grain": m.TimeGrain,
			"params":             publicParams,
		})
	}
	return out
}

// Execute runs a verified read-only metric query with server-injected claims and RLS context.
func (c *Catalog) Execute(
	ctx context.Context,
	engine db.Engine,
	principal auth.Principal,
	metricName string,
	args map[string]any,
	sessionVars map[string]string,
	defaultMaxRows int,
) (*db.QueryResult, error) {
	if !c.cfg.Enabled {
		return nil, ErrMetricsDisabled
	}
	metric, ok := c.metrics[metricName]
	if !ok {
		return nil, fmt.Errorf("%w: %q", ErrMetricNotFound, metricName)
	}

	// Enforce strictly read-only SQL on semantic metrics.
	if _, pErr := guardrails.Validate(metric.SQL, guardrails.Options{
		ReadOnly:           true,
		BlockDDL:           true,
		RequireExplainSafe: true,
	}); pErr != nil {
		return nil, pErr
	}

	bindParams := make([]any, 0, len(metric.Params))
	for _, p := range metric.Params {
		if strings.TrimSpace(p.Source) != "" {
			val, found := principal.ClaimValue(p.Source)
			if !found {
				return nil, fmt.Errorf("metric %q requires verified claim %q", metric.Name, p.Source)
			}
			bindParams = append(bindParams, val)
			continue
		}
		v, exists := args[p.Name]
		if !exists || v == nil {
			if p.Default != nil {
				v = p.Default
			} else if p.Required {
				return nil, fmt.Errorf("metric %q missing required parameter %q", metric.Name, p.Name)
			}
		}
		bindParams = append(bindParams, v)
	}

	maxRows := metric.MaxRows
	if maxRows <= 0 {
		maxRows = defaultMaxRows
	}
	target := db.TargetPrimary
	if engine.HasReadReplica() {
		target = db.TargetReplica
	}
	return engine.Query(ctx, metric.SQL, bindParams, db.QueryOptions{
		MaxRows:     maxRows,
		RowFormat:   db.RowFormatObject,
		Target:      target,
		ReadOnlyTx:  true,
		SessionVars: sessionVars,
	})
}
