package metricslayer

import (
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/aBITnav/cloudsql-edge/internal/auth"
	"github.com/aBITnav/cloudsql-edge/internal/config"
	"github.com/aBITnav/cloudsql-edge/internal/db"
)

func TestCatalogExecutionAndGuardrails(t *testing.T) {
	ctx := context.Background()
	eng := db.NewMockEngine()
	cat := NewCatalog(config.MetricsLayerConfig{
		Enabled: true,
		Metrics: []config.SemanticMetric{
			{
				Name:        "net_mrr",
				Description: "Monthly recurring revenue",
				SQL:         "SELECT id, email FROM users LIMIT 1",
				Dimensions:  []string{"plan"},
				TimeGrain:   "month",
				Params: []config.MCPToolParamSpec{
					{Name: "tenant_id", Type: "string", Source: "claim.tenant_id"},
					{Name: "currency", Type: "string", Required: true},
				},
			},
			{
				Name: "bad_write_metric",
				SQL:  "DELETE FROM users WHERE id = 1",
			},
		},
	})

	list := cat.List()
	if len(list) != 2 {
		t.Fatalf("expected 2 metrics, got %d", len(list))
	}
	// Server-injected claim params must NOT be exposed in public metadata.
	pubParams := list[0]["params"].([]map[string]any)
	if len(pubParams) != 1 || pubParams[0]["name"] != "currency" {
		t.Fatalf("expected only public param currency, got %+v", pubParams)
	}

	p := auth.Principal{Subject: "analyst", Attributes: map[string]string{"tenant_id": "acme"}}
	res, err := cat.Execute(ctx, eng, p, "net_mrr", map[string]any{"currency": "USD"}, map[string]string{"app.tenant_id": "acme"}, 50)
	if err != nil {
		t.Fatalf("execute net_mrr: %v", err)
	}
	if res.RowCount == 0 {
		t.Fatalf("expected rows from net_mrr")
	}

	// Missing required param
	if _, err := cat.Execute(ctx, eng, p, "net_mrr", map[string]any{}, nil, 50); err == nil || !strings.Contains(err.Error(), "missing required parameter") {
		t.Fatalf("expected missing param error, got %v", err)
	}

	// Write SQL inside metric must be rejected by read-only validator
	if _, err := cat.Execute(ctx, eng, p, "bad_write_metric", nil, nil, 50); err == nil {
		t.Fatal("expected write SQL metric to be rejected")
	}

	// Unknown metric
	if _, err := cat.Execute(ctx, eng, p, "does_not_exist", nil, nil, 50); !errors.Is(err, ErrMetricNotFound) {
		t.Fatalf("expected ErrMetricNotFound, got %v", err)
	}
}
