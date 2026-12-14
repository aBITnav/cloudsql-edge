package schema

import (
	"strings"
	"testing"
)

func TestSummarizeRowsGeneratesStatsVegaLiteAndMermaid(t *testing.T) {
	rows := []map[string]any{
		{"status": "paid", "total_cents": 25000},
		{"status": "paid", "total_cents": 40000},
		{"status": "pending", "total_cents": 12000},
		{"status": "refunded", "total_cents": 5000},
	}
	sum := SummarizeRows(rows, 2)
	if sum.TotalRows != 4 || sum.SampledRows != 2 {
		t.Fatalf("unexpected row counts: %+v", sum)
	}
	if sum.VegaLiteSpec == nil || sum.VegaLiteSpec["mark"] != "bar" {
		t.Fatalf("expected Vega-Lite bar spec, got %+v", sum.VegaLiteSpec)
	}
	if !strings.Contains(sum.MermaidChart, "xychart-beta") || !strings.Contains(sum.MermaidChart, "total_cents") {
		t.Fatalf("expected Mermaid xychart-beta, got: %s", sum.MermaidChart)
	}
}
