package schema

import (
	"fmt"
	"math"
	"sort"
	"strings"
)

// ColumnStats summarizes a single numeric or categorical column deterministically without LLM tokens.
type ColumnStats struct {
	Name          string           `json:"name"`
	Kind          string           `json:"kind"` // "numeric" | "categorical"
	Count         int              `json:"count"`
	NullCount     int              `json:"null_count"`
	DistinctCount int              `json:"distinct_count,omitempty"`
	Min           *float64         `json:"min,omitempty"`
	Max           *float64         `json:"max,omitempty"`
	Mean          *float64         `json:"mean,omitempty"`
	P50           *float64         `json:"p50,omitempty"`
	P95           *float64         `json:"p95,omitempty"`
	TopValues     []CategoryBucket `json:"top_values,omitempty"`
}

// CategoryBucket holds one value frequency pair for categorical distributions.
type CategoryBucket struct {
	Value string `json:"value"`
	Count int    `json:"count"`
}

// AdaptiveSummary condenses large query result sets into compact column statistics,
// sample rows, and deterministic Vega-Lite v5 + Mermaid xychart-beta chart specs.
type AdaptiveSummary struct {
	TotalRows    int              `json:"total_rows"`
	SampledRows  int              `json:"sampled_rows"`
	Columns      []ColumnStats    `json:"columns"`
	Sample       []map[string]any `json:"sample"`
	VegaLiteSpec map[string]any   `json:"vega_lite_spec,omitempty"`
	MermaidChart string           `json:"mermaid_chart,omitempty"`
}

// SummarizeRows builds a deterministic statistical summary + Vega-Lite/Mermaid chart spec from query rows.
func SummarizeRows(rows []map[string]any, sampleSize int) *AdaptiveSummary {
	if sampleSize <= 0 {
		sampleSize = 5
	}
	sum := &AdaptiveSummary{
		TotalRows: len(rows),
		Columns:   make([]ColumnStats, 0),
		Sample:    make([]map[string]any, 0),
	}
	if len(rows) == 0 {
		return sum
	}
	if len(rows) < sampleSize {
		sampleSize = len(rows)
	}
	sum.SampledRows = sampleSize
	sum.Sample = append(sum.Sample, rows[:sampleSize]...)

	colSet := make(map[string]bool)
	for _, r := range rows {
		for k := range r {
			colSet[k] = true
		}
	}
	colNames := make([]string, 0, len(colSet))
	for k := range colSet {
		colNames = append(colNames, k)
	}
	sort.Strings(colNames)

	var firstCatCol, firstNumCol string
	for _, col := range colNames {
		nums := make([]float64, 0, len(rows))
		cats := make(map[string]int)
		nulls := 0
		nonNull := 0
		allNumeric := true

		for _, r := range rows {
			v, ok := r[col]
			if !ok || v == nil {
				nulls++
				continue
			}
			nonNull++
			if f, isNum := toFloat64(v); isNum {
				nums = append(nums, f)
			} else {
				allNumeric = false
			}
			cats[fmt.Sprint(v)]++
		}

		cs := ColumnStats{
			Name:          col,
			Count:         nonNull,
			NullCount:     nulls,
			DistinctCount: len(cats),
		}
		if allNumeric && len(nums) > 0 {
			cs.Kind = "numeric"
			sort.Float64s(nums)
			minV, maxV := nums[0], nums[len(nums)-1]
			total := 0.0
			for _, x := range nums {
				total += x
			}
			meanV := math.Round((total/float64(len(nums)))*1000) / 1000
			p50V := percentile(nums, 0.50)
			p95V := percentile(nums, 0.95)
			cs.Min, cs.Max, cs.Mean, cs.P50, cs.P95 = &minV, &maxV, &meanV, &p50V, &p95V
			if firstNumCol == "" && !strings.HasSuffix(strings.ToLower(col), "id") {
				firstNumCol = col
			}
		} else {
			cs.Kind = "categorical"
			buckets := make([]CategoryBucket, 0, len(cats))
			for k, c := range cats {
				buckets = append(buckets, CategoryBucket{Value: k, Count: c})
			}
			sort.Slice(buckets, func(i, j int) bool {
				if buckets[i].Count != buckets[j].Count {
					return buckets[i].Count > buckets[j].Count
				}
				return buckets[i].Value < buckets[j].Value
			})
			if len(buckets) > 8 {
				buckets = buckets[:8]
			}
			cs.TopValues = buckets
			if firstCatCol == "" && len(cats) <= 30 {
				firstCatCol = col
			}
		}
		sum.Columns = append(sum.Columns, cs)
	}

	// Deterministic Vega-Lite v5 + Mermaid xychart-beta synthesis when a categorical + numeric pair exists.
	if firstCatCol != "" && firstNumCol != "" {
		chartRows := rows
		if len(chartRows) > 20 {
			chartRows = chartRows[:20]
		}
		sum.VegaLiteSpec = map[string]any{
			"$schema": "https://vega.github.io/schema/vega-lite/v5.json",
			"mark":    "bar",
			"data":    map[string]any{"values": chartRows},
			"encoding": map[string]any{
				"x": map[string]any{"field": firstCatCol, "type": "nominal"},
				"y": map[string]any{"field": firstNumCol, "type": "quantitative"},
			},
		}
		var xs []string
		var ys []string
		for _, r := range chartRows {
			if f, ok := toFloat64(r[firstNumCol]); ok {
				xs = append(xs, fmt.Sprintf("%q", fmt.Sprint(r[firstCatCol])))
				ys = append(ys, fmt.Sprintf("%.2f", f))
			}
		}
		if len(xs) > 0 {
			sum.MermaidChart = fmt.Sprintf("xychart-beta\n  title \"%s by %s\"\n  x-axis [%s]\n  bar [%s]",
				firstNumCol, firstCatCol, strings.Join(xs, ", "), strings.Join(ys, ", "))
		}
	}

	return sum
}

func toFloat64(v any) (float64, bool) {
	switch x := v.(type) {
	case float64:
		return x, true
	case float32:
		return float64(x), true
	case int:
		return float64(x), true
	case int64:
		return float64(x), true
	case int32:
		return float64(x), true
	case uint64:
		return float64(x), true
	}
	return 0, false
}

func percentile(sorted []float64, p float64) float64 {
	if len(sorted) == 0 {
		return 0
	}
	idx := int(math.Ceil(p*float64(len(sorted)))) - 1
	if idx < 0 {
		idx = 0
	}
	if idx >= len(sorted) {
		idx = len(sorted) - 1
	}
	return sorted[idx]
}
