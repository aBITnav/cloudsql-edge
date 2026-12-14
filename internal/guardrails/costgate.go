package guardrails

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"

	"github.com/aBITnav/cloudsql-edge/internal/config"
	"github.com/aBITnav/cloudsql-edge/internal/db"
)

// CostEstimate summarizes the pre-flight EXPLAIN plan cost metrics.
type CostEstimate struct {
	TotalCost        float64  `json:"total_cost"`
	PlanRows         int64    `json:"plan_rows"`
	HasLargeSeqScan  bool     `json:"has_large_seq_scan"`
	SeqScanRelations []string `json:"seq_scan_relations,omitempty"`
}

// CheckQueryCost runs a non-executing EXPLAIN (FORMAT JSON) pre-flight check and rejects
// runaway queries before they consume Cloud SQL CPU/IOPS.
func CheckQueryCost(
	ctx context.Context,
	engine db.Engine,
	cfg config.CostGateConfig,
	sql string,
	params []any,
	sessionVars map[string]string,
	isMCP bool,
) (CostEstimate, *PolicyError) {
	if !cfg.Enabled {
		return CostEstimate{}, nil
	}
	if isMCP && !cfg.ApplyToMCP {
		return CostEstimate{}, nil
	}
	if !isMCP && !cfg.ApplyToHTTP {
		return CostEstimate{}, nil
	}

	trimmed := strings.TrimSpace(sql)
	upper := strings.ToUpper(trimmed)
	if strings.HasPrefix(upper, "EXPLAIN") {
		return CostEstimate{}, nil
	}

	var explainSQL string
	if engine.Dialect() == config.EngineMySQL {
		explainSQL = "EXPLAIN FORMAT=JSON " + trimmed
	} else {
		explainSQL = "EXPLAIN (FORMAT JSON) " + trimmed
	}

	target := db.TargetPrimary
	if engine.HasReadReplica() {
		target = db.TargetReplica
	}
	res, err := engine.Query(ctx, explainSQL, params, db.QueryOptions{
		MaxRows:     10,
		RowFormat:   db.RowFormatObject,
		Target:      target,
		ReadOnlyTx:  true,
		SessionVars: sessionVars,
	})
	if err != nil {
		// Let the real query path surface SQL syntax errors directly with normal SQLSTATE.
		return CostEstimate{}, nil
	}

	planJSON := extractPlanJSON(res)
	if planJSON == "" {
		return CostEstimate{}, nil
	}

	est := ParseExplainPlan(planJSON, cfg.BlockSeqScanAboveRows)

	if cfg.MaxPlanCost > 0 && est.TotalCost > cfg.MaxPlanCost {
		return est, &PolicyError{
			Code:    "QUERY_COST_EXCEEDED",
			Message: fmt.Sprintf("estimated query cost %.1f exceeds gateway budget %.1f", est.TotalCost, cfg.MaxPlanCost),
			Hint:    "Add selective WHERE predicates on indexed columns, avoid wide cross-joins, or apply a smaller LIMIT.",
		}
	}
	if cfg.MaxPlanRows > 0 && est.PlanRows > cfg.MaxPlanRows {
		return est, &PolicyError{
			Code:    "QUERY_COST_EXCEEDED",
			Message: fmt.Sprintf("estimated row scan (%d rows) exceeds gateway budget (%d rows)", est.PlanRows, cfg.MaxPlanRows),
			Hint:    "Narrow the query with indexed filters or aggregate/paginate before fetching rows.",
		}
	}
	if cfg.BlockSeqScanAboveRows > 0 && est.HasLargeSeqScan {
		return est, &PolicyError{
			Code:    "QUERY_COST_EXCEEDED",
			Message: fmt.Sprintf("large sequential scan detected on table(s) [%s] (estimated %d rows > threshold %d)", strings.Join(est.SeqScanRelations, ", "), est.PlanRows, cfg.BlockSeqScanAboveRows),
			Hint:    "Filter on an indexed column (inspect indexes via cloudsql_describe_table or cloudsql_health_advisors) to avoid full-table scans.",
		}
	}
	return est, nil
}

// ParseExplainPlan inspects PostgreSQL or MySQL EXPLAIN JSON output recursively.
func ParseExplainPlan(raw string, seqScanThreshold int64) CostEstimate {
	var est CostEstimate
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return est
	}

	// PostgreSQL returns [{"Plan": {...}}]
	var pgPlans []map[string]any
	if err := json.Unmarshal([]byte(trimmed), &pgPlans); err == nil && len(pgPlans) > 0 {
		if root, ok := pgPlans[0]["Plan"].(map[string]any); ok {
			walkPGPlan(root, seqScanThreshold, &est)
			return est
		}
	}

	// MySQL returns {"query_block": {"cost_info": {"query_cost": "..."}}}
	var myPlan map[string]any
	if err := json.Unmarshal([]byte(trimmed), &myPlan); err == nil {
		walkMySQLPlan(myPlan, seqScanThreshold, &est)
	}
	return est
}

func walkPGPlan(node map[string]any, seqScanThreshold int64, est *CostEstimate) {
	if cost, ok := asFloat(node["Total Cost"]); ok && cost > est.TotalCost {
		est.TotalCost = cost
	}
	if rows, ok := asInt64(node["Plan Rows"]); ok && rows > est.PlanRows {
		est.PlanRows = rows
	}
	nodeType, _ := node["Node Type"].(string)
	if nodeType == "Seq Scan" {
		rows, _ := asInt64(node["Plan Rows"])
		if seqScanThreshold > 0 && rows > seqScanThreshold {
			est.HasLargeSeqScan = true
			if rel, ok := node["Relation Name"].(string); ok && rel != "" {
				est.SeqScanRelations = append(est.SeqScanRelations, rel)
			}
		}
	}
	if children, ok := node["Plans"].([]any); ok {
		for _, ch := range children {
			if m, ok := ch.(map[string]any); ok {
				walkPGPlan(m, seqScanThreshold, est)
			}
		}
	}
}

func walkMySQLPlan(node map[string]any, seqScanThreshold int64, est *CostEstimate) {
	for k, v := range node {
		switch x := v.(type) {
		case map[string]any:
			if k == "cost_info" {
				if cost, ok := asFloat(x["query_cost"]); ok && cost > est.TotalCost {
					est.TotalCost = cost
				}
			}
			if k == "table" {
				accessType, _ := x["access_type"].(string)
				rows, _ := asInt64(x["rows_examined_per_scan"])
				if rows > est.PlanRows {
					est.PlanRows = rows
				}
				if accessType == "ALL" && seqScanThreshold > 0 && rows > seqScanThreshold {
					est.HasLargeSeqScan = true
					if tbl, ok := x["table_name"].(string); ok && tbl != "" {
						est.SeqScanRelations = append(est.SeqScanRelations, tbl)
					}
				}
			}
			walkMySQLPlan(x, seqScanThreshold, est)
		case []any:
			for _, elem := range x {
				if m, ok := elem.(map[string]any); ok {
					walkMySQLPlan(m, seqScanThreshold, est)
				}
			}
		}
	}
}

func extractPlanJSON(res *db.QueryResult) string {
	if res == nil || len(res.Rows) == 0 {
		return ""
	}
	var sb strings.Builder
	for _, row := range res.Rows {
		for _, v := range row {
			switch s := v.(type) {
			case string:
				sb.WriteString(s)
			default:
				b, err := json.Marshal(v)
				if err == nil {
					sb.Write(b)
				}
			}
		}
	}
	return sb.String()
}

func asFloat(v any) (float64, bool) {
	switch x := v.(type) {
	case float64:
		return x, true
	case int:
		return float64(x), true
	case int64:
		return float64(x), true
	case string:
		var f float64
		if _, err := fmt.Sscanf(x, "%f", &f); err == nil {
			return f, true
		}
	}
	return 0, false
}

func asInt64(v any) (int64, bool) {
	if f, ok := asFloat(v); ok {
		return int64(f), true
	}
	return 0, false
}
