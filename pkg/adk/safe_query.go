package adk

import (
	"context"
	"fmt"
	"regexp"
	"strings"

	"github.com/aBITnav/cloudsql-edge/pkg/edge"
)

// SafeQueryResult wraps a self-healed, linted, RLS-scoped query execution with statistical summary & provenance.
type SafeQueryResult struct {
	OriginalSQL    string   `json:"original_sql"`
	ExecutedSQL    string   `json:"executed_sql"`
	Repaired       bool     `json:"repaired"`
	RepairsApplied []string `json:"repairs_applied,omitempty"`
	RowCount       int      `json:"row_count"`
	Rows           []map[string]any `json:"rows"`
	Summary        any      `json:"summary,omitempty"`
}

var (
	reQMark     = regexp.MustCompile(`\?`)
	rePGParam   = regexp.MustCompile(`\$\d+`)
	reHasLimit  = regexp.MustCompile(`(?i)\bLIMIT\s+\d+`)
	reAggSelect = regexp.MustCompile(`(?i)\b(?:COUNT|SUM|AVG|MIN|MAX)\s*\(`)
)

// SafeQuery runs a self-healing SQL verification loop directly in-process:
//  1. Normalizes trailing semicolons and fixes MySQL '?' <-> Postgres '$N' placeholder mismatches.
//  2. Bounds unbounded SELECT queries with LIMIT 100 to prevent LLM context bloat.
//  3. Static lints for safety hazards (DDL, unfiltered writes) before touching the database.
//  4. Executes with RLS + PII redaction and attaches an adaptive statistical summary + Vega-Lite/Mermaid chart spec.
func (ts *Toolset) SafeQuery(ctx context.Context, caller edge.Caller, sqlText string, params []any) (*SafeQueryResult, error) {
	if caller.Subject == "" && caller.TenantID == "" {
		caller = ts.defaultCaller
	}
	orig := sqlText
	cur := strings.TrimSpace(sqlText)
	var repairs []string

	if strings.HasSuffix(cur, ";") {
		cur = strings.TrimRight(cur, "; \t\r\n")
		repairs = append(repairs, "trimmed_trailing_semicolon")
	}

	dialect := string(ts.gw.Dialect())
	if (dialect == "postgres" || dialect == "mock") && reQMark.MatchString(cur) && !rePGParam.MatchString(cur) {
		n := 0
		cur = reQMark.ReplaceAllStringFunc(cur, func(string) string {
			n++
			return fmt.Sprintf("$%d", n)
		})
		repairs = append(repairs, "converted_question_placeholders_to_postgres")
	} else if dialect == "mysql" && rePGParam.MatchString(cur) {
		cur = rePGParam.ReplaceAllString(cur, "?")
		repairs = append(repairs, "converted_dollar_placeholders_to_mysql")
	}

	upper := strings.ToUpper(cur)
	if strings.HasPrefix(upper, "SELECT ") && strings.Contains(upper, " FROM ") && !reHasLimit.MatchString(cur) && !reAggSelect.MatchString(cur) {
		cur = cur + " LIMIT 100"
		repairs = append(repairs, "appended_default_limit_100")
	}

	lint := ts.gw.LintSQL(cur)
	if !lint.Valid {
		return nil, fmt.Errorf("safe_query blocked by static SQL linter: %+v", lint.Issues)
	}

	res, err := ts.gw.Query(ctx, caller, cur, params)
	if err != nil {
		return nil, err
	}
	summary := ts.gw.SummarizeRows(res.Rows, 5)
	return &SafeQueryResult{
		OriginalSQL:    orig,
		ExecutedSQL:    cur,
		Repaired:       len(repairs) > 0,
		RepairsApplied: repairs,
		RowCount:       res.RowCount,
		Rows:           res.Rows,
		Summary:        summary,
	}, nil
}
