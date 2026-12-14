package guardrails

import (
	"regexp"
	"strings"

	"github.com/aBITnav/cloudsql-edge/internal/config"
)

// LintIssue describes an actionable static SQL safety or performance finding.
type LintIssue struct {
	Severity   string `json:"severity"` // "critical", "error", "warn", "info"
	Code       string `json:"code"`
	Message    string `json:"message"`
	Suggestion string `json:"suggestion"`
}

// LintReport is returned by POST /v1/sql/lint and the cloudsql_lint_sql MCP tool.
type LintReport struct {
	Valid    bool          `json:"valid"`
	Kind     StatementKind `json:"kind"`
	SafeRead bool          `json:"safe_read"`
	Issues   []LintIssue   `json:"issues"`
}

var (
	reSelectStar         = regexp.MustCompile(`(?i)\bSELECT\s+(?:DISTINCT\s+)?\*`)
	reLeadingWildcard    = regexp.MustCompile(`(?i)\bI?LIKE\s+['"]%`)
	reOffsetClause       = regexp.MustCompile(`(?i)\bOFFSET\s+\d+`)
	rePGPlaceholder      = regexp.MustCompile(`\$\d+`)
	reQuestionMark       = regexp.MustCompile(`\?`)
	reAggregateFunc      = regexp.MustCompile(`(?i)\b(?:COUNT|SUM|AVG|MIN|MAX)\s*\(`)
)

// LintSQL performs fast deterministic static analysis on SQL for developers and AI agents
// without executing any query against Cloud SQL.
func LintSQL(sql string, dialect config.EngineKind) LintReport {
	analysis := Analyze(sql)
	issues := make([]LintIssue, 0)
	upper := strings.ToUpper(sql)

	if analysis.StatementCount == 0 {
		issues = append(issues, LintIssue{
			Severity:   "error",
			Code:       "EMPTY_SQL",
			Message:    "SQL statement is empty or contains only comments.",
			Suggestion: "Provide a single parameterized SQL query.",
		})
	}
	if analysis.StatementCount > 1 {
		issues = append(issues, LintIssue{
			Severity:   "error",
			Code:       "MULTI_STATEMENT",
			Message:    "Multiple semicolon-separated statements are blocked on /v1/query.",
			Suggestion: "Use POST /v1/batch for atomic multi-statement execution.",
		})
	}

	// Critical safety check: UPDATE or DELETE without a WHERE clause!
	if (analysis.FirstKeyword == "UPDATE" || analysis.FirstKeyword == "DELETE") && !strings.Contains(upper, " WHERE ") && !strings.Contains(upper, "\nWHERE ") {
		issues = append(issues, LintIssue{
			Severity:   "critical",
			Code:       "UNFILTERED_WRITE",
			Message:    analysis.FirstKeyword + " statement has no WHERE clause and would mutate every row in the table.",
			Suggestion: "Add a selective WHERE clause (e.g. WHERE id = $1) and preview first with dry_run=true.",
		})
	}

	// SELECT * wastes network bandwidth and LLM context tokens
	if analysis.Kind == KindRead && reSelectStar.MatchString(sql) {
		issues = append(issues, LintIssue{
			Severity:   "warn",
			Code:       "SELECT_STAR",
			Message:    "SELECT * fetches unnecessary columns and inflates LLM context tokens.",
			Suggestion: "Project only the required columns explicitly (inspect via cloudsql_search_schema).",
		})
	}

	// Leading wildcard LIKE '%foo%' defeats standard B-tree indexes
	if reLeadingWildcard.MatchString(sql) {
		issues = append(issues, LintIssue{
			Severity:   "warn",
			Code:       "LEADING_WILDCARD_LIKE",
			Message:    "Leading wildcard LIKE/ILIKE '%...' forces a sequential scan on standard B-tree indexes.",
			Suggestion: "Use a prefix match ('foo%'), a pg_trgm GIN index, or hybrid pgvector/FTS search.",
		})
	}

	// Unbounded SELECT without LIMIT
	if analysis.FirstKeyword == "SELECT" && !strings.Contains(upper, " LIMIT ") && !strings.Contains(upper, "\nLIMIT ") && !reAggregateFunc.MatchString(sql) && strings.Contains(upper, " FROM ") {
		issues = append(issues, LintIssue{
			Severity:   "info",
			Code:       "MISSING_LIMIT",
			Message:    "SELECT query has no explicit LIMIT clause.",
			Suggestion: "Add an explicit LIMIT (e.g. LIMIT 50) for predictable latency and bounded agent context.",
		})
	}

	// OFFSET pagination warning
	if reOffsetClause.MatchString(sql) {
		issues = append(issues, LintIssue{
			Severity:   "info",
			Code:       "OFFSET_PAGINATION",
			Message:    "OFFSET pagination scans and discards skipped rows on deep pages.",
			Suggestion: "Prefer keyset/cursor pagination (WHERE id > $1 ORDER BY id LIMIT $2).",
		})
	}

	// Dialect placeholder mismatch detection
	stripped := stripLiteralsForLint(sql)
	if dialect == config.EnginePostgres && reQuestionMark.MatchString(stripped) && !rePGPlaceholder.MatchString(stripped) {
		issues = append(issues, LintIssue{
			Severity:   "error",
			Code:       "DIALECT_PLACEHOLDER_MISMATCH",
			Message:    "MySQL-style '?' placeholder detected while connected to PostgreSQL.",
			Suggestion: "Use PostgreSQL positional placeholders ($1, $2, ...).",
		})
	} else if dialect == config.EngineMySQL && rePGPlaceholder.MatchString(stripped) {
		issues = append(issues, LintIssue{
			Severity:   "error",
			Code:       "DIALECT_PLACEHOLDER_MISMATCH",
			Message:    "PostgreSQL-style '$1' placeholder detected while connected to MySQL.",
			Suggestion: "Use MySQL positional placeholders (?, ?, ...).",
		})
	}

	valid := true
	for _, iss := range issues {
		if iss.Severity == "error" || iss.Severity == "critical" {
			valid = false
			break
		}
	}

	return LintReport{
		Valid:    valid,
		Kind:     analysis.Kind,
		SafeRead: analysis.CanRouteToReplica(),
		Issues:   issues,
	}
}

// HasUnfilteredWrite reports whether an UPDATE/DELETE statement omits a WHERE clause.
func HasUnfilteredWrite(sql string) bool {
	analysis := Analyze(sql)
	if analysis.FirstKeyword != "UPDATE" && analysis.FirstKeyword != "DELETE" {
		return false
	}
	upper := strings.ToUpper(stripLiteralsForLint(sql))
	return !strings.Contains(upper, " WHERE ") && !strings.Contains(upper, "\nWHERE ") && !strings.Contains(upper, "\tWHERE ")
}

func stripLiteralsForLint(sql string) string {
	var b strings.Builder
	b.Grow(len(sql))
	inSingle := false
	for i := 0; i < len(sql); i++ {
		if sql[i] == '\'' {
			if inSingle && i+1 < len(sql) && sql[i+1] == '\'' {
				i++
				continue
			}
			inSingle = !inSingle
			continue
		}
		if !inSingle {
			b.WriteByte(sql[i])
		}
	}
	return b.String()
}
