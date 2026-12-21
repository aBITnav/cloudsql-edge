package guardrails

import (
	"fmt"
	"strings"
	"unicode"
)

// StatementKind classifies the primary intent of a SQL statement.
type StatementKind string

const (
	KindRead      StatementKind = "read"
	KindWrite     StatementKind = "write"
	KindDDL       StatementKind = "ddl"
	KindTxControl StatementKind = "tx_control"
	KindExplain   StatementKind = "explain"
	KindUnknown   StatementKind = "unknown"
)

// Analysis summarizes lexical & policy inspection of a SQL query.
type Analysis struct {
	Kind                 StatementKind
	StatementCount       int
	FirstKeyword         string
	HasWriteCTE          bool
	HasExplainAnalyze    bool
	ContainsMutatingWord bool
}

// PolicyError is a structured guardrail violation with an agent-friendly remediation hint.
type PolicyError struct {
	Code    string
	Message string
	Hint    string
}

func (e *PolicyError) Error() string {
	return fmt.Sprintf("%s: %s", e.Code, e.Message)
}

// Options controls SQL policy evaluation for a single request.
type Options struct {
	ReadOnly            bool
	AllowMultiStatement bool
	AllowTxControl      bool
	BlockDDL            bool
	RequireExplainSafe  bool
}

// Analyze lexes SQL while safely skipping comments, string literals, quoted identifiers,
// and PostgreSQL dollar-quoted strings ($$...$$ / $tag$...$tag$).
func Analyze(sql string) Analysis {
	tokens, stmtCount := tokenizeKeywords(sql)
	if len(tokens) == 0 {
		return Analysis{Kind: KindUnknown, StatementCount: stmtCount}
	}

	first := tokens[0]
	res := Analysis{
		StatementCount: stmtCount,
		FirstKeyword:   first,
	}

	for i, tok := range tokens {
		if isMutatingKeyword(tok) {
			res.ContainsMutatingWord = true
			if first == "WITH" && i > 0 {
				res.HasWriteCTE = true
			}
		}
		if first == "EXPLAIN" && tok == "ANALYZE" {
			res.HasExplainAnalyze = true
		}
	}

	switch first {
	case "SELECT", "SHOW", "VALUES", "TABLE", "DESCRIBE", "DESC":
		// Reject SELECT ... INTO ... as a write/DDL construct.
		if first == "SELECT" && hasSelectInto(tokens) {
			res.Kind = KindWrite
			res.ContainsMutatingWord = true
		} else {
			res.Kind = KindRead
		}
	case "WITH":
		if res.HasWriteCTE {
			res.Kind = KindWrite
		} else {
			res.Kind = KindRead
		}
	case "EXPLAIN":
		res.Kind = KindExplain
	case "INSERT", "UPDATE", "DELETE", "MERGE", "REPLACE", "UPSERT", "COPY", "CALL", "DO":
		res.Kind = KindWrite
		res.ContainsMutatingWord = true
	case "CREATE", "ALTER", "DROP", "TRUNCATE", "GRANT", "REVOKE", "RENAME", "COMMENT", "VACUUM", "REINDEX", "CLUSTER", "LOCK":
		res.Kind = KindDDL
		res.ContainsMutatingWord = true
	case "BEGIN", "START", "COMMIT", "END", "ROLLBACK", "SAVEPOINT", "RELEASE", "PREPARE":
		res.Kind = KindTxControl
	default:
		res.Kind = KindUnknown
	}

	return res
}

// Validate checks a SQL query against the active security and safety guardrails.
func Validate(sql string, opts Options) (Analysis, *PolicyError) {
	if strings.TrimSpace(sql) == "" {
		return Analysis{}, &PolicyError{
			Code:    "EMPTY_SQL",
			Message: "SQL statement must not be empty",
			Hint:    "Provide a parameterized SQL statement in the 'sql' field.",
		}
	}

	analysis := Analyze(sql)
	if analysis.StatementCount == 0 {
		return analysis, &PolicyError{
			Code:    "EMPTY_SQL",
			Message: "SQL contains only comments or whitespace",
			Hint:    "Provide an executable SQL statement.",
		}
	}

	if !opts.AllowMultiStatement && analysis.StatementCount > 1 {
		return analysis, &PolicyError{
			Code:    "MULTI_STATEMENT_BLOCKED",
			Message: fmt.Sprintf("multiple SQL statements (%d) are not permitted in a single query", analysis.StatementCount),
			Hint:    "Use POST /v1/batch for multi-statement atomic execution, or POST /v1/tx/begin for interactive transactions.",
		}
	}

	if !opts.AllowTxControl && analysis.Kind == KindTxControl {
		return analysis, &PolicyError{
			Code:    "TX_CONTROL_BLOCKED",
			Message: fmt.Sprintf("manual transaction control (%s) is not permitted in stateless /v1/query", analysis.FirstKeyword),
			Hint:    "Use POST /v1/tx/begin, /v1/tx/{id}/query, and /v1/tx/{id}/commit (or atomic POST /v1/batch) for transactions.",
		}
	}

	// Session-state & privileged-function tampering is ALWAYS blocked, independent of other options:
	// agent SQL must never be able to overwrite the RLS tenant GUC (set_config / SET / RESET),
	// switch roles, or reach the server filesystem / other databases.
	if perr := checkSessionTampering(sql, analysis); perr != nil {
		return analysis, perr
	}

	if opts.BlockDDL && analysis.Kind == KindDDL {
		return analysis, &PolicyError{
			Code:    "DDL_BLOCKED",
			Message: fmt.Sprintf("DDL statement (%s) is blocked by gateway policy", analysis.FirstKeyword),
			Hint:    "Run schema migrations through a dedicated migration tool (e.g. csql run --verify-backup) or disable guardrails.block_ddl.",
		}
	}

	if opts.RequireExplainSafe && analysis.Kind == KindExplain && analysis.HasExplainAnalyze {
		return analysis, &PolicyError{
			Code:    "EXPLAIN_ANALYZE_BLOCKED",
			Message: "EXPLAIN ANALYZE is blocked in safe read-only explain mode because it executes the underlying query",
			Hint:    "Remove ANALYZE and run EXPLAIN (FORMAT JSON) <query> to inspect the query plan safely.",
		}
	}

	if opts.ReadOnly {
		switch analysis.Kind {
		case KindRead:
			if analysis.HasWriteCTE || analysis.ContainsMutatingWord {
				return analysis, &PolicyError{
					Code:    "READ_ONLY_VIOLATION",
					Message: "data-modifying CTE or mutating statement is not allowed in read-only mode",
					Hint:    "Execute a read-only SELECT query, or authenticate with a write-enabled token (query:write scope).",
				}
			}
		case KindExplain:
			if analysis.HasExplainAnalyze || analysis.ContainsMutatingWord {
				return analysis, &PolicyError{
					Code:    "READ_ONLY_VIOLATION",
					Message: "EXPLAIN ANALYZE or EXPLAIN on mutating statements is not allowed in read-only mode",
					Hint:    "Use plain EXPLAIN on a SELECT statement without ANALYZE.",
				}
			}
		default:
			return analysis, &PolicyError{
				Code:    "READ_ONLY_VIOLATION",
				Message: fmt.Sprintf("statement type %q (%s) is not permitted in read-only mode", analysis.Kind, analysis.FirstKeyword),
				Hint:    "Authenticate with a token that has read_only=false and scope 'query:write', or switch to a SELECT query.",
			}
		}
	}

	return analysis, nil
}

// CanRouteToReplica reports whether a validated query is safe to send to a read replica.
func (a Analysis) CanRouteToReplica() bool {
	if a.StatementCount != 1 {
		return false
	}
	if a.Kind == KindRead && !a.HasWriteCTE && !a.ContainsMutatingWord {
		return true
	}
	if a.Kind == KindExplain && !a.HasExplainAnalyze && !a.ContainsMutatingWord {
		return true
	}
	return false
}

// sessionStatementKeywords change connection/session state (including the RLS tenant GUC or current role).
var sessionStatementKeywords = map[string]bool{
	"SET": true, "RESET": true, "DISCARD": true, "LOAD": true,
}

// privilegedFunctions can rewrite session GUCs (defeating RLS), read server files, or reach other databases.
var privilegedFunctions = map[string]bool{
	"SET_CONFIG":           true,
	"PG_READ_FILE":         true,
	"PG_READ_BINARY_FILE":  true,
	"PG_LS_DIR":            true,
	"PG_STAT_FILE":         true,
	"LO_IMPORT":            true,
	"LO_EXPORT":            true,
	"DBLINK":               true,
	"DBLINK_EXEC":          true,
	"DBLINK_CONNECT":       true,
	"PG_TERMINATE_BACKEND": true,
	"PG_CANCEL_BACKEND":    true,
	"PG_RELOAD_CONF":       true,
	"PG_ROTATE_LOGFILE":    true,
}

func checkSessionTampering(sql string, analysis Analysis) *PolicyError {
	if sessionStatementKeywords[analysis.FirstKeyword] {
		return &PolicyError{
			Code:    "SESSION_TAMPERING_BLOCKED",
			Message: fmt.Sprintf("session-state statement %s is not permitted (it could override RLS tenant context or role)", analysis.FirstKeyword),
			Hint:    "Tenant context is injected by the gateway from verified claims; use POST /v1/tx/begin with 'isolation' for transaction settings.",
		}
	}
	tokens, _ := tokenizeKeywords(sql)
	for _, tok := range tokens {
		if privilegedFunctions[tok] {
			return &PolicyError{
				Code:    "SESSION_TAMPERING_BLOCKED",
				Message: fmt.Sprintf("privileged function %s is not permitted through the gateway", strings.ToLower(tok)),
				Hint:    "Remove calls that modify session settings, read server files, or open cross-database links.",
			}
		}
	}
	return nil
}

func isMutatingKeyword(tok string) bool {
	switch tok {
	case "INSERT", "UPDATE", "DELETE", "MERGE", "REPLACE", "UPSERT",
		"DROP", "ALTER", "TRUNCATE", "CREATE", "GRANT", "REVOKE",
		"COPY", "CALL", "DO", "LOCK", "VACUUM":
		return true
	default:
		return false
	}
}

func hasSelectInto(tokens []string) bool {
	// Detect "SELECT ... INTO <table_name>" while ignoring "INSERT INTO".
	for i := 1; i < len(tokens); i++ {
		if tokens[i] == "FROM" {
			return false
		}
		if tokens[i] == "INTO" {
			return true
		}
	}
	return false
}

// tokenizeKeywords scans SQL safely, stripping literals & comments, returning uppercase word tokens
// and the exact number of non-empty statements separated by top-level semicolons.
func tokenizeKeywords(sql string) ([]string, int) {
	var tokens []string
	stmtCount := 0
	currentStmtHasTokens := false

	n := len(sql)
	i := 0
	for i < n {
		ch := sql[i]

		// Skip whitespace
		if unicode.IsSpace(rune(ch)) {
			i++
			continue
		}

		// Line comment: -- ... \n
		if ch == '-' && i+1 < n && sql[i+1] == '-' {
			i += 2
			for i < n && sql[i] != '\n' {
				i++
			}
			continue
		}

		// MySQL line comment: # ... \n
		if ch == '#' {
			i++
			for i < n && sql[i] != '\n' {
				i++
			}
			continue
		}

		// Block comment (supports PostgreSQL nested /* /* ... */ */)
		if ch == '/' && i+1 < n && sql[i+1] == '*' {
			depth := 1
			i += 2
			for i < n && depth > 0 {
				if sql[i] == '/' && i+1 < n && sql[i+1] == '*' {
					depth++
					i += 2
					continue
				}
				if sql[i] == '*' && i+1 < n && sql[i+1] == '/' {
					depth--
					i += 2
					continue
				}
				i++
			}
			continue
		}

		// Single-quoted string literal ('...' with '' or \' escape)
		if ch == '\'' {
			currentStmtHasTokens = true
			i++
			for i < n {
				if sql[i] == '\\' && i+1 < n {
					i += 2
					continue
				}
				if sql[i] == '\'' {
					if i+1 < n && sql[i+1] == '\'' {
						i += 2
						continue
					}
					i++
					break
				}
				i++
			}
			continue
		}

		// Double-quoted identifier ("...") or backtick identifier (`...`).
		// The identifier text is emitted as a token so quoted function names (e.g. "set_config")
		// cannot slip past keyword/function policy checks.
		if ch == '"' || ch == '`' {
			quote := ch
			currentStmtHasTokens = true
			i++
			var ident strings.Builder
			for i < n {
				if sql[i] == quote {
					if i+1 < n && sql[i+1] == quote {
						ident.WriteByte(quote)
						i += 2
						continue
					}
					i++
					break
				}
				ident.WriteByte(sql[i])
				i++
			}
			if w := strings.ToUpper(ident.String()); w != "" {
				tokens = append(tokens, w)
			}
			continue
		}

		// PostgreSQL dollar-quoted string ($tag$...$tag$ or $$...$$)
		if ch == '$' {
			if tag, endIdx, ok := parseDollarTag(sql, i); ok {
				currentStmtHasTokens = true
				i = endIdx
				closeIdx := strings.Index(sql[i:], tag)
				if closeIdx < 0 {
					i = n
				} else {
					i += closeIdx + len(tag)
				}
				continue
			}
		}

		// Statement separator
		if ch == ';' {
			if currentStmtHasTokens {
				stmtCount++
				currentStmtHasTokens = false
			}
			i++
			continue
		}

		// Word / keyword token
		if isIdentStart(ch) {
			start := i
			i++
			for i < n && isIdentPart(sql[i]) {
				i++
			}
			word := strings.ToUpper(sql[start:i])
			tokens = append(tokens, word)
			currentStmtHasTokens = true
			continue
		}

		// Punctuation / numbers / operators count as statement content
		currentStmtHasTokens = true
		i++
	}

	if currentStmtHasTokens {
		stmtCount++
	}
	return tokens, stmtCount
}

func parseDollarTag(sql string, start int) (string, int, bool) {
	// Must start with '$', followed by zero or more [A-Za-z0-9_], ending with '$'.
	// Note: $1, $2 (positional parameters) do NOT end with '$' immediately, so they return false.
	i := start + 1
	for i < len(sql) {
		c := sql[i]
		if c == '$' {
			// Ensure tag isn't purely digits like $1$ (not valid PG dollar tag)
			inner := sql[start+1 : i]
			if len(inner) > 0 && inner[0] >= '0' && inner[0] <= '9' {
				return "", 0, false
			}
			return sql[start : i+1], i + 1, true
		}
		if !isIdentPart(c) {
			return "", 0, false
		}
		i++
	}
	return "", 0, false
}

func isIdentStart(c byte) bool {
	return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || c == '_'
}

func isIdentPart(c byte) bool {
	return isIdentStart(c) || (c >= '0' && c <= '9')
}
