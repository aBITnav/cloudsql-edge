package guardrails

import "testing"

func TestValidateReadOnlyAndSQLInjectionGuards(t *testing.T) {
	tests := []struct {
		name     string
		sql      string
		opts     Options
		wantCode string
		wantKind StatementKind
		replica  bool
	}{
		{
			name:     "simple select with semicolon inside string literal",
			sql:      "SELECT id, 'a; DROP TABLE users;' AS note FROM users WHERE id = $1;",
			opts:     Options{ReadOnly: true, BlockDDL: true},
			wantKind: KindRead,
			replica:  true,
		},
		{
			name:     "postgres dollar quoted literal containing semicolon",
			sql:      "SELECT $$hello; world$$ AS msg FROM users",
			opts:     Options{ReadOnly: true, BlockDDL: true},
			wantKind: KindRead,
			replica:  true,
		},
		{
			name:     "nested block comment before select",
			sql:      "/* outer /* inner ; DROP TABLE x */ */ SELECT * FROM users",
			opts:     Options{ReadOnly: true, BlockDDL: true},
			wantKind: KindRead,
			replica:  true,
		},
		{
			name:     "stacked query blocked",
			sql:      "SELECT 1; DROP TABLE users",
			opts:     Options{ReadOnly: false, BlockDDL: false},
			wantCode: "MULTI_STATEMENT_BLOCKED",
		},
		{
			name:     "read-only blocks insert",
			sql:      "INSERT INTO users (email) VALUES ($1)",
			opts:     Options{ReadOnly: true, BlockDDL: true},
			wantCode: "READ_ONLY_VIOLATION",
		},
		{
			name:     "read-only blocks data-modifying CTE",
			sql:      "WITH removed AS (DELETE FROM users WHERE id = $1 RETURNING id) SELECT * FROM removed",
			opts:     Options{ReadOnly: true, BlockDDL: true},
			wantCode: "READ_ONLY_VIOLATION",
		},
		{
			name:     "read-only blocks select into",
			sql:      "SELECT * INTO temp_users FROM users",
			opts:     Options{ReadOnly: true, BlockDDL: true},
			wantCode: "READ_ONLY_VIOLATION",
		},
		{
			name:     "ddl blocked by default",
			sql:      "DROP TABLE users",
			opts:     Options{ReadOnly: false, BlockDDL: true},
			wantCode: "DDL_BLOCKED",
		},
		{
			name:     "tx control blocked in stateless query",
			sql:      "BEGIN",
			opts:     Options{ReadOnly: false, AllowTxControl: false},
			wantCode: "TX_CONTROL_BLOCKED",
		},
		{
			name:     "explain analyze blocked in safe mode",
			sql:      "EXPLAIN ANALYZE SELECT * FROM users",
			opts:     Options{ReadOnly: true, RequireExplainSafe: true},
			wantCode: "EXPLAIN_ANALYZE_BLOCKED",
		},
		{
			name:     "plain explain allowed in safe mode",
			sql:      "EXPLAIN (FORMAT JSON) SELECT * FROM users WHERE active = $1",
			opts:     Options{ReadOnly: true, RequireExplainSafe: true},
			wantKind: KindExplain,
			replica:  true,
		},
		{
			name:     "write allowed when read-only is false",
			sql:      "UPDATE users SET name = $1 WHERE id = $2",
			opts:     Options{ReadOnly: false, BlockDDL: true},
			wantKind: KindWrite,
			replica:  false,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			analysis, pErr := Validate(tc.sql, tc.opts)
			if tc.wantCode != "" {
				if pErr == nil {
					t.Fatalf("expected error code %s, got nil (analysis=%+v)", tc.wantCode, analysis)
				}
				if pErr.Code != tc.wantCode {
					t.Fatalf("expected code %s, got %s (%s)", tc.wantCode, pErr.Code, pErr.Message)
				}
				if pErr.Hint == "" {
					t.Fatalf("expected non-empty agent-friendly hint for %s", tc.wantCode)
				}
				return
			}
			if pErr != nil {
				t.Fatalf("unexpected policy error: %+v", pErr)
			}
			if analysis.Kind != tc.wantKind {
				t.Fatalf("expected kind %s, got %s", tc.wantKind, analysis.Kind)
			}
			if analysis.CanRouteToReplica() != tc.replica {
				t.Fatalf("expected CanRouteToReplica=%v, got %v", tc.replica, analysis.CanRouteToReplica())
			}
		})
	}
}
