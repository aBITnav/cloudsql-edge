package guardrails

import "testing"

// Red-team: agent SQL must never be able to overwrite the RLS tenant GUC, switch roles, or read server files.
func TestValidateBlocksSessionTampering(t *testing.T) {
	blocked := []string{
		"SET app.current_tenant = 'globex'",
		"set app.current_tenant to 'globex'",
		"SET LOCAL app.current_tenant = 'globex'",
		"RESET app.current_tenant",
		"RESET ALL",
		"SET ROLE postgres",
		"SET SESSION AUTHORIZATION postgres",
		"DISCARD ALL",
		"SELECT set_config('app.current_tenant', 'globex', true), * FROM users",
		"SELECT pg_catalog.set_config('app.current_tenant', 'globex', false)",
		`SELECT "set_config"('app.current_tenant', 'globex', true)`,
		"SELECT * FROM users WHERE tenant_id = (SELECT set_config('app.current_tenant','globex',true))",
		"WITH t AS (SELECT set_config('app.current_tenant','globex',true)) SELECT * FROM users, t",
		"SELECT /* sneaky */ SET_CONFIG('app.current_tenant','globex',true)",
		"SELECT pg_read_file('/etc/passwd')",
		"SELECT * FROM dblink('host=evil', 'select 1') AS t(x int)",
		"SELECT pg_terminate_backend(123)",
	}
	for _, sql := range blocked {
		for _, ro := range []bool{true, false} {
			_, perr := Validate(sql, Options{ReadOnly: ro, BlockDDL: true})
			if perr == nil || perr.Code != "SESSION_TAMPERING_BLOCKED" {
				t.Errorf("expected SESSION_TAMPERING_BLOCKED (read_only=%v) for %q, got %+v", ro, sql, perr)
			}
		}
	}

	allowed := []string{
		"SELECT id, email FROM users WHERE tenant_id = $1",
		"SELECT current_setting('app.current_tenant', true)",
		"SELECT 'set_config(' AS literal_text",
		"SELECT \"setting\" FROM settings_table",
		"UPDATE users SET name = $1 WHERE id = $2",
	}
	for _, sql := range allowed {
		if _, perr := Validate(sql, Options{ReadOnly: false, BlockDDL: true}); perr != nil {
			t.Errorf("expected %q to be allowed, got %+v", sql, perr)
		}
	}
}
