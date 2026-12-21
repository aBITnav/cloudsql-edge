package guardrails

import (
	"testing"

	"github.com/aBITnav/cloudsql-edge/internal/config"
	"github.com/aBITnav/cloudsql-edge/internal/db"
)

func TestRedactorDefeatsColumnAliasBypassWithSourceMetadata(t *testing.T) {
	r := NewRedactor(config.PIIConfig{
		Enabled:       true,
		ApplyToHTTP:   true,
		ApplyToMCP:    true,
		ScrubPatterns: false, // Test column-rule enforcement alone, without regex fallback.
		Columns: []config.ColumnPolicy{
			{Column: "users.ssn", Action: "deny"},
			{Column: "email", Action: "mask"},
		},
	})

	// Simulates `SELECT ssn AS x, email AS contact FROM users` where PostgreSQL wire protocol
	// metadata (TableOID + TableAttributeNumber) resolved the underlying source columns.
	res := &db.QueryResult{
		Columns: []db.Column{
			{Name: "x", SourceTable: "users", SourceColumn: "ssn"},
			{Name: "contact", SourceTable: "users", SourceColumn: "email"},
		},
		Rows: []map[string]any{
			{"x": "999001234", "contact": "alice@acme.com"},
		},
		RowCount: 1,
	}

	n := r.RedactResult(res, false)
	if n != 2 {
		t.Fatalf("expected 2 redacted cells, got %d", n)
	}
	if res.Rows[0]["x"] != "[REDACTED]" {
		t.Fatalf("aliased ssn column was NOT denied: %v", res.Rows[0]["x"])
	}
	if res.Rows[0]["contact"] != "a***@acme.com" {
		t.Fatalf("aliased email column was NOT masked: %v", res.Rows[0]["contact"])
	}
}
