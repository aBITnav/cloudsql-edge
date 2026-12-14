package polyglot

import (
	"context"
	"strings"
	"testing"

	"github.com/aBITnav/cloudsql-edge/internal/auth"
	"github.com/aBITnav/cloudsql-edge/internal/config"
	"github.com/aBITnav/cloudsql-edge/internal/db"
	"github.com/aBITnav/cloudsql-edge/internal/docstore"
	"github.com/aBITnav/cloudsql-edge/internal/guardrails"
	"github.com/aBITnav/cloudsql-edge/internal/kv"
)

func TestPolyglotEnrichmentJoin_SQLPlusKVPlusDocStore(t *testing.T) {
	cfg := config.Default()
	cfg.Database.RLS.Enabled = true
	cfg.Database.RLS.SessionVars = map[string]string{"app.current_tenant": "${claim.tenant_id}"}
	cfg.Guardrails.PII = config.PIIConfig{Enabled: true, ApplyToHTTP: true, ScrubPatterns: true}
	cfg.KV = config.KVConfig{Enabled: true, Backend: "mock", EnforceTenantPrefix: true}
	cfg.DocStore = config.DocStoreConfig{Enabled: true, Backend: "mock", EnforceTenantFilter: true, AllowedCollections: []string{"customers", "tickets"}}

	redactor := guardrails.NewRedactor(cfg.Guardrails.PII)
	joiner := NewJoiner(cfg, db.NewMockEngine(), kv.NewEngine(cfg.KV, redactor), docstore.NewEngine(cfg.DocStore, redactor, nil), redactor)

	principal := auth.Principal{
		Subject:    "adk-analyst",
		Scopes:     []string{auth.ScopeQueryRead},
		Attributes: map[string]string{"tenant_id": "acme"},
	}

	res, err := joiner.Execute(context.Background(), principal, JoinRequest{
		SQL: "SELECT id, name, email FROM users WHERE active = true",
		KVJoins: []KVEnrichment{
			{KeyTemplate: "session:u{id}", TargetField: "redis_session", ParseJSON: true},
		},
		DocJoins: []DocEnrichment{
			{Collection: "tickets", TargetField: "open_tickets", LimitPerRow: 5},
		},
	})
	if err != nil {
		t.Fatalf("Polyglot Join failed: %v", err)
	}
	if res.RowCount == 0 || res.KVLookups == 0 || res.DocLookups == 0 {
		t.Fatalf("expected SQL + KV + DocStore enrichment: %+v", res)
	}
	// Verify SSN inside Redis session JSON was scrubbed and no Globex ticket leaked!
	for _, r := range res.Rows {
		if sess, ok := r["redis_session"].(map[string]any); ok {
			if ssn, ok2 := sess["ssn"].(string); ok2 && strings.Contains(ssn, "123-45-6789") {
				t.Fatalf("SSN leaked in enriched Redis session: %+v", sess)
			}
		}
		if tickets, ok := r["open_tickets"].([]map[string]any); ok {
			for _, tk := range tickets {
				if tk["tenant_id"] != "acme" {
					t.Fatalf("cross-tenant ticket leaked: %+v", tk)
				}
			}
		}
	}

	// Mutations MUST be blocked on Polyglot Join!
	if _, err := joiner.Execute(context.Background(), principal, JoinRequest{SQL: "DELETE FROM users WHERE id = 1"}); err == nil {
		t.Fatal("expected write SQL blocked on polyglot join")
	}
}
