package seed

import (
	"context"
	"errors"
	"slices"
	"strings"
	"testing"

	"github.com/aBITnav/cloudsql-edge/internal/db"
)

func TestSyntheticSeedFKTopoOrderAndSandboxOnlyAnonymizer(t *testing.T) {
	ctx := context.Background()
	eng := db.NewMockEngine()

	sqlOut, order, err := GenerateSQL(ctx, eng, Options{RowsPerTable: 3, Seed: 7, TenantID: "demo-tenant"})
	if err != nil {
		t.Fatalf("generate seed SQL: %v", err)
	}
	// Parent table 'users' MUST appear before child FK table 'orders'
	uIdx := slices.Index(order, "users")
	oIdx := slices.Index(order, "orders")
	if uIdx < 0 || oIdx < 0 || uIdx >= oIdx {
		t.Fatalf("expected parent table users before child orders in topological order, got: %v", order)
	}
	if !strings.Contains(sqlOut, "'000-00-0000'") || !strings.Contains(sqlOut, "@example.invalid") {
		t.Fatalf("expected PII-free synthetic fixtures in SQL:\n%s", sqlOut)
	}

	// Hard refusal on non-sandbox / production IDs
	if _, err := AnonymizeSandbox(ctx, eng, "prod-primary"); !errors.Is(err, ErrProductionAnonymizeForbidden) {
		t.Fatalf("expected ErrProductionAnonymizeForbidden on prod ID, got %v", err)
	}
	if _, err := AnonymizeSandbox(ctx, eng, ""); !errors.Is(err, ErrProductionAnonymizeForbidden) {
		t.Fatalf("expected ErrProductionAnonymizeForbidden on empty ID, got %v", err)
	}

	// Succeeds on registered sbx_* sandbox ID
	anon, err := AnonymizeSandbox(ctx, eng, "sbx_test123")
	if err != nil || len(anon.ColumnsScrubbed) == 0 {
		t.Fatalf("expected sandbox anonymize success, got %+v err=%v", anon, err)
	}
}
