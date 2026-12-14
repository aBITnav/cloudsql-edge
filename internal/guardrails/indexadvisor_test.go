package guardrails

import (
	"strings"
	"testing"

	"github.com/aBITnav/cloudsql-edge/internal/config"
	"github.com/aBITnav/cloudsql-edge/internal/db"
)

func TestRecommendIndexesAcrossDialects(t *testing.T) {
	fks := []db.ForeignKey{
		{SourceTable: "orders", SourceColumn: "user_id", TargetTable: "users", TargetColumn: "id"},
	}
	slow := []db.SlowQueryDigest{
		{Query: "SELECT * FROM invoices WHERE status = $1", MeanMS: 185.0, Calls: 400},
	}
	regs := []PlanRegression{
		{FingerprintID: "fp_abc", SQLTemplate: "SELECT * FROM payments WHERE customer_id = ?", Reason: "regressed to Seq Scan"},
	}

	pgRecs := RecommendIndexes(config.EnginePostgres, fks, slow, regs)
	if len(pgRecs) != 3 {
		t.Fatalf("expected 3 PG index recommendations, got %d: %+v", len(pgRecs), pgRecs)
	}
	if !strings.Contains(pgRecs[0].DDL, "CREATE INDEX CONCURRENTLY") {
		t.Fatalf("expected CONCURRENTLY DDL for Postgres, got %q", pgRecs[0].DDL)
	}

	msRecs := RecommendIndexes(config.EngineSQLServer, fks, nil, nil)
	if len(msRecs) != 1 || !strings.Contains(msRecs[0].DDL, "WITH (ONLINE = ON)") {
		t.Fatalf("expected ONLINE = ON for SQL Server, got %+v", msRecs)
	}
}
