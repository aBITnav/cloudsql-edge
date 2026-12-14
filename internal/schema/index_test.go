package schema

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/aBITnav/cloudsql-edge/internal/db"
)

func TestSchemaIndexSearchNeighborsAndCompactResult(t *testing.T) {
	eng := db.NewMockEngine()
	idx := NewIndex(eng, time.Minute)

	res, err := idx.Search(context.Background(), "orders total_cents", 5, true)
	if err != nil {
		t.Fatalf("search: %v", err)
	}
	if len(res.Matches) == 0 {
		t.Fatal("expected schema matches for orders")
	}
	if !strings.Contains(res.CompactDDLContext, "orders") || !strings.Contains(res.CompactDDLContext, "users") {
		t.Fatalf("expected orders plus 1-hop FK neighbor users in compact DDL:\n%s", res.CompactDDLContext)
	}

	idx.Invalidate()
	if _, err := idx.Search(context.Background(), "", 2, false); err != nil {
		t.Fatalf("search after invalidate: %v", err)
	}

	// Verify Markdown table formatting, pipe escaping, and byte budget truncation
	qr := &db.QueryResult{
		Columns:  []db.Column{{Name: "id"}, {Name: "note"}},
		Rows:     []map[string]any{{"id": 1, "note": "a|b\nc"}, {"id": 2, "note": strings.Repeat("x", 100)}, {"id": 3, "note": strings.Repeat("y", 100)}},
		RowCount: 3,
		Target:   db.TargetReplica,
		DryRun:   true,
	}
	md := FormatCompactResult(qr, 340)
	if !strings.Contains(md, "[DRY-RUN ROLLED BACK]") || !strings.Contains(md, `a\|b c`) || !strings.Contains(md, "compacted after") {
		t.Fatalf("unexpected compact markdown output:\n%s", md)
	}
}
