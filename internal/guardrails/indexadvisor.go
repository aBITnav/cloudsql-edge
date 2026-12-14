package guardrails

import (
	"fmt"
	"regexp"
	"strings"

	"github.com/aBITnav/cloudsql-edge/internal/config"
	"github.com/aBITnav/cloudsql-edge/internal/db"
)

// IndexRecommendation is an actionable, zero-downtime index DDL suggestion synthesized from
// foreign-key metadata, slow query digests, and EXPLAIN plan regressions.
type IndexRecommendation struct {
	Table       string `json:"table"`
	Columns     string `json:"columns"`
	Source      string `json:"source"` // "unindexed_fk" | "slow_query" | "plan_regression"
	Severity    string `json:"severity"`
	Rationale   string `json:"rationale"`
	DDL         string `json:"ddl"`
}

var (
	reFromTable = regexp.MustCompile(`(?i)\bFROM\s+([a-zA-Z_][a-zA-Z0-9_.]*)`)
	reWhereCol  = regexp.MustCompile(`(?i)\bWHERE\s+([a-zA-Z_][a-zA-Z0-9_]*)\s*(?:=|IN|>|<|>=|<=)`)
)

// RecommendIndexes synthesizes CREATE INDEX CONCURRENTLY (Postgres) or CREATE INDEX (MySQL/SQL Server)
// statements from FK metadata, slow queries, and detected EXPLAIN plan regressions.
func RecommendIndexes(
	dialect config.EngineKind,
	fks []db.ForeignKey,
	slow []db.SlowQueryDigest,
	regressions []PlanRegression,
) []IndexRecommendation {
	seen := make(map[string]bool)
	var out []IndexRecommendation

	add := func(table, col, source, severity, rationale string) {
		table = strings.TrimSpace(table)
		col = strings.TrimSpace(col)
		if table == "" || col == "" {
			return
		}
		key := strings.ToLower(table + "." + col)
		if seen[key] {
			return
		}
		seen[key] = true
		idxName := fmt.Sprintf("idx_%s_%s", sanitizeIdxPart(table), sanitizeIdxPart(col))
		ddl := fmt.Sprintf("CREATE INDEX CONCURRENTLY IF NOT EXISTS %s ON %s (%s);", idxName, table, col)
		if dialect == config.EngineMySQL {
			ddl = fmt.Sprintf("CREATE INDEX %s ON %s (%s);", idxName, table, col)
		} else if dialect == config.EngineSQLServer {
			ddl = fmt.Sprintf("CREATE NONCLUSTERED INDEX %s ON %s (%s) WITH (ONLINE = ON);", idxName, table, col)
		}
		out = append(out, IndexRecommendation{
			Table:     table,
			Columns:   col,
			Source:    source,
			Severity:  severity,
			Rationale: rationale,
			DDL:       ddl,
		})
	}

	// 1. Foreign Key join columns (classic Postgres/MySQL N+1 & delete-cascade bottleneck)
	for _, fk := range fks {
		add(fk.SourceTable, fk.SourceColumn, "unindexed_fk", "warn",
			fmt.Sprintf("Foreign key %s.%s -> %s.%s benefits from a covering index for JOINs and parent DELETE cascades.",
				fk.SourceTable, fk.SourceColumn, fk.TargetTable, fk.TargetColumn))
	}

	// 2. EXPLAIN Plan Regressions (Seq Scan regressions get highest priority)
	for _, reg := range regressions {
		tbl, col := extractTableAndWhereCol(reg.SQLTemplate)
		if tbl != "" && col != "" {
			add(tbl, col, "plan_regression", "critical",
				fmt.Sprintf("Fingerprint %s regressed (%s).", reg.FingerprintID, reg.Reason))
		}
	}

	// 3. Top Slow Query Digests
	for _, sq := range slow {
		tbl, col := extractTableAndWhereCol(sq.Query)
		if tbl != "" && col != "" {
			add(tbl, col, "slow_query", "warn",
				fmt.Sprintf("Slow query (mean %.1fms over %d calls) filters on %s.%s.", sq.MeanMS, sq.Calls, tbl, col))
		}
	}

	return out
}

func extractTableAndWhereCol(sqlText string) (string, string) {
	tm := reFromTable.FindStringSubmatch(sqlText)
	wm := reWhereCol.FindStringSubmatch(sqlText)
	if len(tm) < 2 || len(wm) < 2 {
		return "", ""
	}
	return tm[1], wm[1]
}

func sanitizeIdxPart(s string) string {
	s = strings.ToLower(s)
	s = strings.ReplaceAll(s, ".", "_")
	return s
}
