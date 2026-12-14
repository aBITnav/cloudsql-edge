package schema

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/aBITnav/cloudsql-edge/internal/config"
	"github.com/aBITnav/cloudsql-edge/internal/db"
)

// RLSTableFinding reports Row-Level Security posture for a single database table.
type RLSTableFinding struct {
	Schema         string `json:"schema"`
	Table          string `json:"table"`
	TenantColumn   string `json:"tenant_column,omitempty"`
	RLSEnabled     bool   `json:"rls_enabled"`
	RLSForced      bool   `json:"rls_forced"`
	PolicyCount    int    `json:"policy_count"`
	Severity       string `json:"severity"` // "ok" | "warn" | "critical"
	Message        string `json:"message"`
	RemediationDDL string `json:"remediation_ddl,omitempty"`
}

// RLSAuditReport summarizes multi-tenant Row-Level Security posture across the database.
type RLSAuditReport struct {
	Dialect           config.EngineKind `json:"dialect"`
	CheckedAt         time.Time         `json:"checked_at"`
	TotalTables       int               `json:"total_tables"`
	TenantTables      int               `json:"tenant_tables"`
	CriticalFindings  int               `json:"critical_findings"`
	WarningFindings   int               `json:"warning_findings"`
	Passed            bool              `json:"passed"`
	Findings          []RLSTableFinding `json:"findings"`
}

var tenantColCandidates = map[string]bool{
	"tenant_id": true, "org_id": true, "organization_id": true, "account_id": true,
}

// AuditRLSPosture inspects database tables and PostgreSQL RLS catalogs (pg_class + pg_policies)
// to detect multi-tenant tables missing ENABLE/FORCE ROW LEVEL SECURITY or active policies.
func AuditRLSPosture(ctx context.Context, eng db.Engine) (*RLSAuditReport, error) {
	tables, err := eng.SchemaOverview(ctx)
	if err != nil {
		return nil, fmt.Errorf("rls audit schema overview: %w", err)
	}

	// On live PostgreSQL, inspect pg_class + pg_policies directly!
	type pgRLSInfo struct {
		enabled  bool
		forced   bool
		policies int
	}
	pgStatus := make(map[string]pgRLSInfo)
	if eng.Dialect() == config.EnginePostgres {
		qRes, qErr := eng.Query(ctx, `
			SELECT n.nspname AS schema_name, c.relname AS table_name,
			       c.relrowsecurity AS rls_enabled, c.relforcerowsecurity AS rls_forced,
			       (SELECT COUNT(*) FROM pg_policies p WHERE p.schemaname = n.nspname AND p.tablename = c.relname) AS policy_count
			FROM pg_class c
			JOIN pg_namespace n ON n.oid = c.relnamespace
			WHERE c.relkind IN ('r','p') AND n.nspname NOT IN ('pg_catalog','information_schema')
		`, nil, db.QueryOptions{MaxRows: 1000, ReadOnlyTx: true})
		if qErr == nil && qRes != nil {
			for _, row := range qRes.Rows {
				key := fmt.Sprintf("%s.%s", row["schema_name"], row["table_name"])
				en, _ := row["rls_enabled"].(bool)
				fo, _ := row["rls_forced"].(bool)
				pc := int(asInt64(row["policy_count"]))
				pgStatus[key] = pgRLSInfo{enabled: en, forced: fo, policies: pc}
			}
		}
	}

	rep := &RLSAuditReport{
		Dialect:     eng.Dialect(),
		CheckedAt:   time.Now().UTC(),
		TotalTables: len(tables),
		Findings:    make([]RLSTableFinding, 0, len(tables)),
	}

	for _, tbl := range tables {
		cols, _ := eng.DescribeTable(ctx, tbl.Schema, tbl.Name)
		tenantCol := ""
		for _, c := range cols {
			if tenantColCandidates[strings.ToLower(c.Name)] {
				tenantCol = c.Name
				break
			}
		}
		if tenantCol == "" {
			continue
		}
		rep.TenantTables++

		key := fmt.Sprintf("%s.%s", tbl.Schema, tbl.Name)
		var rlsEnabled, rlsForced bool
		var policyCount int

		if info, ok := pgStatus[key]; ok {
			rlsEnabled, rlsForced, policyCount = info.enabled, info.forced, info.policies
		} else if eng.Dialect() == config.EngineMock {
			// Deterministic mock posture: users is fully hardened; orders has RLS enabled without FORCE;
			// documents is missing RLS so audit demos/tests surface actionable findings.
			switch strings.ToLower(tbl.Name) {
			case "users":
				rlsEnabled, rlsForced, policyCount = true, true, 1
			case "orders":
				rlsEnabled, rlsForced, policyCount = true, false, 1
			default:
				rlsEnabled, rlsForced, policyCount = false, false, 0
			}
		}

		f := RLSTableFinding{
			Schema:       tbl.Schema,
			Table:        tbl.Name,
			TenantColumn: tenantCol,
			RLSEnabled:   rlsEnabled,
			RLSForced:    rlsForced,
			PolicyCount:  policyCount,
		}
		fqn := tbl.Name
		if tbl.Schema != "" && tbl.Schema != "public" {
			fqn = tbl.Schema + "." + tbl.Name
		}

		switch {
		case !rlsEnabled:
			f.Severity = "critical"
			f.Message = fmt.Sprintf("Multi-tenant table %s (column %q) does NOT have ROW LEVEL SECURITY enabled.", fqn, tenantCol)
			f.RemediationDDL = fmt.Sprintf(
				"ALTER TABLE %s ENABLE ROW LEVEL SECURITY;\nALTER TABLE %s FORCE ROW LEVEL SECURITY;\nCREATE POLICY tenant_isolation_%s ON %s USING (%s = current_setting('app.current_tenant', true));",
				fqn, fqn, strings.ReplaceAll(tbl.Name, ".", "_"), fqn, tenantCol,
			)
			rep.CriticalFindings++
		case policyCount == 0:
			f.Severity = "critical"
			f.Message = fmt.Sprintf("Table %s has RLS enabled but ZERO policies defined (causes silent deny-all lockouts).", fqn)
			f.RemediationDDL = fmt.Sprintf(
				"CREATE POLICY tenant_isolation_%s ON %s USING (%s = current_setting('app.current_tenant', true));",
				strings.ReplaceAll(tbl.Name, ".", "_"), fqn, tenantCol,
			)
			rep.CriticalFindings++
		case !rlsForced:
			f.Severity = "warn"
			f.Message = fmt.Sprintf("Table %s has RLS enabled but missing FORCE ROW LEVEL SECURITY (table owner can bypass RLS).", fqn)
			f.RemediationDDL = fmt.Sprintf("ALTER TABLE %s FORCE ROW LEVEL SECURITY;", fqn)
			rep.WarningFindings++
		default:
			f.Severity = "ok"
			f.Message = fmt.Sprintf("Table %s enforces RLS + FORCE RLS with %d active policy(ies).", fqn, policyCount)
		}
		rep.Findings = append(rep.Findings, f)
	}

	rep.Passed = rep.CriticalFindings == 0
	return rep, nil
}

// RenderMarkdown formats an RLSAuditReport as a PR-ready GitHub Markdown summary.
func (r *RLSAuditReport) RenderMarkdown() string {
	var b strings.Builder
	badge := "✅ PASSED"
	if !r.Passed {
		badge = "❌ FAILED (Missing RLS Protection)"
	}
	fmt.Fprintf(&b, "### `cloudsql-edge rls-audit` (%s): %s\n\n", r.Dialect, badge)
	fmt.Fprintf(&b, "Tenant-scoped tables checked: **%d** | Critical: **%d** | Warnings: **%d**\n\n",
		r.TenantTables, r.CriticalFindings, r.WarningFindings)
	b.WriteString("| Table | Tenant Col | RLS Enabled | FORCE RLS | Policies | Severity | Details |\n")
	b.WriteString("| :--- | :--- | :---: | :---: | :---: | :---: | :--- |\n")
	for _, f := range r.Findings {
		fmt.Fprintf(&b, "| `%s.%s` | `%s` | %v | %v | %d | `%s` | %s |\n",
			f.Schema, f.Table, f.TenantColumn, f.RLSEnabled, f.RLSForced, f.PolicyCount, f.Severity, f.Message)
	}
	return b.String()
}

// --- Schema & RLS Drift Detector ---

// TableFingerprint captures a deterministic structural snapshot of one table.
type TableFingerprint struct {
	Key        string            `json:"key"`
	Hash       string            `json:"hash"`
	Columns    map[string]string `json:"columns"` // col -> type
	RLSEnabled bool              `json:"rls_enabled"`
}

// SchemaSnapshot is a golden schema baseline for drift detection.
type SchemaSnapshot struct {
	CapturedAt time.Time                   `json:"captured_at"`
	SchemaHash string                      `json:"schema_hash"`
	Tables     map[string]TableFingerprint `json:"tables"`
}

// DriftEvent represents a single schema or RLS regression detected against the baseline.
type DriftEvent struct {
	Severity string `json:"severity"` // "info" | "warn" | "critical"
	Kind     string `json:"kind"`     // "table_added" | "table_dropped" | "column_added" | "column_dropped" | "column_type_changed" | "rls_disabled"
	Table    string `json:"table"`
	Detail   string `json:"detail"`
}

// DriftReport compares the current live schema against the stored golden baseline.
type DriftReport struct {
	BaselineCapturedAt *time.Time   `json:"baseline_captured_at,omitempty"`
	CurrentHash        string       `json:"current_hash"`
	BaselineHash       string       `json:"baseline_hash,omitempty"`
	HasDrift           bool         `json:"has_drift"`
	Events             []DriftEvent `json:"events"`
}

// DriftDetector tracks golden schema baselines and detects live structural or RLS drift.
type DriftDetector struct {
	mu       sync.RWMutex
	baseline *SchemaSnapshot
}

func NewDriftDetector() *DriftDetector { return &DriftDetector{} }

// Snapshot builds a deterministic structural + RLS snapshot of the current database.
func (d *DriftDetector) Snapshot(ctx context.Context, eng db.Engine) (*SchemaSnapshot, error) {
	tables, err := eng.SchemaOverview(ctx)
	if err != nil {
		return nil, err
	}
	rlsRep, _ := AuditRLSPosture(ctx, eng)
	rlsMap := map[string]bool{}
	if rlsRep != nil {
		for _, f := range rlsRep.Findings {
			rlsMap[f.Schema+"."+f.Table] = f.RLSEnabled
		}
	}

	snap := &SchemaSnapshot{
		CapturedAt: time.Now().UTC(),
		Tables:     make(map[string]TableFingerprint, len(tables)),
	}
	keys := make([]string, 0, len(tables))
	for _, t := range tables {
		k := t.Schema + "." + t.Name
		keys = append(keys, k)
		cols, _ := eng.DescribeTable(ctx, t.Schema, t.Name)
		colMap := make(map[string]string, len(cols))
		colNames := make([]string, 0, len(cols))
		for _, c := range cols {
			colMap[c.Name] = c.DataType
			colNames = append(colNames, c.Name)
		}
		sort.Strings(colNames)
		h := sha256.New()
		fmt.Fprintf(h, "%s|rls=%v|", k, rlsMap[k])
		for _, cn := range colNames {
			fmt.Fprintf(h, "%s:%s;", cn, colMap[cn])
		}
		snap.Tables[k] = TableFingerprint{
			Key:        k,
			Hash:       hex.EncodeToString(h.Sum(nil))[:16],
			Columns:    colMap,
			RLSEnabled: rlsMap[k],
		}
	}
	sort.Strings(keys)
	rootH := sha256.New()
	for _, k := range keys {
		fmt.Fprintf(rootH, "%s=%s;", k, snap.Tables[k].Hash)
	}
	snap.SchemaHash = hex.EncodeToString(rootH.Sum(nil))[:24]
	return snap, nil
}

// SetBaseline saves a SchemaSnapshot as the golden baseline.
func (d *DriftDetector) SetBaseline(snap *SchemaSnapshot) {
	d.mu.Lock()
	d.baseline = snap
	d.mu.Unlock()
}

// Detect compares the current live schema against the saved baseline (auto-seeding baseline on first call if unset).
func (d *DriftDetector) Detect(ctx context.Context, eng db.Engine) (*DriftReport, error) {
	cur, err := d.Snapshot(ctx, eng)
	if err != nil {
		return nil, err
	}
	return d.Compare(cur), nil
}

// Compare diffs a SchemaSnapshot against the stored golden baseline.
func (d *DriftDetector) Compare(cur *SchemaSnapshot) *DriftReport {
	d.mu.Lock()
	if d.baseline == nil {
		d.baseline = cur
		d.mu.Unlock()
		ts := cur.CapturedAt
		return &DriftReport{
			BaselineCapturedAt: &ts,
			CurrentHash:        cur.SchemaHash,
			BaselineHash:       cur.SchemaHash,
			HasDrift:           false,
			Events:             []DriftEvent{},
		}
	}
	base := d.baseline
	d.mu.Unlock()

	events := make([]DriftEvent, 0)
	for k, bt := range base.Tables {
		ct, ok := cur.Tables[k]
		if !ok {
			events = append(events, DriftEvent{Severity: "critical", Kind: "table_dropped", Table: k, Detail: "Table present in golden baseline was dropped."})
			continue
		}
		if bt.RLSEnabled && !ct.RLSEnabled {
			events = append(events, DriftEvent{Severity: "critical", Kind: "rls_disabled", Table: k, Detail: "ROW LEVEL SECURITY was disabled since golden baseline!"})
		}
		for col, bType := range bt.Columns {
			cType, exists := ct.Columns[col]
			if !exists {
				events = append(events, DriftEvent{Severity: "warn", Kind: "column_dropped", Table: k, Detail: fmt.Sprintf("Column %q (%s) was dropped.", col, bType)})
			} else if cType != bType {
				events = append(events, DriftEvent{Severity: "warn", Kind: "column_type_changed", Table: k, Detail: fmt.Sprintf("Column %q changed type from %s to %s.", col, bType, cType)})
			}
		}
		for col, cType := range ct.Columns {
			if _, exists := bt.Columns[col]; !exists {
				events = append(events, DriftEvent{Severity: "info", Kind: "column_added", Table: k, Detail: fmt.Sprintf("Column %q (%s) added.", col, cType)})
			}
		}
	}
	for k := range cur.Tables {
		if _, ok := base.Tables[k]; !ok {
			events = append(events, DriftEvent{Severity: "info", Kind: "table_added", Table: k, Detail: "New table detected since golden baseline."})
		}
	}
	ts := base.CapturedAt
	return &DriftReport{
		BaselineCapturedAt: &ts,
		CurrentHash:        cur.SchemaHash,
		BaselineHash:       base.SchemaHash,
		HasDrift:           len(events) > 0,
		Events:             events,
	}
}

func asInt64(v any) int64 {
	switch n := v.(type) {
	case int64:
		return n
	case int:
		return int64(n)
	case float64:
		return int64(n)
	}
	return 0
}
