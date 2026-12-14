package polyglot

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"strings"
	"time"

	"github.com/aBITnav/cloudsql-edge/internal/auth"
	"github.com/aBITnav/cloudsql-edge/internal/config"
	"github.com/aBITnav/cloudsql-edge/internal/db"
	"github.com/aBITnav/cloudsql-edge/internal/docstore"
	"github.com/aBITnav/cloudsql-edge/internal/guardrails"
	"github.com/aBITnav/cloudsql-edge/internal/kv"
)

// KVEnrichment defines a Redis/Valkey key lookup attached to every SQL result row.
// Example: KeyTemplate = "session:u{id}", TargetField = "live_session"
type KVEnrichment struct {
	KeyTemplate string `json:"key_template"`
	TargetField string `json:"target_field"`
	ParseJSON   bool   `json:"parse_json,omitempty"`
}

// DocEnrichment defines a Document Store (Firestore/MongoDB/Cosmos) lookup joined onto every SQL row.
// Example: Collection = "tickets", ForeignField = "customer_email", SQLField = "email", TargetField = "tickets"
type DocEnrichment struct {
	Collection   string `json:"collection"`
	ForeignField string `json:"foreign_field"`
	SQLField     string `json:"sql_field"`
	TargetField  string `json:"target_field"`
	LimitPerRow  int    `json:"limit_per_row,omitempty"`
}

// JoinRequest executes one governed read-only SQL query and enriches every row from Redis/KV and/or DocStore
// under the caller's verified tenant boundary with unified PII redaction.
type JoinRequest struct {
	SQL       string          `json:"sql"`
	Params    []any           `json:"params,omitempty"`
	MaxRows   int             `json:"max_rows,omitempty"`
	KVJoins   []KVEnrichment  `json:"kv_joins,omitempty"`
	DocJoins  []DocEnrichment `json:"doc_joins,omitempty"`
}

// JoinResult returns enriched multi-engine rows with provenance & timing breakdown.
type JoinResult struct {
	Rows            []map[string]any `json:"rows"`
	RowCount        int              `json:"row_count"`
	TenantScope     string           `json:"tenant_scope,omitempty"`
	SourcesConsulted []string        `json:"sources_consulted"`
	KVLookups       int              `json:"kv_lookups"`
	DocLookups      int              `json:"doc_lookups"`
	RedactedFields  int              `json:"redacted_fields"`
	DurationMS      float64          `json:"duration_ms"`
}

var reTemplateVar = regexp.MustCompile(`\{([a-zA-Z0-9_]+)\}`)

// Joiner orchestrates governed cross-engine SQL + Redis/KV + Document Store enrichment joins in one call.
type Joiner struct {
	cfg      config.Config
	sqlEng   db.Engine
	kvEng    *kv.Engine
	docEng   *docstore.Engine
	redactor *guardrails.Redactor
}

func NewJoiner(cfg config.Config, sqlEng db.Engine, kvEng *kv.Engine, docEng *docstore.Engine, redactor *guardrails.Redactor) *Joiner {
	return &Joiner{cfg: cfg, sqlEng: sqlEng, kvEng: kvEng, docEng: docEng, redactor: redactor}
}

// Execute runs the read-only SQL query under RLS, then enriches each row via tenant-scoped KV and/or DocStore lookups.
func (j *Joiner) Execute(ctx context.Context, principal auth.Principal, req JoinRequest) (*JoinResult, error) {
	start := time.Now()
	if strings.TrimSpace(req.SQL) == "" {
		return nil, errors.New("sql is required for polyglot join")
	}
	if _, pErr := guardrails.Validate(req.SQL, guardrails.Options{
		ReadOnly:            true,
		AllowMultiStatement: false,
		BlockDDL:            true,
	}); pErr != nil {
		return nil, pErr
	}

	sessionVars, err := principal.ResolveRLSSessionVars(j.cfg.Database.RLS)
	if err != nil {
		return nil, err
	}
	tenant, _ := principal.ClaimValue("tenant_id")

	maxRows := req.MaxRows
	if maxRows <= 0 || maxRows > 200 {
		maxRows = 50 // Bound cross-engine fan-out to protect downstream latency
	}

	sqlRes, err := j.sqlEng.Query(ctx, req.SQL, req.Params, db.QueryOptions{
		MaxRows:     maxRows,
		SessionVars: sessionVars,
		ReadOnlyTx:  true,
	})
	if err != nil {
		return nil, err
	}
	redacted := 0
	if j.redactor != nil {
		redacted += j.redactor.RedactResultWithContext(sqlRes, false, guardrails.ABACContext{Principal: principal, Channel: "polyglot"})
	}

	sources := []string{"sql:" + string(j.sqlEng.Dialect())}
	kvLookups, docLookups := 0, 0
	usedKV, usedDoc := false, false

	enriched := make([]map[string]any, 0, len(sqlRes.Rows))
	for _, row := range sqlRes.Rows {
		outRow := make(map[string]any, len(row)+len(req.KVJoins)+len(req.DocJoins))
		for k, v := range row {
			outRow[k] = v
		}

		// 1. Redis / Valkey KV enrichments (strictly tenant-prefixed + PII redacted)
		if j.kvEng != nil && j.kvEng.Enabled() {
			for _, kj := range req.KVJoins {
				if kj.KeyTemplate == "" || kj.TargetField == "" {
					continue
				}
				key := interpolateTemplate(kj.KeyTemplate, row)
				kvRes, kErr := j.kvEng.Get(ctx, tenant, key)
				kvLookups++
				usedKV = true
				if kErr == nil && kvRes != nil {
					redacted += kvRes.Redacted
					val := kvRes.Value
					if kj.ParseJSON {
						if s, ok := val.(string); ok && strings.HasPrefix(strings.TrimSpace(s), "{") {
							var parsed map[string]any
							if json.Unmarshal([]byte(s), &parsed) == nil {
								val = parsed
							}
						}
					}
					outRow[kj.TargetField] = val
				} else {
					outRow[kj.TargetField] = nil
				}
			}
		}

		// 2. Document Store enrichments (Firestore/MongoDB/Cosmos — mandatory tenant overwrite + PII redacted)
		if j.docEng != nil && j.docEng.Enabled() {
			for _, dj := range req.DocJoins {
				if dj.Collection == "" || dj.TargetField == "" {
					continue
				}
				flt := map[string]any{}
				if dj.ForeignField != "" && dj.SQLField != "" {
					if v, ok := row[dj.SQLField]; ok && v != nil {
						flt[dj.ForeignField] = v
					}
				}
				lim := dj.LimitPerRow
				if lim <= 0 || lim > 25 {
					lim = 10
				}
				dRes, dErr := j.docEng.Find(ctx, tenant, docstore.FindRequest{
					Collection: dj.Collection,
					Filter:     flt,
					Limit:      lim,
				})
				docLookups++
				usedDoc = true
				if dErr == nil && dRes != nil {
					redacted += dRes.Redacted
					outRow[dj.TargetField] = dRes.Documents
				} else {
					outRow[dj.TargetField] = []any{}
				}
			}
		}

		enriched = append(enriched, outRow)
	}

	if usedKV {
		sources = append(sources, "kv:"+j.cfg.KV.Backend)
	}
	if usedDoc {
		sources = append(sources, "docstore:"+j.cfg.DocStore.Backend)
	}

	return &JoinResult{
		Rows:             enriched,
		RowCount:         len(enriched),
		TenantScope:      tenant,
		SourcesConsulted: sources,
		KVLookups:        kvLookups,
		DocLookups:       docLookups,
		RedactedFields:   redacted,
		DurationMS:       float64(time.Since(start).Microseconds()) / 1000.0,
	}, nil
}

func interpolateTemplate(tmpl string, row map[string]any) string {
	return reTemplateVar.ReplaceAllStringFunc(tmpl, func(match string) string {
		col := match[1 : len(match)-1]
		if v, ok := row[col]; ok && v != nil {
			return fmt.Sprint(v)
		}
		return ""
	})
}
