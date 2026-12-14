package docstore

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/aBITnav/cloudsql-edge/internal/config"
	"github.com/aBITnav/cloudsql-edge/internal/guardrails"
)

var (
	ErrDocStoreDisabled    = errors.New("docstore engine is disabled")
	ErrCollectionDenied    = errors.New("collection not allowed")
	ErrNoSQLInjection      = errors.New("unsafe NoSQL operator blocked by security guardrail")
	ErrTenantFilterMissing = errors.New("verified tenant_id claim required for docstore access")
	ErrDocReadOnly         = errors.New("docstore mutation blocked in read-only mode")
)

var blockedOperators = map[string]bool{
	"$where": true, "$function": true, "$accumulator": true, "$expr": true,
	"$js": true, "__proto__": true, "constructor": true, "prototype": true,
}

// FindRequest queries documents inside an allowlisted collection with mandatory server-side tenant filtering.
type FindRequest struct {
	Collection string         `json:"collection"`
	Filter     map[string]any `json:"filter,omitempty"`
	Projection []string       `json:"projection,omitempty"`
	Limit      int            `json:"limit,omitempty"`
}

// FindResult holds matched documents after mandatory tenant filtering and PII redaction.
type FindResult struct {
	Collection  string           `json:"collection"`
	TenantScope string           `json:"tenant_scope,omitempty"`
	Documents   []map[string]any `json:"documents"`
	Count       int              `json:"count"`
	Redacted    int              `json:"redacted_fields,omitempty"`
	DurationMS  int64            `json:"duration_ms"`
}

// WriteRequest inserts, updates, or deletes tenant-scoped documents with optional dry-run preview.
type WriteRequest struct {
	Collection string         `json:"collection"`
	Filter     map[string]any `json:"filter,omitempty"`
	Document   map[string]any `json:"document,omitempty"`
	Update     map[string]any `json:"update,omitempty"`
	DryRun     bool           `json:"dry_run,omitempty"`
}

// WriteResult reports inserted/matched/modified/deleted counts (or dry-run preview).
type WriteResult struct {
	Operation   string         `json:"operation"`
	Collection  string         `json:"collection"`
	TenantScope string         `json:"tenant_scope,omitempty"`
	InsertedID  string         `json:"inserted_id,omitempty"`
	Matched     int            `json:"matched"`
	Modified    int            `json:"modified"`
	Deleted     int            `json:"deleted"`
	DryRun      bool           `json:"dry_run,omitempty"`
	Preview     map[string]any `json:"preview,omitempty"`
	DurationMS  int64          `json:"duration_ms"`
}

// Engine provides governed multi-tenant Document Store access (Firestore REST / MongoDB Data API / Cosmos / Mock).
type Engine struct {
	cfg      config.DocStoreConfig
	redactor *guardrails.Redactor
	client   *http.Client
	allowSet map[string]bool

	mu   sync.RWMutex
	docs map[string][]map[string]any
}

// NewEngine creates a governed Document Store engine.
func NewEngine(cfg config.DocStoreConfig, redactor *guardrails.Redactor, client *http.Client) *Engine {
	if cfg.TenantField == "" {
		cfg.TenantField = "tenant_id"
	}
	if cfg.MaxLimit <= 0 {
		cfg.MaxLimit = 100
	}
	if cfg.Timeout <= 0 {
		cfg.Timeout = 10 * time.Second
	}
	if client == nil {
		client = &http.Client{Timeout: cfg.Timeout}
	}
	allowSet := make(map[string]bool, len(cfg.AllowedCollections))
	for _, c := range cfg.AllowedCollections {
		allowSet[strings.TrimSpace(c)] = true
	}
	e := &Engine{
		cfg:      cfg,
		redactor: redactor,
		client:   client,
		allowSet: allowSet,
		docs:     make(map[string][]map[string]any),
	}
	if cfg.Backend == "" || strings.EqualFold(cfg.Backend, "mock") {
		e.docs["customers"] = []map[string]any{
			{"_id": "cust_1", "tenant_id": "acme", "name": "Alice Smith", "email": "alice@acme.io", "ssn": "123-45-6789", "tier": "enterprise"},
			{"_id": "cust_2", "tenant_id": "acme", "name": "Bob Jones", "email": "bob@acme.io", "tier": "pro"},
			{"_id": "cust_3", "tenant_id": "globex", "name": "Mallory Cross", "email": "mallory@globex.io", "tier": "enterprise"},
		}
		e.docs["tickets"] = []map[string]any{
			{"_id": "tkt_1", "tenant_id": "acme", "subject": "Billing question", "status": "open", "priority": "high"},
			{"_id": "tkt_2", "tenant_id": "globex", "subject": "Private outage", "status": "open", "priority": "critical"},
		}
	}
	return e
}

func (e *Engine) Enabled() bool { return e.cfg.Enabled }

// Collections returns available collections.
func (e *Engine) Collections() []string {
	if len(e.cfg.AllowedCollections) > 0 {
		return append([]string(nil), e.cfg.AllowedCollections...)
	}
	e.mu.RLock()
	defer e.mu.RUnlock()
	out := make([]string, 0, len(e.docs))
	for k := range e.docs {
		out = append(out, k)
	}
	return out
}

func (e *Engine) checkCollection(col string) error {
	col = strings.TrimSpace(col)
	if col == "" || strings.ContainsAny(col, "/.$ \t\r\n") {
		return fmt.Errorf("%w: invalid collection %q", ErrCollectionDenied, col)
	}
	if len(e.allowSet) > 0 && !e.allowSet[col] {
		return fmt.Errorf("%w: collection %q is not in docstore.allowed_collections", ErrCollectionDenied, col)
	}
	return nil
}

// sanitizeAndScopeFilter recursively blocks NoSQL injection operators and unconditionally injects tenant_id.
func (e *Engine) sanitizeAndScopeFilter(tenant string, raw map[string]any) (map[string]any, error) {
	if err := inspectNoSQLValue(raw); err != nil {
		return nil, err
	}
	out := make(map[string]any, len(raw)+1)
	for k, v := range raw {
		// Block top-level $or/$nor when tenant enforcement is on to prevent cross-tenant filter bypasses.
		if e.cfg.EnforceTenantFilter && (k == "$or" || k == "$nor") {
			return nil, fmt.Errorf("%w: top-level %s is blocked when tenant isolation is enforced", ErrNoSQLInjection, k)
		}
		out[k] = v
	}
	if e.cfg.EnforceTenantFilter {
		if strings.TrimSpace(tenant) == "" {
			return nil, ErrTenantFilterMissing
		}
		// Unconditionally overwrite caller's tenant field — prevents {"tenant_id": {"$ne": "acme"}} exfiltration!
		out[e.cfg.TenantField] = tenant
	}
	return out, nil
}

func inspectNoSQLValue(v any) error {
	switch x := v.(type) {
	case map[string]any:
		for k, val := range x {
			if blockedOperators[strings.ToLower(k)] {
				return fmt.Errorf("%w: operator %q is forbidden", ErrNoSQLInjection, k)
			}
			if err := inspectNoSQLValue(val); err != nil {
				return err
			}
		}
	case []any:
		for _, item := range x {
			if err := inspectNoSQLValue(item); err != nil {
				return err
			}
		}
	}
	return nil
}

// Find executes a tenant-scoped document query with projection, limit, and PII redaction.
func (e *Engine) Find(ctx context.Context, tenant string, req FindRequest) (*FindResult, error) {
	if !e.cfg.Enabled {
		return nil, ErrDocStoreDisabled
	}
	start := time.Now()
	if err := e.checkCollection(req.Collection); err != nil {
		return nil, err
	}
	filter, err := e.sanitizeAndScopeFilter(tenant, req.Filter)
	if err != nil {
		return nil, err
	}
	limit := req.Limit
	if limit <= 0 || limit > e.cfg.MaxLimit {
		limit = e.cfg.MaxLimit
	}

	var matched []map[string]any
	switch strings.ToLower(e.cfg.Backend) {
	case "http":
		matched, err = e.httpFind(ctx, req.Collection, filter, req.Projection, limit)
	case "firestore":
		matched, err = e.firestoreFind(ctx, req.Collection, filter, limit)
	default:
		matched = e.mockFind(req.Collection, filter, req.Projection, limit)
	}
	if err != nil {
		return nil, err
	}

	redacted := 0
	for i := range matched {
		redacted += e.redactDoc(matched[i])
	}
	return &FindResult{
		Collection:  req.Collection,
		TenantScope: tenant,
		Documents:   matched,
		Count:       len(matched),
		Redacted:    redacted,
		DurationMS:  time.Since(start).Milliseconds(),
	}, nil
}

// Insert inserts a new document with mandatory server-side tenant stamp (and dry-run support).
func (e *Engine) Insert(ctx context.Context, tenant string, req WriteRequest, readOnlyPrincipal bool) (*WriteResult, error) {
	if !e.cfg.Enabled {
		return nil, ErrDocStoreDisabled
	}
	if e.cfg.ReadOnly || readOnlyPrincipal {
		return nil, ErrDocReadOnly
	}
	start := time.Now()
	if err := e.checkCollection(req.Collection); err != nil {
		return nil, err
	}
	if len(req.Document) == 0 {
		return nil, errors.New("document payload is required")
	}
	if err := inspectNoSQLValue(req.Document); err != nil {
		return nil, err
	}
	doc := cloneMap(req.Document)
	if e.cfg.EnforceTenantFilter {
		if strings.TrimSpace(tenant) == "" {
			return nil, ErrTenantFilterMissing
		}
		doc[e.cfg.TenantField] = tenant
	}
	if _, ok := doc["_id"]; !ok {
		var rb [6]byte
		_, _ = rand.Read(rb[:])
		doc["_id"] = "doc_" + hex.EncodeToString(rb[:])
	}
	id := fmt.Sprint(doc["_id"])

	if req.DryRun {
		return &WriteResult{
			Operation: "insert", Collection: req.Collection, TenantScope: tenant,
			InsertedID: id, DryRun: true, Preview: doc, DurationMS: time.Since(start).Milliseconds(),
		}, nil
	}

	e.mu.Lock()
	e.docs[req.Collection] = append(e.docs[req.Collection], doc)
	e.mu.Unlock()
	return &WriteResult{
		Operation: "insert", Collection: req.Collection, TenantScope: tenant,
		InsertedID: id, Matched: 1, Modified: 1, DurationMS: time.Since(start).Milliseconds(),
	}, nil
}

// Update modifies matching tenant-scoped documents (rejecting unfiltered empty updates!).
func (e *Engine) Update(ctx context.Context, tenant string, req WriteRequest, readOnlyPrincipal bool) (*WriteResult, error) {
	if !e.cfg.Enabled {
		return nil, ErrDocStoreDisabled
	}
	if e.cfg.ReadOnly || readOnlyPrincipal {
		return nil, ErrDocReadOnly
	}
	start := time.Now()
	if err := e.checkCollection(req.Collection); err != nil {
		return nil, err
	}
	if len(req.Filter) == 0 {
		return nil, errors.New("update filter is required (unfiltered collection-wide updates are blocked)")
	}
	if len(req.Update) == 0 {
		return nil, errors.New("update fields are required")
	}
	filter, err := e.sanitizeAndScopeFilter(tenant, req.Filter)
	if err != nil {
		return nil, err
	}
	if err := inspectNoSQLValue(req.Update); err != nil {
		return nil, err
	}
	// Never allow changing tenant_id via update!
	if e.cfg.EnforceTenantFilter {
		if _, trying := req.Update[e.cfg.TenantField]; trying {
			return nil, fmt.Errorf("%w: cannot mutate tenant ownership field %q", ErrNoSQLInjection, e.cfg.TenantField)
		}
	}

	e.mu.Lock()
	defer e.mu.Unlock()
	matched, modified := 0, 0
	for _, d := range e.docs[req.Collection] {
		if matchesFilter(d, filter) {
			matched++
			if !req.DryRun {
				for k, v := range req.Update {
					d[k] = v
				}
				modified++
			}
		}
	}
	return &WriteResult{
		Operation: "update", Collection: req.Collection, TenantScope: tenant,
		Matched: matched, Modified: modified, DryRun: req.DryRun, DurationMS: time.Since(start).Milliseconds(),
	}, nil
}

// Delete deletes matching tenant-scoped documents (blocking unfiltered collection wipes!).
func (e *Engine) Delete(ctx context.Context, tenant string, req WriteRequest, readOnlyPrincipal bool) (*WriteResult, error) {
	if !e.cfg.Enabled {
		return nil, ErrDocStoreDisabled
	}
	if e.cfg.ReadOnly || readOnlyPrincipal {
		return nil, ErrDocReadOnly
	}
	start := time.Now()
	if err := e.checkCollection(req.Collection); err != nil {
		return nil, err
	}
	if len(req.Filter) == 0 {
		return nil, errors.New("delete filter is required (unfiltered collection-wide deletes are blocked)")
	}
	filter, err := e.sanitizeAndScopeFilter(tenant, req.Filter)
	if err != nil {
		return nil, err
	}

	e.mu.Lock()
	defer e.mu.Unlock()
	orig := e.docs[req.Collection]
	kept := make([]map[string]any, 0, len(orig))
	matched := 0
	for _, d := range orig {
		if matchesFilter(d, filter) {
			matched++
			if req.DryRun {
				kept = append(kept, d)
			}
		} else {
			kept = append(kept, d)
		}
	}
	deleted := 0
	if !req.DryRun {
		e.docs[req.Collection] = kept
		deleted = matched
	}
	return &WriteResult{
		Operation: "delete", Collection: req.Collection, TenantScope: tenant,
		Matched: matched, Deleted: deleted, DryRun: req.DryRun, DurationMS: time.Since(start).Milliseconds(),
	}, nil
}

func (e *Engine) mockFind(col string, filter map[string]any, projection []string, limit int) []map[string]any {
	e.mu.RLock()
	defer e.mu.RUnlock()
	out := make([]map[string]any, 0)
	projSet := make(map[string]bool, len(projection))
	for _, p := range projection {
		projSet[p] = true
	}
	for _, d := range e.docs[col] {
		if !matchesFilter(d, filter) {
			continue
		}
		cp := make(map[string]any, len(d))
		for k, v := range d {
			if len(projSet) == 0 || projSet[k] || k == "_id" {
				cp[k] = v
			}
		}
		out = append(out, cp)
		if len(out) >= limit {
			break
		}
	}
	return out
}

func (e *Engine) httpFind(ctx context.Context, col string, filter map[string]any, projection []string, limit int) ([]map[string]any, error) {
	if e.cfg.Endpoint == "" {
		return nil, errors.New("docstore.endpoint is required for http backend")
	}
	proj := map[string]int{}
	for _, p := range projection {
		proj[p] = 1
	}
	payload, _ := json.Marshal(map[string]any{
		"database":   e.cfg.Database,
		"collection": col,
		"filter":     filter,
		"projection": proj,
		"limit":      limit,
	})
	u := strings.TrimRight(e.cfg.Endpoint, "/") + "/action/find"
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, u, bytes.NewReader(payload))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/json")
	if e.cfg.APIKey != "" {
		req.Header.Set("api-key", e.cfg.APIKey)
	}
	if e.cfg.BearerToken != "" {
		req.Header.Set("Authorization", "Bearer "+e.cfg.BearerToken)
	}
	resp, err := e.client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode >= 300 {
		b, _ := io.ReadAll(io.LimitReader(resp.Body, 64<<10))
		return nil, fmt.Errorf("docstore HTTP %d: %s", resp.StatusCode, strings.TrimSpace(string(b)))
	}
	var res struct {
		Documents []map[string]any `json:"documents"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&res); err != nil {
		return nil, err
	}
	return res.Documents, nil
}

func (e *Engine) firestoreFind(ctx context.Context, col string, filter map[string]any, limit int) ([]map[string]any, error) {
	base := strings.TrimRight(e.cfg.Endpoint, "/")
	if base == "" {
		base = "https://firestore.googleapis.com"
	}
	dbName := e.cfg.Database
	if dbName == "" {
		dbName = "(default)"
	}
	var filters []map[string]any
	for k, v := range filter {
		filters = append(filters, map[string]any{
			"fieldFilter": map[string]any{
				"field": map[string]string{"fieldPath": k},
				"op":    "EQUAL",
				"value": map[string]any{"stringValue": fmt.Sprint(v)},
			},
		})
	}
	sq := map[string]any{
		"from":  []map[string]string{{"collectionId": col}},
		"limit": limit,
	}
	if len(filters) == 1 {
		sq["where"] = filters[0]
	} else if len(filters) > 1 {
		sq["where"] = map[string]any{"compositeFilter": map[string]any{"op": "AND", "filters": filters}}
	}
	payload, _ := json.Marshal(map[string]any{"structuredQuery": sq})
	u := fmt.Sprintf("%s/v1/projects/%s/databases/%s/documents:runQuery", base, e.cfg.Project, dbName)
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, u, bytes.NewReader(payload))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/json")
	if e.cfg.BearerToken != "" {
		req.Header.Set("Authorization", "Bearer "+e.cfg.BearerToken)
	}
	resp, err := e.client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode >= 300 {
		b, _ := io.ReadAll(io.LimitReader(resp.Body, 64<<10))
		return nil, fmt.Errorf("firestore HTTP %d: %s", resp.StatusCode, strings.TrimSpace(string(b)))
	}
	var rows []struct {
		Document *struct {
			Name   string                    `json:"name"`
			Fields map[string]map[string]any `json:"fields"`
		} `json:"document"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&rows); err != nil {
		return nil, err
	}
	out := make([]map[string]any, 0, len(rows))
	for _, r := range rows {
		if r.Document == nil {
			continue
		}
		m := map[string]any{"_name": r.Document.Name}
		for fk, fv := range r.Document.Fields {
			for _, val := range fv {
				m[fk] = val
				break
			}
		}
		out = append(out, m)
	}
	return out, nil
}

func (e *Engine) redactDoc(doc map[string]any) int {
	if e.redactor == nil {
		return 0
	}
	count := 0
	for k, v := range doc {
		low := strings.ToLower(k)
		if low == "ssn" || low == "password" || low == "password_hash" || low == "api_secret" {
			doc[k] = "[REDACTED]"
			count++
			continue
		}
		if s, ok := v.(string); ok {
			sc, n := e.redactor.ScrubText(s)
			if n > 0 {
				doc[k] = sc
				count += n
			}
		}
	}
	return count
}

func matchesFilter(doc, filter map[string]any) bool {
	for k, want := range filter {
		got, ok := doc[k]
		if !ok {
			return false
		}
		if fmt.Sprint(got) != fmt.Sprint(want) {
			return false
		}
	}
	return true
}

func cloneMap(in map[string]any) map[string]any {
	out := make(map[string]any, len(in))
	for k, v := range in {
		out[k] = v
	}
	return out
}
