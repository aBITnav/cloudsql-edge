package a2a

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/http"
	"regexp"
	"strings"
	"sync"
	"time"

	"github.com/aBITnav/cloudsql-edge/internal/auth"
	"github.com/aBITnav/cloudsql-edge/internal/config"
	"github.com/aBITnav/cloudsql-edge/internal/db"
	"github.com/aBITnav/cloudsql-edge/internal/docstore"
	"github.com/aBITnav/cloudsql-edge/internal/guardrails"
	"github.com/aBITnav/cloudsql-edge/internal/kv"
	"github.com/aBITnav/cloudsql-edge/internal/metricslayer"
	"github.com/aBITnav/cloudsql-edge/internal/olap"
	"github.com/aBITnav/cloudsql-edge/internal/schema"
	"github.com/aBITnav/cloudsql-edge/internal/vector"
	"github.com/aBITnav/cloudsql-edge/internal/version"
)

// Part represents a single A2A message or artifact content part ("text" or "data").
type Part struct {
	Type string         `json:"type"` // "text" | "data"
	Text string         `json:"text,omitempty"`
	Data map[string]any `json:"data,omitempty"`
}

// Message is an A2A conversation turn exchanged between peer agents.
type Message struct {
	Role  string `json:"role"` // "user" | "agent"
	Parts []Part `json:"parts"`
}

// Artifact is a structured deliverable emitted by an A2A specialist agent.
type Artifact struct {
	Name        string `json:"name"`
	Description string `json:"description,omitempty"`
	Parts       []Part `json:"parts"`
	Index       int    `json:"index"`
	LastChunk   bool   `json:"lastChunk,omitempty"`
}

// TaskStatus captures A2A task lifecycle state.
type TaskStatus struct {
	State     string    `json:"state"` // "submitted" | "working" | "completed" | "failed" | "canceled"
	Message   *Message  `json:"message,omitempty"`
	Timestamp time.Time `json:"timestamp"`
}

// Task is the canonical Google Agent2Agent (A2A) task object.
type Task struct {
	ID        string     `json:"id"`
	SessionID string     `json:"sessionId,omitempty"`
	Owner     string     `json:"-"`
	Status    TaskStatus `json:"status"`
	Artifacts []Artifact `json:"artifacts,omitempty"`
	History   []Message  `json:"history,omitempty"`
}

// Server exposes cloudsql-edge as a native Google Agent2Agent (A2A) specialist data agent
// (/.well-known/agent.json Agent Card + POST /a2a JSON-RPC 2.0 + SSE tasks/sendSubscribe).
type Server struct {
	cfg        config.Config
	engine     db.Engine
	schemaIdx  *schema.Index
	metricsCat *metricslayer.Catalog
	embedder   vector.Embedder
	redactor   *guardrails.Redactor
	kvEngine   *kv.Engine
	docEngine  *docstore.Engine
	olapEngine *olap.Engine
	vecCols    map[string]config.VectorCollectionConfig

	mu    sync.RWMutex
	tasks map[string]*Task
}

// NewServer constructs an A2A protocol handler backed by the governed Cloud SQL gateway.
func NewServer(
	cfg config.Config,
	engine db.Engine,
	schemaIdx *schema.Index,
	metricsCat *metricslayer.Catalog,
	embedder vector.Embedder,
	redactor *guardrails.Redactor,
) *Server {
	vecCols := make(map[string]config.VectorCollectionConfig, len(cfg.Vector.Collections))
	for _, vc := range cfg.Vector.Collections {
		vecCols[vc.Name] = vc
	}
	return &Server{
		cfg:        cfg,
		engine:     engine,
		schemaIdx:  schemaIdx,
		metricsCat: metricsCat,
		embedder:   embedder,
		redactor:   redactor,
		vecCols:    vecCols,
		tasks:      make(map[string]*Task),
	}
}

// SetV4Engines attaches governed Redis/KV, Document Store, and ClickHouse OLAP engines for A2A polyglot skills.
func (s *Server) SetV4Engines(kvEng *kv.Engine, docEng *docstore.Engine, olapEng *olap.Engine) {
	s.kvEngine = kvEng
	s.docEngine = docEng
	s.olapEngine = olapEng
}

// AgentCard returns the standard Google A2A Agent Card for GET /.well-known/agent.json.
func (s *Server) AgentCard(baseURL string) map[string]any {
	name := strings.TrimSpace(s.cfg.A2A.AgentName)
	if name == "" {
		name = "Cloud SQL Edge Data Specialist Agent"
	}
	desc := strings.TrimSpace(s.cfg.A2A.Description)
	if desc == "" {
		desc = "Zero-trust Google Cloud SQL specialist agent supporting semantic schema discovery, verified KPI queries, RLS-enforced hybrid RAG, performance/index advisors, and migration linting."
	}
	org := strings.TrimSpace(s.cfg.A2A.ProviderOrg)
	if org == "" {
		org = "cloudsql-edge"
	}
	base := strings.TrimRight(baseURL, "/")
	return map[string]any{
		"name":        name,
		"description": desc,
		"url":         base + "/a2a",
		"version":     version.Version,
		"provider": map[string]any{
			"organization": org,
			"url":          base,
		},
		"documentationUrl": base + "/llms.txt",
		"capabilities": map[string]any{
			"streaming":              true,
			"pushNotifications":      false,
			"stateTransitionHistory": true,
		},
		"authentication": map[string]any{
			"schemes": []string{"Bearer"},
		},
		"defaultInputModes":  []string{"text", "data"},
		"defaultOutputModes": []string{"text", "data"},
		"skills": []map[string]any{
			{
				"id":          "schema_explorer",
				"name":        "Semantic Schema & FK Explorer",
				"description": "Search Cloud SQL tables, columns, and 1-hop FK join graphs using compact DDL.",
				"tags":        []string{"sql", "schema", "ddl", "cloud-sql"},
			},
			{
				"id":          "semantic_kpi_analyst",
				"name":        "Verified Semantic KPI Analyst",
				"description": "Execute governed business KPI metrics from the Semantic Layer with tenant RLS.",
				"tags":        []string{"kpi", "metrics", "analytics", "rls"},
			},
			{
				"id":          "hybrid_rag_researcher",
				"name":        "RLS-Scoped Hybrid RAG Researcher",
				"description": "Perform 1-call text-to-hybrid pgvector + FTS search strictly inside the caller's tenant.",
				"tags":        []string{"rag", "pgvector", "search"},
			},
			{
				"id":          "db_performance_advisor",
				"name":        "Cloud SQL Performance & Index Advisor",
				"description": "Inspect live health advisors, slow query digests, and index recommendations.",
				"tags":        []string{"performance", "indexes", "advisors"},
			},
			{
				"id":          "safe_migration_reviewer",
				"name":        "Safe Migration & SQL Linter",
				"description": "Statically lint SQL migrations for lock hazards and unfiltered writes.",
				"tags":        []string{"migrations", "lint", "safety"},
			},
			{
				"id":          "kv_inspector",
				"name":        "Tenant-Scoped Redis/Valkey KV Inspector",
				"description": "Read or scan tenant-prefixed Redis/Valkey keys with automatic PII scrubbing.",
				"tags":        []string{"redis", "valkey", "kv", "cache"},
			},
			{
				"id":          "docstore_researcher",
				"name":        "Governed Document Store Researcher",
				"description": "Query Firestore/MongoDB/Cosmos collections with mandatory server-side tenant filtering.",
				"tags":        []string{"firestore", "mongodb", "cosmos", "nosql"},
			},
			{
				"id":          "olap_analyst",
				"name":        "ClickHouse / OLAP Analytics Specialist",
				"description": "Execute read-only analytical OLAP SQL queries with verified tenant binding.",
				"tags":        []string{"clickhouse", "olap", "analytics"},
			},
		},
	}
}

type a2aRPCReq struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      any             `json:"id,omitempty"`
	Method  string          `json:"method"`
	Params  json.RawMessage `json:"params,omitempty"`
}

type a2aSendParams struct {
	ID        string  `json:"id,omitempty"`
	SessionID string  `json:"sessionId,omitempty"`
	Message   Message `json:"message"`
}

// ServeHTTP handles POST /a2a JSON-RPC 2.0 requests (tasks/send, tasks/sendSubscribe, tasks/get, tasks/cancel).
func (s *Server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if !s.cfg.A2A.Enabled {
		writeA2AJSON(w, http.StatusNotFound, map[string]any{
			"error": map[string]any{"code": "A2A_DISABLED", "message": "A2A protocol endpoint is disabled"},
		})
		return
	}
	var req a2aRPCReq
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeA2AJSON(w, http.StatusOK, map[string]any{
			"jsonrpc": "2.0",
			"error":   map[string]any{"code": -32700, "message": "invalid A2A JSON-RPC payload"},
		})
		return
	}
	principal, _ := auth.PrincipalFromContext(r.Context())

	switch req.Method {
	case "tasks/send":
		var p a2aSendParams
		if err := json.Unmarshal(req.Params, &p); err != nil {
			writeA2AJSON(w, http.StatusOK, map[string]any{
				"jsonrpc": "2.0", "id": req.ID,
				"error": map[string]any{"code": -32602, "message": "invalid tasks/send params"},
			})
			return
		}
		task := s.executeTask(r.Context(), principal, p)
		writeA2AJSON(w, http.StatusOK, map[string]any{"jsonrpc": "2.0", "id": req.ID, "result": task})

	case "tasks/sendSubscribe":
		var p a2aSendParams
		if err := json.Unmarshal(req.Params, &p); err != nil {
			writeA2AJSON(w, http.StatusBadRequest, map[string]any{"error": "invalid tasks/sendSubscribe params"})
			return
		}
		w.Header().Set("Content-Type", "text/event-stream")
		w.Header().Set("Cache-Control", "no-cache")
		w.WriteHeader(http.StatusOK)
		flusher, _ := w.(http.Flusher)

		task := s.executeTask(r.Context(), principal, p)
		// Emit working -> artifact -> completed SSE events per A2A streaming spec.
		writeSSEEvent(w, req.ID, map[string]any{
			"id":     task.ID,
			"status": TaskStatus{State: "working", Timestamp: time.Now().UTC()},
			"final":  false,
		})
		for _, art := range task.Artifacts {
			writeSSEEvent(w, req.ID, map[string]any{"id": task.ID, "artifact": art})
		}
		writeSSEEvent(w, req.ID, map[string]any{
			"id":     task.ID,
			"status": task.Status,
			"final":  true,
		})
		if flusher != nil {
			flusher.Flush()
		}

	case "tasks/get":
		var p struct {
			ID string `json:"id"`
		}
		_ = json.Unmarshal(req.Params, &p)
		s.mu.RLock()
		task, ok := s.tasks[p.ID]
		s.mu.RUnlock()
		if !ok || (!principal.HasScope(auth.ScopeAdmin) && task.Owner != principal.Subject) {
			writeA2AJSON(w, http.StatusOK, map[string]any{
				"jsonrpc": "2.0", "id": req.ID,
				"error": map[string]any{"code": -32001, "message": "A2A task not found"},
			})
			return
		}
		writeA2AJSON(w, http.StatusOK, map[string]any{"jsonrpc": "2.0", "id": req.ID, "result": task})

	case "tasks/cancel":
		var p struct {
			ID string `json:"id"`
		}
		_ = json.Unmarshal(req.Params, &p)
		s.mu.Lock()
		task, ok := s.tasks[p.ID]
		if ok && (principal.HasScope(auth.ScopeAdmin) || task.Owner == principal.Subject) {
			task.Status = TaskStatus{State: "canceled", Timestamp: time.Now().UTC()}
		} else {
			ok = false
		}
		s.mu.Unlock()
		if !ok {
			writeA2AJSON(w, http.StatusOK, map[string]any{
				"jsonrpc": "2.0", "id": req.ID,
				"error": map[string]any{"code": -32001, "message": "A2A task not found"},
			})
			return
		}
		writeA2AJSON(w, http.StatusOK, map[string]any{"jsonrpc": "2.0", "id": req.ID, "result": task})

	default:
		writeA2AJSON(w, http.StatusOK, map[string]any{
			"jsonrpc": "2.0", "id": req.ID,
			"error": map[string]any{"code": -32601, "message": fmt.Sprintf("unknown A2A method %q", req.Method)},
		})
	}
}

func (s *Server) executeTask(ctx context.Context, principal auth.Principal, p a2aSendParams) *Task {
	id := strings.TrimSpace(p.ID)
	if id == "" {
		var rb [6]byte
		_, _ = rand.Read(rb[:])
		id = "a2a_" + hex.EncodeToString(rb[:])
	}
	sessionID := p.SessionID
	if sessionID == "" {
		sessionID = "sess_" + id
	}

	sessionVars, rlsErr := principal.ResolveRLSSessionVars(s.cfg.Database.RLS)
	if rlsErr != nil {
		return s.storeTask(&Task{
			ID:        id,
			SessionID: sessionID,
			Owner:     principal.Subject,
			Status: TaskStatus{
				State:     "failed",
				Message:   &Message{Role: "agent", Parts: []Part{{Type: "text", Text: rlsErr.Error()}}},
				Timestamp: time.Now().UTC(),
			},
			History: []Message{p.Message},
		})
	}

	skill, textInput, dataInput := inferSkillAndInput(p.Message)
	artifact, summary, execErr := s.runSkill(ctx, principal, sessionVars, skill, textInput, dataInput)

	now := time.Now().UTC()
	task := &Task{
		ID:        id,
		SessionID: sessionID,
		Owner:     principal.Subject,
		History:   []Message{p.Message},
	}
	if execErr != nil {
		agentMsg := Message{Role: "agent", Parts: []Part{{Type: "text", Text: execErr.Error()}}}
		task.History = append(task.History, agentMsg)
		task.Status = TaskStatus{State: "failed", Message: &agentMsg, Timestamp: now}
	} else {
		agentMsg := Message{Role: "agent", Parts: []Part{{Type: "text", Text: summary}}}
		task.History = append(task.History, agentMsg)
		task.Artifacts = []Artifact{artifact}
		task.Status = TaskStatus{State: "completed", Message: &agentMsg, Timestamp: now}
	}
	return s.storeTask(task)
}

func (s *Server) runSkill(
	ctx context.Context,
	principal auth.Principal,
	sessionVars map[string]string,
	skill, textInput string,
	dataInput map[string]any,
) (Artifact, string, error) {
	switch skill {
	case "safe_migration_reviewer":
		sqlText := extractSQLFromText(textInput)
		if v, ok := dataInput["sql"].(string); ok && v != "" {
			sqlText = v
		}
		rep := guardrails.LintSQL(sqlText, s.engine.Dialect())
		return Artifact{
			Name:      "sql_lint_report",
			Index:     0,
			LastChunk: true,
			Parts:     []Part{{Type: "data", Data: map[string]any{"valid": rep.Valid, "issues": rep.Issues}}},
		}, fmt.Sprintf("Linted SQL: valid=%v (%d finding(s)).", rep.Valid, len(rep.Issues)), nil

	case "semantic_kpi_analyst":
		metricName, _ := dataInput["metric"].(string)
		if metricName == "" && s.metricsCat != nil {
			for _, m := range s.metricsCat.List() {
				if name, _ := m["name"].(string); name != "" && (strings.Contains(strings.ToLower(textInput), strings.ToLower(name)) || metricName == "") {
					metricName = name
					if strings.Contains(strings.ToLower(textInput), strings.ToLower(name)) {
						break
					}
				}
			}
		}
		if s.metricsCat == nil || metricName == "" {
			return Artifact{}, "", fmt.Errorf("no semantic metric configured or specified")
		}
		params, _ := dataInput["params"].(map[string]any)
		res, err := s.metricsCat.Execute(ctx, s.engine, principal, metricName, params, sessionVars, s.cfg.Guardrails.DefaultMaxRows)
		if err != nil {
			return Artifact{}, "", err
		}
		if s.redactor != nil {
			s.redactor.RedactResultWithContext(res, true, guardrails.ABACContext{Principal: principal, Channel: "a2a"})
		}
		return Artifact{
			Name:      "kpi_" + metricName,
			Index:     0,
			LastChunk: true,
			Parts:     []Part{{Type: "data", Data: map[string]any{"metric": metricName, "rows": res.Rows, "row_count": res.RowCount}}},
		}, fmt.Sprintf("Executed verified semantic KPI %q (%d row(s)).", metricName, res.RowCount), nil

	case "hybrid_rag_researcher":
		colName, _ := dataInput["collection"].(string)
		if colName == "" {
			for name := range s.vecCols {
				colName = name
				break
			}
		}
		colCfg, ok := s.vecCols[colName]
		if !ok {
			return Artifact{}, "", fmt.Errorf("vector collection %q not configured", colName)
		}
		queryText := textInput
		if q, ok := dataInput["query_text"].(string); ok && q != "" {
			queryText = q
		}
		if s.embedder == nil {
			return Artifact{}, "", fmt.Errorf("vector.embedder is not configured for A2A RAG")
		}
		emb, err := s.embedder.Embed(ctx, queryText, colCfg.Dimensions)
		if err != nil {
			return Artifact{}, "", err
		}
		matches, err := s.engine.VectorSearch(ctx, colCfg, db.VectorSearchRequest{
			Collection:  colName,
			Embedding:   emb,
			HybridQuery: queryText,
			TopK:        5,
			SessionVars: sessionVars,
		})
		if err != nil {
			return Artifact{}, "", err
		}
		return Artifact{
			Name:      "rag_matches",
			Index:     0,
			LastChunk: true,
			Parts:     []Part{{Type: "data", Data: map[string]any{"collection": colName, "matches": matches}}},
		}, fmt.Sprintf("Found %d RLS-scoped hybrid RAG match(es) in %q.", len(matches), colName), nil

	case "db_performance_advisor":
		findings, err := s.engine.HealthAdvisors(ctx)
		if err != nil {
			return Artifact{}, "", err
		}
		slow, _ := s.engine.SlowQueries(ctx, 5)
		return Artifact{
			Name:      "performance_advisors",
			Index:     0,
			LastChunk: true,
			Parts:     []Part{{Type: "data", Data: map[string]any{"findings": findings, "slow_queries": slow}}},
		}, fmt.Sprintf("Collected %d health advisor finding(s) and %d slow query digest(s).", len(findings), len(slow)), nil

	case "kv_inspector":
		if s.kvEngine == nil || !s.kvEngine.Enabled() {
			return Artifact{}, "", fmt.Errorf("kv engine is not enabled")
		}
		tenant, _ := principal.ClaimValue("tenant_id")
		if key, ok := dataInput["key"].(string); ok && key != "" {
			res, err := s.kvEngine.Get(ctx, tenant, key)
			if err != nil {
				return Artifact{}, "", err
			}
			return Artifact{
				Name: "kv_value", Index: 0, LastChunk: true,
				Parts: []Part{{Type: "data", Data: map[string]any{"key": res.Key, "value": res.Value}}},
			}, fmt.Sprintf("Read tenant-scoped KV key %q.", res.Key), nil
		}
		pat, _ := dataInput["pattern"].(string)
		scan, err := s.kvEngine.Scan(ctx, tenant, pat, 25)
		if err != nil {
			return Artifact{}, "", err
		}
		return Artifact{
			Name: "kv_keys", Index: 0, LastChunk: true,
			Parts: []Part{{Type: "data", Data: map[string]any{"prefix": scan.Prefix, "keys": scan.Keys, "count": scan.Count}}},
		}, fmt.Sprintf("Scanned %d tenant-scoped KV key(s).", scan.Count), nil

	case "docstore_researcher":
		if s.docEngine == nil || !s.docEngine.Enabled() {
			return Artifact{}, "", fmt.Errorf("docstore engine is not enabled")
		}
		tenant, _ := principal.ClaimValue("tenant_id")
		col, _ := dataInput["collection"].(string)
		if col == "" {
			cols := s.docEngine.Collections()
			if len(cols) > 0 {
				col = cols[0]
			}
		}
		flt, _ := dataInput["filter"].(map[string]any)
		res, err := s.docEngine.Find(ctx, tenant, docstore.FindRequest{Collection: col, Filter: flt, Limit: 20})
		if err != nil {
			return Artifact{}, "", err
		}
		return Artifact{
			Name: "docstore_results", Index: 0, LastChunk: true,
			Parts: []Part{{Type: "data", Data: map[string]any{"collection": col, "documents": res.Documents, "count": res.Count}}},
		}, fmt.Sprintf("Found %d tenant-scoped document(s) in %q.", res.Count, col), nil

	case "olap_analyst":
		if s.olapEngine == nil || !s.olapEngine.Enabled() {
			return Artifact{}, "", fmt.Errorf("olap engine is not enabled")
		}
		tenant, _ := principal.ClaimValue("tenant_id")
		sqlText := extractSQLFromText(textInput)
		if v, ok := dataInput["sql"].(string); ok && v != "" {
			sqlText = v
		}
		res, err := s.olapEngine.Query(ctx, tenant, olap.QueryRequest{SQL: sqlText})
		if err != nil {
			return Artifact{}, "", err
		}
		return Artifact{
			Name: "olap_result", Index: 0, LastChunk: true,
			Parts: []Part{{Type: "data", Data: map[string]any{"rows": res.Rows, "row_count": res.RowCount}}},
		}, fmt.Sprintf("Executed read-only OLAP query (%d row(s)).", res.RowCount), nil

	default: // "schema_explorer"
		query := textInput
		if q, ok := dataInput["query"].(string); ok && q != "" {
			query = q
		}
		res, err := s.schemaIdx.Search(ctx, query, 8, true)
		if err != nil {
			return Artifact{}, "", err
		}
		return Artifact{
			Name:      "schema_context",
			Index:     0,
			LastChunk: true,
			Parts: []Part{
				{Type: "text", Text: res.CompactDDLContext},
				{Type: "data", Data: map[string]any{"matches": len(res.Matches), "total_tables": res.TotalTablesInDB}},
			},
		}, fmt.Sprintf("Matched %d schema table(s) for %q.", len(res.Matches), query), nil
	}
}

func inferSkillAndInput(msg Message) (skill, text string, data map[string]any) {
	data = make(map[string]any)
	var texts []string
	for _, p := range msg.Parts {
		if p.Type == "text" && strings.TrimSpace(p.Text) != "" {
			texts = append(texts, p.Text)
		}
		if p.Type == "data" && p.Data != nil {
			for k, v := range p.Data {
				data[k] = v
			}
		}
	}
	text = strings.TrimSpace(strings.Join(texts, "\n"))
	if explicit, ok := data["skill"].(string); ok && explicit != "" {
		return explicit, text, data
	}
	low := strings.ToLower(text)
	switch {
	case strings.Contains(low, "lint") || strings.Contains(low, "migration") || strings.HasPrefix(low, "alter ") || strings.HasPrefix(low, "delete "):
		return "safe_migration_reviewer", text, data
	case strings.Contains(low, "metric") || strings.Contains(low, "kpi") || strings.Contains(low, "revenue") || strings.Contains(low, "mrr"):
		return "semantic_kpi_analyst", text, data
	case strings.Contains(low, "advisor") || strings.Contains(low, "slow quer") || strings.Contains(low, "index"):
		return "db_performance_advisor", text, data
	case strings.Contains(low, "redis") || strings.Contains(low, "valkey") || strings.Contains(low, "kv "):
		return "kv_inspector", text, data
	case strings.Contains(low, "firestore") || strings.Contains(low, "mongodb") || strings.Contains(low, "document") || strings.Contains(low, "collection"):
		return "docstore_researcher", text, data
	case strings.Contains(low, "clickhouse") || strings.Contains(low, "olap"):
		return "olap_analyst", text, data
	case strings.Contains(low, "search docs") || strings.Contains(low, "rag") || strings.Contains(low, "refund") || strings.Contains(low, "policy"):
		return "hybrid_rag_researcher", text, data
	default:
		return "schema_explorer", text, data
	}
}

func (s *Server) storeTask(t *Task) *Task {
	s.mu.Lock()
	s.tasks[t.ID] = t
	s.mu.Unlock()
	return t
}

func writeA2AJSON(w http.ResponseWriter, code int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(v)
}

func writeSSEEvent(w http.ResponseWriter, id any, result any) {
	b, _ := json.Marshal(map[string]any{"jsonrpc": "2.0", "id": id, "result": result})
	fmt.Fprintf(w, "data: %s\n\n", string(b))
}

var (
	reFencedSQL = regexp.MustCompile("(?is)```(?:sql)?\\s*(.+?)```")
	reSQLStart  = regexp.MustCompile(`(?i)\b(SELECT|WITH|INSERT|UPDATE|DELETE|CREATE|ALTER|DROP|TRUNCATE|MERGE)\b`)
)

// extractSQLFromText isolates SQL from natural-language A2A prompts such as
// "Lint SQL migration: DELETE FROM users" or fenced ```sql ... ``` blocks.
func extractSQLFromText(s string) string {
	s = strings.TrimSpace(s)
	if m := reFencedSQL.FindStringSubmatch(s); len(m) == 2 {
		return strings.TrimSpace(m[1])
	}
	if loc := reSQLStart.FindStringIndex(s); loc != nil && loc[0] > 0 {
		return strings.TrimSpace(s[loc[0]:])
	}
	return s
}
