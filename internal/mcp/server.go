package mcp

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
	"time"

	"github.com/aBITnav/cloudsql-edge/internal/auth"
	"github.com/aBITnav/cloudsql-edge/internal/config"
	"github.com/aBITnav/cloudsql-edge/internal/db"
	"github.com/aBITnav/cloudsql-edge/internal/guardrails"
	"github.com/aBITnav/cloudsql-edge/internal/observability"
	"github.com/aBITnav/cloudsql-edge/internal/version"
)

const ProtocolVersion = "2025-03-26"

// Server exposes a Streamable HTTP Model Context Protocol (MCP) JSON-RPC 2.0 endpoint
// with built-in read-only schema introspection, safe EXPLAIN, and declarative parameterized tools.
type Server struct {
	cfg        config.MCPConfig
	guardrails config.GuardrailCfg
	engine     db.Engine
	metrics    *observability.Registry
	custom     map[string]config.MCPToolSpec
}

// NewServer creates an MCP JSON-RPC 2.0 server backed by the Cloud SQL Engine.
func NewServer(cfg config.MCPConfig, gr config.GuardrailCfg, engine db.Engine, metrics *observability.Registry) *Server {
	if cfg.ServerName == "" {
		cfg.ServerName = "cloudsql-edge"
	}
	if cfg.DefaultMaxRows <= 0 {
		cfg.DefaultMaxRows = 200
	}
	custom := make(map[string]config.MCPToolSpec, len(cfg.Tools))
	for _, t := range cfg.Tools {
		custom[t.Name] = t
	}
	return &Server{
		cfg:        cfg,
		guardrails: gr,
		engine:     engine,
		metrics:    metrics,
		custom:     custom,
	}
}

type rpcRequest struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      any             `json:"id,omitempty"`
	Method  string          `json:"method"`
	Params  json.RawMessage `json:"params,omitempty"`
}

type rpcResponse struct {
	JSONRPC string    `json:"jsonrpc"`
	ID      any       `json:"id,omitempty"`
	Result  any       `json:"result,omitempty"`
	Error   *rpcError `json:"error,omitempty"`
}

type rpcError struct {
	Code    int    `json:"code"`
	Message string `json:"message"`
	Data    any    `json:"data,omitempty"`
}

type toolDefinition struct {
	Name        string         `json:"name"`
	Description string         `json:"description"`
	InputSchema map[string]any `json:"inputSchema"`
	Annotations map[string]any `json:"annotations,omitempty"`
}

type toolCallParams struct {
	Name      string         `json:"name"`
	Arguments map[string]any `json:"arguments"`
}

type toolCallResult struct {
	Content           []contentBlock `json:"content"`
	StructuredContent any            `json:"structuredContent,omitempty"`
	IsError           bool           `json:"isError,omitempty"`
}

type contentBlock struct {
	Type string `json:"type"`
	Text string `json:"text"`
}

// ServeHTTP handles POST /mcp (JSON-RPC 2.0) and GET /mcp (capability discovery metadata).
func (s *Server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if !s.cfg.Enabled {
		writeJSON(w, http.StatusNotFound, map[string]any{
			"error": map[string]any{
				"code":    "MCP_DISABLED",
				"message": "MCP endpoint is disabled on this gateway",
			},
		})
		return
	}

	if r.Method == http.MethodGet {
		writeJSON(w, http.StatusOK, map[string]any{
			"protocol":        "mcp",
			"protocolVersion": ProtocolVersion,
			"transport":       "streamable-http",
			"endpoint":        "/mcp",
			"server":          s.cfg.ServerName,
			"version":         version.Version,
			"dialect":         s.engine.Dialect(),
			"tools_count":     len(s.listTools()),
			"hint":            "Send JSON-RPC 2.0 POST requests (initialize, tools/list, tools/call, resources/list, resources/read) with Authorization: Bearer <token>.",
		})
		return
	}

	if r.Method != http.MethodPost {
		w.Header().Set("Allow", "GET, POST")
		writeJSON(w, http.StatusMethodNotAllowed, map[string]any{"error": "method not allowed"})
		return
	}

	var req rpcRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeJSON(w, http.StatusOK, rpcResponse{
			JSONRPC: "2.0",
			Error:   &rpcError{Code: -32700, Message: "invalid JSON-RPC payload", Data: err.Error()},
		})
		return
	}
	if req.JSONRPC != "2.0" {
		writeJSON(w, http.StatusOK, rpcResponse{
			JSONRPC: "2.0",
			ID:      req.ID,
			Error:   &rpcError{Code: -32600, Message: "jsonrpc must be '2.0'"},
		})
		return
	}

	// JSON-RPC notifications (no ID) return 202 Accepted per MCP Streamable HTTP spec.
	if req.ID == nil && strings.HasPrefix(req.Method, "notifications/") {
		w.WriteHeader(http.StatusAccepted)
		return
	}

	principal, _ := auth.PrincipalFromContext(r.Context())
	resp := s.dispatch(r.Context(), principal, req)
	writeJSON(w, http.StatusOK, resp)
}

func (s *Server) dispatch(ctx context.Context, principal auth.Principal, req rpcRequest) rpcResponse {
	switch req.Method {
	case "initialize":
		return rpcResponse{
			JSONRPC: "2.0",
			ID:      req.ID,
			Result: map[string]any{
				"protocolVersion": ProtocolVersion,
				"capabilities": map[string]any{
					"tools":     map[string]any{"listChanged": false},
					"resources": map[string]any{"subscribe": false, "listChanged": false},
				},
				"serverInfo": map[string]any{
					"name":    s.cfg.ServerName,
					"version": version.Version,
				},
				"instructions": fmt.Sprintf(
					"Cloud SQL Edge MCP server (dialect=%s). Inspect schema with cloudsql_schema_overview and cloudsql_describe_table before querying. All built-in queries are strictly read-only and row-bounded.",
					s.engine.Dialect(),
				),
			},
		}

	case "ping":
		return rpcResponse{JSONRPC: "2.0", ID: req.ID, Result: map[string]any{}}

	case "tools/list":
		return rpcResponse{
			JSONRPC: "2.0",
			ID:      req.ID,
			Result:  map[string]any{"tools": s.listTools()},
		}

	case "tools/call":
		var p toolCallParams
		if err := json.Unmarshal(req.Params, &p); err != nil {
			return rpcResponse{
				JSONRPC: "2.0",
				ID:      req.ID,
				Error:   &rpcError{Code: -32602, Message: "invalid tools/call params", Data: err.Error()},
			}
		}
		res := s.callTool(ctx, principal, p)
		s.metrics.ObserveMCP(p.Name, !res.IsError)
		return rpcResponse{JSONRPC: "2.0", ID: req.ID, Result: res}

	case "resources/list":
		return rpcResponse{
			JSONRPC: "2.0",
			ID:      req.ID,
			Result: map[string]any{
				"resources": []map[string]any{
					{
						"uri":         "cloudsql://schema/overview",
						"name":        "Cloud SQL Schema Overview",
						"description": "Tables, views, and estimated row counts in the connected Cloud SQL database",
						"mimeType":    "application/json",
					},
				},
			},
		}

	case "resources/read":
		var p struct {
			URI string `json:"uri"`
		}
		if err := json.Unmarshal(req.Params, &p); err != nil || p.URI != "cloudsql://schema/overview" {
			return rpcResponse{
				JSONRPC: "2.0",
				ID:      req.ID,
				Error:   &rpcError{Code: -32602, Message: "unknown resource URI; supported: cloudsql://schema/overview"},
			}
		}
		tables, err := s.engine.SchemaOverview(ctx)
		if err != nil {
			return rpcResponse{
				JSONRPC: "2.0",
				ID:      req.ID,
				Error:   &rpcError{Code: -32000, Message: err.Error()},
			}
		}
		raw, _ := json.MarshalIndent(tables, "", "  ")
		return rpcResponse{
			JSONRPC: "2.0",
			ID:      req.ID,
			Result: map[string]any{
				"contents": []map[string]any{
					{
						"uri":      p.URI,
						"mimeType": "application/json",
						"text":     string(raw),
					},
				},
			},
		}

	default:
		return rpcResponse{
			JSONRPC: "2.0",
			ID:      req.ID,
			Error:   &rpcError{Code: -32601, Message: fmt.Sprintf("method %q not found", req.Method)},
		}
	}
}

func (s *Server) listTools() []toolDefinition {
	var tools []toolDefinition
	if s.cfg.EnableSchemaTools {
		tools = append(tools,
			toolDefinition{
				Name:        "cloudsql_schema_overview",
				Description: "List tables and views in the Cloud SQL database with estimated row counts and comments (read-only).",
				InputSchema: map[string]any{
					"type":                 "object",
					"properties":           map[string]any{},
					"additionalProperties": false,
				},
				Annotations: map[string]any{"readOnlyHint": true, "destructiveHint": false, "idempotentHint": true},
			},
			toolDefinition{
				Name:        "cloudsql_describe_table",
				Description: "Inspect columns, data types, nullability, defaults, and primary keys for a specific table (read-only).",
				InputSchema: map[string]any{
					"type": "object",
					"properties": map[string]any{
						"schema": map[string]any{"type": "string", "description": "Database schema (default: public for Postgres, active DB for MySQL)"},
						"table":  map[string]any{"type": "string", "description": "Table name to inspect"},
					},
					"required":             []string{"table"},
					"additionalProperties": false,
				},
				Annotations: map[string]any{"readOnlyHint": true, "destructiveHint": false, "idempotentHint": true},
			},
		)
	}
	if s.cfg.EnableExplainTool {
		tools = append(tools, toolDefinition{
			Name:        "cloudsql_explain_query",
			Description: "Inspect the query execution plan (EXPLAIN without ANALYZE) for a read-only SQL query safely without executing writes.",
			InputSchema: map[string]any{
				"type": "object",
				"properties": map[string]any{
					"sql":    map[string]any{"type": "string", "description": "Read-only SELECT query to explain"},
					"params": map[string]any{"type": "array", "description": "Optional positional bind parameters"},
				},
				"required":             []string{"sql"},
				"additionalProperties": false,
			},
			Annotations: map[string]any{"readOnlyHint": true, "destructiveHint": false, "idempotentHint": true},
		})
	}
	if s.cfg.EnableReadOnlySQL {
		tools = append(tools, toolDefinition{
			Name:        "cloudsql_query_readonly",
			Description: "Execute a parameterized read-only SELECT query against Cloud SQL with strict row limits and statement timeout.",
			InputSchema: map[string]any{
				"type": "object",
				"properties": map[string]any{
					"sql":      map[string]any{"type": "string", "description": "Single parameterized SELECT query"},
					"params":   map[string]any{"type": "array", "description": "Positional bind parameters"},
					"max_rows": map[string]any{"type": "integer", "description": "Maximum rows to return"},
				},
				"required":             []string{"sql"},
				"additionalProperties": false,
			},
			Annotations: map[string]any{"readOnlyHint": true, "destructiveHint": false, "idempotentHint": true},
		})
	}

	// Append operator-configured declarative tools
	for _, spec := range s.cfg.Tools {
		props := make(map[string]any, len(spec.Params))
		var required []string
		for _, p := range spec.Params {
			pType := p.Type
			if pType == "" {
				pType = "string"
			}
			prop := map[string]any{
				"type":        pType,
				"description": p.Description,
			}
			if p.Default != nil {
				prop["default"] = p.Default
			}
			props[p.Name] = prop
			if p.Required {
				required = append(required, p.Name)
			}
		}
		schema := map[string]any{
			"type":                 "object",
			"properties":           props,
			"additionalProperties": false,
		}
		if len(required) > 0 {
			schema["required"] = required
		}
		tools = append(tools, toolDefinition{
			Name:        spec.Name,
			Description: spec.Description,
			InputSchema: schema,
			Annotations: map[string]any{
				"readOnlyHint":    spec.ReadOnly,
				"destructiveHint": !spec.ReadOnly,
			},
		})
	}
	return tools
}

func (s *Server) callTool(ctx context.Context, principal auth.Principal, p toolCallParams) toolCallResult {
	timeout := s.guardrails.DefaultQueryTimeout
	if principal.TimeoutMS > 0 {
		pt := time.Duration(principal.TimeoutMS) * time.Millisecond
		if pt < timeout {
			timeout = pt
		}
	}
	qCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	switch p.Name {
	case "cloudsql_schema_overview":
		if !s.cfg.EnableSchemaTools {
			return errToolResult("TOOL_DISABLED", "cloudsql_schema_overview is disabled", "")
		}
		tables, err := s.engine.SchemaOverview(qCtx)
		if err != nil {
			return errToolResult("SCHEMA_ERROR", err.Error(), "Check database connectivity and information_schema permissions.")
		}
		return okToolResult(map[string]any{"dialect": s.engine.Dialect(), "tables": tables})

	case "cloudsql_describe_table":
		if !s.cfg.EnableSchemaTools {
			return errToolResult("TOOL_DISABLED", "cloudsql_describe_table is disabled", "")
		}
		table, _ := p.Arguments["table"].(string)
		schema, _ := p.Arguments["schema"].(string)
		if strings.TrimSpace(table) == "" {
			return errToolResult("INVALID_ARGS", "missing required argument 'table'", "Call cloudsql_schema_overview first to discover table names.")
		}
		cols, err := s.engine.DescribeTable(qCtx, schema, table)
		if err != nil {
			return errToolResult("TABLE_NOT_FOUND", err.Error(), "Verify table and schema names using cloudsql_schema_overview.")
		}
		return okToolResult(map[string]any{"schema": schema, "table": table, "columns": cols})

	case "cloudsql_explain_query":
		if !s.cfg.EnableExplainTool {
			return errToolResult("TOOL_DISABLED", "cloudsql_explain_query is disabled", "")
		}
		rawSQL, _ := p.Arguments["sql"].(string)
		params, _ := p.Arguments["params"].([]any)
		// Validate the inner SQL is read-only before wrapping with EXPLAIN.
		if _, pErr := guardrails.Validate(rawSQL, guardrails.Options{
			ReadOnly:           true,
			BlockDDL:           true,
			RequireExplainSafe: true,
		}); pErr != nil {
			return errToolResult(pErr.Code, pErr.Message, pErr.Hint)
		}
		explainSQL := rawSQL
		if !strings.HasPrefix(strings.ToUpper(strings.TrimSpace(rawSQL)), "EXPLAIN") {
			if s.engine.Dialect() == config.EngineMySQL {
				explainSQL = "EXPLAIN FORMAT=JSON " + rawSQL
			} else {
				explainSQL = "EXPLAIN (FORMAT JSON) " + rawSQL
			}
		}
		target := db.TargetPrimary
		if s.engine.HasReadReplica() {
			target = db.TargetReplica
		}
		res, err := s.engine.Query(qCtx, explainSQL, params, db.QueryOptions{
			MaxRows:    50,
			RowFormat:  db.RowFormatObject,
			Target:     target,
			ReadOnlyTx: true,
		})
		if err != nil {
			return errToolResult("EXPLAIN_ERROR", err.Error(), "Ensure SQL syntax matches dialect "+string(s.engine.Dialect()))
		}
		return okToolResult(res)

	case "cloudsql_query_readonly":
		if !s.cfg.EnableReadOnlySQL {
			return errToolResult("TOOL_DISABLED", "ad-hoc cloudsql_query_readonly is disabled", "Use one of the declarative tools listed in tools/list, or enable mcp.enable_readonly_sql.")
		}
		rawSQL, _ := p.Arguments["sql"].(string)
		params, _ := p.Arguments["params"].([]any)
		if _, pErr := guardrails.Validate(rawSQL, guardrails.Options{
			ReadOnly:           true,
			BlockDDL:           true,
			RequireExplainSafe: true,
		}); pErr != nil {
			return errToolResult(pErr.Code, pErr.Message, pErr.Hint)
		}
		maxRows := s.effectiveMaxRows(principal, intArg(p.Arguments["max_rows"]), s.cfg.DefaultMaxRows)
		target := db.TargetPrimary
		if s.engine.HasReadReplica() {
			target = db.TargetReplica
		}
		res, err := s.engine.Query(qCtx, rawSQL, params, db.QueryOptions{
			MaxRows:    maxRows,
			RowFormat:  db.RowFormatObject,
			Target:     target,
			ReadOnlyTx: true,
		})
		if err != nil {
			return errToolResult("QUERY_ERROR", err.Error(), "Inspect schema with cloudsql_describe_table and retry with valid parameterized SQL.")
		}
		return okToolResult(res)
	}

	// Declarative custom tools
	spec, ok := s.custom[p.Name]
	if !ok {
		return errToolResult("TOOL_NOT_FOUND", fmt.Sprintf("unknown MCP tool %q", p.Name), "Call tools/list to inspect available tools.")
	}
	readOnly := spec.ReadOnly || s.guardrails.ReadOnlyGlobal || principal.ReadOnly
	if !spec.ReadOnly && (s.guardrails.ReadOnlyGlobal || principal.ReadOnly || !principal.HasScope(auth.ScopeQueryWrite)) {
		return errToolResult("FORBIDDEN", fmt.Sprintf("tool %q requires write permissions", spec.Name), "Authenticate with a write-enabled token carrying query:write scope.")
	}

	analysis, pErr := guardrails.Validate(spec.SQL, guardrails.Options{
		ReadOnly: readOnly,
		BlockDDL: s.guardrails.BlockDDL,
	})
	if pErr != nil {
		return errToolResult(pErr.Code, pErr.Message, pErr.Hint)
	}

	bindParams := make([]any, 0, len(spec.Params))
	for _, param := range spec.Params {
		val, exists := p.Arguments[param.Name]
		if !exists || val == nil {
			if param.Default != nil {
				val = param.Default
			} else if param.Required {
				return errToolResult("MISSING_PARAM", fmt.Sprintf("missing required parameter %q for tool %q", param.Name, spec.Name), "Check inputSchema in tools/list.")
			}
		}
		bindParams = append(bindParams, val)
	}

	target := db.TargetPrimary
	if analysis.CanRouteToReplica() && s.engine.HasReadReplica() {
		target = db.TargetReplica
	}
	toolMax := spec.MaxRows
	if toolMax <= 0 {
		toolMax = s.cfg.DefaultMaxRows
	}
	res, err := s.engine.Query(qCtx, spec.SQL, bindParams, db.QueryOptions{
		MaxRows:    s.effectiveMaxRows(principal, toolMax, s.cfg.DefaultMaxRows),
		RowFormat:  db.RowFormatObject,
		Target:     target,
		ReadOnlyTx: readOnly,
	})
	if err != nil {
		return errToolResult("TOOL_EXEC_ERROR", err.Error(), "Verify argument types match inputSchema.")
	}
	return okToolResult(res)
}

func (s *Server) effectiveMaxRows(principal auth.Principal, requested, fallback int) int {
	limit := fallback
	if requested > 0 && requested < limit {
		limit = requested
	}
	if principal.MaxRows > 0 && principal.MaxRows < limit {
		limit = principal.MaxRows
	}
	if s.guardrails.HardMaxRows > 0 && limit > s.guardrails.HardMaxRows {
		limit = s.guardrails.HardMaxRows
	}
	return limit
}

func okToolResult(data any) toolCallResult {
	b, _ := json.MarshalIndent(data, "", "  ")
	return toolCallResult{
		Content:           []contentBlock{{Type: "text", Text: string(b)}},
		StructuredContent: data,
		IsError:           false,
	}
}

func errToolResult(code, message, hint string) toolCallResult {
	payload := map[string]any{
		"code":    code,
		"message": message,
	}
	if hint != "" {
		payload["hint"] = hint
	}
	b, _ := json.MarshalIndent(payload, "", "  ")
	return toolCallResult{
		Content:           []contentBlock{{Type: "text", Text: string(b)}},
		StructuredContent: payload,
		IsError:           true,
	}
}

func intArg(v any) int {
	switch x := v.(type) {
	case float64:
		return int(x)
	case int:
		return x
	case int64:
		return int(x)
	default:
		return 0
	}
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}
