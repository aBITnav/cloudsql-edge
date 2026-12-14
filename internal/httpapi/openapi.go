package httpapi

import (
	"fmt"
	"strings"

	"github.com/aBITnav/cloudsql-edge/internal/config"
	"github.com/aBITnav/cloudsql-edge/internal/version"
)

// BuildOpenAPISpec generates an OpenAPI 3.1.0 document reflecting live gateway capabilities.
func BuildOpenAPISpec(cfg config.Config, dialect config.EngineKind) map[string]any {
	baseURL := cfg.Server.PublicBaseURL
	if baseURL == "" {
		baseURL = "http://localhost:8080"
	}

	return map[string]any{
		"openapi": "3.1.0",
		"info": map[string]any{
			"title":       "cloudsql-edge Serverless HTTP Data API",
			"version":     version.Version,
			"description": fmt.Sprintf("Enterprise serverless HTTP, Transaction, WebSocket, and MCP Data API gateway for Google Cloud SQL (active dialect: %s).", dialect),
			"license":     map[string]any{"name": "MIT"},
		},
		"servers": []map[string]any{{"url": baseURL}},
		"components": map[string]any{
			"securitySchemes": map[string]any{
				"bearerAuth": map[string]any{
					"type":         "http",
					"scheme":       "bearer",
					"bearerFormat": "JWT or Google OIDC ID Token or API Key",
				},
			},
			"schemas": map[string]any{
				"QueryRequest": map[string]any{
					"type":     "object",
					"required": []string{"sql"},
					"properties": map[string]any{
						"sql":        map[string]any{"type": "string", "description": "Single parameterized SQL statement ($1..$N for Postgres, ? for MySQL)."},
						"params":     map[string]any{"type": "array", "items": map[string]any{}, "description": "Positional bind parameters."},
						"row_format": map[string]any{"type": "string", "enum": []string{"object", "array"}, "default": "object"},
						"mode":       map[string]any{"type": "string", "enum": []string{"auto", "read", "write"}, "default": "auto"},
						"max_rows":   map[string]any{"type": "integer", "minimum": 1, "maximum": cfg.Guardrails.HardMaxRows},
						"timeout_ms": map[string]any{"type": "integer", "minimum": 100},
					},
				},
				"BatchRequest": map[string]any{
					"type":     "object",
					"required": []string{"statements"},
					"properties": map[string]any{
						"atomic":     map[string]any{"type": "boolean", "default": true, "description": "When true, all statements execute inside a single transaction."},
						"read_only":  map[string]any{"type": "boolean", "default": false},
						"isolation":  map[string]any{"type": "string", "enum": []string{"read_committed", "repeatable_read", "serializable"}},
						"row_format": map[string]any{"type": "string", "enum": []string{"object", "array"}, "default": "object"},
						"statements": map[string]any{
							"type": "array",
							"items": map[string]any{
								"type":     "object",
								"required": []string{"sql"},
								"properties": map[string]any{
									"sql":      map[string]any{"type": "string"},
									"params":   map[string]any{"type": "array", "items": map[string]any{}},
									"max_rows": map[string]any{"type": "integer"},
								},
							},
						},
					},
				},
				"ErrorResponse": map[string]any{
					"type": "object",
					"properties": map[string]any{
						"error": map[string]any{
							"type": "object",
							"properties": map[string]any{
								"code":       map[string]any{"type": "string"},
								"message":    map[string]any{"type": "string"},
								"hint":       map[string]any{"type": "string"},
								"retryable":  map[string]any{"type": "boolean"},
								"sqlstate":   map[string]any{"type": "string"},
								"request_id": map[string]any{"type": "string"},
							},
						},
					},
				},
			},
		},
		"security": []map[string]any{{"bearerAuth": []string{}}},
		"paths": map[string]any{
			"/v1/query": map[string]any{
				"post": map[string]any{
					"operationId": "executeQuery",
					"summary":     "Execute a single parameterized SQL query",
					"requestBody": map[string]any{
						"required": true,
						"content": map[string]any{
							"application/json": map[string]any{
								"schema": map[string]any{"$ref": "#/components/schemas/QueryRequest"},
							},
						},
					},
					"responses": map[string]any{
						"200": map[string]any{"description": "Query result"},
						"400": map[string]any{"description": "Invalid SQL or guardrail violation"},
						"401": map[string]any{"description": "Missing or invalid credentials"},
						"403": map[string]any{"description": "Insufficient scope or read-only violation"},
						"429": map[string]any{"description": "Rate limit exceeded"},
					},
				},
			},
			"/v1/batch": map[string]any{
				"post": map[string]any{
					"operationId": "executeBatch",
					"summary":     "Execute a batch of parameterized SQL statements (atomic by default)",
					"requestBody": map[string]any{
						"required": true,
						"content": map[string]any{
							"application/json": map[string]any{
								"schema": map[string]any{"$ref": "#/components/schemas/BatchRequest"},
							},
						},
					},
					"responses": map[string]any{"200": map[string]any{"description": "Ordered batch results"}},
				},
			},
			"/v1/tx/begin": map[string]any{
				"post": map[string]any{
					"operationId": "beginTransaction",
					"summary":     "Start a pinned interactive HTTP transaction",
					"responses":   map[string]any{"201": map[string]any{"description": "Transaction session created"}},
				},
			},
			"/v1/tx/{id}/query": map[string]any{
				"post": map[string]any{
					"operationId": "queryTransaction",
					"summary":     "Execute a SQL statement inside a pinned transaction",
					"responses":   map[string]any{"200": map[string]any{"description": "Query result"}},
				},
			},
			"/v1/tx/{id}/commit": map[string]any{
				"post": map[string]any{
					"operationId": "commitTransaction",
					"summary":     "Commit a pinned interactive transaction",
					"responses":   map[string]any{"200": map[string]any{"description": "Committed"}},
				},
			},
			"/v1/tx/{id}/rollback": map[string]any{
				"post": map[string]any{
					"operationId": "rollbackTransaction",
					"summary":     "Rollback a pinned interactive transaction",
					"responses":   map[string]any{"200": map[string]any{"description": "Rolled back"}},
				},
			},
			"/v1/schema": map[string]any{
				"get": map[string]any{
					"operationId": "getSchemaOverview",
					"summary":     "List tables and views (read-only)",
					"responses":   map[string]any{"200": map[string]any{"description": "Schema table list"}},
				},
			},
			"/v1/schema/{table}": map[string]any{
				"get": map[string]any{
					"operationId": "describeTable",
					"summary":     "Describe columns and primary keys of a table (read-only)",
					"responses":   map[string]any{"200": map[string]any{"description": "Table columns"}},
				},
			},
			"/v1/ws": map[string]any{
				"get": map[string]any{
					"operationId": "openWireTunnel",
					"summary":     "Upgrade to authenticated binary WebSocket wire tunnel to Cloud SQL",
					"responses":   map[string]any{"101": map[string]any{"description": "Switching Protocols"}},
				},
			},
			"/mcp": map[string]any{
				"post": map[string]any{
					"operationId": "mcpJsonRpc",
					"summary":     "Streamable HTTP Model Context Protocol (MCP) JSON-RPC 2.0 endpoint",
					"responses":   map[string]any{"200": map[string]any{"description": "JSON-RPC 2.0 response"}},
				},
			},
			"/healthz": map[string]any{
				"get": map[string]any{
					"operationId": "liveness",
					"summary":     "Process liveness probe",
					"security":    []map[string]any{},
					"responses":   map[string]any{"200": map[string]any{"description": "Alive"}},
				},
			},
			"/readyz": map[string]any{
				"get": map[string]any{
					"operationId": "readiness",
					"summary":     "Readiness probe verifying Cloud SQL connectivity",
					"security":    []map[string]any{},
					"responses":   map[string]any{"200": map[string]any{"description": "Ready"}, "503": map[string]any{"description": "Not ready"}},
				},
			},
			"/metrics": map[string]any{
				"get": map[string]any{
					"operationId": "prometheusMetrics",
					"summary":     "Prometheus exposition metrics",
					"security":    []map[string]any{},
					"responses":   map[string]any{"200": map[string]any{"description": "Prometheus metrics text"}},
				},
			},
		},
	}
}

// BuildLLMsTxt renders a concise, agent-ready guide for the live gateway instance.
func BuildLLMsTxt(cfg config.Config, dialect config.EngineKind) string {
	var b strings.Builder
	fmt.Fprintf(&b, "# cloudsql-edge (%s)\n\n", version.Version)
	fmt.Fprintf(&b, "> Serverless HTTP Data API, Interactive Transactions, WebSocket Wire Tunnel, and MCP Server for Google Cloud SQL.\n\n")
	fmt.Fprintf(&b, "## Runtime Profile\n")
	fmt.Fprintf(&b, "- Dialect: `%s`\n", dialect)
	fmt.Fprintf(&b, "- Default Max Rows: `%d` (Hard Cap: `%d`)\n", cfg.Guardrails.DefaultMaxRows, cfg.Guardrails.HardMaxRows)
	fmt.Fprintf(&b, "- Default Query Timeout: `%s` (Max: `%s`)\n", cfg.Guardrails.DefaultQueryTimeout, cfg.Guardrails.MaxQueryTimeout)
	fmt.Fprintf(&b, "- Global Read-Only Mode: `%v`\n", cfg.Guardrails.ReadOnlyGlobal)
	fmt.Fprintf(&b, "- Block DDL: `%v`\n", cfg.Guardrails.BlockDDL)
	fmt.Fprintf(&b, "- Interactive HTTP Transactions: `%v`\n", cfg.Tx.Enabled)
	fmt.Fprintf(&b, "- WebSocket Wire Tunnel: `%v`\n", cfg.WebSocket.Enabled)
	fmt.Fprintf(&b, "- Native MCP Server (`/mcp`): `%v`\n\n", cfg.MCP.Enabled)

	b.WriteString("## Authentication\n")
	b.WriteString("Pass credentials via `Authorization: Bearer <token>` (HS256 scoped edge JWT, Google OIDC ID token, or static API key) or `X-CloudSQL-Edge-Token: <token>`.\n")
	b.WriteString("For WebSocket upgrades in edge/browser runtimes: `Sec-WebSocket-Protocol: cloudsql-edge.v1, bearer.<token>`.\n\n")

	b.WriteString("## Endpoints\n")
	b.WriteString("- `POST /v1/query` — `{ \"sql\": \"SELECT ... WHERE id = $1\", \"params\": [1], \"row_format\": \"object\"|\"array\", \"mode\": \"auto\"|\"read\"|\"write\" }`\n")
	b.WriteString("- `POST /v1/batch` — `{ \"atomic\": true, \"statements\": [{ \"sql\": \"...\", \"params\": [] }] }`\n")
	b.WriteString("- `POST /v1/tx/begin` -> `{ \"tx_id\": \"tx_...\" }`, then `POST /v1/tx/{id}/query`, `POST /v1/tx/{id}/commit`, `POST /v1/tx/{id}/rollback`\n")
	b.WriteString("- `GET /v1/schema` & `GET /v1/schema/{table}` — Read-only table and column metadata\n")
	b.WriteString("- `POST /mcp` — Streamable HTTP MCP JSON-RPC 2.0 (`initialize`, `tools/list`, `tools/call`, `resources/list`, `resources/read`)\n")
	b.WriteString("- `GET /openapi.json` — OpenAPI 3.1 schema\n")
	b.WriteString("- `GET /healthz`, `GET /readyz`, `GET /metrics` — Health & Prometheus observability\n\n")

	if cfg.MCP.Enabled && len(cfg.MCP.Tools) > 0 {
		b.WriteString("## Declarative MCP Tools\n")
		for _, t := range cfg.MCP.Tools {
			fmt.Fprintf(&b, "- `%s` (read_only=%v): %s\n", t.Name, t.ReadOnly, t.Description)
		}
		b.WriteString("\n")
	}

	b.WriteString("## Error Envelope\n")
	b.WriteString("All errors return `{ \"error\": { \"code\": \"...\", \"message\": \"...\", \"hint\": \"...\", \"retryable\": false, \"sqlstate\": \"...\", \"request_id\": \"...\" } }`.\n")
	return b.String()
}
