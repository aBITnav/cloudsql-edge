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
						"max_rows":        map[string]any{"type": "integer", "minimum": 1, "maximum": cfg.Guardrails.HardMaxRows},
						"timeout_ms":      map[string]any{"type": "integer", "minimum": 100},
						"database":        map[string]any{"type": "string", "description": "Optional logical database profile name for multi-instance routing (default: 'default')."},
						"bookmark":        map[string]any{"type": "string", "description": "Optional Read-Your-Own-Writes (RYOW) consistency bookmark from a prior write."},
						"dry_run":         map[string]any{"type": "boolean", "description": "Execute inside BEGIN ... ROLLBACK to preview affected rows without committing."},
						"cache":           map[string]any{"type": "object", "properties": map[string]any{"ttl_ms": map[string]any{"type": "integer"}, "swr_ms": map[string]any{"type": "integer"}, "tags": map[string]any{"type": "array", "items": map[string]any{"type": "string"}}}},
						"invalidate_tags": map[string]any{"type": "array", "items": map[string]any{"type": "string"}},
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
			"/v1/schema/search": map[string]any{
				"get": map[string]any{
					"operationId": "searchSchema",
					"summary":     "Semantic keyword search over tables, columns, and 1-hop FK neighbors returning compact DDL",
					"responses":   map[string]any{"200": map[string]any{"description": "Ranked compact schema cards"}},
				},
			},
			"/v1/vector/search": map[string]any{
				"post": map[string]any{
					"operationId": "vectorSearch",
					"summary":     "RLS-enforced pgvector cosine + optional full-text hybrid search",
					"responses":   map[string]any{"200": map[string]any{"description": "Ranked vector matches"}},
				},
			},
			"/v1/advisors": map[string]any{
				"get": map[string]any{
					"operationId": "getAdvisors",
					"summary":     "Fetch live slow queries and security/performance advisor findings",
					"responses":   map[string]any{"200": map[string]any{"description": "Advisor findings and slow query digests"}},
				},
			},
			"/v1/approvals": map[string]any{
				"get": map[string]any{
					"operationId": "listApprovals",
					"summary":     "List pending or resolved 2-phase human-in-the-loop mutation approvals",
					"responses":   map[string]any{"200": map[string]any{"description": "Approval proposals"}},
				},
			},
			"/v1/approvals/{id}/approve": map[string]any{
				"post": map[string]any{
					"operationId": "approveMutation",
					"summary":     "Approve and execute a pending dry-run verified mutation",
					"responses":   map[string]any{"200": map[string]any{"description": "Approved and executed"}},
				},
			},
			"/v1/approvals/{id}/reject": map[string]any{
				"post": map[string]any{
					"operationId": "rejectMutation",
					"summary":     "Reject a pending mutation approval",
					"responses":   map[string]any{"200": map[string]any{"description": "Rejected"}},
				},
			},
			"/v1/query/stream": map[string]any{
				"post": map[string]any{
					"operationId": "streamQueryNDJSON",
					"summary":     "Execute a read-only SQL query and stream rows as NDJSON",
					"responses":   map[string]any{"200": map[string]any{"description": "application/x-ndjson stream"}},
				},
			},
			"/v1/sql/lint": map[string]any{
				"post": map[string]any{
					"operationId": "lintSQL",
					"summary":     "Statically analyze SQL for safety, unfiltered writes, and performance pitfalls",
					"responses":   map[string]any{"200": map[string]any{"description": "Static lint report"}},
				},
			},
			"/v1/audit": map[string]any{
				"get": map[string]any{
					"operationId": "queryAuditLog",
					"summary":     "Query the immutable secret-free audit log",
					"responses":   map[string]any{"200": map[string]any{"description": "Audit events"}},
				},
			},
			"/v1/stats/queries": map[string]any{
				"get": map[string]any{
					"operationId": "getQueryFingerprintStats",
					"summary":     "Inspect normalized SQL fingerprint telemetry and per-tenant attribution",
					"responses":   map[string]any{"200": map[string]any{"description": "Fingerprint and tenant telemetry"}},
				},
			},
			"/v1/capabilities": map[string]any{
				"get": map[string]any{
					"operationId": "getCapabilities",
					"summary":     "Feature negotiation metadata for SDKs and agents",
					"responses":   map[string]any{"200": map[string]any{"description": "Gateway capabilities"}},
				},
			},
			"/.well-known/agent.json": map[string]any{
				"get": map[string]any{
					"operationId": "a2aAgentCard",
					"summary":     "Google Agent2Agent (A2A) Agent Card discovery",
					"security":    []map[string]any{},
					"responses":   map[string]any{"200": map[string]any{"description": "A2A Agent Card"}},
				},
			},
			"/a2a": map[string]any{
				"post": map[string]any{
					"operationId": "a2aJsonRpc",
					"summary":     "Google Agent2Agent (A2A) JSON-RPC 2.0 & SSE tasks/sendSubscribe endpoint",
					"responses":   map[string]any{"200": map[string]any{"description": "A2A task result or SSE stream"}},
				},
			},
			"/v1/memory": map[string]any{
				"post": map[string]any{
					"operationId": "putAgentMemory",
					"summary":     "Store a tenant-isolated Working/Episodic/Semantic memory entry with poisoning scrub",
					"responses":   map[string]any{"201": map[string]any{"description": "Stored memory entry"}},
				},
			},
			"/v1/memory/search": map[string]any{
				"post": map[string]any{
					"operationId": "searchAgentMemory",
					"summary":     "Time-decayed hybrid semantic + keyword retrieval over tenant-isolated agent memory",
					"responses":   map[string]any{"200": map[string]any{"description": "Ranked memory entries"}},
				},
			},
			"/v1/sessions": map[string]any{
				"post": map[string]any{
					"operationId": "createADKSession",
					"summary":     "Create a tenant-scoped persistent ADK agent session",
					"responses":   map[string]any{"201": map[string]any{"description": "Session created"}},
				},
			},
			"/v1/cloudevents": map[string]any{
				"post": map[string]any{
					"operationId": "receiveCloudEvent",
					"summary":     "Receive CNCF CloudEvents v1.0 / Google Eventarc triggers",
					"responses":   map[string]any{"202": map[string]any{"description": "CloudEvent accepted"}},
				},
			},
			"/v1/jobs/dispatch": map[string]any{
				"post": map[string]any{
					"operationId": "dispatchCloudTaskJob",
					"summary":     "Enqueue a durable async job via Google Cloud Tasks REST v2",
					"responses":   map[string]any{"202": map[string]any{"description": "Cloud Task enqueued"}},
				},
			},
			"/v1/migrations/run": map[string]any{
				"post": map[string]any{
					"operationId": "runBackupVerifiedMigration",
					"summary":     "Execute Cloud SQL backup-verified, lock-timeout-bounded online DDL migrations",
					"responses":   map[string]any{"200": map[string]any{"description": "Migration report"}},
				},
			},
			"/v1/federated/query": map[string]any{
				"post": map[string]any{
					"operationId": "executeFederatedBigQuery",
					"summary":     "Execute a governed read-only BigQuery / EXTERNAL_QUERY with @tenant_id injection",
					"responses":   map[string]any{"200": map[string]any{"description": "Federated query rows"}},
				},
			},
			"/v1/finops/attribution": map[string]any{
				"get": map[string]any{
					"operationId": "getFinOpsAttribution",
					"summary":     "Export Agentic FinOps cost & cache-savings attribution by tenant, principal, or workflow (JSON/CSV)",
					"responses":   map[string]any{"200": map[string]any{"description": "FinOps attribution report"}},
				},
			},
			"/v1/advisors/indexes": map[string]any{
				"get": map[string]any{
					"operationId": "getIndexRecommendations",
					"summary":     "Synthesize CREATE INDEX CONCURRENTLY DDL recommendations from FKs, slow queries, and plan regressions",
					"responses":   map[string]any{"200": map[string]any{"description": "Index recommendations"}},
				},
			},
			"/v1/sandboxes/{id}/anonymize": map[string]any{
				"post": map[string]any{
					"operationId": "anonymizeSandbox",
					"summary":     "Scrub PII columns strictly inside an active ephemeral PITR sandbox (sbx_*)",
					"responses":   map[string]any{"200": map[string]any{"description": "Anonymization report"}},
				},
			},
			"/v1/admin/reload": map[string]any{
				"post": map[string]any{
					"operationId": "adminHotReload",
					"summary":     "Zero-downtime signing-key rotation & hot-reload (requires admin scope)",
					"responses":   map[string]any{"200": map[string]any{"description": "Reloaded"}},
				},
			},
			"/v1/kv/get": map[string]any{
				"post": map[string]any{
					"operationId": "kvGet",
					"summary":     "Read a tenant-isolated Redis/Valkey/Memorystore/ElastiCache key with automatic PII redaction",
					"responses":   map[string]any{"200": map[string]any{"description": "KV value"}},
				},
			},
			"/v1/kv/set": map[string]any{
				"post": map[string]any{
					"operationId": "kvSet",
					"summary":     "Write a tenant-isolated Redis/Valkey key with optional TTL and dry_run preview",
					"responses":   map[string]any{"200": map[string]any{"description": "KV set result"}},
				},
			},
			"/v1/kv/delete": map[string]any{
				"delete": map[string]any{
					"operationId": "kvDelete",
					"summary":     "Delete a tenant-isolated Redis/Valkey key with dry_run support",
					"responses":   map[string]any{"200": map[string]any{"description": "KV delete result"}},
				},
			},
			"/v1/kv/keys": map[string]any{
				"get": map[string]any{
					"operationId": "kvScan",
					"summary":     "Bounded tenant-scoped Redis SCAN (never executes global KEYS *)",
					"responses":   map[string]any{"200": map[string]any{"description": "Tenant-scoped key list"}},
				},
			},
			"/v1/kv/command": map[string]any{
				"post": map[string]any{
					"operationId": "kvCommand",
					"summary":     "Execute an allowlisted Redis/Valkey command with tenant prefix isolation and dangerous-command blocking",
					"responses":   map[string]any{"200": map[string]any{"description": "KV command result"}},
				},
			},
			"/v1/docs/find": map[string]any{
				"post": map[string]any{
					"operationId": "docstoreFind",
					"summary":     "Query a Firestore/MongoDB/Cosmos collection with mandatory server-side tenant_id overwrite and NoSQL injection blocking",
					"responses":   map[string]any{"200": map[string]any{"description": "Matched documents"}},
				},
			},
			"/v1/docs/insert": map[string]any{
				"post": map[string]any{
					"operationId": "docstoreInsert",
					"summary":     "Insert a tenant-stamped document into an allowlisted collection (supports dry_run)",
					"responses":   map[string]any{"201": map[string]any{"description": "Insert result"}},
				},
			},
			"/v1/docs/update": map[string]any{
				"post": map[string]any{
					"operationId": "docstoreUpdate",
					"summary":     "Update tenant-scoped documents (blocks unfiltered updates and tenant_id mutation)",
					"responses":   map[string]any{"200": map[string]any{"description": "Update result"}},
				},
			},
			"/v1/docs/delete": map[string]any{
				"post": map[string]any{
					"operationId": "docstoreDelete",
					"summary":     "Delete tenant-scoped documents (blocks unfiltered collection wipes)",
					"responses":   map[string]any{"200": map[string]any{"description": "Delete result"}},
				},
			},
			"/v1/olap/query": map[string]any{
				"post": map[string]any{
					"operationId": "olapQuery",
					"summary":     "Execute a governed read-only ClickHouse / OLAP SQL query with verified tenant_id binding and byte caps",
					"responses":   map[string]any{"200": map[string]any{"description": "OLAP query rows"}},
				},
			},
			"/v1/schema/rls-audit": map[string]any{
				"get": map[string]any{
					"operationId": "auditRLSPosture",
					"summary":     "Audit multi-tenant tables for missing ENABLE/FORCE ROW LEVEL SECURITY and active pg_policies",
					"responses":   map[string]any{"200": map[string]any{"description": "RLS posture audit report"}},
				},
			},
			"/v1/schema/drift": map[string]any{
				"get": map[string]any{
					"operationId": "detectSchemaDrift",
					"summary":     "Compare current live schema & RLS posture against the golden baseline snapshot",
					"responses":   map[string]any{"200": map[string]any{"description": "Schema drift report"}},
				},
			},
			"/v1/security/tripwire": map[string]any{
				"get": map[string]any{
					"operationId": "getTripwireStatus",
					"summary":     "Inspect Behavioral Anomaly & Data-Exfiltration Agent Firewall alerts and quarantined principals",
					"responses":   map[string]any{"200": map[string]any{"description": "Tripwire status"}},
				},
			},
			"/v1/tokens/jit": map[string]any{
				"post": map[string]any{
					"operationId": "mintJITToken",
					"summary":     "Mint a short-lived, ticket-bound, optionally single-use break-glass JWT (requires admin scope)",
					"responses":   map[string]any{"201": map[string]any{"description": "Minted JIT token"}},
				},
			},
			"/v1/polyglot/join": map[string]any{
				"post": map[string]any{
					"operationId": "polyglotJoin",
					"summary":     "Execute a governed read-only SQL query and enrich each row from Redis/Valkey KV and/or DocStore in one call",
					"responses":   map[string]any{"200": map[string]any{"description": "Enriched polyglot rows"}},
				},
			},
			"/v1/results/summarize": map[string]any{
				"post": map[string]any{
					"operationId": "summarizeQueryResults",
					"summary":     "Generate deterministic statistical summaries plus Vega-Lite v5 and Mermaid xychart-beta specs from query rows",
					"responses":   map[string]any{"200": map[string]any{"description": "Adaptive statistical summary & chart spec"}},
				},
			},
			"/.well-known/oauth-protected-resource": map[string]any{
				"get": map[string]any{
					"operationId": "oauthProtectedResourceMetadata",
					"summary":     "RFC 9728 OAuth 2.1 Protected Resource Metadata for MCP 2026 SSO discovery",
					"security":    []map[string]any{},
					"responses":   map[string]any{"200": map[string]any{"description": "OAuth 2.1 Protected Resource Metadata"}},
				},
			},
			"/v1/graphql": map[string]any{
				"post": map[string]any{
					"operationId": "executeGraphQL",
					"summary":     "Auto-generated GraphQL queries, Relay connections, batched FK joins, introspection, and mutations",
					"responses":   map[string]any{"200": map[string]any{"description": "GraphQL response envelope"}},
				},
			},
			"/v1/plans/regressions": map[string]any{
				"get": map[string]any{
					"operationId": "getPlanRegressions",
					"summary":     "Inspect detected EXPLAIN plan regressions and recorded baseline snapshots",
					"responses":   map[string]any{"200": map[string]any{"description": "Plan regressions and baselines"}},
				},
			},
			"/v1/approvals/{id}/card": map[string]any{
				"get": map[string]any{
					"operationId": "getApprovalCard",
					"summary":     "Render Slack Block Kit, GitHub Markdown, or MCP Elicitation approval card",
					"responses":   map[string]any{"200": map[string]any{"description": "ChatOps / Elicitation card"}},
				},
			},
			"/v1/approvals/callback": map[string]any{
				"post": map[string]any{
					"operationId": "handleApprovalCallback",
					"summary":     "Process signed ChatOps / MCP Elicitation approve or reject callback",
					"responses":   map[string]any{"200": map[string]any{"description": "Updated approval proposal"}},
				},
			},
			"/v1/approvals/{id}/revert": map[string]any{
				"post": map[string]any{
					"operationId": "revertApprovedMutation",
					"summary":     "Execute the compensating revert_sql for an approved mutation",
					"responses":   map[string]any{"200": map[string]any{"description": "Reverted"}},
				},
			},
			"/v1/sandboxes": map[string]any{
				"get": map[string]any{
					"operationId": "listSandboxes",
					"summary":     "List active ephemeral Cloud SQL PITR clone sandboxes",
					"responses":   map[string]any{"200": map[string]any{"description": "Sandbox list"}},
				},
				"post": map[string]any{
					"operationId": "createSandbox",
					"summary":     "Provision a TTL-bounded ephemeral Cloud SQL PITR clone via Cloud SQL Admin API",
					"responses":   map[string]any{"201": map[string]any{"description": "Sandbox created"}},
				},
			},
			"/v1/sandboxes/{id}": map[string]any{
				"delete": map[string]any{
					"operationId": "deleteSandbox",
					"summary":     "Destroy an ephemeral Cloud SQL PITR sandbox immediately",
					"responses":   map[string]any{"200": map[string]any{"description": "Sandbox deleted"}},
				},
			},
			"/v1/metrics-catalog": map[string]any{
				"get": map[string]any{
					"operationId": "listSemanticMetrics",
					"summary":     "List vetted read-only semantic business KPIs",
					"responses":   map[string]any{"200": map[string]any{"description": "Semantic metrics list"}},
				},
			},
			"/v1/metrics-catalog/{name}/query": map[string]any{
				"post": map[string]any{
					"operationId": "querySemanticMetric",
					"summary":     "Execute a vetted read-only semantic business KPI with server-injected RLS claims",
					"responses":   map[string]any{"200": map[string]any{"description": "Metric query result"}},
				},
			},
			"/v1/events": map[string]any{
				"get": map[string]any{
					"operationId": "subscribeRealtimeSSE",
					"summary":     "Subscribe to tenant-scoped realtime Server-Sent Events (SSE)",
					"responses":   map[string]any{"200": map[string]any{"description": "text/event-stream"}},
				},
			},
			"/v1/events/publish": map[string]any{
				"post": map[string]any{
					"operationId": "publishRealtimeEvent",
					"summary":     "Publish a tenant-scoped realtime notification to SSE subscribers",
					"responses":   map[string]any{"200": map[string]any{"description": "Delivery receipt"}},
				},
			},
			"/v1/rest/{entity}": map[string]any{
				"get": map[string]any{
					"operationId": "restListEntity",
					"summary":     "List rows from an allowlisted Auto-REST entity with RLS and pagination",
					"responses":   map[string]any{"200": map[string]any{"description": "Entity rows"}},
				},
				"post": map[string]any{
					"operationId": "restCreateEntity",
					"summary":     "Insert a row into an allowlisted Auto-REST entity with RYOW bookmark",
					"responses":   map[string]any{"201": map[string]any{"description": "Created row"}},
				},
			},
			"/v1/rest/{entity}/{id}": map[string]any{
				"get": map[string]any{
					"operationId": "restGetEntityByID",
					"summary":     "Fetch a single row by primary key from an allowlisted Auto-REST entity",
					"responses":   map[string]any{"200": map[string]any{"description": "Entity row"}},
				},
				"patch": map[string]any{
					"operationId": "restPatchEntityByID",
					"summary":     "Patch allowlisted writable fields on a single row by primary key",
					"responses":   map[string]any{"200": map[string]any{"description": "Updated row"}},
				},
				"delete": map[string]any{
					"operationId": "restDeleteEntityByID",
					"summary":     "Delete a single row by primary key from an allowlisted Auto-REST entity",
					"responses":   map[string]any{"200": map[string]any{"description": "Deleted row"}},
				},
			},
			"/v1/cache/invalidate": map[string]any{
				"post": map[string]any{
					"operationId": "invalidateCacheTags",
					"summary":     "Evict regional SWR cache entries by tag",
					"responses":   map[string]any{"200": map[string]any{"description": "Eviction summary"}},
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
	fmt.Fprintf(&b, "- JWT->RLS Session Injection: `%v`\n", cfg.Database.RLS.Enabled)
	fmt.Fprintf(&b, "- Pre-Flight EXPLAIN Cost Gate: `%v`\n", cfg.Guardrails.CostGate.Enabled)
	fmt.Fprintf(&b, "- Middleware PII Redaction: `%v` (MCP XML Fence: `%v`)\n", cfg.Guardrails.PII.Enabled, cfg.Guardrails.PII.FenceMCPOutput)
	fmt.Fprintf(&b, "- Regional SWR Query Cache: `%v` (Backend: `%s`)\n", cfg.Cache.Enabled, cfg.Cache.Backend)
	fmt.Fprintf(&b, "- 2-Phase Human Approvals & 1-Click Revert: `%v` (Backend: `%s`)\n", cfg.Approvals.Enabled, cfg.Approvals.Backend)
	fmt.Fprintf(&b, "- Ephemeral Cloud SQL PITR Sandboxes: `%v`\n", cfg.Sandbox.Enabled)
	fmt.Fprintf(&b, "- Verified Semantic Metrics Layer: `%v`\n", cfg.MetricsLayer.Enabled)
	fmt.Fprintf(&b, "- Realtime SSE Event Push: `%v`\n", cfg.Realtime.Enabled)
	fmt.Fprintf(&b, "- Auto-Generated REST CRUD Layer: `%v`\n", cfg.REST.Enabled)
	fmt.Fprintf(&b, "- Auto-Generated GraphQL Endpoint (`/v1/graphql`): `%v`\n", cfg.GraphQL.Enabled)
	fmt.Fprintf(&b, "- Per-Tenant Concurrency Bulkheads: `%v`\n", cfg.Guardrails.Bulkhead.Enabled)
	fmt.Fprintf(&b, "- EXPLAIN Plan Regression Monitor: `%v`\n", cfg.Guardrails.PlanMonitor.Enabled)
	fmt.Fprintf(&b, "- Governed PostgreSQL Wire Listener: `%v`\n", cfg.PGWire.Enabled)
	fmt.Fprintf(&b, "- OpenTelemetry W3C Tracing: `%v` (OTLP Export: `%v`)\n", cfg.Tracing.Enabled, cfg.Tracing.OTLPEndpoint != "")
	fmt.Fprintf(&b, "- Interactive HTTP Transactions: `%v`\n", cfg.Tx.Enabled)
	fmt.Fprintf(&b, "- WebSocket Wire Tunnel: `%v`\n", cfg.WebSocket.Enabled)
	fmt.Fprintf(&b, "- Native MCP Server (`/mcp`): `%v` (Compact Output: `%v`)\n\n", cfg.MCP.Enabled, cfg.MCP.CompactOutput)

	b.WriteString("## Authentication\n")
	b.WriteString("Pass credentials via `Authorization: Bearer <token>` (HS256 scoped edge JWT, Google OIDC ID token, or static API key) or `X-CloudSQL-Edge-Token: <token>`.\n")
	b.WriteString("For WebSocket upgrades in edge/browser runtimes: `Sec-WebSocket-Protocol: cloudsql-edge.v1, bearer.<token>`.\n\n")

	b.WriteString("## Endpoints\n")
	b.WriteString("- `POST /v1/query` — `{ \"sql\": \"SELECT ... WHERE id = $1\", \"params\": [1], \"database\": \"default\", \"bookmark\": \"ryow_...\", \"row_format\": \"object\"|\"array\", \"mode\": \"auto\"|\"read\"|\"write\", \"dry_run\": false, \"cache\": {\"ttl_ms\": 10000, \"tags\": [\"users\"]} }`\n")
	b.WriteString("- `POST /v1/query/stream` — NDJSON row streaming (`application/x-ndjson`)\n")
	b.WriteString("- `POST /v1/batch` — `{ \"atomic\": true, \"statements\": [{ \"sql\": \"...\", \"params\": [] }] }`\n")
	b.WriteString("- `POST /v1/tx/begin` -> `{ \"tx_id\": \"tx_...\" }`, then `POST /v1/tx/{id}/query`, `POST /v1/tx/{id}/commit`, `POST /v1/tx/{id}/rollback`\n")
	b.WriteString("- `GET /v1/schema/search?q=...&neighbors=true`, `GET /v1/schema`, `GET /v1/schema/{table}` — Semantic & structural schema discovery\n")
	b.WriteString("- `POST /v1/sql/lint` — Static SQL safety & performance linter\n")
	b.WriteString("- `POST /v1/vector/search` — RLS-enforced hybrid `pgvector` + FTS search (supports raw `query_text` via server-side embeddings or client `embedding`)\n")
	b.WriteString("- `GET /v1/metrics-catalog`, `POST /v1/metrics-catalog/{name}/query` — Verified Semantic KPI Layer\n")
	b.WriteString("- `GET /v1/advisors` — Live slow query digests & security/performance advisor findings\n")
	b.WriteString("- `GET /v1/audit`, `GET /v1/stats/queries`, `GET /v1/capabilities` — Immutable audit log, SQL fingerprint telemetry & feature negotiation\n")
	b.WriteString("- `GET /v1/approvals`, `POST /v1/approvals/{id}/approve`, `POST /v1/approvals/{id}/reject`, `POST /v1/approvals/{id}/revert` — 2-phase human approvals & 1-click revert\n")
	b.WriteString("- `GET /v1/sandboxes`, `POST /v1/sandboxes`, `DELETE /v1/sandboxes/{id}` — Ephemeral Cloud SQL PITR clone sandboxes\n")
	b.WriteString("- `GET /v1/events?channel=...`, `POST /v1/events/publish` — Tenant-scoped Realtime SSE push\n")
	b.WriteString("- `GET|POST /v1/rest/{entity}`, `GET|PATCH|DELETE /v1/rest/{entity}/{id}` — Auto-generated allowlisted REST CRUD\n")
	b.WriteString("- `POST /v1/graphql` — Auto-generated GraphQL (Relay connections, batched FK joins, introspection, mutations)\n")
	b.WriteString("- `GET /v1/plans/regressions` — EXPLAIN baseline plan drift & regression alerts\n")
	b.WriteString("- `POST /v1/cache/invalidate` — Tag-based SWR cache invalidation (local or Memorystore Redis/Valkey)\n")
	b.WriteString("- `GET /.well-known/agent.json`, `POST /a2a` — Google Agent2Agent (A2A) specialist data agent (`tasks/send`, `tasks/sendSubscribe`)\n")
	b.WriteString("- `POST /v1/memory`, `POST /v1/memory/search`, `DELETE /v1/memory/{id}`, `/v1/sessions/*` — Tenant-isolated Agent Memory Bank & ADK Sessions\n")
	b.WriteString("- `POST /v1/cloudevents`, `POST /v1/jobs/dispatch` — CloudEvents v1.0 / Eventarc receiver & Cloud Tasks REST v2 dispatcher\n")
	b.WriteString("- `POST /v1/migrations/run`, `POST /v1/sandboxes/{id}/anonymize` — Backup-verified online DDL migrations & PII-safe sandbox anonymizer\n")
	b.WriteString("- `POST /v1/federated/query`, `GET /v1/finops/attribution`, `GET /v1/advisors/indexes`, `POST /v1/admin/reload` — BigQuery federated bridge, FinOps attribution, Index Advisor & zero-downtime key rotation\n")
	b.WriteString("- `GET /.well-known/oauth-protected-resource` — MCP 2026 RFC 9728 OAuth 2.1 metadata\n")
	b.WriteString("- `GET /v1/approvals/{id}/card?format=slack|github|elicitation`, `POST /v1/approvals/callback` — ChatOps & MCP Elicitation approvals\n")
	b.WriteString("- `POST /mcp` — Streamable HTTP MCP 2026 JSON-RPC 2.0 (`tools/*`, `resources/*`, `prompts/*`, `tasks/*`, stateless `Mcp-Method`/`Mcp-Name` headers)\n")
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
