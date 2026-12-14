# Changelog

All notable changes to `cloudsql-edge` are documented in this file.

## [4.0.0] — Multi-Cloud (AWS/Azure), Polyglot Engines (Redis/DocStore/OLAP) & Zero-CLI Importable ADK

### Added
- **Zero-CLI Importable Google ADK Library (Python, Go & TypeScript):**
  - Python `CloudSQLEdge.embedded(...)` (`EmbeddedEdgeRuntime`), `CloudSQLEdgeToolset` (Google ADK `BaseToolset` + `ToolContext.state` extraction), `CloudSQLEdgePlugin`, `create_data_agent`, and pure-Python `generate_aws_rds_iam_token` + `fetch_azure_entra_db_token`.
  - Go importable `pkg/edge` (`edge.Open`, `edge.OpenEmbeddedMock`) and `pkg/adk` (`adk.NewToolset`) — embed the entire control plane in Go without running a CLI binary.
  - TypeScript `@cloudsql/adk` (`CloudSQLEdgeToolset`, `createCloudSQLToolset`) and v4.0 polyglot methods on `@cloudsql/edge`.
- **Native Multi-Cloud Provider Support (GCP + AWS + Azure):**
  - Pure-Go AWS RDS/Aurora IAM SigV4 token signer (`BeforeConnect`), Azure Entra ID / Managed Identity DB token provider (`postgres`, `mysql`, `sqlserver` `NewAccessTokenConnector`), AWS Cognito / ALB (`X-Amzn-Oidc-Data`) & Azure Entra ID RS256/ES256 JWKS auth (`internal/auth/jwks.go`), AWS Secrets Manager & Azure Key Vault rotation (`internal/multicloud/secrets.go`), and AWS RDS Snapshot + Azure Flexible Server backup verifiers (`internal/migrate/multicloud_backup.go`).
- **Governed Polyglot Data Plane:**
  - **Redis / Valkey / Memorystore / ElastiCache / Azure Cache (`internal/kv`, `/v1/kv/*`, `cloudsql_kv_*`):** Mandatory `tenant:<id>:*` prefix isolation, blocked dangerous commands (`FLUSHALL`, `KEYS`, `CONFIG`, `EVAL`), bounded `SCAN`, dry-run preview, PII scrubbing, and RESP2 TCP/TLS + mock backends.
  - **Document Store — Firestore / MongoDB Data API / Cosmos DB (`internal/docstore`, `/v1/docs/*`, `cloudsql_doc_*`):** Mandatory server-side `tenant_id` overwrite, NoSQL injection blocker (`$where`, `$function`, top-level `$or`), collection allowlist, PII redaction, and dry-run mutations.
  - **ClickHouse / Multi-Cloud OLAP (`internal/olap`, `/v1/olap/query`, `cloudsql_olap_query`):** Read-only SQL validation, verified `param_tenant_id` injection, byte/row caps, and FinOps attribution.
- **Enterprise Defense, Polyglot Enrichment & Self-Healing ADK:**
  - **RLS Posture Audit & Schema Drift Guard (`cloudsql-edge rls-audit`, `GET /v1/schema/rls-audit`, `GET /v1/schema/drift`, `cloudsql_rls_audit`):** Inspects Postgres `pg_class`/`pg_policies` for multi-tenant tables missing `ENABLE`/`FORCE ROW LEVEL SECURITY`, emits copy-pasteable remediation DDL, and tracks structural/RLS schema drift against golden baselines.
  - **Behavioral Anomaly & Data-Exfiltration Tripwire (`guardrails.tripwire`, `GET /v1/security/tripwire`, `POST /v1/security/tripwire/unblock`):** Automatically quarantines (`403 AGENT_QUARANTINED`) or downgrades to read-only any agent exceeding sliding-window denial, PII-scraping, or row-exfiltration thresholds.
  - **Zero-Trust Ephemeral JIT Break-Glass Tokens (`POST /v1/tokens/jit`, `DELETE /v1/tokens/jit/{jti}`):** Ticket-bound (`ticket_id`), time-boxed, atomically single-use (`max_uses: 1`) or revocable JWTs (`401 TOKEN_EXHAUSTED_OR_REVOKED`).
  - **Cross-Engine Polyglot Enrichment Join (`POST /v1/polyglot/join`, `cloudsql_polyglot_join`):** Executes one read-only SQL query and enriches each row from Redis/Valkey KV and/or Firestore/MongoDB DocStore under unified tenant isolation & PII redaction.
  - **Adaptive Result Summarizer + Vega-Lite/Mermaid Charts (`POST /v1/results/summarize`, `cloudsql_summarize_query`) & Self-Healing SQL Loop (`safe_query` / `adk.Toolset.SafeQuery`):** Auto-fixes trailing `;`, dialect placeholders, unbounded `SELECT`, suggests schema column typos, and synthesizes column distributions + Vega-Lite v5 & Mermaid `xychart-beta` specs.
  - **Full Multi-Cloud & Polyglot Wiring:** Background secret rotation switches automatically across GCP/AWS/Azure (`internal/multicloud/watcher.go`), `migrate.NewRunner` auto-selects Cloud SQL/AWS RDS/Azure backup verifiers, 2-phase human approvals gate KV & DocStore mutations when enabled, A2A exposes `kv_inspector`/`docstore_researcher`/`olap_analyst` skills, and `cloudsql-edge eval` red-teams SQL + Redis + DocStore + OLAP (12/12 cases).

## [3.0.0] — Google Cloud Agentic & Enterprise Infrastructure Platform

### Added
- **Native Google Agent2Agent (`A2A`) Protocol:** `GET /.well-known/agent.json` Agent Card + `POST /a2a` (`tasks/send`, SSE `tasks/sendSubscribe`, `tasks/get`, `tasks/cancel`).
- **Managed Agent Memory Bank & ADK Session Persistence:** Tenant-isolated Working/Episodic/Semantic memory (`/v1/memory/*`, `cloudsql_memory_put|search|forget`) with exponential recency decay and PII/prompt-injection poisoning scrub, plus `/v1/sessions/*` and Python ADK `CloudSQLEdgeSessionService` & `CloudSQLEdgeMemoryService`.
- **Tenant-Isolated Vector Semantic Cache:** Cosine-similarity RAG cache (`cache.semantic`, `X-CloudSQL-Cache: SEMANTIC_HIT`, `X-CloudSQL-Semantic-Score`).
- **Google Cloud IAP ES256 JWT Verification (`X-Goog-IAP-JWT-Assertion`):** Real ECDSA P-256 JWKS verification mapping Google identity claims straight into Cloud SQL RLS `SET LOCAL`.
- **Zero-Downtime Hot-Reload & Secret Manager Rotation:** Thread-safe dual-key rotation via `SIGHUP`, `POST /v1/admin/reload`, and public Google Secret Manager REST v1 polling (`internal/gcp/secretmanager.go`).
- **Multi-Read-Replica Lag-Weighted Pool:** `read_replica_instances` / `read_replica_dsns` with live `ReplicaLagMS` + EWMA latency scoring and circuit breaking (`internal/db/replica_pool.go`).
- **CloudEvents v1.0 / Eventarc & Cloud Tasks REST v2 Dispatcher:** Binary/structured CloudEvents receiver (`POST /v1/cloudevents`), Eventarc CDC emitter, and async job enqueue (`POST /v1/jobs/dispatch`).
- **Backup-Verified Online Migration Runner:** `cloudsql-edge migrate` & `POST /v1/migrations/run` verifying Cloud SQL `sqladmin/v1` backups & PITR, blocking non-`CONCURRENTLY` index lock hazards, and applying `SET LOCAL lock_timeout`.
- **Federated Cloud SQL ↔ BigQuery Bridge:** Governed read-only `POST /v1/federated/query` & `cloudsql_federated_query` with verified `@tenant_id` parameter injection and `maximumBytesBilled` caps.
- **Agentic FinOps & Chargeback Attribution:** `GET /v1/finops/attribution?format=json|csv&group_by=tenant|principal|workflow` & `cloudsql_finops_report` tracking `X-CloudSQL-Workflow-Id` costs and cache savings.
- **PII-Safe Synthetic Seed Generator & PITR Sandbox Anonymizer:** FK-topologically-ordered `cloudsql-edge seed` + sandbox-only (`sbx_*`) `POST /v1/sandboxes/{id}/anonymize`.
- **Google Cloud DLP Adapter & Index Recommendation Engine:** Optional Cloud DLP REST v2 `content:deidentify` + `GET /v1/advisors/indexes` & `cloudsql_recommend_indexes` synthesizing `CREATE INDEX CONCURRENTLY` DDL.

## [2.0.0] — MCP 2026, Auto-GraphQL, Live Postgres CDC, Eval Harness & Governed PG Wire

### Added
- **MCP 2026 OAuth 2.1 Resource Server (`RFC 9728` + `RFC 8707`):** `GET /.well-known/oauth-protected-resource`, `WWW-Authenticate` discovery headers on `401`, and strict `aud` validation (`--aud` on `token mint`).
- **Full MCP 2026 Primitives (`2026-07-28`):** `resources/list`, `resources/templates/list`, `resources/read`, curated DBA/analyst `prompts/list` & `prompts/get`, durable async `tasks/create|get|list|cancel`, stateless `Mcp-Method`/`Mcp-Name` headers, and Slack/GitHub/MCP Elicitation approval cards (`GET /v1/approvals/{id}/card`, `POST /v1/approvals/callback`).
- **Live Postgres `LISTEN/NOTIFY` & CDC Bridge:** Fans out normalized row changes to tenant-scoped SSE subscribers, HTTP webhooks, and Google Cloud Pub/Sub REST topics (`internal/realtime/cdc.go`).
- **Auto-Generated GraphQL Endpoint (`POST /v1/graphql`):** Zero-dep parser, depth/complexity limits, introspection, Relay cursor connections, FK-batched DataLoader joins, and RLS/DDM-protected mutations (`internal/graphql/engine.go`).
- **Live Schema Codegen:** `cloudsql-edge codegen --from-live --lang ts|drizzle|python|openapi`.
- **NL2SQL & Security Red-Team Eval Harness:** `cloudsql-edge eval --suite ...` (`internal/evals/runner.go`, `examples/evals/cloudsql-eval-suite.yaml`).
- **Role/Claim-Conditional Dynamic Data Masking (DDM):** `when:` expressions on `guardrails.pii.columns`.
- **EXPLAIN Plan Regression & Drift Monitor:** `GET /v1/plans/regressions`, advisor integration, MCP resource `cloudsql://plans/regressions`, and `cloudsql-edge gate --baseline plans.json`.
- **Per-Tenant Concurrency Bulkheads & Load Shedding:** `503 BULKHEAD_EXHAUSTED` + `Retry-After` + Prometheus counter.
- **OTLP/HTTP JSON Trace Exporter & Batched BigQuery Audit Sink:** Zero-dep `OTLPHTTPSpanExporter` (`OTEL_EXPORTER_OTLP_ENDPOINT`) + `BatchedBigQuerySink` (`audit.bigquery_table`).
- **Governed PostgreSQL v3 Wire-Listener (`--pg-wire-listen :5432`):** Standard Postgres wire access inheriting Auth, RLS, ABAC, Quotas, conditional DDM, and immutable audit logging (`internal/pgwire/server.go`).

## [1.0.0] — Enterprise & Agentic Platform

### Added
- **Post-Approval 1-Click Revert:** Optional `pre_image_sql` capture and atomic `revert_sql` rollback via `POST /v1/approvals/{id}/revert` and MCP `cloudsql_revert_approval`.
- **Ephemeral Cloud SQL PITR Sandboxes:** TTL-bounded Point-in-Time-Recovery clones via public `sqladmin/v1` (`GET/POST /v1/sandboxes`, `DELETE /v1/sandboxes/{id}`, MCP `cloudsql_create_sandbox` / `cloudsql_delete_sandbox`).
- **Cumulative Agent Cost & Row-Scan Quotas:** Per-principal/tenant sliding-window budgets (`429 AGENT_QUOTA_EXCEEDED`).
- **Policy-as-Code ABAC & Change Windows:** Declarative `guardrails.abac_rules` over `kind`, `channel`, `database`, `tenant`, `sub`, `hour_utc`, `weekday_utc`, `read_only`, and `attr.*`.
- **1-Call Server-Side Text-to-Hybrid-RAG:** Raw `query_text` embedding via Gemini `text-embedding-004` (plus offline `mock` embedder) in `/v1/vector/search` and `cloudsql_semantic_search`.
- **Verified Semantic Metrics Layer:** Governed read-only KPIs (`GET /v1/metrics-catalog`, `POST /v1/metrics-catalog/{name}/query`, MCP `cloudsql_query_metric`).
- **RYOW Bookmarks & Replica-Lag Circuit Breaker:** `X-CloudSQL-Bookmark` consistency stickiness and `max_replica_lag_ms` primary fallback (`X-CloudSQL-Route-Reason`).
- **Distributed Memorystore Redis/Valkey L2 SWR Cache:** Zero-dependency RESP2 backend with Pub/Sub tag invalidation.
- **OpenTelemetry W3C Tracing & SIEM Audit Webhook:** SDK `TracerProvider` initialization, W3C `traceparent` propagation, and async HTTP SIEM collector (`audit.webhook_url`).
- **Multi-Instance / Multi-Database Routing:** Named `databases:` profiles + JWT `allowed_databases` (`--allowed-db` on `token mint`) across PostgreSQL, MySQL, and **SQL Server** (`go-mssqldb`).
- **Tenant-Scoped Realtime SSE Push:** `GET /v1/events` and `POST /v1/events/publish` with channel allowlists and subscriber caps.
- **Auto-Generated REST CRUD Layer:** Allowlisted `GET/POST /v1/rest/{entity}` and `GET/PATCH/DELETE /v1/rest/{entity}/{id}`.
- **Drop-In WebSocket Wire Driver (`@cloudsql/pg-ws`):** `node-postgres` compatible `Client` & `Pool` shim.
- **PR SQL Regression Gate (`cloudsql-edge gate` & `action.yml`):** Automated SQL safety linting in CI with Markdown PR comments.
- **Strict YAML Validation (`KnownFields(true)`):** Catches config typos immediately at startup / `validate-config`.
- **Local Real-DB Compose Stack & Examples:** `docker-compose.yml` (Postgres 16 + `pgvector` + Redis + `cloudsql-edge`), `SECURITY.md`, `CONTRIBUTING.md`, SDK READMEs, and runnable `examples/`.

## [0.6.0] — Multi-Replica Approvals, Streaming, Linter & Forensics
- Multi-replica Cloud SQL `_cloudsql_edge_approvals` table with HMAC-SHA256 `approval_token` verification.
- NDJSON streaming (`POST /v1/query/stream`), static SQL linter (`POST /v1/sql/lint`, `cloudsql_lint_sql`), and `block_unfiltered_writes`.
- Immutable audit log (`GET /v1/audit`), SQL fingerprint telemetry (`GET /v1/stats/queries`), and `GET /v1/capabilities`.
- `docs/WHAT_IT_SOLVES.md` and 1080p narrated explainer media (`docs/media/cloudsql-edge-explainer.{mp4,m4a}`).

## [0.2.0 – 0.5.0] — Agentic Control Plane
- JWT→RLS `SET LOCAL` + server-injected authenticated MCP parameters.
- Transactional Dry-Run Sandbox (`BEGIN ... ROLLBACK`) + 2-Phase Human Approvals.
- Middleware PII redaction (`deny`/`mask`/`hash` + regex scrubbing) + `<untrusted_database_rows>` XML fencing.
- Pre-Flight `EXPLAIN` Cost Gate (`422 QUERY_COST_EXCEEDED`).
- Token-budgeted semantic schema search (`cloudsql_search_schema`), compact Markdown tables, `pgvector` hybrid RAG, live DB advisors, regional SWR cache + singleflight, `init`, `codegen`, local `/studio`, `@cloudsql/ai-sdk`, and `sdk/python`.

## [0.1.0] — Core Serverless Data API
- Go Cloud Run gateway backed by `cloud-sql-go-connector` (HTTP `/v1/query`, `/v1/batch`, `/v1/tx/*`, `/v1/ws`, `/mcp`, `/openapi.json`, `/llms.txt`, `/metrics`).
- TypeScript packages `@cloudsql/edge`, `@cloudsql/drizzle`, `@cloudsql/prisma-adapter`, Terraform & Cloud Run deployment templates.
