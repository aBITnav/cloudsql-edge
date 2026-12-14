# Changelog

All notable changes to `cloudsql-edge` are documented in this file.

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
