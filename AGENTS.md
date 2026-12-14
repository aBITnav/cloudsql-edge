# AGENTS.md — AI Coding Agent Guide for `cloudsql-edge`

This repository implements **`cloudsql-edge`**: an open-source, enterprise-ready serverless HTTP Data API, Auto-REST CRUD engine, Realtime SSE broker, WebSocket wire tunnel, and **Agentic MCP Control Plane** for **Google Cloud SQL** (PostgreSQL, MySQL & SQL Server), paired with zero-dependency TypeScript Edge SDKs (`@cloudsql/edge`, `@cloudsql/pg-ws`, `@cloudsql/drizzle`, `@cloudsql/prisma-adapter`, `@cloudsql/ai-sdk`), a zero-dependency Python SDK (`sdk/python`) for Google ADK & LangGraph, and a GitHub Action PR SQL Regression Gate (`action.yml`).

## Repository Map

- `pkg/edge/` & `pkg/adk/` — **Zero-CLI Importable Go Library & Go ADK Toolset** (`edge.Open`, `edge.OpenEmbeddedMock`, `adk.NewToolset`, `adk.Tool.Execute`) for embedding SQL, Redis/KV, DocStore, OLAP, Memory & FinOps directly in Go apps & agents without spawning a CLI binary.
- `internal/multicloud/` — Pure-Go AWS RDS/Aurora IAM SigV4 token signer (`aws_rds.go`), Azure Entra ID / Managed Identity DB token provider (`azure_entra.go`), and AWS Secrets Manager / Azure Key Vault zero-downtime key rotation (`secrets.go`).
- `internal/auth/jwks.go` — Generic multi-cloud RS256/ES256 OIDC JWKS verifier for AWS Cognito, AWS ALB (`X-Amzn-Oidc-Data`), Azure Entra ID (`tid` → `tenant_id`), Auth0, Okta, and GitHub Actions.
- `internal/kv/` — Governed Redis / Valkey / Memorystore / ElastiCache / Azure Cache engine (RESP2 TCP/TLS + mock) with mandatory `tenant:<id>:*` prefix isolation, blocked dangerous commands (`FLUSHALL`/`KEYS`/`CONFIG`/`EVAL`), bounded `SCAN`, dry-run, and PII scrubbing.
- `internal/docstore/` — Governed Document Store engine (Firestore REST v1, MongoDB Data API HTTP, Cosmos, Mock) with mandatory server-side `tenant_id` overwrite, NoSQL injection blocker (`$where`/`$function`/`$or`), collection allowlist, and PII redaction.
- `internal/polyglot/` — Cross-engine SQL + Redis/Valkey KV + Firestore/MongoDB DocStore enrichment joiner (`POST /v1/polyglot/join`, `cloudsql_polyglot_join`).
- `internal/schema/drift.go` & `summarizer.go` — Live RLS Posture Audit (`cloudsql-edge rls-audit`), golden-baseline Schema Drift Detector, and deterministic Adaptive Result Summarizer + Vega-Lite/Mermaid chart generator.
- `internal/guardrails/tripwire.go` & `internal/auth/jit.go` — Behavioral Anomaly & Exfiltration Agent Firewall (`AGENT_QUARANTINED`) and zero-trust ticket-bound single-use JIT break-glass tokens.
- `internal/olap/` — Governed ClickHouse HTTP / Multi-Cloud OLAP SQL engine with read-only validation, `param_tenant_id` injection, and byte/row caps.
- `cmd/cloudsql-edge/` — Single-binary Go CLI (`serve --pg-wire-listen` + `SIGHUP` hot-reload, `token mint --aud --attr --allowed-db`, `token verify`, `codegen --from-live --lang ts|drizzle|python|openapi`, `init`, `gate --baseline`, `eval --suite`, `migrate --verify-backup`, `seed`, `validate-config`, `version`).
- `internal/a2a/` — Native Google Agent2Agent (`A2A`) protocol specialist data agent (`GET /.well-known/agent.json`, `POST /a2a` with `tasks/send` and SSE `tasks/sendSubscribe`).
- `internal/memory/` — Tenant-isolated Working/Episodic/Semantic Agent Memory Bank (time-decay hybrid retrieval + PII/prompt-injection poisoning scrub) & ADK Session persistence.
- `internal/cache/semantic.go` — Tenant-isolated cosine-similarity Semantic Cache (`X-CloudSQL-Cache: SEMANTIC_HIT`).
- `internal/auth/iap.go` — Cryptographic Google Cloud IAP ES256 (`X-Goog-IAP-JWT-Assertion`) verifier → automatic RLS claims, plus thread-safe dual-key `SwapSigningKeys`/`RotateSigningKey`.
- `internal/db/replica_pool.go` — Multi-Read-Replica lag-weighted + EWMA-latency pool router with automatic circuit breaking.
- `internal/gcp/` — Public GCP REST v1/v2 adapters: Secret Manager rotation watcher (`secretmanager.go`), CloudEvents v1.0 / Eventarc (`cloudevents.go`), Cloud Tasks REST v2 dispatcher (`cloudtasks.go`), Federated BigQuery bridge (`bigquery_fed.go`), and Cloud DLP `content:deidentify` (`dlp.go`).
- `internal/migrate/` — Cloud SQL `sqladmin/v1` backup-verified, lock-timeout-bounded online migration runner (`cloudsql-edge migrate`, `POST /v1/migrations/run`).
- `internal/finops/` — Agentic FinOps cost & cache-savings attribution by tenant, principal, or `X-CloudSQL-Workflow-Id` (JSON/CSV).
- `internal/seed/` — FK-topologically-ordered synthetic seed generator (`cloudsql-edge seed`) & sandbox-only (`sbx_*`) PII anonymizer.
- `internal/guardrails/indexadvisor.go` — Synthesizes `CREATE INDEX CONCURRENTLY` DDL from FKs, slow queries, and plan regressions.
- `internal/graphql/` — Zero-dep auto-generated GraphQL parser, depth/complexity validator, Relay cursor pagination, FK-batched DataLoader joins, introspection, and mutations (`POST /v1/graphql`).
- `internal/evals/` — Declarative YAML NL2SQL execution-accuracy & RLS/PII/guardrail red-team eval runner (`cloudsql-edge eval`).
- `internal/pgwire/` — Governed PostgreSQL v3.0 wire-protocol frontend listener (`--pg-wire-listen :5432`) routing legacy `psql`/BI clients through Auth, RLS, ABAC, Quotas, conditional DDM, and Audit logging.
- `internal/approvals/chatops.go` — Slack Block Kit, GitHub Markdown, and MCP 2026 Elicitation (`elicitation/create`) approval cards + `/v1/approvals/callback`.
- `internal/guardrails/planmonitor.go` — Baseline `EXPLAIN` plan drift & `Seq Scan` regression monitor (`GET /v1/plans/regressions`).
- `internal/httpapi/bulkhead.go` — Per-tenant & global concurrency bulkheads with `503` + `Retry-After` load shedding.
- `internal/observability/otlp.go` & `internal/audit/bigquery_sink.go` — Zero-dep OTLP/HTTP JSON trace exporter & batched BigQuery `tabledata.insertAll` audit sink.
- `internal/realtime/cdc.go` — Live Postgres `LISTEN/NOTIFY` & WAL CDC bridge fanning out to SSE, HTTP webhooks, and Google Cloud Pub/Sub REST.
- `internal/config/` — YAML + `${ENV}` expansion + strict startup validation (multi-DB `databases`, RLS, RYOW, Cost Gate, Quotas, ABAC, PII, Approvals, Memory/Redis SWR Cache, `pgvector` + Embedder, Semantic Metrics, PITR Sandboxes, Realtime SSE, Auto-REST CRUD, OTel Tracing, SIEM Audit Webhook, MCP, pool-safe `QueryExecMode`).
- `internal/auth/` — Zero-trust authentication: HS256 scoped JWTs with multi-key rotation (`kid`), signed `attrs`, & `allowed_databases`, Google OIDC ID tokens (`idtoken`), constant-time SHA-256 static API keys, and `ResolveRLSSessionVars()`.
- `internal/guardrails/` —
  - `sqlpolicy.go`: Lexical SQL scanner (quotes, `$$...$$`, nested `/* */`) blocking stacked queries, DDL, unfiltered writes, write CTEs in read-only mode, `SELECT INTO`, and `EXPLAIN ANALYZE`.
  - `linter.go`: Static SQL safety & performance linter powering `/v1/sql/lint`, `cloudsql_lint_sql`, and `cloudsql-edge gate`.
  - `costgate.go`: Pre-flight `EXPLAIN (FORMAT JSON)` cost & row-scan circuit breaker (`422 QUERY_COST_EXCEEDED`).
  - `quota.go`: Sliding-window cumulative per-principal/tenant DB cost & row-scan budgets (`429 AGENT_QUOTA_EXCEEDED`).
  - `abac.go`: Policy-as-code ABAC & UTC change-window expression evaluator.
  - `redactor.go`: Column-level PII policies (`deny` / `mask` / `hash`), compiled pattern scrubbing (SSN, Luhn cards, JWT, GCP/AWS keys), and `<untrusted_database_rows>` XML prompt-injection fencing.
- `internal/db/` — Unified `Engine` interface (`postgres.go`, `mysql.go`, `sqlserver.go`, `mock.go`) plus `router.go` (multi-instance routing, RYOW bookmarks `X-CloudSQL-Bookmark`, and `ReplicaLagMS` primary fallback).
- `internal/approvals/` — Multi-replica 2-phase human-in-the-loop approval store (`memory` or Cloud SQL `_cloudsql_edge_approvals` table) with HMAC-SHA256 `approval_token`, pre-image capture, and **1-click post-approval revert** (`POST /v1/approvals/{id}/revert`).
- `internal/sandbox/` — TTL-bounded ephemeral Cloud SQL PITR clone manager using public `google.golang.org/api/sqladmin/v1` `Instances.Clone` / `Instances.Delete` + offline `MockCloner` + background TTL reaper.
- `internal/metricslayer/` — Verified read-only semantic business KPI catalog (`GET /v1/metrics-catalog`, `POST /v1/metrics-catalog/{name}/query`, `cloudsql_query_metric`).
- `internal/vector/` — Server-side text embedder (`GeminiEmbedder` for `text-embedding-004` + deterministic `MockEmbedder`) enabling 1-call `query_text` hybrid RAG.
- `internal/realtime/` — Tenant-isolated Realtime SSE fan-out broker (`GET /v1/events`, `POST /v1/events/publish`) with channel allowlists and subscriber caps.
- `internal/schema/` — Lazily-refreshed semantic schema index with BM25 keyword ranking, 1-hop FK graph traversal, compact DDL rendering, and compact Markdown table formatting (`FormatCompactResult`).
- `internal/cache/` — Tenant-isolated regional SWR LRU cache with singleflight coalescing, tag invalidation, and zero-dep RESP2 Memorystore Redis/Valkey L2 backend (`redis_backend.go`).
- `internal/audit/` — Immutable secret-free ring-buffer audit log, SQL fingerprint & per-tenant telemetry, optional JSONL file sink, and async SIEM HTTP webhook collector.
- `internal/observability/` — OpenTelemetry W3C `traceparent` tracing (`tracing.go`) + Prometheus metrics (`metrics.go`).
- `internal/tx/` — Pinned HTTP transaction manager with principal ownership isolation & idle/max-lifetime reaping.
- `internal/ws/` — Authenticated binary WebSocket-to-Cloud-SQL wire tunnel (`GET /v1/ws`).
- `internal/httpapi/` — HTTP server, Auto-REST CRUD (`restcrud.go`), v1.0 platform handlers (`v10_handlers.go`), OpenAPI 3.1, and live `/llms.txt`.
- `internal/mcp/` — Streamable HTTP MCP JSON-RPC 2.0 server (`POST /mcp`).
- `internal/studio/` — Embedded dev-only browser UI (`GET /studio`, strictly disabled in `production`).
- `packages/edge`, `packages/adk`, `packages/pg-ws`, `packages/drizzle`, `packages/prisma-adapter`, `packages/ai-sdk` — Zero-Node-dependency WinterCG TypeScript SDKs & `@cloudsql/adk` Toolset.
- `sdk/python/` — Zero-dependency Python 3.10+ importable ADK library (`CloudSQLEdge.embedded(...)`, `CloudSQLEdgeToolset`, `CloudSQLEdgePlugin`, `create_data_agent`, pure-Python AWS RDS SigV4 + Azure Entra ID token generators, in-process SQL/KV/DocStore/OLAP runtime, and `CloudSQLEdgeClient`).
- `action.yml` — Composite GitHub Action for PR SQL Regression Gating.

## Build, Test & Local Verification Commands

```bash
# Go vet + race-detector tests (100% offline)
go vet ./...
go test -race -count=1 ./...

# Python SDK tests
PYTHONPATH=sdk/python python3 -m unittest discover -s sdk/python/tests -v

# Build binary & verify CLI subcommands
make build
CLOUDSQL_EDGE_SIGNING_SECRET="0123456789abcdef0123456789abcdef" \
  ./bin/cloudsql-edge validate-config --config=cloudsql-edge.example.yaml
./bin/cloudsql-edge codegen --from-live --engine mock --lang drizzle
./bin/cloudsql-edge eval --suite examples/evals/cloudsql-eval-suite.yaml --markdown
./bin/cloudsql-edge gate --files "migrations/*.sql" --dialect postgres --fail-on error --markdown
./bin/cloudsql-edge init --client antigravity --url http://localhost:8080 --out-dir /tmp/test-init

# Run offline local gateway + Dev Studio
./bin/cloudsql-edge serve --engine=mock --allow-insecure-dev --studio --addr=:8080
```

## Security & Architecture Invariants (Do Not Violate)

1. **Never bypass `guardrails.Validate`, ABAC, or Quotas**: Every SQL path MUST validate SQL, ABAC rules, and quotas before touching the DB engine.
2. **Never leak RLS session variables**: Postgres RLS MUST use transaction-local `SELECT set_config($1, $2, true)` inside an explicit transaction.
3. **Never expose `param.Source` authenticated parameters to LLMs**: Claim-injected parameters MUST be stripped from MCP `tools/list` and `/v1/metrics-catalog` and bound exclusively from verified JWT/OIDC claims.
4. **Never share cache keys or SSE events across tenants**: `cache.BuildKey` and `realtime.Broker.Publish` MUST enforce tenant isolation.
5. **Never bypass `Principal.CanAccessDatabase()` or REST entity allowlists**: Multi-DB requests and `/v1/rest/{entity}` endpoints MUST strictly enforce allowlists and parameterized SQL.
6. **Never enable `/studio` or `allow_insecure_dev` in `production`**: Enforced by `Config.Validate()`.
7. **Preserve `http.Hijacker` and `http.Flusher` on HTTP middleware wrappers** so `GET /v1/ws`, `POST /v1/query/stream`, and `GET /v1/events` continue to work.
