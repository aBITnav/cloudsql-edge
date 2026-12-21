# cloudsql-edge

**Multi-Cloud (Google Cloud SQL, AWS RDS/Aurora, Azure SQL/Postgres) & Polyglot (SQL, Redis/Valkey, Firestore/MongoDB, ClickHouse, BigQuery) Serverless Data API, MCP 2026 & A2A Control Plane, and Zero-CLI Importable Google ADK Library.**

[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)
[![Go 1.27+](https://img.shields.io/badge/Go-1.27+-00ADD8?logo=go&logoColor=white)](go.mod)
[![Cloud SQL](https://img.shields.io/badge/Google%20Cloud-Cloud%20SQL-4285F4?logo=google-cloud&logoColor=white)](https://cloud.google.com/sql)
[![MCP Ready](https://img.shields.io/badge/MCP-Streamable%20HTTP-10b981.svg)](#feature-matrix-v01--v10-enterprise-platform)

> **Explainer Media:** Watch the 1080p narrated walkthrough at [`docs/media/cloudsql-edge-explainer.mp4`](docs/media/cloudsql-edge-explainer.mp4) or listen to the standalone audio overview at [`docs/media/cloudsql-edge-explainer.m4a`](docs/media/cloudsql-edge-explainer.m4a). Deep-dive engineering breakdown: [`docs/WHAT_IT_SOLVES.md`](docs/WHAT_IT_SOLVES.md).

---

## What Problems Does `cloudsql-edge` Solve?

Teams connecting **Edge/Serverless apps** (Cloudflare Workers, Vercel Edge, Deno, Bun, Cloud Run) and **Production AI Agents** (MCP, Google ADK, LangGraph, Vercel AI SDK, Antigravity, Cursor, Claude Code) to Google Cloud SQL hit the exact same set of production walls. `cloudsql-edge` solves **all of them** inside a single distroless Cloud Run binary:

| Real-World Problem (Stack Overflow & Production Post-Mortems) | Before `cloudsql-edge` | With `cloudsql-edge` |
| :--- | :--- | :--- |
| **Edge isolates cannot hold TCP pools or run `cloud-sql-proxy`** | Cloudflare Workers & Vercel Edge crash or cause `"too many connections"` storms when scaling to 100+ instances. | Stateless HTTPS JSON (`/v1/query`, `/v1/batch`, `/v1/query/stream`), **Auto-REST CRUD** (`/v1/rest/{entity}`), and **Drop-In WebSocket Wire Driver** (`@cloudsql/pg-ws` over `/v1/ws`) backed by bounded `cloud-sql-go-connector` pools (Postgres, MySQL, **SQL Server**). |
| **Cross-region latency, stampedes & stale reads after writes** | Hot reads round-trip across continents; read replicas serve stale data immediately after writes or during lag spikes. | Tenant-scoped **SWR Cache + Singleflight** (in-memory or **Memorystore Redis/Valkey L2**), **RYOW Consistency Bookmarks** (`X-CloudSQL-Bookmark`), and **Replica-Lag Circuit Breaker** (`max_replica_lag_ms`). |
| **Multi-tenant RLS pool leakage & shared MCP credentials** | `SET app.tenant_id` leaks across pooled requests; a prompt-injected agent (`OR 1=1`) dumps all tenants' rows. | Verified JWT `attrs` / OIDC claims injected per-transaction via `SELECT set_config($1, $2, true)` (`SET LOCAL`) + server-injected MCP params (`source: "claim.tenant_id"`) + **Policy-as-Code ABAC & Change Windows**. |
| **AI agent context-window bloat, KPI drift & SQL hallucinations** | Dumping 400 tables burns 30k+ tokens; two agents compute `"Net MRR"` with conflicting SQL. | **`cloudsql_search_schema`** (BM25 + 1-hop FK compact DDL), **Verified Semantic Metrics Layer** (`/v1/metrics-catalog`, `cloudsql_query_metric`), and compact Markdown tables (50%+ token savings). |
| **PII leaks, indirect prompt injection & runaway agent loops** | `SELECT *` leaks SSNs/keys; runaway agent loops hammer DB CPU and burn scan budgets. | Middleware **PII Redaction** (`deny`/`mask`/`hash` + pattern scrubber), `<untrusted_database_rows>` XML fence, **Pre-Flight `EXPLAIN` Cost Gate**, and **Cumulative Agent Cost & Row-Scan Quotas** (`429 AGENT_QUOTA_EXCEEDED`). |
| **Unsafe agent mutations & slow rollback on Cloud SQL** | No instant DB branching on Cloud SQL; approved agent writes are hard to undo cleanly. | **Transactional Dry-Run** (`BEGIN ... ROLLBACK`), **Multi-Replica 2-Phase Approvals** (`_cloudsql_edge_approvals` + HMAC token), **1-Click Post-Approval Revert** (`/v1/approvals/{id}/revert`), and **Ephemeral Cloud SQL PITR Sandboxes** (`/v1/sandboxes` via public `sqladmin/v1`). |
| **2-hop RAG glue code, missing realtime push & CI SQL regressions** | Agents call separate embedding APIs; edge apps poll for DB changes; PRs merge unfiltered `DELETE`s. | **1-Call Server-Side Text-to-Hybrid-RAG** (`query_text` via Gemini `text-embedding-004`), **Tenant-Scoped Realtime SSE** (`/v1/events`), **OpenTelemetry + SIEM Audit Webhooks**, and **`cloudsql-edge gate` GitHub Action** (`action.yml`). |

---

## Architecture: Defense-in-Depth Enterprise & Agentic Platform (v1.0)

```mermaid
flowchart TD
    Caller["Edge Workers · @cloudsql/pg-ws · Drizzle/Prisma · Auto-REST · SSE · MCP Agents (ADK/LangGraph/AI SDK)"]
    Auth["Zero-Trust Auth (HS256 JWT + attrs + allowed_databases / Google OIDC / API Keys) + OTel traceparent"]
    Cache["Tenant-Scoped SWR Cache (Memory or Memorystore Redis/Valkey L2) + Singleflight"]
    Gate["SQL Lexical Policy + ABAC Change Windows + Cumulative Quotas + EXPLAIN Cost Gate"]
    Router["Multi-DB Router (Postgres / MySQL / SQL Server) + RYOW Bookmarks + Replica-Lag Breaker"]
    Safe["Dry-Run Rollback · Multi-Replica Approvals + 1-Click Revert · Ephemeral PITR Sandboxes · Semantic KPIs"]
    DB["Google Cloud SQL Fleet (Primary · Read Replicas · pgvector · SQL Server · PITR Clones)"]
    Egress["PII Redactor + XML Prompt-Injection Fence + Compact Tables / NDJSON Stream / Realtime SSE"]
    Audit["Immutable Audit Log + SIEM Webhook + SQL Fingerprint Telemetry + OTel Spans + Prometheus"]

    Caller -->|"HTTPS / NDJSON / SSE / REST / MCP / WSS"| Auth
    Auth --> Cache
    Cache -->|"Miss"| Gate
    Gate --> Router
    Gate --> Safe
    Router --> DB
    Safe --> DB
    DB --> Egress
    Egress --> Caller
    Gate -.-> Audit
    Egress -.-> Audit
```

---

## Feature Matrix (v0.1 – v4.0 Multi-Cloud, Polyglot & Importable ADK Platform)

### What's New in v4.0 (Multi-Cloud AWS/Azure, Polyglot Redis/DocStore/OLAP & Zero-CLI Importable ADK)
- **Zero-CLI Importable Google ADK Library (Python, Go & TypeScript — NO CLI process needed!):**
  - **Python (`import cloudsql_edge`):** `CloudSQLEdge.embedded(...)` runs SQL guardrails, RLS tenant isolation, conditional PII/DDM, `SAVEPOINT` dry-runs, 2-phase approvals, Redis/Valkey KV, Document Store, ClickHouse OLAP, Agent Memory Bank, ADK Sessions, and FinOps **100% in-process** (with SQLite, DB-API 2.0 `psycopg`/`pymysql`, or live RESP2 Redis sockets!). Drop `CloudSQLEdgeToolset(edge)` or `create_data_agent(edge)` straight into Google ADK `LlmAgent` (auto-reads `ToolContext.state["tenant_id"]`) — or switch 1 line to `CloudSQLEdge.remote(url, token=...)`.
  - **Go (`import "github.com/aBITnav/cloudsql-edge/pkg/edge"` & `pkg/adk`):** Embed `edge.Open(ctx, opts)` + `adk.NewToolset(gw)` directly inside any Go app or Google ADK for Go agent without spawning a CLI binary.
  - **TypeScript (`@cloudsql/adk` + `@cloudsql/edge`):** `createCloudSQLToolset(client)` exposes all SQL, KV, DocStore, OLAP, Memory, and FinOps tools cleanly for TS ADK / Gemini SDK / Genkit agents.
- **Native Multi-Cloud Support (GCP + AWS + Azure):**
  - **AWS:** Pure-Go & pure-Python **AWS RDS/Aurora IAM SigV4** 15-min passwordless token signing (`BeforeConnect`), **AWS Cognito & ALB (`X-Amzn-Oidc-Data`) JWKS** verification, **AWS Secrets Manager** zero-downtime key rotation, and **AWS RDS Snapshot** pre-migration backup verification.
  - **Azure:** Pure-Go & pure-Python **Azure Entra ID / Managed Identity** token providers for Azure PostgreSQL/MySQL Flexible Server & Azure SQL (`NewAccessTokenConnector`), **Azure Entra ID RS256 JWKS** (`tid` → `tenant_id` RLS), **Azure Key Vault** rotation, and **Azure Flexible Server** backup verification.
- **Polyglot Governed Non-SQL Engines:**
  - **Governed Redis / Valkey / Memorystore / ElastiCache / Azure Cache (`/v1/kv/*`, `cloudsql_kv_*`):** Mandatory `tenant:<id>:*` prefix isolation, dangerous-command blocking (`FLUSHALL`, `KEYS`, `CONFIG`, `EVAL`, `SHUTDOWN`), bounded `SCAN`, dry-run preview, PII scrubbing, and real RESP2 TCP/TLS + mock backends.
  - **Governed Document Store — Firestore / MongoDB Data API / Cosmos DB (`/v1/docs/*`, `cloudsql_doc_*`):** Mandatory server-side `tenant_id` filter overwrite, NoSQL injection blocker (`$where`, `$function`, `$accumulator`, top-level `$or`), collection allowlist, PII redaction, and dry-run mutations.
  - **Governed ClickHouse / Multi-Cloud OLAP (`/v1/olap/query`, `cloudsql_olap_query`):** Read-only SQL validation, verified `param_tenant_id` injection, `max_bytes_to_read` cost caps, and FinOps attribution.
- **Enterprise Security & Agentic Intelligence (New!):**
  - **RLS Posture Audit & Schema Drift Guard (`cloudsql-edge rls-audit`, `GET /v1/schema/rls-audit`, `GET /v1/schema/drift`):** Inspects Postgres `pg_class`/`pg_policies` to catch multi-tenant tables missing `ENABLE`/`FORCE ROW LEVEL SECURITY` with instant remediation DDL and golden baseline drift tracking.
  - **Behavioral Anomaly & Exfiltration Tripwire (`guardrails.tripwire`, `GET /v1/security/tripwire`):** Automatically quarantines (`403 AGENT_QUARANTINED`) or downgrades to `read_only` any agent tripping guardrail denial, PII-scraping, or row-extraction spikes.
  - **Zero-Trust Ephemeral JIT Break-Glass Tokens (`POST /v1/tokens/jit`):** Mints short-lived, ticket-bound (`ticket_id`), atomically single-use (`max_uses: 1`) or revocable JWTs (`401 TOKEN_EXHAUSTED_OR_REVOKED`).
  - **Cross-Engine Polyglot Enrichment Join (`POST /v1/polyglot/join`, `cloudsql_polyglot_join`):** Joins Cloud SQL/RDS rows with Redis/Valkey KV keys and Firestore/MongoDB documents in a single tenant-isolated, PII-redacted call.
  - **Adaptive Summarizer + Vega-Lite/Mermaid Charts (`POST /v1/results/summarize`) & Self-Healing ADK SQL Loop (`safe_query` / `adk.Toolset.SafeQuery`):** Auto-fixes trailing `;`, dialect placeholders, and missing `LIMIT`, suggests schema column typos, and emits deterministic Vega-Lite v5 + Mermaid `xychart-beta` chart specs.

#### Quick Start: Importable ADK Mode (Zero CLI, Zero Server!)
```python
from cloudsql_edge import CloudSQLEdge, CloudSQLEdgeToolset, create_data_agent

# 1. Run completely in-process (zero CLI binary, zero sidecar!)
edge = CloudSQLEdge.embedded(
    engine="sqlite",            # or any DB-API connect_fn (Cloud SQL / AWS RDS SigV4 / Azure Entra ID)
    dsn=":memory:",
    default_tenant="acme",
    pii_columns={"email": "mask", "ssn": "deny"},
    require_approval_writes=True,
)

# 2. Drop directly into Google ADK LlmAgent (or use create_data_agent)
agent = create_data_agent(edge, model="gemini-2.5-flash", name="enterprise_data_agent")
# Or pass CloudSQLEdgeToolset(edge) into your own google.adk.agents.LlmAgent(tools=[...])!
```

### What's New in v3.0 (Google Cloud Agentic & Enterprise Infrastructure)
- **Native Google Agent2Agent (`A2A`) Protocol (`GET /.well-known/agent.json`, `POST /a2a`):** Exposes `cloudsql-edge` as a governed A2A specialist data agent (`tasks/send`, SSE `tasks/sendSubscribe`, `tasks/get`, `tasks/cancel`) delegable directly from Google ADK `RemoteA2aAgent` & Vertex AI Agent Engine.
- **Managed Agent Memory Bank & ADK Sessions (`/v1/memory/*`, `/v1/sessions/*`, `CloudSQLEdgeSessionService`, `CloudSQLEdgeMemoryService`):** Tenant-isolated Working/Episodic/Semantic memory with time-decay hybrid retrieval, automatic PII & prompt-injection poisoning scrub, and drop-in Python ADK services.
- **Tenant-Isolated Vector Semantic Cache (`cache.semantic`):** Serves conceptually identical repeat agent RAG queries (`cosine >= 0.95`) in `<2ms` (`X-CloudSQL-Cache: SEMANTIC_HIT`, `X-CloudSQL-Semantic-Score`) strictly within the caller's tenant boundary.
- **Google Cloud IAP ES256 JWT Verification → Automatic RLS (`auth.iap`):** Cryptographically verifies `X-Goog-IAP-JWT-Assertion` (ECDSA P-256 + cached Google IAP JWKS) and maps `email`/`hd`/`sub` directly into Cloud SQL `SET LOCAL` RLS & RYOW.
- **Zero-Downtime Hot-Reload & Secret Manager Dual-Key Rotation:** Live signing-key rotation via `SIGHUP`, `POST /v1/admin/reload`, or public Google Secret Manager REST v1 polling with dual-key overlap windows.
- **Multi-Read-Replica Lag-Weighted Pool (`read_replica_instances`):** Balances reads across N replicas using live `ReplicaLagMS` + EWMA latency scoring and automatic circuit-breaking fallback.
- **CloudEvents v1.0 / Eventarc & Cloud Tasks Async Dispatcher (`POST /v1/cloudevents`, `POST /v1/jobs/dispatch`):** Emits binary CloudEvents v1.0 from CDC to Eventarc, handles inbound Eventarc triggers, and queues durable retryable jobs via Google Cloud Tasks REST v2.
- **Backup-Verified Online Migration Runner (`cloudsql-edge migrate`, `POST /v1/migrations/run`):** Verifies automated backups & PITR via public `sqladmin/v1` (or triggers an on-demand pre-migration backup), catches non-`CONCURRENTLY` lock hazards, and enforces `SET LOCAL lock_timeout`.
- **Federated Cloud SQL ↔ BigQuery Bridge (`POST /v1/federated/query`, `cloudsql_federated_query`):** Read-only BigQuery REST v2 queries with `maximumBytesBilled` caps, verified `@tenant_id` parameter injection, and conditional PII DDM.
- **Agentic FinOps & Chargeback Attribution (`GET /v1/finops/attribution`, `cloudsql_finops_report`):** Tracks DB duration, rows scanned, embedding calls, cache savings, and estimated USD by `tenant`, `principal`, or `X-CloudSQL-Workflow-Id` (JSON & CSV export).
- **PII-Safe Synthetic Seed Generator & PITR Sandbox Anonymizer (`cloudsql-edge seed`, `POST /v1/sandboxes/{id}/anonymize`):** FK-topologically-ordered synthetic fixture generator + strict sandbox-only (`sbx_*`) in-place PII anonymizer (hard-refuses primary production DBs).
- **Google Cloud DLP Adapter & Index Recommendation Engine (`GET /v1/advisors/indexes`, `cloudsql_recommend_indexes`):** Pluggable Cloud DLP REST v2 `content:deidentify` for configurable sensitive infoTypes + synthesized `CREATE INDEX CONCURRENTLY` DDL recommendations.

### 0. Highlights from v2.0 (MCP 2026, GraphQL, CDC & Enterprise Governance)
- **MCP 2026 OAuth 2.1 Resource Server (`RFC 9728` + `RFC 8707`):** `GET /.well-known/oauth-protected-resource`, RFC 9728 `WWW-Authenticate` discovery headers, and strict `aud` resource-indicator binding (`--aud` on `token mint`).
- **Full MCP 2026 Primitives (`2026-07-28`):** `resources/list`, `resources/templates/list`, `resources/read` (`cloudsql://schema/{table}`, `cloudsql://metrics/{name}`, `cloudsql://plans/regressions`), curated DBA/analyst `prompts/*`, durable asynchronous **`tasks/*`** (`tasks/create`, `tasks/get`, `tasks/list`, `tasks/cancel`), stateless `Mcp-Method`/`Mcp-Name` headers, and **ChatOps / MCP Elicitation** approval cards (`GET /v1/approvals/{id}/card?format=slack|github|elicitation`, `POST /v1/approvals/callback`).
- **Auto-Generated GraphQL Endpoint (`POST /v1/graphql`):** Schema-driven queries, Relay cursor connections, DataLoader-style batched FK joins (zero N+1), introspection, depth/complexity caps, and mutations over allowlisted `rest.entities` with RLS & conditional DDM.
- **Live Postgres `LISTEN/NOTIFY` & WAL CDC Bridge:** Streams normalized DB row changes into tenant-scoped SSE subscribers, HTTP CDC webhooks, and Google Cloud Pub/Sub REST topics (`internal/realtime/cdc.go`).
- **Live Schema Codegen (`cloudsql-edge codegen --from-live --lang ts|drizzle|python|openapi`):** Generates Drizzle `pgTable` schemas, Python `TypedDict` models, TypeScript interfaces, and per-entity OpenAPI 3.1 docs.
- **Built-In NL2SQL & Security Red-Team Eval CLI (`cloudsql-edge eval --suite ...`):** Declarative YAML CI test harness verifying execution accuracy, RLS tenant isolation (`OR 1=1` red-teaming), conditional PII masking, and guardrail compliance (`examples/evals/cloudsql-eval-suite.yaml`).
- **Role/Claim-Conditional Dynamic Data Masking (DDM):** Add `when:` ABAC expressions directly on `guardrails.pii.columns` (e.g., `billing_admin` sees raw email while `support_l1` and MCP agents see masked email).
- **EXPLAIN Plan Regression & Drift Monitor (`GET /v1/plans/regressions`):** Detects cost spikes and `Index Scan` → `Seq Scan` regressions per SQL fingerprint, integrated with `/v1/advisors`, MCP resources, and `cloudsql-edge gate --baseline plans.json`.
- **Per-Tenant Concurrency Bulkheads & Load Shedding:** Caps `max_concurrent_per_tenant` / `max_global_inflight` with `503 BULKHEAD_EXHAUSTED` + `Retry-After` and Prometheus `cloudsql_edge_bulkhead_rejected_total`.
- **Turnkey OTLP/HTTP Trace Exporter & Batched BigQuery Audit Sink:** Zero-dep OTLP JSON span export (`OTEL_EXPORTER_OTLP_ENDPOINT`) + batched BigQuery `tabledata.insertAll` streaming (`audit.bigquery_table`).
- **Governed PostgreSQL v3 Wire-Listener (`--pg-wire-listen :5432`):** Legacy `psql`, Metabase, Tableau, and JDBC clients transparently inherit Cloud SQL Edge auth, RLS `SET LOCAL`, ABAC change windows, quotas, conditional DDM, and immutable audit logs.

### 1. Core Serverless Data API & Drivers
- **Multi-Protocol HTTP API:** `POST /v1/query`, `POST /v1/query/stream` (NDJSON), `POST /v1/batch` (atomic single-TX default), pinned HTTP transactions (`POST /v1/tx/{begin,id/query,id/commit,id/rollback}`), and binary WebSocket wire tunnel (`GET /v1/ws`).
- **Auto-Generated REST CRUD (`/v1/rest/{entity}`):** Opt-in allowlisted table CRUD (`GET`, `POST`, `PATCH`, `DELETE`) with field-level write allowlists, RLS `SET LOCAL`, PII redaction, and RYOW bookmarks.
- **Realtime SSE Event Push (`GET /v1/events`, `POST /v1/events/publish`):** Tenant-isolated Server-Sent Events with channel allowlists, subscriber caps, and keepalive heartbeats.
- **Multi-Instance & Multi-Engine Routing:** Route across **PostgreSQL**, **MySQL**, and **SQL Server** (`github.com/microsoft/go-mssqldb`) via `database` body field or `X-CloudSQL-Database` header, restricted by JWT `allowed_databases` (`403 DATABASE_FORBIDDEN`).
- **Smart Consistency & Caching:** **RYOW Bookmarks** (`X-CloudSQL-Bookmark`), **Replica-Lag Circuit Breaker** (`max_replica_lag_ms`), and **Regional SWR Cache** supporting both in-memory LRU and distributed **Memorystore Redis/Valkey L2 + Pub/Sub invalidation**.

### 2. Agentic Safety, Recovery & Governance
- **Zero-Trust Multi-Tenant RLS:** Verified JWT `attrs` / OIDC claims injected via transaction-local `SET LOCAL` + server-injected authenticated MCP params (`source: "claim.tenant_id"`).
- **Policy-as-Code ABAC & Change Windows:** Declarative expression rules over `kind`, `channel`, `database`, `tenant`, `sub`, `hour_utc`, `weekday_utc`, `read_only`, and `attr.*` (e.g., freeze autonomous writes on weekends).
- **Cumulative Agent Cost & Row-Scan Quotas:** Sliding-window per-principal/tenant DB cost and scanned-row budgets (`429 AGENT_QUOTA_EXCEEDED`).
- **Pre-Flight `EXPLAIN` Cost Gate & Static SQL Linter:** Blocks full-table scans (`422 QUERY_COST_EXCEEDED`) and unfiltered `UPDATE`/`DELETE` (`403 UNFILTERED_WRITE_BLOCKED`), plus `POST /v1/sql/lint` & `cloudsql_lint_sql`.
- **Transactional Dry-Run, 2-Phase Approvals & 1-Click Revert:** Preview writes inside `BEGIN ... ROLLBACK`, persist approvals in Cloud SQL `_cloudsql_edge_approvals` with HMAC-SHA256 `approval_token`, capture pre-image snapshots, and roll back committed writes via `POST /v1/approvals/{id}/revert` (`cloudsql_revert_approval`).
- **Ephemeral Cloud SQL PITR Sandboxes:** Provision TTL-bounded Point-in-Time-Recovery clones via public Cloud SQL Admin API `sqladmin/v1` (`POST /v1/sandboxes`, `cloudsql_create_sandbox`) with automatic TTL reaping.
- **Middleware PII Redaction & Prompt-Injection Fencing:** Column `deny`/`mask`/`hash`, regex scrubbing (SSN, Luhn cards, JWT, cloud keys), and `<untrusted_database_rows>` XML boundary tags.

### 3. Agent Intelligence, Observability & DevEx
- **1-Call Text-to-Hybrid-RAG:** Pass raw `query_text` to `POST /v1/vector/search` or `cloudsql_semantic_search`; gateway embeds via **Gemini `text-embedding-004`** (or offline `mock` embedder) and runs RLS-scoped `pgvector` + FTS RRF search.
- **Verified Semantic Metrics Layer:** Expose governed read-only KPIs (`GET /v1/metrics-catalog`, `POST /v1/metrics-catalog/{name}/query`, `cloudsql_query_metric`) with server-injected tenant claims.
- **Token-Budgeted Schema Search & Compact Output:** `cloudsql_search_schema` (BM25 + 1-hop FK graph compact DDL) + compact Markdown tables (50%+ token savings).
- **Enterprise Telemetry:** **OpenTelemetry W3C `traceparent` tracing**, async **SIEM / BigQuery audit webhook**, immutable audit log (`GET /v1/audit`), SQL fingerprint & per-tenant attribution (`GET /v1/stats/queries`), live DB advisors (`GET /v1/advisors`), feature negotiation (`GET /v1/capabilities`), OpenAPI 3.1, live `/llms.txt`, and Prometheus `/metrics`.
- **PR SQL Regression Gate (`cloudsql-edge gate` & `action.yml`):** Lint migration & query SQL in GitHub Actions with Markdown PR comments and configurable `--fail-on` severity.
- **SDKs & IDE Tooling:** `@cloudsql/edge`, `@cloudsql/pg-ws` (drop-in `node-postgres` WebSocket shim), `@cloudsql/drizzle`, `@cloudsql/prisma-adapter`, `@cloudsql/ai-sdk`, zero-dep `sdk/python` (Google ADK / LangGraph), `cloudsql-edge init`, `cloudsql-edge codegen`, and embedded dev-only `/studio`.

---

## When NOT to Use `cloudsql-edge`

Adding an HTTP/MCP gateway in front of Cloud SQL introduces an extra network hop, failure domain, and YAML configuration surface. **Do not put `cloudsql-edge` in the hot path if you do not need it:**

- **Standard VPC backends or server-rendered web apps** (Cloud Run/GKE/Compute Engine talking to a single Cloud SQL instance with trusted application code): use the official Cloud SQL Language Connectors or Cloud SQL Auth Proxy + Managed Connection Pooling directly. It is simpler, faster, and has fewer moving parts.
- **Unverified compliance checklists:** `cloudsql-edge` provides defense-in-depth guardrails (RLS session-variable binding, column/pattern PII redaction, optional Cloud DLP hooks, audit logs), **not** an audited HIPAA, PCI-DSS, or SOC 2 certification. Always enforce tenant isolation in the database engine itself (least-privilege `NOSUPERUSER NOBYPASSRLS` role + `FORCE ROW LEVEL SECURITY` + `WITH CHECK` policies).
- **Recommended adoption path:** Start with one narrow, non-production slice—such as read-only MCP/ADK tools or the PR SQL lint gate (`action.yml`)—and verify against a real database before enabling agent writes, PITR sandboxes, or multi-cloud routing.

## Verification Matrix (Real-DB vs. Mock)

| Security / Runtime Boundary | Unit / Mock Tests (`go test ./...`) | Real-DB Integration Suite (`make test-integration`) |
| :--- | :---: | :---: |
| **PostgreSQL RLS tenant isolation** (`SET LOCAL`, `FORCE ROW LEVEL SECURITY`, `NOBYPASSRLS` role, `WITH CHECK` writes) | Mock stub only | **Real Postgres 16** (`internal/integration/postgres_valkey_test.go`) |
| **SQL policy anti-tampering** (`SET`/`RESET`/`DISCARD`/`LOAD`, `set_config`, quoted `"set_config"`, `pg_read_file`, `dblink`) | Unit + red-team tests (`session_tampering_test.go`) | **Real Postgres 16** |
| **PII column-alias redaction** (`SELECT ssn AS x` via Postgres wire `TableOID` + `TableAttributeNumber`) | Unit test (`redactor_test.go`) | **Real Postgres 16** |
| **Live RLS posture audit** (`pg_class` + `pg_policies`) | Mock stub | **Real Postgres 16** |
| **Cross-replica JIT single-use tokens & Tripwire quarantine** (Redis/Valkey shared state, fail-closed) | Multi-replica fake RESP2 tests (`jit_test.go`, `tripwire_test.go`) | **Real Valkey 8** |
| **Python embedded ADK tenant isolation** (per-tenant SQLite DB + `ATTACH` authorizer; `set_config` on external DB-API) | Red-team suite (`sdk/python/tests/test_embedded_isolation_redteam.py`) | External DB-API `connect_fn` tested with mock cursor |

> Run `make test-integration` locally (spins up `docker-compose.yml` Postgres 16 + pgvector + Valkey 8) or copy `docs/github-actions-integration.yml` to `.github/workflows/ci.yml`.

---

## 60-Second Quickstart

### 1. Run Locally with Mock Cloud SQL + Embedded Dev Studio
```bash
make build
./bin/cloudsql-edge serve --engine=mock --allow-insecure-dev --studio --addr=:8080
# Open http://localhost:8080/studio in your browser!
```

### 2. Mint a Multi-Tenant RLS Token
```bash
export CLOUDSQL_EDGE_SIGNING_SECRET="0123456789abcdef0123456789abcdef"
TOKEN=$(./bin/cloudsql-edge token mint \
  --sub="agent-acme" \
  --scopes="query:read,query:write,tx,mcp,approve" \
  --attr tenant_id=acme)
```

### 3. PR SQL Regression Gate & NL2SQL Security Eval CLI
```bash
# Static SQL lint + optional EXPLAIN plan regression baseline check
./bin/cloudsql-edge gate --files "migrations/*.sql" --dialect postgres --fail-on error --markdown

# Run NL2SQL accuracy, RLS tenant-isolation red-team, and conditional DDM evals
./bin/cloudsql-edge eval --suite examples/evals/cloudsql-eval-suite.yaml --markdown

# Live schema codegen for Drizzle ORM, Python TypedDict, TypeScript, or OpenAPI 3.1
./bin/cloudsql-edge codegen --from-live --engine mock --lang drizzle

# Backup-verified online migration dry-run & PII-free FK-ordered synthetic seed generator
./bin/cloudsql-edge migrate --files "migrations/*.sql" --verify-backup --lock-timeout 3s --dry-run
./bin/cloudsql-edge seed --engine mock --rows 5 --out fixtures/seed.sql
```
```yaml
# In .github/workflows/sql-gate.yml
- uses: aBITnav/cloudsql-edge@main
  with:
    files: "migrations/*.sql"
    dialect: postgres
    fail-on: error
```

### 4. TypeScript Edge SDK, Drop-In `@cloudsql/pg-ws`, Drizzle & Vercel AI SDK
```ts
import { createClient, sql } from "@cloudsql/edge";
import { Pool } from "@cloudsql/pg-ws";
import { drizzle } from "@cloudsql/drizzle";
import { loadCloudSQLTools } from "@cloudsql/ai-sdk";

const client = createClient({ url: env.CLOUDSQL_EDGE_URL, token: env.CLOUDSQL_EDGE_TOKEN });

// 1-Call Text-to-Hybrid-RAG (server-side Gemini embedding + RLS pgvector + FTS)
const docs = await client.vectorSearch({ collection: "knowledge_base", queryText: "30-day refund policy", topK: 5 });

// Verified Semantic Metric KPI & Multi-DB routing with RYOW bookmark
const kpi = await client.queryMetric("active_tenant_users");
const rows = await client.query(sql`SELECT id, email FROM users LIMIT 10`, undefined, {
  database: "analytics",
  bookmark: lastWriteBookmark,
});

// Drop-in node-postgres Pool over Edge HTTP/WebSocket
const pool = new Pool({ url: env.CLOUDSQL_EDGE_URL, token: env.CLOUDSQL_EDGE_TOKEN });
const res = await pool.query("SELECT id, name FROM users WHERE active = $1", [true]);

// Drop-in Drizzle ORM or Vercel AI SDK agent tools
const db = drizzle(client);
const agentTools = await loadCloudSQLTools(client);
```

### 5. Python SDK for Google ADK & LangGraph (`sdk/python`)
```python
from cloudsql_edge import CloudSQLEdgeClient, load_agent_tools

client = CloudSQLEdgeClient(url="https://cloudsql-edge.example.com", token=os.environ["CLOUDSQL_EDGE_TOKEN"])
kpi = client.query_metric("active_tenant_users")
rag = client.vector_search("knowledge_base", query_text="refund policy", top_k=5)
tools = load_agent_tools(client)  # Ready for Google ADK / LangGraph agents!
```

---

## Deployment, Governance & Examples

- **Local Real-DB Stack (Postgres 16 + `pgvector` + Valkey Redis + `cloudsql-edge`):** [`docker-compose.yml`](docker-compose.yml) (`docker compose up --build`)
- **Runnable Examples:** [`examples/cloudflare-worker-drizzle/`](examples/cloudflare-worker-drizzle/index.ts), [`examples/vercel-edge-pg-ws/`](examples/vercel-edge-pg-ws/route.ts), [`examples/google-adk-python/`](examples/google-adk-python/agent.py)
- **Terraform (Cloud Run v2 + Direct VPC Egress + Secret Manager + Least-Privilege IAM):** [`deploy/terraform/`](deploy/terraform/main.tf)
- **Cloud Run YAML:** [`deploy/cloudrun/service.yaml`](deploy/cloudrun/service.yaml)
- **GitHub Action (PR SQL Gate):** [`action.yml`](action.yml) & CI template [`deploy/ci/github-actions-ci.yml`](deploy/ci/github-actions-ci.yml)
- **Reference Config:** [`cloudsql-edge.example.yaml`](cloudsql-edge.example.yaml)
- **Agent Docs:** [`AGENTS.md`](AGENTS.md) & [`llms.txt`](llms.txt)
- **Governance:** [`SECURITY.md`](SECURITY.md) · [`CONTRIBUTING.md`](CONTRIBUTING.md) · [`CHANGELOG.md`](CHANGELOG.md)
- **Companion Projects:** [`csql`](https://github.com/aBITnav/csql) (Go CLI + backup-verified migrations) & [`cloud-sql-rust-connector`](https://github.com/aBITnav/cloud-sql-rust-connector) (native async Rust mTLS + IAM crate).

## License
MIT — see [LICENSE](LICENSE).
