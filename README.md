# cloudsql-edge

**Enterprise Serverless HTTP Data API, Edge ORM Drivers, WebSocket Wire Tunnel & Agentic MCP Control Plane for Google Cloud SQL (PostgreSQL & MySQL).**

[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)
[![Go 1.27+](https://img.shields.io/badge/Go-1.27+-00ADD8?logo=go&logoColor=white)](go.mod)
[![Cloud SQL](https://img.shields.io/badge/Google%20Cloud-Cloud%20SQL-4285F4?logo=google-cloud&logoColor=white)](https://cloud.google.com/sql)
[![MCP Ready](https://img.shields.io/badge/MCP-Streamable%20HTTP-10b981.svg)](#feature-matrix-v01--v06-implemented)

> **Explainer Media:** Watch the 1080p narrated walkthrough at [`docs/media/cloudsql-edge-explainer.mp4`](docs/media/cloudsql-edge-explainer.mp4) or listen to the standalone audio overview at [`docs/media/cloudsql-edge-explainer.m4a`](docs/media/cloudsql-edge-explainer.m4a). Deep-dive engineering breakdown: [`docs/WHAT_IT_SOLVES.md`](docs/WHAT_IT_SOLVES.md).

---

## What Problems Does `cloudsql-edge` Solve?

Teams connecting **Edge/Serverless apps** (Cloudflare Workers, Vercel Edge, Deno, Bun, Cloud Run) and **Production AI Agents** (MCP, Google ADK, LangGraph, Vercel AI SDK, Antigravity, Cursor, Claude Code) to Google Cloud SQL hit the exact same set of production walls. `cloudsql-edge` solves **all of them** inside a single distroless Cloud Run binary:

| Real-World Problem (Stack Overflow & Production Post-Mortems) | Before `cloudsql-edge` | With `cloudsql-edge` |
| :--- | :--- | :--- |
| **Edge isolates cannot hold TCP pools or run `cloud-sql-proxy`** | Cloudflare Workers & Vercel Edge crash or cause `"too many connections"` storms when scaling to 100+ instances. | Stateless HTTPS JSON (`/v1/query`, `/v1/batch`, `/v1/query/stream`) + WSS wire tunnel (`/v1/ws`) backed by a bounded regional `cloud-sql-go-connector` pool (mTLS 1.3 + IAM + LazyRefresh). |
| **Global edge functions suffer cross-region DB latency & stampedes** | Every hot read round-trips across continents to `us-central1`; traffic spikes hammer primary Cloud SQL. | Tenant-scoped **Regional SWR Cache** + **Singleflight coalescing** (`X-CloudSQL-Cache: HIT\|STALE\|MISS`), tag invalidation, and automatic read-replica splitting. |
| **PgBouncer / pooler prepared-statement collisions** | Random `ERROR: prepared statement already exists` 500s under transaction pooling. | Pool-safe `query_exec_mode: exec` default (plus `simple_protocol` option). |
| **Multi-tenant RLS pool leakage & shared MCP credentials** | `SET app.tenant_id` leaks across pooled requests; a prompt-injected agent (`OR 1=1`) dumps all tenants' rows. | Verified JWT `attrs` / OIDC claims injected per-transaction via `SELECT set_config($1, $2, true)` (`SET LOCAL`) + server-injected MCP params (`source: "claim.tenant_id"`) hidden from LLMs. |
| **AI agent context-window bloat & SQL hallucinations** | Dumping 400 tables from `information_schema` burns 30k+ tokens and causes column hallucinations. | **`cloudsql_search_schema`** (BM25 + 1-hop FK graph compact DDL) + compact Markdown table responses (50%+ token savings) + typed `structuredContent`. |
| **PII leaks & indirect prompt injection from DB rows** | `SELECT *` sends SSNs/emails/API keys to LLM providers; adversarial user text hijacks agent tool calls. | Middleware column policies (`deny`/`mask`/`hash`), pattern scrubbing (SSN, Luhn cards, JWT, cloud keys), and `<untrusted_database_rows>` XML boundary fencing. |
| **Runaway full-table scans & unfiltered `DELETE`/`UPDATE`** | Unindexed `CROSS JOIN`s spike Cloud SQL CPU to 100%; agents accidentally wipe tables missing `WHERE`. | **Pre-flight `EXPLAIN` Cost Circuit Breaker** (`422 QUERY_COST_EXCEEDED`), **SQL Linter** (`/v1/sql/lint`), and `block_unfiltered_writes: true` (`403 UNFILTERED_WRITE_BLOCKED`). |
| **No safe agentic writes on Cloud SQL (no instant DB branching)** | Teams either grant dangerous direct write access or keep agents strictly read-only. | **Transactional Dry-Run Sandbox** (`BEGIN ... ROLLBACK`) + **Multi-Replica 2-Phase Human Approval Gate** stored in `_cloudsql_edge_approvals` with tamper-evident **HMAC-SHA256 `approval_token`**. |
| **Cross-tenant `pgvector` bleed & missing agent forensics** | Separate vector DBs drift out of sync with SQL ACLs; zero visibility into which agent ran what. | **RLS-scoped Hybrid `pgvector` + FTS RAG** (`/v1/vector/search`), **Live DB Advisors** (`/v1/advisors`), **Immutable Audit Log** (`/v1/audit`), and **SQL Fingerprint Telemetry** (`/v1/stats/queries`). |

---

## Architecture: Defense-in-Depth Agentic Data Control Plane

```mermaid
flowchart TD
    Caller["Edge Workers (CF/Vercel/Bun) · Coding Agents (Antigravity/Cursor/Claude) · Runtime Agents (ADK/LangGraph/AI SDK)"]
    Auth["Zero-Trust Auth (HS256 JWT + attrs / Google OIDC / API Keys)"]
    Cache["Tenant-Scoped SWR Cache + Singleflight Coalescer"]
    Gate["SQL Lexical Policy + Unfiltered-Write Guard + Pre-Flight EXPLAIN Cost Gate"]
    RLS["Transaction Wrapper -> SET LOCAL app.current_tenant / app.current_user"]
    DryRun["Dry-Run Rollback Diff & Multi-Replica Cloud SQL Approval Store (_cloudsql_edge_approvals + HMAC Token)"]
    DB["Cloud SQL (Primary · Read Replica · pgvector · pg_stat_statements)"]
    Egress["PII Redactor + Column Masker + XML Prompt-Injection Fence + Compact Table / NDJSON Stream"]
    Audit["Immutable Audit Log + SQL Fingerprint Telemetry + Prometheus Metrics"]

    Caller -->|"HTTPS / NDJSON / MCP / WSS"| Auth
    Auth --> Cache
    Cache -->|"Miss"| Gate
    Gate -->|"Read / Approved Write"| RLS
    Gate -->|"Dry-Run / Approval-Gated Write"| DryRun
    DryRun -->|"BEGIN; exec RETURNING *; ROLLBACK;"| DB
    RLS --> DB
    DB --> Egress
    Egress --> Caller
    Gate -.-> Audit
    Egress -.-> Audit
```

---

## Feature Matrix (v0.1 – v0.6 Implemented)

- **Core Serverless Data API:** `POST /v1/query` (object/array rows, auto read-replica split), `POST /v1/query/stream` (**NDJSON streaming**), `POST /v1/batch` (atomic single-TX default), pinned HTTP transactions (`POST /v1/tx/{begin,id/query,id/commit,id/rollback}`), and binary WebSocket wire tunnel (`GET /v1/ws`).
- **Agentic Safety & Zero-Trust:** JWT→RLS `SET LOCAL` + server-injected authenticated MCP params, Pre-Flight `EXPLAIN` Cost Gate, Static SQL Linter (`POST /v1/sql/lint`, `cloudsql_lint_sql`), Unfiltered Write Blocker, Middleware PII Redaction + `<untrusted_database_rows>` XML fencing, Transactional Dry-Run Sandbox, and **Multi-Replica Cloud SQL 2-Phase Approvals** (`_cloudsql_edge_approvals` + HMAC-SHA256 `approval_token`).
- **Agent Intelligence & Observability:** Token-budgeted semantic schema search with 1-hop FK graph (`GET /v1/schema/search`, `cloudsql_search_schema`), compact tabular MCP output, RLS-scoped `pgvector` + FTS hybrid RAG (`POST /v1/vector/search`, `cloudsql_semantic_search`), Live Slow Queries & Health Advisors (`GET /v1/advisors`), Immutable Audit Log (`GET /v1/audit`, `cloudsql_audit_log`), SQL Fingerprint & Per-Tenant Telemetry (`GET /v1/stats/queries`), Feature Negotiation (`GET /v1/capabilities`), OpenAPI 3.1 (`/openapi.json`), live `/llms.txt`, and Prometheus `/metrics`.
- **Developer & Agent Tooling:**
  - `cloudsql-edge init --client antigravity|cursor|claude|gemini-cli` — writes MCP config + scoped token + `SKILL.md` in one command.
  - `cloudsql-edge codegen --config ... --out ...` — generates typed TypeScript RPC helpers skipping server-injected claim params.
  - Embedded Local Dev Studio (`GET /studio`, non-production only) for SQL, NDJSON stream, SQL lint, dry-run, approvals, audit log, fingerprint telemetry, and MCP testing.
  - SDKs: `@cloudsql/edge`, `@cloudsql/drizzle`, `@cloudsql/prisma-adapter`, `@cloudsql/ai-sdk`, and zero-dependency `sdk/python` (Google ADK / LangGraph / OpenAI tool loaders).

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

### 3. One-Command IDE Setup (`init`) & Typed Codegen (`codegen`)
```bash
./bin/cloudsql-edge init --client antigravity --url http://localhost:8080 --tenant-id acme
./bin/cloudsql-edge codegen --config cloudsql-edge.example.yaml --out src/cloudsql-rpc.ts
```

### 4. TypeScript Edge SDK, Drizzle, Prisma & Vercel AI SDK
```ts
import { createClient, sql } from "@cloudsql/edge";
import { drizzle } from "@cloudsql/drizzle";
import { loadCloudSQLTools } from "@cloudsql/ai-sdk";

const client = createClient({ url: env.CLOUDSQL_EDGE_URL, token: env.CLOUDSQL_EDGE_TOKEN });

// Cached read with SWR + singleflight + tag invalidation
const users = await client.query(sql`SELECT id, email FROM users WHERE active = ${true}`, undefined, {
  mode: "read",
  cache: { ttlMs: 15_000, swrMs: 60_000, tags: ["users"] },
});

// Safe transactional dry-run preview (BEGIN ... ROLLBACK)
const preview = await client.dryRun(sql`UPDATE users SET active = ${false} WHERE id = ${1} RETURNING id`);

// Static SQL lint & RLS-scoped pgvector hybrid search
const lint = await client.lintSQL("SELECT * FROM users WHERE email ILIKE '%acme%'");
const docs = await client.vectorSearch({ collection: "knowledge_base", embedding, hybridQuery: "refund policy", topK: 5 });

// Drop-in Drizzle ORM or Vercel AI SDK agent tools
const db = drizzle(client);
const agentTools = await loadCloudSQLTools(client);
```

### 5. Python SDK for Google ADK & LangGraph (`sdk/python`)
```python
from cloudsql_edge import CloudSQLEdgeClient, load_agent_tools

client = CloudSQLEdgeClient(url="https://cloudsql-edge.example.com", token=os.environ["CLOUDSQL_EDGE_TOKEN"])
tools = load_agent_tools(client)  # Ready for Google ADK / LangGraph agents!
```

---

## Deployment & Companion Projects

- **Terraform (Cloud Run v2 + Direct VPC Egress + Secret Manager + Least-Privilege IAM):** [`deploy/terraform/`](deploy/terraform/main.tf)
- **Cloud Run YAML:** [`deploy/cloudrun/service.yaml`](deploy/cloudrun/service.yaml)
- **Reference Config:** [`cloudsql-edge.example.yaml`](cloudsql-edge.example.yaml)
- **Agent Docs:** [`AGENTS.md`](AGENTS.md) & [`llms.txt`](llms.txt)
- **Companion Projects:** [`csql`](https://github.com/aBITnav/csql) (Go CLI + backup-verified migrations) & [`cloud-sql-rust-connector`](https://github.com/aBITnav/cloud-sql-rust-connector) (native async Rust mTLS + IAM crate).

## License
MIT — see [LICENSE](LICENSE).
