# cloudsql-edge

**Enterprise Serverless HTTP Data API, Edge ORM Drivers, WebSocket Wire Tunnel & Agentic MCP Control Plane for Google Cloud SQL (PostgreSQL & MySQL).**

[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)
[![Go 1.27+](https://img.shields.io/badge/Go-1.27+-00ADD8?logo=go&logoColor=white)](go.mod)
[![Cloud SQL](https://img.shields.io/badge/Google%20Cloud-Cloud%20SQL-4285F4?logo=google-cloud&logoColor=white)](https://cloud.google.com/sql)
[![MCP Ready](https://img.shields.io/badge/MCP-Streamable%20HTTP-10b981.svg)](#agentic-mcp-control-plane)

> Closing both the **Serverless/Edge DX gap** (Cloudflare Workers, Vercel Edge, Drizzle, Prisma, SWR Caching) and the **Production Agentic SQL gap** (JWT→RLS isolation, Pre-Flight Cost Gates, Dry-Run Diffs, 2-Phase Human Approvals, PII Redaction, Prompt-Injection Fencing, `pgvector` Hybrid RAG, and Live DB Advisors) for Google Cloud SQL — in a single distroless Cloud Run binary.

---

## Architecture: Defense-in-Depth Agentic Data Control Plane

```mermaid
flowchart TD
    Caller["Edge Workers (CF/Vercel/Bun) · Coding Agents (Antigravity/Cursor/Claude) · Runtime Agents (ADK/LangGraph/AI SDK)"]
    Auth["Zero-Trust Auth (HS256 JWT + attrs / Google OIDC / API Keys)"]
    Cache["Tenant-Scoped SWR Cache + Singleflight Coalescer"]
    Gate["SQL Lexical Policy + Pre-Flight EXPLAIN Cost Circuit Breaker"]
    RLS["Transaction Wrapper -> SET LOCAL app.current_tenant / app.current_user"]
    DryRun["Dry-Run Rollback Diff & 2-Phase Human Approval Store"]
    DB["Cloud SQL (Primary · Read Replica · pgvector · pg_stat_statements)"]
    Egress["PII Redactor + Column Masker + XML Prompt-Injection Fence + Compact Table"]

    Caller -->|"HTTPS / MCP / WSS"| Auth
    Auth --> Cache
    Cache -->|"Miss"| Gate
    Gate -->|"Read / Approved Write"| RLS
    Gate -->|"Dry-Run / Approval-Gated Write"| DryRun
    DryRun -->|"BEGIN; exec RETURNING *; ROLLBACK;"| DB
    RLS --> DB
    DB --> Egress
    Egress --> Caller
```

---

## Full Feature Matrix (v0.1 – v0.5 Implemented)

| Pillar | Feature | What Problem It Solves |
| :--- | :--- | :--- |
| **Agentic Security** | **JWT→RLS `SET LOCAL` + Authenticated MCP Params** | Eliminates shared-service-account cross-tenant leaks and PgBouncer/pool RLS leakage; server-injected claims (`source: "claim.tenant_id"`) are hidden from LLM schemas. |
| **Agentic Security** | **Dry-Run Sandbox (`dry_run: true`) & 2-Phase Human Approvals** | Safely previews mutations inside `BEGIN ... ROLLBACK` and gates sensitive agent writes behind `POST /v1/approvals/{id}/approve` (with optional webhook notifications). |
| **Agentic Security** | **PII Column Masking, Pattern Scrubbing & XML Data Fencing** | Enforces `deny`/`mask`/`hash` column policies, scrubs SSNs/Luhn cards/JWTs/cloud keys, and fences MCP rows in `<untrusted_database_rows>` against indirect prompt injection. |
| **Agentic Security** | **Pre-Flight `EXPLAIN` Cost & Row-Scan Circuit Breaker** | Rejects runaway full-table scans (`422 QUERY_COST_EXCEEDED`) *before* executing them, returning actionable index/filter advice. |
| **Agent Intelligence** | **Token-Budgeted Schema Search (`cloudsql_search_schema`) & Compact Tables** | Replaces 500-table schema dumps with BM25-ranked compact DDL + 1-hop FK join neighbors and Markdown tables (50%+ LLM token savings). |
| **Agent Intelligence** | **RLS-Scoped Hybrid `pgvector` + FTS RAG (`POST /v1/vector/search`)** | Multi-tenant cosine similarity + Reciprocal Rank Fusion directly on Cloud SQL PostgreSQL without semantic bleed or a separate vector DB. |
| **Agent Intelligence** | **Live Slow Queries & Health Advisors (`GET /v1/advisors`)** | Surfaces `pg_stat_statements`, missing PKs, unindexed FKs, missing RLS, table bloat, and unused indexes directly to coding & SRE agents. |
| **Serverless Edge DX** | **Regional SWR Query Cache + Singleflight + Tag Invalidation** | Crushes cross-region latency and thundering herds (`X-CloudSQL-Cache: HIT\|STALE\|MISS`, strictly tenant-scoped keys) + pool-safe `QueryExecMode` (zero PgBouncer prepared-statement collisions). |
| **Developer Tooling** | **`codegen`, `init`, Local `/studio`, TS & Python SDKs** | One-command IDE MCP + `SKILL.md` setup (`cloudsql-edge init`), typed TypeScript RPC generation (`codegen`), dev-only browser `/studio`, `@cloudsql/edge`, `@cloudsql/drizzle`, `@cloudsql/prisma-adapter`, `@cloudsql/ai-sdk`, and `sdk/python` (Google ADK / LangGraph). |

---

## 60-Second Quickstart

### 1. Run Locally with Mock Cloud SQL + Embedded Dev Studio
```bash
make build
./bin/cloudsql-edge serve --engine=mock --allow-insecure-dev --studio --addr=:8080
# Open http://localhost:8080/studio in your browser!
```

### 2. Mint a Multi-Tenant RLS Token & Query
```bash
export CLOUDSQL_EDGE_SIGNING_SECRET="0123456789abcdef0123456789abcdef"
TOKEN=$(./bin/cloudsql-edge token mint \
  --sub="agent-acme" \
  --scopes="query:read,query:write,tx,mcp,approve" \
  --attr tenant_id=acme)
```

### 3. One-Command IDE / Agent Setup (`init`) & Typed Codegen (`codegen`)
```bash
# Configure Antigravity, Cursor, Claude Code, or Gemini CLI + generate SKILL.md
./bin/cloudsql-edge init --client antigravity --url http://localhost:8080 --tenant-id acme

# Generate strongly-typed TypeScript RPC helpers from declarative mcp.tools & vector.collections
./bin/cloudsql-edge codegen --config cloudsql-edge.example.yaml --out src/cloudsql-rpc.ts
```

### 4. TypeScript Edge SDK, Drizzle, Prisma & Vercel AI SDK
```ts
import { createClient, sql } from "@cloudsql/edge";
import { drizzle } from "@cloudsql/drizzle";
import { loadCloudSQLTools } from "@cloudsql/ai-sdk";

const client = createClient({ url: env.CLOUDSQL_EDGE_URL, token: env.CLOUDSQL_EDGE_TOKEN });

// Cached read with SWR + tag invalidation
const users = await client.query(sql`SELECT id, email FROM users WHERE active = ${true}`, undefined, {
  mode: "read",
  cache: { ttlMs: 15_000, swrMs: 60_000, tags: ["users"] },
});

// Safe transactional dry-run preview (BEGIN ... ROLLBACK)
const preview = await client.dryRun(sql`UPDATE users SET active = ${false} WHERE id = ${1} RETURNING id`);

// RLS-scoped pgvector hybrid search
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

## Deployment

- **Terraform (Cloud Run v2 + Direct VPC Egress + Secret Manager + Least-Privilege IAM):** [`deploy/terraform/`](deploy/terraform/main.tf)
- **Cloud Run YAML:** [`deploy/cloudrun/service.yaml`](deploy/cloudrun/service.yaml)
- **Reference Config:** [`cloudsql-edge.example.yaml`](cloudsql-edge.example.yaml)
- **Agent Docs:** [`AGENTS.md`](AGENTS.md) & [`llms.txt`](llms.txt)

## Companion Projects
- **[`csql`](https://github.com/aBITnav/csql)** — Single-binary Go CLI for zero-config Cloud SQL discovery, `csql doctor`, GUI launchers, and backup-verified CI migrations.
- **[`cloud-sql-rust-connector`](https://github.com/aBITnav/cloud-sql-rust-connector)** — Native async Rust mTLS + IAM connector crate for `sqlx` and `tokio-postgres`.

## License
MIT — see [LICENSE](LICENSE).
