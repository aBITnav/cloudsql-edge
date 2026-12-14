# cloudsql-edge

**Enterprise-Ready Serverless HTTP Data API, WebSocket Wire Tunnel, Edge ORM Drivers & Native MCP Server for Google Cloud SQL (PostgreSQL & MySQL).**

[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)
[![Go 1.27+](https://img.shields.io/badge/Go-1.27+-00ADD8?logo=go&logoColor=white)](go.mod)
[![Cloud SQL](https://img.shields.io/badge/Google%20Cloud-Cloud%20SQL-4285F4?logo=google-cloud&logoColor=white)](https://cloud.google.com/sql)
[![MCP Ready](https://img.shields.io/badge/MCP-Streamable%20HTTP-10b981.svg)](#native-mcp-server-for-ai-agents)

> Closing the serverless, edge, and agentic developer-experience gap between **AWS RDS Data API / Azure Data API Builder / Neon Serverless** and **Google Cloud SQL** — built strictly on public Cloud SQL APIs and `cloud-sql-go-connector`.

---

## Why `cloudsql-edge`?

Modern edge and serverless runtimes (**Cloudflare Workers, Vercel Edge Functions, Deno Deploy, Bun, Next.js Edge Middleware**) execute inside lightweight isolates where persistent TCP pools and sidecar binaries (`cloud-sql-proxy`) cannot run cleanly or trigger connection storms under burst scaling.

`cloudsql-edge` pairs a tiny, distroless regional **Go Cloud Run gateway** (embedding `cloud-sql-go-connector` with mTLS 1.3 + IAM Auth + Lazy Refresh + Read-Replica Splitting) with **zero-Node-dependency TypeScript SDKs** and a **native Streamable HTTP MCP server** for AI agents.

```mermaid
flowchart LR
    Edge["Cloudflare Workers / Vercel Edge / Bun / Deno / AI Agents"]
    ORM["@cloudsql/edge · @cloudsql/drizzle · @cloudsql/prisma-adapter · MCP"]
    GW["cloudsql-edge Gateway (Go on Cloud Run · Regional VPC)"]
    Primary["Cloud SQL Primary (mTLS 1.3 + IAM · Private IP / PSC)"]
    Replica["Cloud SQL Read Replica (Auto Read-Split)"]

    Edge --> ORM
    ORM -->|"HTTPS JSON / Interactive TX / WSS / MCP + JWT or Google OIDC"| GW
    GW -->|"Writes & RW Tx"| Primary
    GW -->|"Auto Read-Split & MCP Reads"| Replica
```

---

## Enterprise & Agent-Ready Capabilities

### 1. Zero-Trust Security & SQL Guardrails
- **Multi-Mode Auth:**
  - **HS256 Scoped Edge JWTs** (`cloudsql-edge token mint`) with zero-downtime multi-key rotation (`kid`), expiration, fine-grained scopes (`query:read`, `query:write`, `tx`, `ws`, `mcp`, `admin`), per-token `read_only`, `max_rows`, `timeout_ms`, and `rate_limit_rps`.
  - **Google OIDC / IAM Identity Tokens** (`google.golang.org/api/idtoken`) with audience, verified email, and allowed service-account email/domain policies.
  - **Constant-Time SHA-256 Static API Keys** for CI/CD integrations.
- **Lexical SQL Policy Engine (`internal/guardrails`):**
  - Properly parses single quotes, double/backtick identifiers, PostgreSQL dollar-quoted strings (`$$...$$`), and nested `/* /* */ */` comments.
  - Blocks stacked multi-statement SQLi, DDL (`DROP`/`ALTER`/`TRUNCATE`/`CREATE`), data-modifying CTEs (`WITH d AS (DELETE ...)`) in read-only mode, `SELECT ... INTO`, raw `BEGIN`/`COMMIT` in stateless queries, and `EXPLAIN ANALYZE` in safe explain mode.
  - Enforces strict `max_rows` caps at scan time (preventing container OOM) and per-request statement timeouts.
- **Production Safety:** Refuses `--allow-insecure-dev` when `environment=production`, sets `Cache-Control: no-store`, strict CORS allowlists, `X-Request-Id` & W3C `traceparent` propagation, and per-principal token-bucket rate limiting with `Retry-After`.

### 2. Full Connectivity Surface
- **`POST /v1/query`**: Parameterized SQL with `object` or compact `array` row format and automatic primary/read-replica routing (`mode: "auto" | "read" | "write"`).
- **`POST /v1/batch`**: Atomic (single transaction, automatic rollback on error) or non-atomic multi-statement execution.
- **`POST /v1/tx/begin` · `/query` · `/commit` · `/rollback`**: Pinned interactive HTTP transactions bound strictly to the owning principal (`403 TX_FORBIDDEN` on cross-principal access), with idle & max-lifetime reaping and graceful shutdown rollback.
- **`GET /v1/ws`**: Authenticated binary WebSocket wire tunnel (`Sec-WebSocket-Protocol: cloudsql-edge.v1, bearer.<token>`) bridging directly to `cloud-sql-go-connector` raw connections over port 443.
- **`GET /healthz`, `GET /readyz`, `GET /metrics`**: Cloud Run probes + Prometheus text exposition metrics (latency histograms, pool saturation, active TXs, active WS tunnels, MCP tool metrics).

### 3. Native MCP Server & Agent-First DX
- **`POST /mcp` (Streamable HTTP JSON-RPC 2.0, MCP `2025-03-26`):**
  - Built-in safe tools: `cloudsql_schema_overview`, `cloudsql_describe_table`, `cloudsql_explain_query` (never `ANALYZE`), and opt-in `cloudsql_query_readonly`.
  - **Declarative Named Agent Tools** configured in `cloudsql-edge.yaml` (`mcp.tools`) with JSON Schema parameter validation and least-privilege `read_only: true` enforcement.
  - Exposes `cloudsql://schema/overview` via `resources/list` & `resources/read`.
- **`GET /openapi.json` & `GET /llms.txt`**: Live OpenAPI 3.1.0 specification and dynamic machine-readable agent guide served directly by the gateway (plus repo-level [`AGENTS.md`](AGENTS.md) and [`llms.txt`](llms.txt)).
- **Self-Correcting Errors:** Every error returns `{ error: { code, message, hint, retryable, sqlstate, request_id } }`.

---

## Quickstart

### 1. Run Locally in 5 Seconds (Zero GCP Credentials Needed)

```bash
# Build & run with built-in offline mock Cloud SQL engine
make build
./bin/cloudsql-edge serve --engine=mock --allow-insecure-dev --addr=:8080
```

Or run with real HS256 JWT auth locally:

```bash
export CLOUDSQL_EDGE_SIGNING_SECRET="0123456789abcdef0123456789abcdef"
TOKEN=$(./bin/cloudsql-edge token mint --sub=dev --scopes=query:read,query:write,tx,mcp)

curl -s http://localhost:8080/v1/query \
  -H "Authorization: Bearer $TOKEN" \
  -H "Content-Type: application/json" \
  -d '{"sql":"SELECT * FROM users WHERE active = $1","params":[true]}'
```

### 2. Query from Cloudflare Workers / Vercel Edge / Deno / Bun

```ts
import { createClient, sql } from "@cloudsql/edge";
import { drizzle } from "@cloudsql/drizzle";

const client = createClient({
  url: env.CLOUDSQL_EDGE_URL,
  token: env.CLOUDSQL_EDGE_TOKEN,
});

// Direct safe tagged-template SQL
const { rows } = await client.query<{ id: number; email: string }>(
  sql`SELECT id, email FROM users WHERE active = ${true}`,
);

// Or drop-in Drizzle ORM (PostgreSQL or drizzleMySQL for MySQL)
const db = drizzle(client);
const activeUsers = await db.select().from(users).where(eq(users.active, true));
```

### 3. Use with Prisma in Edge Runtimes

```ts
import { PrismaClient } from "@prisma/client";
import { PrismaCloudSQLEdge } from "@cloudsql/prisma-adapter";

const adapter = new PrismaCloudSQLEdge({
  url: env.CLOUDSQL_EDGE_URL,
  token: env.CLOUDSQL_EDGE_TOKEN,
});
const prisma = new PrismaClient({ adapter });
```

### 4. Deploy to Google Cloud Run (Terraform or `gcloud`)

- **Terraform module:** See [`deploy/terraform/`](deploy/terraform/main.tf) for production Cloud Run v2 + Direct VPC Egress + Secret Manager + least-privilege IAM (`roles/cloudsql.client`, `roles/cloudsql.instanceUser`).
- **Cloud Run YAML:** See [`deploy/cloudrun/service.yaml`](deploy/cloudrun/service.yaml).
- **One-command deploy:**
  ```bash
  gcloud run deploy cloudsql-edge \
    --image ghcr.io/abitnav/cloudsql-edge:latest \
    --region us-central1 \
    --add-cloudsql-instances my-proj:us-central1:prod-pg \
    --set-env-vars "CLOUDSQL_ENGINE=postgres,CLOUDSQL_INSTANCE=my-proj:us-central1:prod-pg,CLOUDSQL_DATABASE=appdb,CLOUDSQL_USER=cloudsql-edge-sa@my-proj.iam,CLOUDSQL_IAM_AUTH=true,CLOUDSQL_LAZY_REFRESH=true" \
    --set-secrets "CLOUDSQL_EDGE_SIGNING_SECRET=cloudsql-edge-signing-secret:latest"
  ```

---

## Native MCP Server for AI Agents

Point any Streamable HTTP MCP client at `https://<your-gateway>/mcp` with `Authorization: Bearer <token>`:

```bash
curl -s http://localhost:8080/mcp \
  -H "Authorization: Bearer $TOKEN" \
  -H "Content-Type: application/json" \
  -d '{"jsonrpc":"2.0","id":1,"method":"tools/list"}'
```

Configure curated, parameterized SQL tools in [`cloudsql-edge.example.yaml`](cloudsql-edge.example.yaml) under `mcp.tools` while keeping ad-hoc SQL disabled (`enable_readonly_sql: false`) in production.

---

## Companion Projects in the Cloud SQL Open-Source DevKit

- **[`csql`](https://github.com/aBITnav/csql)** — Single-binary Go CLI for zero-config Cloud SQL discovery, `csql doctor` diagnostics, GUI launchers, and backup-verified CI migrations.
- **[`cloud-sql-rust-connector`](https://github.com/aBITnav/cloud-sql-rust-connector)** — Native async Rust mTLS + IAM connector crate for `sqlx` and `tokio-postgres`.

## Clean-Room & Disclaimer

This is an independent open-source project built strictly against publicly documented Google Cloud SQL APIs and open-source connectors. It is not an officially supported Google Cloud product.

## License

MIT — see [LICENSE](LICENSE).
