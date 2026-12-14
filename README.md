# cloudsql-edge

**Open-Source Serverless HTTP Data API & Edge Driver for Google Cloud SQL (PostgreSQL & MySQL).**

[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)
[![Status: Architecture & RFC](https://img.shields.io/badge/Status-Architecture%20%26%20RFC-6366f1.svg)](#roadmap)
[![Cloud SQL](https://img.shields.io/badge/Google%20Cloud-Cloud%20SQL-4285F4?logo=google-cloud&logoColor=white)](https://cloud.google.com/sql)

> Closing the serverless & edge developer-experience gap between **AWS RDS Data API / Azure Data API Builder / Neon Serverless** and **Google Cloud SQL** — using strictly public Cloud SQL APIs and `cloud-sql-go-connector`.

---

## Why `cloudsql-edge`?

Modern edge and serverless runtimes (**Cloudflare Workers, Vercel Edge Functions, Deno Deploy, Bun, Next.js Edge Middleware**) execute inside lightweight V8 isolates where traditional TCP connection pools and sidecar binaries (`cloud-sql-proxy`) either cannot run or cause connection storms on horizontal scale-out.

- **AWS** ships the **RDS Data API** (stateless HTTPS SQL + native Drizzle `aws-data-api` driver).
- **Azure** ships open-source **Data API Builder (`DAB`)** (REST + GraphQL + MCP over Postgres/MySQL/SQL Server).
- **Google Cloud SQL** provides world-class mTLS/IAM connectors for persistent TCP workloads, but lacks a native stateless HTTP/WebSocket Data API and zero-Node-dependency Edge driver for **Drizzle ORM** and **Prisma Driver Adapters**.

`cloudsql-edge` bridges that gap with a tiny, regional **Go Cloud Run gateway** paired with a zero-dependency **TypeScript Edge SDK**.

---

## Architecture

```mermaid
flowchart LR
    Edge["Cloudflare Workers / Vercel Edge / Bun / Deno / Drizzle / Prisma"]
    GW["cloudsql-edge Gateway (Go on Cloud Run · Regional VPC)"]
    Pool["Managed Pool + cloud-sql-go-connector (mTLS 1.3 + IAM)"]
    DB["Google Cloud SQL (PostgreSQL / MySQL · Private IP / PSC)"]

    Edge -->|"HTTPS JSON / WebSocket + OIDC / Scoped API Key"| GW
    GW --> Pool
    Pool --> DB
```

### Design Pillars
1. **Stateless HTTP/JSON Query & Batch API (`POST /v1/query`, `POST /v1/batch`):**
   - Parameterized SQL only (prepared-statement binding, zero SQL concatenation).
   - Interactive HTTP transactions via short-lived, pinned session tokens (`POST /v1/tx/begin`, `/exec`, `/commit`, `/rollback`) with automatic idle rollback timeouts.
2. **WebSocket Wire Tunnel (`WSS /v1/ws`):**
   - Neon-compatible WebSocket-to-TCP multiplexing for drivers requiring full Postgres/MySQL wire semantics over port 443.
3. **Zero-Trust Auth & Multi-Tenant Guardrails:**
   - Supports Google Cloud IAM / OIDC identity tokens (Workload Identity Federation) and scoped, rotatable HMAC/JWT edge tokens.
   - Configurable read-only replicas routing, per-token row limits, statement timeouts, and OpenTelemetry trace propagation.
4. **First-Class ORM & Agentic Adapters:**
   - `@cloudsql/edge` — zero-Node-dependency fetch client (<8 KB gzipped).
   - `@cloudsql/drizzle` — drop-in Drizzle ORM HTTP driver.
   - `@cloudsql/prisma-adapter` — Prisma Driver Adapter for edge runtimes.
   - Optional `/mcp` endpoint exposing declarative read-only queries to AI agents.

---

## Planned Developer Experience

### 1. Deploy Regional Gateway to Cloud Run (1 Command)
```bash
gcloud run deploy cloudsql-edge \
  --image ghcr.io/abitnav/cloudsql-edge:latest \
  --region us-central1 \
  --add-cloudsql-instances my-proj:us-central1:prod-pg \
  --set-env-vars "CLOUDSQL_INSTANCE=my-proj:us-central1:prod-pg,CLOUDSQL_IAM_AUTH=true"
```

### 2. Query from Cloudflare Workers / Vercel Edge + Drizzle ORM
```ts
import { createClient } from "@cloudsql/edge";
import { drizzle } from "@cloudsql/drizzle";

const client = createClient({
  url: env.CLOUDSQL_EDGE_URL,
  token: env.CLOUDSQL_EDGE_TOKEN,
});

const db = drizzle(client);
const activeUsers = await db.select().from(users).where(eq(users.active, true));
```

---

## Companion Projects in the Cloud SQL Open-Source DevKit

- **[`csql`](https://github.com/aBITnav/csql)** *(Active Development)* — Enterprise single-binary Go CLI for zero-config Cloud SQL discovery, `csql doctor` diagnostics, GUI launchers, and backup-verified CI migrations.
- **[`cloud-sql-rust-connector`](https://github.com/aBITnav/cloud-sql-rust-connector)** — Native async Rust mTLS + IAM connector crate for `sqlx` and `tokio-postgres`.

---

## Roadmap

- [ ] **v0.1:** Go HTTP gateway (`POST /v1/query`, `POST /v1/batch`, health & Prometheus metrics) over `cloud-sql-go-connector` + IAM auth.
- [ ] **v0.2:** `@cloudsql/edge` TypeScript client + Drizzle ORM adapter (`@cloudsql/drizzle`).
- [ ] **v0.3:** Interactive HTTP transactions + WebSocket wire bridge + Prisma Driver Adapter.
- [ ] **v0.4:** Read-replica splitting, statement-timeout guardrails, and Terraform / Cloud Run one-click deployment templates.

## Clean-Room & Disclaimer

This is an independent open-source project built strictly against publicly documented Google Cloud SQL APIs and open-source connectors. It is not an officially supported Google Cloud product.

## License

MIT — see [LICENSE](LICENSE).
