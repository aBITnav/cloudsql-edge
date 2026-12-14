# AGENTS.md — AI Coding Agent Guide for `cloudsql-edge`

This repository implements **`cloudsql-edge`**: an open-source, enterprise-ready serverless HTTP Data API, Interactive Transaction engine, WebSocket wire tunnel, and native MCP server for **Google Cloud SQL** (PostgreSQL & MySQL), paired with zero-dependency WinterCG TypeScript Edge SDKs (`@cloudsql/edge`, `@cloudsql/drizzle`, `@cloudsql/prisma-adapter`).

## Repository Map

- `cmd/cloudsql-edge/main.go` — Single-binary Go CLI (`serve`, `token mint`, `token verify`, `validate-config`, `version`).
- `internal/config/` — YAML + `${ENV}` expansion + strict startup validation (`Config.Validate()`).
- `internal/auth/` — Zero-trust authentication: HS256 scoped JWTs with multi-key rotation (`kid`), Google OIDC ID tokens (`idtoken`), constant-time SHA-256 static API keys, and WebSocket subprotocol token extraction.
- `internal/guardrails/` — SQL lexical scanner (handles single quotes, dollar-quoted strings `$$...$$`, nested `/* */` comments) enforcing single-statement, read-only, DDL blocking, `EXPLAIN ANALYZE` blocking, and read-replica routing eligibility.
- `internal/db/` — Unified `Engine` interface with:
  - `postgres.go`: `pgx/v5` pool + `cloud-sql-go-connector` (mTLS 1.3 + IAM Auth + LazyRefresh + optional Read Replica pool).
  - `mysql.go`: `go-sql-driver/mysql` + `cloud-sql-go-connector` (unique per-pool dialer registration + Read Replica pool).
  - `mock.go`: Offline deterministic in-memory engine (`--engine=mock`) pre-seeded with `users` and `orders` for zero-GCP local dev and CI.
- `internal/tx/` — Pinned HTTP transaction manager (`POST /v1/tx/begin|query|commit|rollback`) with strict principal-subject ownership binding and idle/max-lifetime reaping.
- `internal/ws/` — Authenticated binary WebSocket-to-Cloud-SQL wire tunnel (`GET /v1/ws`, subprotocol `cloudsql-edge.v1`).
- `internal/mcp/` — Native Streamable HTTP Model Context Protocol (MCP) JSON-RPC 2.0 server (`POST /mcp`) with built-in safe schema/EXPLAIN tools + declarative YAML SQL tools + `cloudsql://schema/overview` resource.
- `internal/httpapi/` — HTTP routing, middleware (request ID, `traceparent`, CORS allowlist, per-principal rate limiter, panic recovery, `http.Hijacker`-preserving recorder), OpenAPI 3.1 (`/openapi.json`), and dynamic `/llms.txt`.
- `internal/observability/` — Zero-dependency Prometheus text exposition metrics (`/metrics`).
- `packages/edge/` — `@cloudsql/edge` zero-Node-dependency WinterCG client (`sql` tagged template, `query`, `batch`, `transaction`, `schema`, `mcp`, `wsDialConfig`).
- `packages/drizzle/` — `@cloudsql/drizzle` Drizzle ORM HTTP proxy adapters for Postgres & MySQL.
- `packages/prisma-adapter/` — `@cloudsql/prisma-adapter` Prisma Driver Adapter (`SqlDriverAdapterFactory`).
- `deploy/terraform/` & `deploy/cloudrun/` — Production Cloud Run v2 + Direct VPC Egress + Secret Manager + least-privilege IAM deployment templates.

## Build, Test & Local Verification Commands

```bash
# Run Go static checks & race-detector test suite (100% offline, zero TCP ports required)
go vet ./...
go test -race -count=1 ./...

# Build binary
make build

# Validate reference config
CLOUDSQL_EDGE_SIGNING_SECRET="0123456789abcdef0123456789abcdef" \
  ./bin/cloudsql-edge validate-config --config=cloudsql-edge.example.yaml

# Mint a scoped read-only edge token for local/agent testing
./bin/cloudsql-edge token mint \
  --secret="0123456789abcdef0123456789abcdef" \
  --sub="ai-agent" \
  --scopes="query:read,mcp" \
  --read-only \
  --json

# Run offline local gateway with mock Cloud SQL engine
./bin/cloudsql-edge serve --engine=mock --allow-insecure-dev --addr=:8080

# TypeScript packages (requires Node 20+ & pnpm 9+)
pnpm install
pnpm -r build
pnpm --filter @cloudsql/edge test
```

## Security & Architecture Invariants (Do Not Violate)

1. **Never bypass `guardrails.Validate`**: Every SQL execution path (`/v1/query`, `/v1/batch`, `/v1/tx/{id}/query`, `/mcp`) MUST validate SQL through `internal/guardrails` before touching the DB engine.
2. **Never log raw credentials or SQL bind parameters**: Structured logs (`log/slog`) must never emit `Authorization` headers, signing secrets, or query `params`.
3. **Preserve `http.Hijacker` on HTTP middleware wrappers**: `statusRecorder` in `internal/httpapi/server.go` MUST implement `Hijack()` so `GET /v1/ws` WebSocket upgrades work.
4. **Principal isolation on transactions**: A pinned transaction created by `principal.Subject` MUST reject queries/commits/rollbacks from any other subject (`403 TX_FORBIDDEN`).
5. **Production safety**: `auth.allow_insecure_dev` MUST remain rejected by `Config.Validate()` whenever `environment == "production"`.
6. **Zero Node.js builtins in `packages/*`**: All TypeScript SDKs must stay WinterCG-pure (no `node:crypto`, `node:net`, `node:fs`, or `Buffer` dependencies).
7. **Always return actionable error hints**: New API error responses must use `apiErrorEnvelope` with a machine-readable `code`, `retryable` flag, and human/agent-actionable `hint`.
