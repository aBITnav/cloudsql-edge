# AGENTS.md — AI Coding Agent Guide for `cloudsql-edge`

This repository implements **`cloudsql-edge`**: an open-source, enterprise-ready serverless HTTP Data API, Interactive Transaction engine, WebSocket wire tunnel, and **Agentic MCP Control Plane** for **Google Cloud SQL** (PostgreSQL & MySQL), paired with zero-dependency TypeScript Edge SDKs (`@cloudsql/edge`, `@cloudsql/drizzle`, `@cloudsql/prisma-adapter`, `@cloudsql/ai-sdk`) and a zero-dependency Python SDK (`sdk/python`) for Google ADK & LangGraph.

## Repository Map

- `cmd/cloudsql-edge/` — Single-binary Go CLI (`serve`, `token mint --attr`, `token verify`, `codegen`, `init`, `validate-config`, `version`).
- `internal/config/` — YAML + `${ENV}` expansion + strict startup validation (RLS, Cost Gate, PII, Approvals, SWR Cache, `pgvector`, MCP, pool-safe `QueryExecMode`).
- `internal/auth/` — Zero-trust authentication: HS256 scoped JWTs with multi-key rotation (`kid`) & signed `attrs` claims, Google OIDC ID tokens (`idtoken`), constant-time SHA-256 static API keys, and `ResolveRLSSessionVars()`.
- `internal/guardrails/` —
  - `sqlpolicy.go`: Lexical SQL scanner (quotes, `$$...$$`, nested `/* */`) blocking stacked queries, DDL, write CTEs in read-only mode, `SELECT INTO`, and `EXPLAIN ANALYZE`.
  - `costgate.go`: Pre-flight `EXPLAIN (FORMAT JSON)` cost & row-scan circuit breaker (`422 QUERY_COST_EXCEEDED`).
  - `redactor.go`: Column-level PII policies (`deny` / `mask` / `hash`), compiled pattern scrubbing (SSN, Luhn cards, JWT, GCP/AWS keys), and `<untrusted_database_rows>` XML prompt-injection fencing.
- `internal/db/` — Unified `Engine` interface (`postgres.go`, `mysql.go`, `mock.go`) supporting `SET LOCAL` RLS (`set_config(..., true)`), `DryRun` (`BEGIN; ...; ROLLBACK;`), `ForeignKeys`, `SlowQueries`, `HealthAdvisors`, and RLS-scoped `VectorSearch` (`pgvector` + FTS RRF).
- `internal/approvals/` — Multi-replica 2-phase human-in-the-loop mutation approval store (`memory` or persistent Cloud SQL `_cloudsql_edge_approvals` table with atomic conditional `UPDATE` claiming, HMAC-SHA256 `approval_token` verification, DB tamper digest checks, TTL expiration, and webhooks).
- `internal/schema/` — Lazily-refreshed semantic schema index with BM25 keyword ranking, 1-hop FK graph traversal, compact DDL rendering, and compact Markdown table formatting (`FormatCompactResult`).
- `internal/cache/` — Tenant-isolated regional Stale-While-Revalidate (SWR) LRU cache with singleflight coalescing and tag invalidation.
- `internal/tx/` — Pinned HTTP transaction manager with principal ownership isolation & idle/max-lifetime reaping.
- `internal/ws/` — Authenticated binary WebSocket-to-Cloud-SQL wire tunnel (`GET /v1/ws`).
- `internal/mcp/` — Streamable HTTP MCP JSON-RPC 2.0 server (`POST /mcp`) exposing `cloudsql_search_schema`, `cloudsql_dry_run_mutation`, `cloudsql_explain_query`, `cloudsql_semantic_search`, `cloudsql_slow_queries`, `cloudsql_health_advisors`, plus declarative tools with server-injected authenticated params (`source: "claim.*"`) and `require_approval: true`.
- `internal/studio/` — Embedded dev-only browser UI (`GET /studio`, strictly disabled in `production`).
- `packages/edge`, `packages/drizzle`, `packages/prisma-adapter`, `packages/ai-sdk` — Zero-Node-dependency WinterCG TypeScript SDKs.
- `sdk/python/` — Zero-dependency Python 3.10+ client & Google ADK / LangGraph / OpenAI toolset loaders.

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
./bin/cloudsql-edge codegen --config=cloudsql-edge.example.yaml
./bin/cloudsql-edge init --client antigravity --url http://localhost:8080 --out-dir /tmp/test-init

# Run offline local gateway + Dev Studio
./bin/cloudsql-edge serve --engine=mock --allow-insecure-dev --studio --addr=:8080
```

## Security & Architecture Invariants (Do Not Violate)

1. **Never bypass `guardrails.Validate`**: Every SQL path MUST validate SQL before touching the DB engine.
2. **Never leak RLS session variables**: Postgres RLS MUST use transaction-local `SELECT set_config($1, $2, true)` inside an explicit transaction.
3. **Never expose `param.Source` authenticated parameters to LLMs**: Claim-injected parameters MUST be stripped from MCP `tools/list` `inputSchema` and bound exclusively from verified JWT/OIDC claims.
4. **Never share cache keys across tenants**: `cache.BuildKey` MUST include the resolved tenant/RLS scope.
5. **Never enable `/studio` or `allow_insecure_dev` in `production`**: Enforced by `Config.Validate()`.
6. **Preserve `http.Hijacker` on HTTP middleware wrappers** so `GET /v1/ws` WebSocket upgrades continue to work.
