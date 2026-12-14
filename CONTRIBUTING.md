# Contributing to `cloudsql-edge`

Thank you for contributing to `cloudsql-edge`! This project is clean-room open source built strictly on public Google Cloud APIs (`cloud-sql-go-connector`, `sqladmin/v1`, Gemini Embeddings REST API).

## Local Development Setup

### Prerequisites
- **Go 1.27+** (for the gateway & CLI)
- **Python 3.10+** (for `sdk/python` tests — zero third-party deps)
- **Node.js 22+ & pnpm 9+** (optional, for building `packages/*`)
- **Docker** (optional, for `docker compose up` with real PostgreSQL + `pgvector` + Redis)

### Run Tests Locally (100% Offline)

```bash
# Go vet + race-detector tests + coverage
go vet ./...
go test -race -count=1 -cover ./...

# Build binary & validate reference configuration
make build
CLOUDSQL_EDGE_SIGNING_SECRET="0123456789abcdef0123456789abcdef" \
  ./bin/cloudsql-edge validate-config --config=cloudsql-edge.example.yaml

# Run Python SDK unit tests
PYTHONPATH=sdk/python python3 -m unittest discover -s sdk/python/tests -v

# Run TypeScript SDK build & tests (requires pnpm)
pnpm install
pnpm -r build
pnpm --filter @cloudsql/edge test
```

### Run Local Dev Gateway + Studio

```bash
./bin/cloudsql-edge serve --engine=mock --allow-insecure-dev --studio --addr=:8080
# Open http://localhost:8080/studio
```

## Non-Negotiable Architecture Invariants

Every PR must preserve these invariants (also listed in [`AGENTS.md`](AGENTS.md)):
1. **Never bypass `guardrails.Validate`, ABAC rules, or cumulative quotas** before executing SQL.
2. **Never leak RLS session variables across pooled connections** — always use transaction-local `SELECT set_config($1, $2, true)`.
3. **Never expose `param.Source` authenticated parameters to LLMs** in MCP `tools/list` or `/v1/metrics-catalog`.
4. **Never share cache keys or realtime SSE events across tenants.**
5. **Never bypass `Principal.CanAccessDatabase()` or Auto-REST allowlists.**
6. **Keep `config.Load()` strict (`KnownFields(true)`)** so YAML typos fail fast.
7. **Preserve `http.Hijacker` and `http.Flusher`** on all HTTP middleware wrappers.

## Pull Request Checklist
- [ ] New behavior is covered by race-safe Go tests (`go test -race -count=1 ./...`) and/or Python/TS tests.
- [ ] Any new config field is documented in [`cloudsql-edge.example.yaml`](cloudsql-edge.example.yaml) and validated via `cloudsql-edge validate-config`.
- [ ] Any new HTTP/MCP endpoint is documented in [`internal/httpapi/openapi.go`](internal/httpapi/openapi.go), [`README.md`](README.md), and [`llms.txt`](llms.txt).
