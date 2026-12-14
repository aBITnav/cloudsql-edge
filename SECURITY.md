# Security Policy

## Supported Versions

| Version | Supported |
| :--- | :---: |
| `1.x` | ✅ |
| `< 1.0` | ❌ (upgrade to `1.0.0`) |

## Reporting a Vulnerability

**Please do not report security vulnerabilities through public GitHub issues.**

Instead, please report them privately via GitHub Security Advisories (`Security` → `Advisories` → `Report a vulnerability` on this repository). Include:
- Affected version / commit SHA
- Reproduction steps or proof-of-concept request
- Potential impact (e.g., RLS bypass, auth bypass, SQL policy bypass, PII leak)

We aim to acknowledge reports within **48 hours** and provide a fix or mitigation plan within **7 days**.

## Security Architecture & Production Hardening Checklist

When deploying `cloudsql-edge` to production (Cloud Run / GKE):
1. Keep `environment: production` — this enforces that `auth.allow_insecure_dev` and `server.enable_studio` cannot be enabled.
2. Connect to Cloud SQL over **Private IP** or **Private Service Connect (PSC)** with `iam_auth: true`.
3. Enable **JWT→RLS `SET LOCAL`** (`database.rls.enabled: true`) and server-injected authenticated MCP/Metric parameters (`source: "claim.tenant_id"`).
4. Enable `guardrails.block_ddl: true`, `guardrails.block_unfiltered_writes: true`, `guardrails.cost_gate.enabled: true`, `guardrails.quota.enabled: true`, and `guardrails.pii.enabled: true`.
5. Use `approvals.backend: database` with `approvals.require_signed_token: true` across multi-replica Cloud Run deployments.
6. Store HMAC signing keys (`CLOUDSQL_EDGE_SIGNING_SECRET`, ≥32 bytes) and Gemini API keys in **Google Cloud Secret Manager** and rotate via `kid`.
