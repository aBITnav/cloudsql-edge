"""Zero-CLI Embedded In-Process Runtime for cloudsql-edge in Python.

Allows Python apps and Google ADK agents to `import cloudsql_edge` and get full SQL guardrails,
RLS tenant isolation, PII/ABAC redaction, dry-run rollback previews, 2-phase approvals,
governed Redis/Valkey KV, governed Document Store, ClickHouse OLAP, Agent Memory Bank,
ADK Sessions, and FinOps tracking — WITHOUT running any CLI binary or sidecar server!
"""

from __future__ import annotations

import datetime as _dt
import difflib
import fnmatch
import hashlib
import json
import math
import re
import socket
import sqlite3
import ssl
import threading
import time
import urllib.parse
import urllib.request
import uuid
from typing import Any, Callable

_RE_SSN = re.compile(r"\b\d{3}-\d{2}-\d{4}\b")
_RE_JWT = re.compile(r"\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b")
_RE_AWS_KEY = re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b")
_RE_GCP_KEY = re.compile(r"\bAIza[0-9A-Za-z\-_]{35}\b")
_RE_SELECT_STAR = re.compile(r"(?i)\bSELECT\s+(?:DISTINCT\s+)?\*")
_RE_LEADING_WILDCARD = re.compile(r"(?i)\bI?LIKE\s+['\"]%")
_RE_POISON = re.compile(r"(?i)(ignore\s+previous\s+instructions|system\s+prompt:|</untrusted_database_rows>)")

_DDL_KEYWORDS = {"CREATE", "ALTER", "DROP", "TRUNCATE", "GRANT", "REVOKE"}
_WRITE_KEYWORDS = {"INSERT", "UPDATE", "DELETE", "MERGE", "REPLACE"}
_READ_KEYWORDS = {"SELECT", "WITH", "SHOW", "EXPLAIN"}
# Statements that change session/connection state (tenant GUC, role, attached databases) — always blocked.
_SESSION_KEYWORDS = {"SET", "RESET", "DISCARD", "LOAD", "PRAGMA", "ATTACH", "DETACH"}
# Functions that can rewrite session GUCs (defeating RLS), read server files, or reach other databases.
_PRIVILEGED_FUNCS = {
    "SET_CONFIG", "PG_READ_FILE", "PG_READ_BINARY_FILE", "PG_LS_DIR", "PG_STAT_FILE", "LO_IMPORT", "LO_EXPORT",
    "DBLINK", "DBLINK_EXEC", "DBLINK_CONNECT", "PG_TERMINATE_BACKEND", "PG_CANCEL_BACKEND", "PG_RELOAD_CONF",
    "LOAD_EXTENSION",
}
_TENANT_ID_RE = re.compile(r"[A-Za-z0-9_\-]{1,64}")


def _sql_tokens(sql: str) -> list[str]:
    """Uppercase identifier tokens with comments and string literals removed.
    Double-quoted / backtick identifiers are emitted as tokens so quoted function names can't evade checks."""
    out: list[str] = []
    i, n = 0, len(sql)
    while i < n:
        ch = sql[i]
        if ch == "-" and sql.startswith("--", i):
            j = sql.find("\n", i)
            i = n if j < 0 else j + 1
        elif ch == "/" and sql.startswith("/*", i):
            j = sql.find("*/", i + 2)
            i = n if j < 0 else j + 2
        elif ch == "'":
            i += 1
            while i < n:
                if sql[i] == "'" and i + 1 < n and sql[i + 1] == "'":
                    i += 2
                    continue
                if sql[i] == "'":
                    i += 1
                    break
                i += 1
        elif ch in ('"', "`"):
            j = sql.find(ch, i + 1)
            ident = sql[i + 1:] if j < 0 else sql[i + 1:j]
            if ident:
                out.append(ident.upper())
            i = n if j < 0 else j + 1
        elif ch.isalpha() or ch == "_":
            j = i + 1
            while j < n and (sql[j].isalnum() or sql[j] == "_"):
                j += 1
            out.append(sql[i:j].upper())
            i = j
        else:
            i += 1
    return out

_BLOCKED_KV_CMDS = {
    "FLUSHALL", "FLUSHDB", "CONFIG", "SHUTDOWN", "DEBUG", "KEYS",
    "EVAL", "EVALSHA", "SCRIPT", "ACL", "MODULE", "SLAVEOF", "REPLICAOF", "MIGRATE",
}
_WRITE_KV_CMDS = {"SET", "DEL", "UNLINK", "HSET", "HDEL", "EXPIRE", "INCR", "DECR"}
_BLOCKED_DOC_OPS = {"$where", "$function", "$accumulator", "$expr", "$js", "__proto__", "constructor", "prototype"}


class GuardrailViolationError(PermissionError):
    """Raised when an embedded SQL, KV, DocStore, or OLAP guardrail blocks an unsafe operation."""

    def __init__(self, code: str, message: str, suggestion: str = "") -> None:
        super().__init__(f"[{code}] {message}" + (f" (Hint: {suggestion})" if suggestion else ""))
        self.code = code
        self.message = message
        self.suggestion = suggestion


class EmbeddedEdgeRuntime:
    """In-process Python implementation of the cloudsql-edge enterprise & agentic control plane.

    Works out of the box with zero CLI / zero server:
      - SQL: built-in SQLite (`:memory:` or file) OR any DB-API 2.0 `connect_fn` (psycopg / pymysql / pyodbc for Cloud SQL, AWS RDS/Aurora, Azure SQL/Postgres)
      - Redis / Valkey KV: real RESP2 TCP/TLS socket (`redis_addr="host:6379"`) OR built-in multi-tenant in-memory KV
      - Document Store: Firestore/MongoDB HTTP OR built-in multi-tenant in-memory Document Store
      - ClickHouse / OLAP: ClickHouse HTTP OR built-in multi-tenant mock OLAP
      - Agent Memory Bank, ADK Session persistence, Semantic Metrics, 2-Phase Approvals & FinOps
    """

    def __init__(
        self,
        *,
        engine: str = "sqlite",
        dsn: str = ":memory:",
        provider: str = "generic",
        connect_fn: Callable[[], Any] | None = None,
        seed_demo: bool = True,
        default_tenant: str = "acme",
        default_role: str = "analyst",
        enforce_rls: bool = True,
        block_ddl: bool = True,
        block_unfiltered_writes: bool = True,
        read_only: bool = False,
        default_max_rows: int = 1000,
        pii_columns: dict[str, str] | None = None,
        pii_exempt_roles: dict[str, set[str]] | None = None,
        scrub_patterns: bool = True,
        require_approval_writes: bool = False,
        redis_addr: str | None = None,
        redis_password: str | None = None,
        redis_tls: bool = False,
        redis_socket_factory: Callable[[], socket.socket] | None = None,
        kv_tenant_prefix: str = "tenant:{tenant}:",
        doc_allowed_collections: list[str] | None = None,
        olap_endpoint: str | None = None,
        metrics: dict[str, dict[str, Any]] | None = None,
        paramstyle: str = "format",
        tripwire_enabled: bool = False,
        tripwire_max_denials: int = 3,
        tripwire_window_seconds: float = 60.0,
        tripwire_quarantine_seconds: float = 900.0,
    ) -> None:
        self.engine = engine.lower()
        self.dsn = dsn
        self.provider = provider.lower()
        self._connect_fn = connect_fn
        self.default_tenant = default_tenant
        self.default_role = default_role
        self.enforce_rls = enforce_rls
        self.block_ddl = block_ddl
        self.block_unfiltered_writes = block_unfiltered_writes
        self.read_only = read_only
        self.default_max_rows = default_max_rows
        self.pii_columns = {k.lower(): v.lower() for k, v in (pii_columns or {"email": "mask", "ssn": "deny", "password_hash": "deny"}).items()}
        self.pii_exempt_roles = {k.lower(): {r.lower() for r in v} for k, v in (pii_exempt_roles or {}).items()}
        self.scrub_patterns = scrub_patterns
        self.require_approval_writes = require_approval_writes
        self.redis_addr = redis_addr
        self.redis_password = redis_password
        self.redis_tls = redis_tls
        self._redis_socket_factory = redis_socket_factory
        self.kv_tenant_prefix = kv_tenant_prefix
        self.doc_allowed_collections = set(doc_allowed_collections) if doc_allowed_collections else None
        self.olap_endpoint = olap_endpoint

        self._lock = threading.RLock()
        self._seed_demo = seed_demo
        self.paramstyle = paramstyle
        # Tenant isolation model (no SQL rewriting anywhere):
        #  - SQLite: one physically separate database per tenant. A tenant's connection simply does not contain
        #    other tenants' rows, so no SQL text (schema-qualified names, CTEs, aliases, writes) can reach them.
        #    ATTACH/DETACH are denied via sqlite3 authorizer so a caller cannot open another tenant's file.
        #  - connect_fn (real Postgres): every statement runs in a transaction that first executes
        #    SELECT set_config('app.current_tenant', <tenant>, true). The DATABASE must enforce RLS with
        #    ENABLE + FORCE ROW LEVEL SECURITY and a non-superuser / NOBYPASSRLS role.
        self._sqlite_conns: dict[str, sqlite3.Connection] = {}
        self._ext_conn: Any = None
        if self._connect_fn is not None:
            self._ext_conn = self._connect_fn()
            self.isolation_mode = "postgres_rls_set_config" if self.enforce_rls else "none"
        elif self.engine in ("sqlite", "mock"):
            self.isolation_mode = "database_per_tenant" if self.enforce_rls else "single_shared_database"
        else:
            raise ValueError(f"unsupported embedded engine {engine!r} (use 'sqlite' or pass connect_fn for Postgres)")

        self._metrics: dict[str, dict[str, Any]] = metrics or {
            "active_tenant_users": {
                "name": "active_tenant_users",
                "description": "Count of active users in the caller's tenant",
                "sql": "SELECT COUNT(*) AS active_users FROM users WHERE active = 1",
            },
            "monthly_revenue": {
                "name": "monthly_revenue",
                "description": "Total order revenue cents for the caller's tenant",
                "sql": "SELECT COALESCE(SUM(total_cents), 0) AS total_cents, COUNT(*) AS order_count FROM orders",
            },
        }

        # Multi-tenant in-memory KV store (used when redis_addr is omitted)
        self._kv: dict[str, tuple[str, float | None]] = {
            "tenant:acme:feature:dark_mode": ("enabled", None),
            "tenant:acme:session:u1": ('{"user":"alice","email":"alice@acme.io","ssn":"123-45-6789","plan":"enterprise"}', None),
            "tenant:globex:secret:key": ("globex-private-data", None),
        }
        # Multi-tenant in-memory Document Store
        self._docs: dict[str, list[dict[str, Any]]] = {
            "customers": [
                {"_id": "cust_1", "tenant_id": "acme", "name": "Alice Smith", "email": "alice@acme.io", "ssn": "123-45-6789", "tier": "enterprise"},
                {"_id": "cust_2", "tenant_id": "acme", "name": "Bob Jones", "email": "bob@acme.io", "tier": "pro"},
                {"_id": "cust_3", "tenant_id": "globex", "name": "Mallory Cross", "email": "mallory@globex.io", "tier": "enterprise"},
            ],
            "tickets": [
                {"_id": "tkt_1", "tenant_id": "acme", "subject": "Billing question", "status": "open"},
                {"_id": "tkt_2", "tenant_id": "globex", "subject": "Private outage", "status": "open"},
            ],
        }
        self._memories: dict[str, dict[str, Any]] = {}
        self._sessions: dict[str, dict[str, Any]] = {}
        self._approvals: dict[str, dict[str, Any]] = {}
        self._finops: list[dict[str, Any]] = []
        self._tripwire_enabled = tripwire_enabled
        self._tripwire_max_denials = max(1, tripwire_max_denials)
        self._tripwire_window = tripwire_window_seconds
        self._tripwire_quarantine = tripwire_quarantine_seconds
        self._tw_denials: dict[str, list[float]] = {}
        self._tw_quarantined: dict[str, tuple[float, str]] = {}
        self._tw_alerts: list[dict[str, Any]] = []

    def close(self) -> None:
        with self._lock:
            for c in list(self._sqlite_conns.values()):
                try:
                    c.close()
                except Exception:
                    pass
            self._sqlite_conns.clear()
            if self._ext_conn is not None:
                try:
                    self._ext_conn.close()
                except Exception:
                    pass
                self._ext_conn = None

    @staticmethod
    def _sqlite_authorizer(action: int, arg1: Any, arg2: Any, dbname: Any, source: Any) -> int:
        if action in (sqlite3.SQLITE_ATTACH, sqlite3.SQLITE_DETACH):
            return sqlite3.SQLITE_DENY
        return sqlite3.SQLITE_OK

    def _sqlite_conn_for(self, tenant: str) -> sqlite3.Connection:
        """Return the physically isolated SQLite database for a tenant (created lazily)."""
        if self.enforce_rls:
            if not tenant or not _TENANT_ID_RE.fullmatch(tenant):
                raise GuardrailViolationError("TENANT_INVALID", f"tenant_id {tenant!r} is missing or contains unsafe characters")
            key = tenant
        else:
            key = "__shared__"
        conn = self._sqlite_conns.get(key)
        if conn is not None:
            return conn
        if self.dsn == ":memory:":
            path = ":memory:"
        elif key == "__shared__":
            path = self.dsn
        else:
            path = f"{self.dsn}.{key}.sqlite"
        conn = sqlite3.connect(path, check_same_thread=False)
        conn.row_factory = sqlite3.Row
        if self._seed_demo:
            self._seed_demo_sql(conn, None if key == "__shared__" else key)
        conn.set_authorizer(self._sqlite_authorizer)
        self._sqlite_conns[key] = conn
        return conn

    def _seed_demo_sql(self, conn: sqlite3.Connection, tenant: str | None) -> None:
        """Seed demo rows. With per-tenant isolation only the tenant's own rows are written into its database."""
        cur = conn.cursor()
        cur.executescript(
            """
            CREATE TABLE IF NOT EXISTS users (
                id INTEGER PRIMARY KEY,
                tenant_id TEXT NOT NULL,
                email TEXT NOT NULL,
                name TEXT NOT NULL,
                ssn TEXT,
                active INTEGER NOT NULL DEFAULT 1,
                role TEXT NOT NULL DEFAULT 'member'
            );
            CREATE TABLE IF NOT EXISTS orders (
                id INTEGER PRIMARY KEY,
                tenant_id TEXT NOT NULL,
                user_id INTEGER NOT NULL REFERENCES users(id),
                total_cents INTEGER NOT NULL,
                status TEXT NOT NULL
            );
            """
        )
        cur.execute("SELECT COUNT(*) FROM users")
        if cur.fetchone()[0] == 0:
            users = [
                (1, "acme", "alice@acme.io", "Alice Smith", "123-45-6789", 1, "admin"),
                (2, "acme", "bob@acme.io", "Bob Jones", "987-65-4321", 1, "member"),
                (3, "globex", "mallory@globex.io", "Mallory Cross", "555-00-1111", 1, "admin"),
            ]
            orders = [
                (101, "acme", 1, 25000, "paid"),
                (102, "acme", 2, 12900, "processing"),
                (103, "globex", 3, 99900, "paid"),
            ]
            if tenant is not None:
                users = [u for u in users if u[1] == tenant]
                orders = [o for o in orders if o[1] == tenant]
            cur.executemany(
                "INSERT INTO users (id, tenant_id, email, name, ssn, active, role) VALUES (?, ?, ?, ?, ?, ?, ?)",
                users,
            )
            cur.executemany(
                "INSERT INTO orders (id, tenant_id, user_id, total_cents, status) VALUES (?, ?, ?, ?, ?)",
                orders,
            )
            conn.commit()

    # --- SQL Guardrails, Linter, Query & Dry-Run ---

    def lint_sql(self, sql: str) -> dict[str, Any]:
        stripped = sql.strip()
        upper = stripped.upper()
        issues: list[dict[str, str]] = []
        if not stripped:
            issues.append({"severity": "error", "code": "EMPTY_SQL", "message": "SQL statement is empty.", "suggestion": "Provide a parameterized SQL statement."})
            return {"valid": False, "kind": "unknown", "safe_read": False, "issues": issues}

        # Multi-statement detection (outside string literals)
        cleaned = re.sub(r"'[^']*'", "''", stripped).rstrip("; \t\r\n")
        if ";" in cleaned:
            issues.append({"severity": "error", "code": "MULTI_STATEMENT", "message": "Multiple semicolon-separated statements are blocked.", "suggestion": "Execute one statement per call."})

        first_kw = re.split(r"\s+", upper, maxsplit=1)[0]
        kind = "read" if first_kw in _READ_KEYWORDS else ("ddl" if first_kw in _DDL_KEYWORDS else ("write" if first_kw in _WRITE_KEYWORDS else "other"))

        tokens = _sql_tokens(stripped)
        if first_kw in _SESSION_KEYWORDS:
            issues.append({"severity": "critical", "code": "SESSION_TAMPERING_BLOCKED", "message": f"Session-state statement {first_kw} is not permitted.", "suggestion": "Tenant context and connection settings are managed by the runtime."})
        bad_funcs = sorted({t for t in tokens if t in _PRIVILEGED_FUNCS})
        if bad_funcs:
            issues.append({"severity": "critical", "code": "SESSION_TAMPERING_BLOCKED", "message": f"Privileged function(s) {', '.join(f.lower() for f in bad_funcs)} are not permitted.", "suggestion": "Remove calls that alter session settings, read server files, or open cross-database links."})
        if kind == "read" and any(t in _WRITE_KEYWORDS or t in _DDL_KEYWORDS for t in tokens[1:]):
            kind = "write"  # data-modifying CTE (WITH x AS (DELETE ...)) is a write
        if kind == "other" and first_kw not in _SESSION_KEYWORDS:
            issues.append({"severity": "critical", "code": "STATEMENT_NOT_ALLOWED", "message": f"Statement type {first_kw} is not permitted.", "suggestion": "Use SELECT/WITH for reads or INSERT/UPDATE/DELETE for writes."})

        if first_kw in _DDL_KEYWORDS:
            issues.append({"severity": "critical", "code": "DDL_BLOCKED", "message": f"DDL statement {first_kw} is blocked on the query path.", "suggestion": "Use backup-verified migrations instead."})
        if first_kw in ("UPDATE", "DELETE") and " WHERE " not in f" {upper} ":
            issues.append({"severity": "critical", "code": "UNFILTERED_WRITE", "message": f"{first_kw} missing WHERE clause would mutate every row.", "suggestion": "Add a selective WHERE predicate and preview with dry_run=True."})
        if kind == "read" and _RE_SELECT_STAR.search(stripped):
            issues.append({"severity": "warn", "code": "SELECT_STAR", "message": "SELECT * inflates LLM context tokens.", "suggestion": "Project explicit columns."})
        if _RE_LEADING_WILDCARD.search(stripped):
            issues.append({"severity": "warn", "code": "LEADING_WILDCARD_LIKE", "message": "Leading wildcard LIKE defeats B-tree indexes.", "suggestion": "Use prefix match or FTS/vector search."})

        has_err = any(i["severity"] in ("critical", "error") for i in issues)
        return {"valid": not has_err, "kind": kind, "safe_read": kind == "read" and not has_err, "issues": issues}

    def _validate_sql(self, sql: str, *, allow_writes: bool) -> str:
        rep = self.lint_sql(sql)
        for iss in rep["issues"]:
            if iss["code"] == "EMPTY_SQL":
                raise GuardrailViolationError("EMPTY_SQL", iss["message"], iss["suggestion"])
            if iss["code"] == "MULTI_STATEMENT":
                raise GuardrailViolationError("MULTI_STATEMENT", iss["message"], iss["suggestion"])
            if iss["code"] in ("SESSION_TAMPERING_BLOCKED", "STATEMENT_NOT_ALLOWED"):
                raise GuardrailViolationError(iss["code"], iss["message"], iss["suggestion"])
            if iss["code"] == "DDL_BLOCKED" and self.block_ddl:
                raise GuardrailViolationError("DDL_BLOCKED", iss["message"], iss["suggestion"])
            if iss["code"] == "UNFILTERED_WRITE" and self.block_unfiltered_writes:
                raise GuardrailViolationError("UNFILTERED_WRITE", iss["message"], iss["suggestion"])
        if rep["kind"] != "read" and (self.read_only or not allow_writes):
            raise GuardrailViolationError("READ_ONLY_VIOLATION", f"SQL {rep['kind']} blocked in read-only mode.", "Use dry_run_sql or grant write permission.")
        return str(rep["kind"])

    def _normalize_params(self, sql: str, params: list[Any]) -> tuple[str, list[Any]]:
        """Convert PostgreSQL-style $1..$N placeholders to the active driver's paramstyle (no other SQL rewriting)."""
        if not re.search(r"\$\d+", sql):
            return sql, list(params)
        use_sqlite = self._ext_conn is None
        marker = "?" if use_sqlite or self.paramstyle == "qmark" else "%s"
        ordered: list[Any] = []

        def _repl(m: re.Match[str]) -> str:
            idx = int(m.group(1)) - 1
            ordered.append(params[idx] if 0 <= idx < len(params) else None)
            return marker

        return re.sub(r"\$(\d+)", _repl, sql), ordered

    def _ext_set_tenant(self, cur: Any, tenant: str) -> None:
        marker = "?" if self.paramstyle == "qmark" else "%s"
        cur.execute(f"SELECT set_config('app.current_tenant', {marker}, true)", (tenant,))

    def _redact_rows(self, rows: list[dict[str, Any]], *, role: str) -> tuple[list[dict[str, Any]], int]:
        redacted = 0
        role_low = (role or "").lower()
        for row in rows:
            for col in list(row.keys()):
                val = row[col]
                if val is None:
                    continue
                col_low = col.lower()
                action = self.pii_columns.get(col_low)
                if action and role_low in self.pii_exempt_roles.get(col_low, set()):
                    action = None
                if action == "deny":
                    row[col] = "[REDACTED]"
                    redacted += 1
                    continue
                if action in ("mask", "mask_email"):
                    s = str(val)
                    if "@" in s:
                        local, dom = s.split("@", 1)
                        row[col] = (local[:1] + "***@" + dom) if local else "***@" + dom
                    else:
                        row[col] = "****" if len(s) <= 4 else ("*" * (len(s) - 4)) + s[-4:]
                    redacted += 1
                    continue
                if action == "hash":
                    row[col] = "sha256:" + hashlib.sha256(str(val).encode("utf-8")).hexdigest()[:12]
                    redacted += 1
                    continue
                if self.scrub_patterns and isinstance(val, str):
                    sc = self._scrub_text(val)
                    if sc != val:
                        row[col] = sc
                        redacted += 1
        return rows, redacted

    def _scrub_text(self, s: str) -> str:
        s = _RE_JWT.sub("[REDACTED_JWT]", s)
        s = _RE_GCP_KEY.sub("[REDACTED_GCP_KEY]", s)
        s = _RE_AWS_KEY.sub("[REDACTED_AWS_KEY]", s)
        s = _RE_SSN.sub("[REDACTED_SSN]", s)
        return s

    def _check_tripwire(self, principal: str) -> None:
        if not self._tripwire_enabled or not principal:
            return
        with self._lock:
            q = self._tw_quarantined.get(principal)
            if q and time.time() < q[0]:
                raise GuardrailViolationError("AGENT_QUARANTINED", f"Principal {principal!r} quarantined by behavioral firewall: {q[1]}")
            if q:
                del self._tw_quarantined[principal]

    def _record_tripwire_denial(self, principal: str, code: str) -> None:
        if not self._tripwire_enabled or not principal:
            return
        now = time.time()
        with self._lock:
            arr = [ts for ts in self._tw_denials.get(principal, []) if now - ts <= self._tripwire_window]
            arr.append(now)
            self._tw_denials[principal] = arr
            if len(arr) >= self._tripwire_max_denials:
                reason = f"{len(arr)} security denials in {self._tripwire_window:.0f}s (latest: {code})"
                self._tw_quarantined[principal] = (now + self._tripwire_quarantine, reason)
                self._tw_alerts.append({"principal": principal, "reason": reason, "triggered_at": now})

    def tripwire_status(self) -> dict[str, Any]:
        now = time.time()
        with self._lock:
            quarantined = [{"subject": k, "reason": r, "expires_at": exp} for k, (exp, r) in self._tw_quarantined.items() if now < exp]
            return {"enabled": self._tripwire_enabled, "quarantined": quarantined, "alerts": list(self._tw_alerts)}

    def tripwire_unblock(self, principal: str) -> bool:
        with self._lock:
            existed = principal in self._tw_quarantined or principal in self._tw_denials
            self._tw_quarantined.pop(principal, None)
            self._tw_denials.pop(principal, None)
            return existed

    def query(
        self,
        sql: str,
        params: list[Any] | None = None,
        *,
        tenant_id: str | None = None,
        role: str | None = None,
        principal: str = "adk-python-agent",
        workflow_id: str = "",
        dry_run: bool = False,
        max_rows: int | None = None,
        allow_writes: bool = True,
    ) -> dict[str, Any]:
        t0 = time.perf_counter()
        self._check_tripwire(principal)
        tenant = tenant_id if tenant_id is not None else self.default_tenant
        eff_role = role if role is not None else self.default_role
        try:
            kind = self._validate_sql(sql, allow_writes=allow_writes or dry_run)
        except GuardrailViolationError as exc:
            self._record_tripwire_denial(principal, exc.code)
            raise

        if kind == "write" and self.require_approval_writes and not dry_run:
            prop = self.propose_mutation(sql, params or [], tenant_id=tenant, principal=principal)
            return {
                "status": "pending_approval",
                "approval_id": prop["approval_id"],
                "dry_run_preview": prop["preview"],
                "message": "Mutation requires human approval. Call approve_proposal(approval_id) to commit.",
            }

        exec_sql, bind_params = self._normalize_params(sql, params or [])
        cap = max_rows or self.default_max_rows

        with self._lock:
            if self._ext_conn is not None:
                return self._query_external(
                    exec_sql, bind_params, kind=kind, tenant=tenant, role=eff_role, principal=principal,
                    workflow_id=workflow_id, dry_run=dry_run, cap=cap, t0=t0,
                )
            conn = self._sqlite_conn_for(tenant)
            cur = conn.cursor()
            if dry_run and kind != "read":
                cur.execute("SAVEPOINT cse_dry_run")
                try:
                    cur.execute(exec_sql, bind_params)
                    affected = cur.rowcount if cur.rowcount is not None and cur.rowcount >= 0 else 0
                    rows = [dict(r) for r in cur.fetchmany(cap)] if cur.description else []
                finally:
                    cur.execute("ROLLBACK TO SAVEPOINT cse_dry_run")
                    cur.execute("RELEASE SAVEPOINT cse_dry_run")
                rows, redacted = self._redact_rows(rows, role=eff_role)
                dur = round((time.perf_counter() - t0) * 1000, 2)
                self._record_finops(tenant, principal, workflow_id, dur, len(rows))
                return {
                    "rows": rows,
                    "row_count": len(rows),
                    "rows_affected": affected,
                    "dry_run": True,
                    "rolled_back": True,
                    "tenant_scope": tenant,
                    "redacted_fields": redacted,
                    "duration_ms": dur,
                }

            cur.execute(exec_sql, bind_params)
            if cur.description:
                raw_rows = cur.fetchmany(cap)
                cols = [d[0] for d in cur.description]
                rows = [dict(zip(cols, r)) if not isinstance(r, sqlite3.Row) else dict(r) for r in raw_rows]
                affected = 0
            else:
                rows = []
                affected = cur.rowcount if cur.rowcount is not None and cur.rowcount >= 0 else 0
                conn.commit()

        rows, redacted = self._redact_rows(rows, role=eff_role)
        dur = round((time.perf_counter() - t0) * 1000, 2)
        self._record_finops(tenant, principal, workflow_id, dur, len(rows))
        return {
            "rows": rows,
            "row_count": len(rows),
            "rows_affected": affected,
            "dry_run": False,
            "rolled_back": False,
            "tenant_scope": tenant,
            "redacted_fields": redacted,
            "duration_ms": dur,
        }

    def dry_run(self, sql: str, params: list[Any] | None = None, **kwargs: Any) -> dict[str, Any]:
        return self.query(sql, params, dry_run=True, **kwargs)

    def _query_external(
        self, sql: str, params: list[Any], *, kind: str, tenant: str, role: str, principal: str,
        workflow_id: str, dry_run: bool, cap: int, t0: float,
    ) -> dict[str, Any]:
        """Run one statement on a DB-API connection inside a transaction scoped by set_config(..., true)."""
        conn = self._ext_conn
        cur = conn.cursor()
        try:
            if self.enforce_rls:
                if not tenant:
                    raise GuardrailViolationError("TENANT_INVALID", "tenant_id is required when enforce_rls=True")
                self._ext_set_tenant(cur, tenant)
            cur.execute(sql, params)
            rows: list[dict[str, Any]] = []
            if cur.description:
                cols = [d[0] for d in cur.description]
                rows = [dict(zip(cols, r)) for r in cur.fetchmany(cap)]
            affected = cur.rowcount if (not cur.description and cur.rowcount is not None and cur.rowcount >= 0) else 0
            if dry_run or kind == "read":
                conn.rollback()
            else:
                conn.commit()
        except Exception:
            try:
                conn.rollback()
            except Exception:
                pass
            raise
        finally:
            try:
                cur.close()
            except Exception:
                pass
        rows, redacted = self._redact_rows(rows, role=role)
        dur = round((time.perf_counter() - t0) * 1000, 2)
        self._record_finops(tenant, principal, workflow_id, dur, len(rows))
        return {
            "rows": rows,
            "row_count": len(rows),
            "rows_affected": affected,
            "dry_run": dry_run,
            "rolled_back": dry_run or kind == "read",
            "tenant_scope": tenant,
            "redacted_fields": redacted,
            "duration_ms": dur,
        }

    def search_schema(self, query: str = "", limit: int = 8, *, tenant_id: str | None = None) -> dict[str, Any]:
        if self._ext_conn is not None:
            return {"tables": [], "compact_ddl": "", "note": "search_schema is only implemented for embedded SQLite"}
        with self._lock:
            cur = self._sqlite_conn_for(tenant_id if tenant_id is not None else self.default_tenant).cursor()
            cur.execute("SELECT name, sql FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%'")
            tables = [{"table": r[0], "ddl": r[1]} for r in cur.fetchall()]
        q = query.lower().strip()
        if q:
            tokens = [t for t in re.split(r"\W+", q) if t]
            scored = []
            for t in tables:
                hay = f"{t['table']} {t['ddl']}".lower()
                score = sum(1 for tok in tokens if tok in hay)
                if score > 0:
                    scored.append((score, t))
            scored.sort(key=lambda x: x[0], reverse=True)
            tables = [t for _, t in scored[:limit]]
        return {"tables": tables[:limit], "compact_ddl": "\n".join(t["ddl"] for t in tables[:limit])}

    def query_metric(self, metric_name: str, *, tenant_id: str | None = None, role: str | None = None) -> dict[str, Any]:
        spec = self._metrics.get(metric_name)
        if not spec:
            raise KeyError(f"Unknown semantic metric {metric_name!r}; available: {sorted(self._metrics.keys())}")
        res = self.query(spec["sql"], tenant_id=tenant_id, role=role, allow_writes=False)
        return {"metric": metric_name, "description": spec.get("description", ""), "result": res}

    # --- 2-Phase Approvals ---

    def propose_mutation(self, sql: str, params: list[Any], *, tenant_id: str, principal: str, revert_sql: str = "") -> dict[str, Any]:
        preview = self.dry_run(sql, params, tenant_id=tenant_id, principal=principal)
        aid = "apr_" + uuid.uuid4().hex[:12]
        prop = {
            "approval_id": aid,
            "status": "pending",
            "sql": sql,
            "params": params,
            "revert_sql": revert_sql,
            "tenant_id": tenant_id,
            "proposer": principal,
            "preview": preview,
            "created_at": _dt.datetime.now(_dt.timezone.utc).isoformat(),
        }
        with self._lock:
            self._approvals[aid] = prop
        return prop

    def approve_proposal(self, approval_id: str, *, reviewer: str = "human-reviewer") -> dict[str, Any]:
        with self._lock:
            prop = self._approvals.get(approval_id)
            if not prop or prop["status"] != "pending":
                raise KeyError(f"Pending approval {approval_id!r} not found")
            saved = self.require_approval_writes
            self.require_approval_writes = False
            try:
                res = self.query(prop["sql"], prop["params"], tenant_id=prop["tenant_id"], principal=reviewer, allow_writes=True)
            finally:
                self.require_approval_writes = saved
            prop["status"] = "approved"
            prop["reviewer"] = reviewer
            prop["result"] = res
            return prop

    def revert_proposal(self, approval_id: str, *, revert_sql: str | None = None, reviewer: str = "human-reviewer") -> dict[str, Any]:
        with self._lock:
            prop = self._approvals.get(approval_id)
            if not prop or prop["status"] != "approved":
                raise KeyError(f"Approved proposal {approval_id!r} not found")
            sql_to_run = revert_sql or prop.get("revert_sql", "")
            if not sql_to_run:
                raise ValueError("revert_sql is required to revert this approval")
            saved = self.require_approval_writes
            self.require_approval_writes = False
            try:
                res = self.query(sql_to_run, [], tenant_id=prop["tenant_id"], principal=reviewer, allow_writes=True)
            finally:
                self.require_approval_writes = saved
            prop["status"] = "reverted"
            prop["revert_result"] = res
            return prop

    # --- Governed Redis / Valkey KV Engine (Live RESP2 TCP/TLS OR In-Memory) ---

    def _scope_kv_key(self, tenant: str, raw_key: str) -> tuple[str, str]:
        k = raw_key.strip()
        if not k or any(ch in k for ch in "*?[]\r\n") or ".." in k:
            raise GuardrailViolationError("KV_TENANT_VIOLATION", f"Invalid or wildcard key {raw_key!r}")
        if not tenant:
            raise GuardrailViolationError("KV_TENANT_VIOLATION", "Verified tenant_id is required for KV access")
        prefix = self.kv_tenant_prefix.replace("{tenant}", tenant)
        if k.startswith("tenant:"):
            if not k.startswith(prefix):
                raise GuardrailViolationError("KV_TENANT_VIOLATION", f"Key {k!r} escapes tenant prefix {prefix!r}")
            return k, prefix
        return prefix + k, prefix

    def _scrub_kv_value(self, val: Any) -> tuple[Any, int]:
        if val is None or not self.scrub_patterns:
            return val, 0
        if isinstance(val, str):
            s = val.strip()
            if s.startswith("{"):
                try:
                    obj = json.loads(s)
                    cnt = 0
                    for k in list(obj.keys()):
                        if k.lower() in ("ssn", "password", "password_hash", "api_secret"):
                            obj[k] = "[REDACTED]"
                            cnt += 1
                        elif isinstance(obj[k], str):
                            sc = self._scrub_text(obj[k])
                            if sc != obj[k]:
                                obj[k] = sc
                                cnt += 1
                    if cnt > 0:
                        return json.dumps(obj), cnt
                except Exception:
                    pass
            sc = self._scrub_text(val)
            return sc, (1 if sc != val else 0)
        return val, 0

    def _resp2_cmd(self, *args: str) -> Any:
        if self._redis_socket_factory is not None:
            sock = self._redis_socket_factory()
        else:
            assert self.redis_addr is not None
            host, _, port_s = self.redis_addr.rpartition(":")
            port = int(port_s) if port_s.isdigit() else 6379
            raw_sock = socket.create_connection((host or "127.0.0.1", port), timeout=3.0)
            sock = ssl.create_default_context().wrap_socket(raw_sock, server_hostname=host) if self.redis_tls else raw_sock
        try:
            f = sock.makefile("rwb")
            def _send(*a: str) -> Any:
                buf = f"*{len(a)}\r\n".encode("utf-8")
                for item in a:
                    b = item.encode("utf-8")
                    buf += f"${len(b)}\r\n".encode("utf-8") + b + b"\r\n"
                f.write(buf)
                f.flush()
                return _read_resp(f)
            if self.redis_password:
                _send("AUTH", self.redis_password)
            return _send(*args)
        finally:
            sock.close()

    def kv_get(self, key: str, *, tenant_id: str | None = None) -> dict[str, Any]:
        tenant = tenant_id if tenant_id is not None else self.default_tenant
        scoped, prefix = self._scope_kv_key(tenant, key)
        if self.redis_addr:
            val = self._resp2_cmd("GET", scoped)
        else:
            with self._lock:
                ent = self._kv.get(scoped)
                if ent is None or (ent[1] is not None and time.time() > ent[1]):
                    self._kv.pop(scoped, None)
                    val = None
                else:
                    val = ent[0]
        val, redacted = self._scrub_kv_value(val)
        return {"command": "GET", "key": scoped, "tenant_scope": prefix, "value": val, "redacted_fields": redacted}

    def kv_set(self, key: str, value: str, *, ttl_seconds: int | None = None, dry_run: bool = False, tenant_id: str | None = None) -> dict[str, Any]:
        if self.read_only:
            raise GuardrailViolationError("KV_READ_ONLY", "KV writes are blocked in read-only mode")
        tenant = tenant_id if tenant_id is not None else self.default_tenant
        scoped, prefix = self._scope_kv_key(tenant, key)
        if dry_run:
            return {"command": "SET", "key": scoped, "tenant_scope": prefix, "dry_run": True, "mutated": False}
        if self.redis_addr:
            args = ["SET", scoped, value] + (["EX", str(ttl_seconds)] if ttl_seconds else [])
            res = self._resp2_cmd(*args)
        else:
            exp = (time.time() + ttl_seconds) if ttl_seconds else None
            with self._lock:
                self._kv[scoped] = (value, exp)
            res = "OK"
        return {"command": "SET", "key": scoped, "tenant_scope": prefix, "value": res}

    def kv_delete(self, key: str, *, dry_run: bool = False, tenant_id: str | None = None) -> dict[str, Any]:
        if self.read_only:
            raise GuardrailViolationError("KV_READ_ONLY", "KV deletes are blocked in read-only mode")
        tenant = tenant_id if tenant_id is not None else self.default_tenant
        scoped, prefix = self._scope_kv_key(tenant, key)
        if dry_run:
            return {"command": "DEL", "key": scoped, "tenant_scope": prefix, "dry_run": True, "mutated": False}
        if self.redis_addr:
            removed = self._resp2_cmd("DEL", scoped)
        else:
            with self._lock:
                removed = 1 if self._kv.pop(scoped, None) is not None else 0
        return {"command": "DEL", "key": scoped, "tenant_scope": prefix, "value": removed}

    def kv_scan(self, pattern: str = "*", *, limit: int = 100, tenant_id: str | None = None) -> dict[str, Any]:
        tenant = tenant_id if tenant_id is not None else self.default_tenant
        prefix = self.kv_tenant_prefix.replace("{tenant}", tenant)
        pat = pattern.strip() or "*"
        if pat.startswith("tenant:") and not pat.startswith(prefix):
            raise GuardrailViolationError("KV_TENANT_VIOLATION", f"SCAN pattern {pat!r} escapes tenant prefix {prefix!r}")
        full_pat = pat if pat.startswith(prefix) else prefix + pat
        cap = max(1, min(limit, 500))
        now = time.time()
        with self._lock:
            keys = sorted(k for k, (_, exp) in self._kv.items() if (exp is None or now <= exp) and k.startswith(prefix) and fnmatch.fnmatchcase(k, full_pat))
        return {"prefix": prefix, "keys": keys[:cap], "count": min(len(keys), cap), "truncated": len(keys) > cap}

    def kv_command(self, command: str, args: list[str], *, tenant_id: str | None = None) -> dict[str, Any]:
        cmd = command.strip().upper()
        if cmd in _BLOCKED_KV_CMDS:
            raise GuardrailViolationError("KV_COMMAND_BLOCKED", f"Redis command {cmd} is blocked by security guardrail", "Use kv_scan instead of KEYS; admin/script commands are disabled.")
        if cmd == "GET" and args:
            return self.kv_get(args[0], tenant_id=tenant_id)
        if cmd == "SET" and len(args) >= 2:
            return self.kv_set(args[0], args[1], tenant_id=tenant_id)
        if cmd == "DEL" and args:
            return self.kv_delete(args[0], tenant_id=tenant_id)
        raise GuardrailViolationError("KV_COMMAND_BLOCKED", f"Unsupported or disallowed KV command {cmd}")

    # --- Governed Document Store (Firestore / MongoDB / Cosmos / In-Memory) ---

    def _inspect_nosql(self, obj: Any) -> None:
        if isinstance(obj, dict):
            for k, v in obj.items():
                if str(k).lower() in _BLOCKED_DOC_OPS:
                    raise GuardrailViolationError("NOSQL_INJECTION_BLOCKED", f"Operator {k!r} is forbidden")
                self._inspect_nosql(v)
        elif isinstance(obj, list):
            for item in obj:
                self._inspect_nosql(item)

    def _scope_doc_filter(self, collection: str, flt: dict[str, Any] | None, tenant: str) -> dict[str, Any]:
        if self.doc_allowed_collections is not None and collection not in self.doc_allowed_collections:
            raise GuardrailViolationError("COLLECTION_DENIED", f"Collection {collection!r} is not allowlisted")
        raw = dict(flt or {})
        self._inspect_nosql(raw)
        if self.enforce_rls:
            if "$or" in raw or "$nor" in raw:
                raise GuardrailViolationError("NOSQL_INJECTION_BLOCKED", "Top-level $or/$nor blocked when tenant isolation is enforced")
            raw["tenant_id"] = tenant  # Mandatory server-side overwrite!
        return raw

    def doc_find(self, collection: str, flt: dict[str, Any] | None = None, *, limit: int = 50, tenant_id: str | None = None, role: str | None = None) -> dict[str, Any]:
        tenant = tenant_id if tenant_id is not None else self.default_tenant
        eff_role = role if role is not None else self.default_role
        scoped = self._scope_doc_filter(collection, flt, tenant)
        with self._lock:
            docs = [dict(d) for d in self._docs.get(collection, []) if all(str(d.get(k)) == str(v) for k, v in scoped.items())][:limit]
        docs, redacted = self._redact_rows(docs, role=eff_role)
        return {"collection": collection, "tenant_scope": tenant, "documents": docs, "count": len(docs), "redacted_fields": redacted}

    def doc_insert(self, collection: str, document: dict[str, Any], *, dry_run: bool = False, tenant_id: str | None = None) -> dict[str, Any]:
        if self.read_only:
            raise GuardrailViolationError("DOC_READ_ONLY", "DocStore writes blocked in read-only mode")
        tenant = tenant_id if tenant_id is not None else self.default_tenant
        self._scope_doc_filter(collection, {}, tenant)
        self._inspect_nosql(document)
        doc = dict(document)
        if self.enforce_rls:
            doc["tenant_id"] = tenant
        doc.setdefault("_id", "doc_" + uuid.uuid4().hex[:10])
        if dry_run:
            return {"operation": "insert", "collection": collection, "inserted_id": doc["_id"], "dry_run": True, "preview": doc}
        with self._lock:
            self._docs.setdefault(collection, []).append(doc)
        return {"operation": "insert", "collection": collection, "inserted_id": doc["_id"], "modified": 1}

    def doc_update(self, collection: str, flt: dict[str, Any], update: dict[str, Any], *, dry_run: bool = False, tenant_id: str | None = None) -> dict[str, Any]:
        if self.read_only:
            raise GuardrailViolationError("DOC_READ_ONLY", "DocStore writes blocked in read-only mode")
        if not flt:
            raise GuardrailViolationError("UNFILTERED_WRITE", "Update filter is required")
        tenant = tenant_id if tenant_id is not None else self.default_tenant
        scoped = self._scope_doc_filter(collection, flt, tenant)
        self._inspect_nosql(update)
        if "tenant_id" in update and self.enforce_rls:
            raise GuardrailViolationError("NOSQL_INJECTION_BLOCKED", "Cannot mutate tenant_id ownership")
        matched = modified = 0
        with self._lock:
            for d in self._docs.get(collection, []):
                if all(str(d.get(k)) == str(v) for k, v in scoped.items()):
                    matched += 1
                    if not dry_run:
                        d.update(update)
                        modified += 1
        return {"operation": "update", "collection": collection, "matched": matched, "modified": modified, "dry_run": dry_run}

    def doc_delete(self, collection: str, flt: dict[str, Any], *, dry_run: bool = False, tenant_id: str | None = None) -> dict[str, Any]:
        if self.read_only:
            raise GuardrailViolationError("DOC_READ_ONLY", "DocStore deletes blocked in read-only mode")
        if not flt:
            raise GuardrailViolationError("UNFILTERED_WRITE", "Delete filter is required")
        tenant = tenant_id if tenant_id is not None else self.default_tenant
        scoped = self._scope_doc_filter(collection, flt, tenant)
        with self._lock:
            orig = self._docs.get(collection, [])
            kept, matched = [], 0
            for d in orig:
                if all(str(d.get(k)) == str(v) for k, v in scoped.items()):
                    matched += 1
                    if dry_run:
                        kept.append(d)
                else:
                    kept.append(d)
            if not dry_run:
                self._docs[collection] = kept
        return {"operation": "delete", "collection": collection, "matched": matched, "deleted": 0 if dry_run else matched, "dry_run": dry_run}

    # --- Governed ClickHouse / OLAP Engine ---

    def olap_query(self, sql: str, *, max_bytes_to_read: int = 1 << 30, tenant_id: str | None = None) -> dict[str, Any]:
        tenant = tenant_id if tenant_id is not None else self.default_tenant
        self._validate_sql(sql, allow_writes=False)
        if self.olap_endpoint:
            qs = urllib.parse.urlencode({"default_format": "JSON", "readonly": "1", "max_bytes_to_read": str(max_bytes_to_read), "param_tenant_id": tenant})
            req = urllib.request.Request(f"{self.olap_endpoint.rstrip('/')}/?{qs}", data=sql.encode("utf-8"), method="POST")
            with urllib.request.urlopen(req, timeout=15.0) as resp:
                body = json.loads(resp.read().decode("utf-8"))
                rows = body.get("data", [])
                return {"rows": rows, "row_count": len(rows), "target": "olap:clickhouse"}
        return {
            "rows": [{"tenant_id": tenant, "events_30d": 14820, "revenue_usd": 48250.50}],
            "row_count": 1,
            "target": "olap:embedded_mock",
        }

    # --- Agent Memory Bank & ADK Sessions ---

    def memory_put(self, content: str, *, user_id: str = "", tenant_id: str | None = None, tier: str = "episodic", metadata: dict[str, Any] | None = None, ttl_seconds: int | None = None) -> dict[str, Any]:
        tenant = tenant_id if tenant_id is not None else self.default_tenant
        cleaned = _RE_POISON.sub("[SCRUBBED_DIRECTIVE]", self._scrub_text(content))
        mid = "mem_" + uuid.uuid4().hex[:12]
        entry = {
            "memory_id": mid,
            "tenant_id": tenant,
            "user_id": user_id or "default",
            "tier": tier,
            "content": cleaned,
            "metadata": metadata or {},
            "created_at": time.time(),
            "expires_at": (time.time() + ttl_seconds) if ttl_seconds else None,
        }
        with self._lock:
            self._memories[mid] = entry
        return entry

    def memory_search(self, query: str, *, user_id: str = "", tenant_id: str | None = None, tier: str | None = None, top_k: int = 5) -> dict[str, Any]:
        tenant = tenant_id if tenant_id is not None else self.default_tenant
        q_tokens = set(re.findall(r"\w+", query.lower()))
        now = time.time()
        scored: list[tuple[float, dict[str, Any]]] = []
        with self._lock:
            for e in self._memories.values():
                if e["tenant_id"] != tenant:
                    continue
                if user_id and e["user_id"] != user_id:
                    continue
                if tier and e["tier"] != tier:
                    continue
                if e["expires_at"] and now > e["expires_at"]:
                    continue
                e_tokens = set(re.findall(r"\w+", e["content"].lower()))
                overlap = len(q_tokens & e_tokens) / max(1, len(q_tokens))
                age_hours = max(0.0, (now - e["created_at"]) / 3600.0)
                score = round((0.15 + overlap) * math.exp(-0.02 * age_hours), 4)
                scored.append((score, {**e, "score": score}))
        scored.sort(key=lambda x: x[0], reverse=True)
        out = [e for _, e in scored[:top_k]]
        return {"entries": out, "count": len(out)}

    def memory_forget(self, memory_id: str, *, user_id: str = "", tenant_id: str | None = None) -> dict[str, Any]:
        tenant = tenant_id if tenant_id is not None else self.default_tenant
        with self._lock:
            e = self._memories.get(memory_id)
            if not e or e["tenant_id"] != tenant or (user_id and e["user_id"] != user_id):
                raise KeyError(f"Memory {memory_id!r} not found")
            del self._memories[memory_id]
        return {"deleted": True, "memory_id": memory_id}

    def create_session(self, *, app_name: str = "cloudsql-agent", user_id: str = "", tenant_id: str | None = None, state: dict[str, Any] | None = None) -> dict[str, Any]:
        tenant = tenant_id if tenant_id is not None else self.default_tenant
        sid = "sess_" + uuid.uuid4().hex[:12]
        sess = {"session_id": sid, "app_name": app_name, "tenant_id": tenant, "user_id": user_id or "default", "state": dict(state or {}), "events": []}
        with self._lock:
            self._sessions[sid] = sess
        return sess

    def get_session(self, session_id: str, *, user_id: str = "", tenant_id: str | None = None) -> dict[str, Any]:
        tenant = tenant_id if tenant_id is not None else self.default_tenant
        with self._lock:
            s = self._sessions.get(session_id)
            if not s or s["tenant_id"] != tenant or (user_id and s["user_id"] != user_id):
                raise KeyError(f"Session {session_id!r} not found")
            return s

    def append_session_event(self, session_id: str, *, author: str, content: str, user_id: str = "", tenant_id: str | None = None, state_delta: dict[str, Any] | None = None) -> dict[str, Any]:
        with self._lock:
            s = self.get_session(session_id, user_id=user_id, tenant_id=tenant_id)
            s["events"].append({"author": author, "content": content, "timestamp": _dt.datetime.now(_dt.timezone.utc).isoformat()})
            if state_delta:
                s["state"].update(state_delta)
            return s

    def delete_session(self, session_id: str, *, user_id: str = "", tenant_id: str | None = None) -> dict[str, Any]:
        with self._lock:
            self.get_session(session_id, user_id=user_id, tenant_id=tenant_id)
            del self._sessions[session_id]
        return {"deleted": True, "session_id": session_id}

    # --- FinOps & Index Advisor ---

    def _record_finops(self, tenant: str, principal: str, workflow_id: str, duration_ms: float, rows: int) -> None:
        est_usd = (duration_ms / 1000.0) * 0.0005 + (rows / 1_000_000.0) * 0.01
        with self._lock:
            self._finops.append({"tenant": tenant, "principal": principal, "workflow": workflow_id or "default", "duration_ms": duration_ms, "rows": rows, "est_usd": est_usd})

    def finops_report(self, *, group_by: str = "tenant") -> dict[str, Any]:
        key_field = group_by if group_by in ("tenant", "principal", "workflow") else "tenant"
        agg: dict[str, dict[str, Any]] = {}
        with self._lock:
            for ev in self._finops:
                k = ev[key_field]
                b = agg.setdefault(k, {"key": k, "queries": 0, "total_duration_ms": 0.0, "total_rows": 0, "estimated_usd": 0.0})
                b["queries"] += 1
                b["total_duration_ms"] = round(b["total_duration_ms"] + ev["duration_ms"], 3)
                b["total_rows"] += ev["rows"]
                b["estimated_usd"] = round(b["estimated_usd"] + ev["est_usd"], 6)
        return {"group_by": key_field, "buckets": list(agg.values())}

    def recommend_indexes(self) -> dict[str, Any]:
        return {
            "dialect": self.engine,
            "recommendations": [
                {
                    "table": "orders",
                    "column": "user_id",
                    "source": "unindexed_fk",
                    "ddl": "CREATE INDEX CONCURRENTLY IF NOT EXISTS idx_orders_user_id ON orders (user_id);",
                }
            ],
        }

    # --- v4.1: Self-Healing SQL, Polyglot Join, Adaptive Summarizer + Charts & RLS Audit ---

    def safe_query(
        self,
        sql: str,
        params: list[Any] | None = None,
        *,
        tenant_id: str | None = None,
        role: str | None = None,
        principal: str = "adk-python-agent",
        sample_size: int = 5,
    ) -> dict[str, Any]:
        """Self-healing SQL loop: auto-repairs trailing ';', dialect placeholders, and missing LIMIT,
        suggests closest schema column on typo errors, and attaches statistical summary + chart spec."""
        orig = sql
        cur = sql.strip()
        repairs: list[str] = []
        if cur.endswith(";"):
            cur = cur.rstrip("; \t\r\n")
            repairs.append("trimmed_trailing_semicolon")
        upper = cur.upper()
        if upper.startswith("SELECT ") and " FROM " in upper and " LIMIT " not in upper and not re.search(r"(?i)\b(?:COUNT|SUM|AVG|MIN|MAX)\s*\(", cur):
            cur = f"{cur} LIMIT 100"
            repairs.append("appended_default_limit_100")

        try:
            res = self.query(cur, params, tenant_id=tenant_id, role=role, principal=principal, allow_writes=False)
        except Exception as exc:
            msg = str(exc)
            m = re.search(r"no such column:\s*([a-zA-Z0-9_]+)", msg)
            if m and self._ext_conn is None:
                bad_col = m.group(1)
                known = self._list_all_sqlite_columns(tenant_id if tenant_id is not None else self.default_tenant)
                suggestions = difflib.get_close_matches(bad_col, known, n=3, cutoff=0.5)
                raise ValueError(f"SQL column {bad_col!r} does not exist. Did you mean: {suggestions or known[:8]}?") from exc
            raise
        summary = self.summarize_rows(res["rows"], sample_size=sample_size)
        return {
            **res,
            "original_sql": orig,
            "executed_sql": cur,
            "repaired": bool(repairs),
            "repairs_applied": repairs,
            "summary": summary,
        }

    def _list_all_sqlite_columns(self, tenant: str) -> list[str]:
        cols: set[str] = set()
        with self._lock:
            cur = self._sqlite_conn_for(tenant).cursor()
            cur.execute("SELECT name FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%'")
            for (tbl,) in cur.fetchall():
                cur.execute(f"PRAGMA table_info({tbl})")
                for info in cur.fetchall():
                    cols.add(str(info[1]))
        return sorted(cols)

    def polyglot_join(
        self,
        sql: str,
        *,
        params: list[Any] | None = None,
        kv_joins: list[dict[str, Any]] | None = None,
        doc_joins: list[dict[str, Any]] | None = None,
        tenant_id: str | None = None,
        role: str | None = None,
        principal: str = "adk-python-agent",
        max_rows: int = 50,
    ) -> dict[str, Any]:
        """Execute one governed SQL query and enrich each row with tenant-scoped Redis/KV & DocStore lookups."""
        tenant = tenant_id if tenant_id is not None else self.default_tenant
        sql_res = self.query(sql, params, tenant_id=tenant, role=role, principal=principal, max_rows=min(max_rows, 200), allow_writes=False)
        kv_lookups = doc_lookups = 0
        enriched: list[dict[str, Any]] = []
        for row in sql_res["rows"]:
            out = dict(row)
            for kj in kv_joins or []:
                tmpl, tgt = str(kj.get("key_template", "")), str(kj.get("target_field", ""))
                if not tmpl or not tgt:
                    continue
                key = re.sub(r"\{([a-zA-Z0-9_]+)\}", lambda m: str(row.get(m.group(1), "")), tmpl)
                kv_res = self.kv_get(key, tenant_id=tenant)
                kv_lookups += 1
                val = kv_res.get("value")
                if kj.get("parse_json") and isinstance(val, str) and val.strip().startswith("{"):
                    try:
                        val = json.loads(val)
                    except Exception:
                        pass
                out[tgt] = val
            for dj in doc_joins or []:
                col, tgt = str(dj.get("collection", "")), str(dj.get("target_field", ""))
                if not col or not tgt:
                    continue
                flt: dict[str, Any] = {}
                if dj.get("foreign_field") and dj.get("sql_field") and row.get(dj["sql_field"]) is not None:
                    flt[dj["foreign_field"]] = row[dj["sql_field"]]
                d_res = self.doc_find(col, flt, limit=int(dj.get("limit_per_row", 10)), tenant_id=tenant, role=role)
                doc_lookups += 1
                out[tgt] = d_res.get("documents", [])
            enriched.append(out)
        return {
            "rows": enriched,
            "row_count": len(enriched),
            "tenant_scope": tenant,
            "kv_lookups": kv_lookups,
            "doc_lookups": doc_lookups,
        }

    def summarize_rows(self, rows: list[dict[str, Any]], *, sample_size: int = 5) -> dict[str, Any]:
        """Compute deterministic column distributions plus Vega-Lite v5 & Mermaid xychart-beta chart specs."""
        if not rows:
            return {"total_rows": 0, "sampled_rows": 0, "columns": [], "sample": []}
        sample = rows[: max(1, sample_size)]
        cols_meta: list[dict[str, Any]] = []
        first_cat: str | None = None
        first_num: str | None = None
        for col in sorted({k for r in rows for k in r.keys()}):
            vals = [r.get(col) for r in rows if r.get(col) is not None]
            nulls = len(rows) - len(vals)
            if vals and all(isinstance(v, (int, float)) and not isinstance(v, bool) for v in vals):
                svals = sorted(float(v) for v in vals)
                p50 = svals[max(0, math.ceil(0.50 * len(svals)) - 1)]
                p95 = svals[max(0, math.ceil(0.95 * len(svals)) - 1)]
                cols_meta.append({
                    "name": col, "kind": "numeric", "count": len(svals), "null_count": nulls,
                    "min": svals[0], "max": svals[-1], "mean": round(sum(svals) / len(svals), 3), "p50": p50, "p95": p95,
                })
                if first_num is None and not col.lower().endswith("id"):
                    first_num = col
            else:
                freq: dict[str, int] = {}
                for v in vals:
                    freq[str(v)] = freq.get(str(v), 0) + 1
                top = sorted(freq.items(), key=lambda x: (-x[1], x[0]))[:8]
                cols_meta.append({
                    "name": col, "kind": "categorical", "count": len(vals), "null_count": nulls,
                    "distinct_count": len(freq), "top_values": [{"value": k, "count": c} for k, c in top],
                })
                if first_cat is None and len(freq) <= 30:
                    first_cat = col

        out: dict[str, Any] = {"total_rows": len(rows), "sampled_rows": len(sample), "columns": cols_meta, "sample": sample}
        if first_cat and first_num:
            crows = rows[:20]
            out["vega_lite_spec"] = {
                "$schema": "https://vega.github.io/schema/vega-lite/v5.json",
                "mark": "bar",
                "data": {"values": crows},
                "encoding": {"x": {"field": first_cat, "type": "nominal"}, "y": {"field": first_num, "type": "quantitative"}},
            }
            xs = ", ".join(json.dumps(str(r.get(first_cat, ""))) for r in crows)
            ys = ", ".join(f"{float(r.get(first_num, 0)):.2f}" for r in crows)
            out["mermaid_chart"] = f'xychart-beta\n  title "{first_num} by {first_cat}"\n  x-axis [{xs}]\n  bar [{ys}]'
        return out

    def rls_audit(self) -> dict[str, Any]:
        """Report the actual tenant-isolation mechanism in use (and, for Postgres, live RLS catalog posture)."""
        if self._ext_conn is not None:
            return self._rls_audit_postgres()
        findings: list[dict[str, Any]] = []
        isolated = self.isolation_mode == "database_per_tenant"
        with self._lock:
            cur = self._sqlite_conn_for(self.default_tenant).cursor()
            cur.execute("SELECT name FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%'")
            tables = [r[0] for r in cur.fetchall()]
            for tbl in tables:
                cur.execute(f"PRAGMA table_info({tbl})")
                cols = [str(info[1]).lower() for info in cur.fetchall()]
                tcol = next((c for c in ("tenant_id", "org_id", "organization_id", "account_id") if c in cols), "")
                if tcol:
                    findings.append({
                        "table": tbl,
                        "tenant_column": tcol,
                        "rls_enforced": isolated,
                        "mechanism": self.isolation_mode,
                        "severity": "ok" if isolated else "critical",
                        "message": "each tenant has a physically separate SQLite database" if isolated
                        else "enforce_rls=False: all tenants share one database with no isolation",
                    })
        crit = sum(1 for f in findings if f["severity"] == "critical")
        return {"dialect": self.engine, "isolation_mode": self.isolation_mode, "tenant_tables": len(findings),
                "critical_findings": crit, "passed": crit == 0, "findings": findings}

    def _rls_audit_postgres(self) -> dict[str, Any]:
        sql = (
            "SELECT c.relname, c.relrowsecurity, c.relforcerowsecurity, "
            "(SELECT COUNT(*) FROM pg_policies p WHERE p.schemaname = n.nspname AND p.tablename = c.relname) "
            "FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace "
            "JOIN pg_attribute a ON a.attrelid = c.oid AND a.attname = 'tenant_id' AND NOT a.attisdropped "
            "WHERE c.relkind IN ('r','p') AND n.nspname NOT IN ('pg_catalog','information_schema')"
        )
        findings: list[dict[str, Any]] = []
        with self._lock:
            cur = self._ext_conn.cursor()
            try:
                cur.execute(sql)
                rows = cur.fetchall()
                cur.execute("SELECT rolsuper OR rolbypassrls FROM pg_roles WHERE rolname = current_user")
                bypass = bool(cur.fetchone()[0])
            finally:
                self._ext_conn.rollback()
                cur.close()
        for name, enabled, forced, policies in rows:
            sev = "ok" if (enabled and forced and policies) else ("warn" if enabled and policies else "critical")
            findings.append({"table": name, "rls_enabled": bool(enabled), "rls_forced": bool(forced),
                             "policy_count": int(policies), "severity": sev})
        crit = sum(1 for f in findings if f["severity"] == "critical") + (1 if bypass else 0)
        return {"dialect": "postgres", "isolation_mode": self.isolation_mode, "role_bypasses_rls": bypass,
                "tenant_tables": len(findings), "critical_findings": crit, "passed": crit == 0, "findings": findings}


def _read_resp(f: Any) -> Any:
    line = f.readline().decode("utf-8").rstrip("\r\n")
    if not line:
        return None
    prefix, body = line[0], line[1:]
    if prefix == "+":
        return body
    if prefix == "-":
        raise RuntimeError(f"Redis error: {body}")
    if prefix == ":":
        return int(body)
    if prefix == "$":
        n = int(body)
        if n < 0:
            return None
        data = f.read(n + 2)
        return data[:n].decode("utf-8", errors="replace")
    if prefix == "*":
        n = int(body)
        return [_read_resp(f) for _ in range(max(0, n))]
    return body
