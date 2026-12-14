from __future__ import annotations

import json
import urllib.error
import urllib.parse
import urllib.request
from contextlib import contextmanager
from dataclasses import dataclass
from typing import Any, Callable, Iterator


class CloudSQLEdgeError(RuntimeError):
    """Structured error returned by a cloudsql-edge gateway."""

    def __init__(
        self,
        status: int,
        code: str,
        message: str,
        hint: str = "",
        retryable: bool = False,
        sqlstate: str = "",
        request_id: str = "",
    ) -> None:
        detail = f"{code}: {message}"
        if hint:
            detail += f" (Hint: {hint})"
        super().__init__(detail)
        self.status = status
        self.code = code
        self.message = message
        self.hint = hint
        self.retryable = retryable
        self.sqlstate = sqlstate
        self.request_id = request_id


@dataclass
class EdgeTransaction:
    client: CloudSQLEdgeClient
    tx_id: str
    read_only: bool
    expires_at: str
    _closed: bool = False

    def query(
        self,
        sql: str,
        params: list[Any] | None = None,
        *,
        row_format: str = "object",
        max_rows: int | None = None,
    ) -> dict[str, Any]:
        payload: dict[str, Any] = {"sql": sql, "params": params or [], "row_format": row_format}
        if max_rows is not None:
            payload["max_rows"] = max_rows
        return self.client._request("POST", f"/v1/tx/{urllib.parse.quote(self.tx_id)}/query", payload)

    def commit(self) -> None:
        if not self._closed:
            self._closed = True
            self.client._request("POST", f"/v1/tx/{urllib.parse.quote(self.tx_id)}/commit")

    def rollback(self) -> None:
        if not self._closed:
            self._closed = True
            self.client._request("POST", f"/v1/tx/{urllib.parse.quote(self.tx_id)}/rollback")


class CloudSQLEdgeClient:
    """Zero-dependency HTTP/MCP/RAG client for cloudsql-edge (compatible with Google ADK, LangGraph, Cloud Functions)."""

    def __init__(
        self,
        url: str,
        token: str | Callable[[], str] | None = None,
        *,
        timeout: float = 15.0,
        headers: dict[str, str] | None = None,
        opener: Callable[[urllib.request.Request, float], tuple[int, bytes]] | None = None,
    ) -> None:
        if not url:
            raise ValueError("url is required")
        self.base_url = url.rstrip("/")
        self._token = token
        self.timeout = timeout
        self._headers = dict(headers or {})
        self._opener = opener

    def query(
        self,
        sql: str,
        params: list[Any] | None = None,
        *,
        database: str | None = None,
        bookmark: str | None = None,
        mode: str = "auto",
        row_format: str = "object",
        max_rows: int | None = None,
        dry_run: bool = False,
        cache: dict[str, Any] | None = None,
        invalidate_tags: list[str] | None = None,
    ) -> dict[str, Any]:
        body: dict[str, Any] = {
            "sql": sql,
            "params": params or [],
            "mode": mode,
            "row_format": row_format,
        }
        if database:
            body["database"] = database
        if bookmark:
            body["bookmark"] = bookmark
        if max_rows is not None:
            body["max_rows"] = max_rows
        if dry_run:
            body["dry_run"] = True
        if cache:
            body["cache"] = cache
        if invalidate_tags:
            body["invalidate_tags"] = invalidate_tags
        return self._request("POST", "/v1/query", body)

    def dry_run(self, sql: str, params: list[Any] | None = None) -> dict[str, Any]:
        return self.query(sql, params, dry_run=True)

    def batch(self, statements: list[dict[str, Any]], *, atomic: bool = True, read_only: bool = False) -> dict[str, Any]:
        return self._request("POST", "/v1/batch", {"atomic": atomic, "read_only": read_only, "statements": statements})

    @contextmanager
    def transaction(self, *, read_only: bool = False, isolation: str | None = None) -> Iterator[EdgeTransaction]:
        body: dict[str, Any] = {"read_only": read_only}
        if isolation:
            body["isolation"] = isolation
        created = self._request("POST", "/v1/tx/begin", body)
        tx = EdgeTransaction(
            client=self,
            tx_id=created["tx_id"],
            read_only=bool(created.get("read_only", False)),
            expires_at=str(created.get("expires_at", "")),
        )
        try:
            yield tx
            tx.commit()
        except Exception:
            try:
                tx.rollback()
            except Exception:
                pass
            raise

    def search_schema(self, query: str, *, limit: int = 8, neighbors: bool = True) -> dict[str, Any]:
        qs = urllib.parse.urlencode({"q": query, "limit": limit, "neighbors": "true" if neighbors else "false"})
        return self._request("GET", f"/v1/schema/search?{qs}")

    def vector_search(
        self,
        collection: str,
        embedding: list[float] | None = None,
        *,
        query_text: str | None = None,
        hybrid_query: str | None = None,
        filter: dict[str, Any] | None = None,
        top_k: int = 10,
    ) -> dict[str, Any]:
        body: dict[str, Any] = {"collection": collection, "top_k": top_k}
        if embedding is not None:
            body["embedding"] = embedding
        if query_text:
            body["query_text"] = query_text
        if hybrid_query:
            body["hybrid_query"] = hybrid_query
        if filter:
            body["filter"] = filter
        return self._request("POST", "/v1/vector/search", body)

    def advisors(self, limit: int = 10) -> dict[str, Any]:
        return self._request("GET", f"/v1/advisors?limit={limit}")

    def list_approvals(self, status: str | None = None) -> dict[str, Any]:
        qs = f"?status={urllib.parse.quote(status)}" if status else ""
        return self._request("GET", f"/v1/approvals{qs}")

    def approve_proposal(self, approval_id: str, *, approval_token: str | None = None) -> dict[str, Any]:
        body = {"approval_token": approval_token} if approval_token else {}
        return self._request("POST", f"/v1/approvals/{urllib.parse.quote(approval_id)}/approve", body)

    def lint_sql(self, sql: str) -> dict[str, Any]:
        return self._request("POST", "/v1/sql/lint", {"sql": sql})

    def audit_log(self, *, principal: str | None = None, status: str | None = None, limit: int = 50) -> dict[str, Any]:
        params: dict[str, Any] = {"limit": limit}
        if principal:
            params["principal"] = principal
        if status:
            params["status"] = status
        return self._request("GET", f"/v1/audit?{urllib.parse.urlencode(params)}")

    def query_stats(self, limit: int = 25) -> dict[str, Any]:
        return self._request("GET", f"/v1/stats/queries?limit={limit}")

    def capabilities(self) -> dict[str, Any]:
        return self._request("GET", "/v1/capabilities")

    def revert_proposal(self, approval_id: str, *, revert_sql: str | None = None, revert_params: list[Any] | None = None) -> dict[str, Any]:
        body: dict[str, Any] = {}
        if revert_sql:
            body["revert_sql"] = revert_sql
        if revert_params is not None:
            body["revert_params"] = revert_params
        return self._request("POST", f"/v1/approvals/{urllib.parse.quote(approval_id)}/revert", body)

    def list_metrics(self) -> dict[str, Any]:
        return self._request("GET", "/v1/metrics-catalog")

    def query_metric(self, metric_name: str, params: dict[str, Any] | None = None, *, database: str | None = None) -> dict[str, Any]:
        body: dict[str, Any] = {}
        if params:
            body["params"] = params
        if database:
            body["database"] = database
        return self._request("POST", f"/v1/metrics-catalog/{urllib.parse.quote(metric_name)}/query", body)

    def create_sandbox(self, *, point_in_time: str | None = None, ttl_seconds: int | None = None) -> dict[str, Any]:
        body: dict[str, Any] = {}
        if point_in_time:
            body["point_in_time"] = point_in_time
        if ttl_seconds is not None:
            body["ttl_seconds"] = ttl_seconds
        return self._request("POST", "/v1/sandboxes", body)

    def delete_sandbox(self, sandbox_id: str) -> dict[str, Any]:
        return self._request("DELETE", f"/v1/sandboxes/{urllib.parse.quote(sandbox_id)}")

    def publish_event(self, channel: str, payload: Any) -> dict[str, Any]:
        return self._request("POST", "/v1/events/publish", {"channel": channel, "payload": payload})

    def graphql(self, query: str, variables: dict[str, Any] | None = None, operation_name: str | None = None) -> dict[str, Any]:
        body: dict[str, Any] = {"query": query}
        if variables:
            body["variables"] = variables
        if operation_name:
            body["operationName"] = operation_name
        return self._request("POST", "/v1/graphql", body)

    def plan_regressions(self) -> dict[str, Any]:
        return self._request("GET", "/v1/plans/regressions")

    def approval_card(self, approval_id: str, fmt: str = "elicitation") -> dict[str, Any]:
        return self._request("GET", f"/v1/approvals/{urllib.parse.quote(approval_id)}/card?format={urllib.parse.quote(fmt)}")

    def mcp_task_create(self, name: str, arguments: dict[str, Any] | None = None) -> Any:
        return self.mcp("tasks/create", {"name": name, "arguments": arguments or {}})

    def mcp_task_get(self, task_id: str) -> Any:
        return self.mcp("tasks/get", {"task_id": task_id})

    # --- v3.0 GCP-Native & Agentic Methods ---

    def a2a_send(self, text: str, *, data: dict[str, Any] | None = None, session_id: str | None = None) -> dict[str, Any]:
        parts: list[dict[str, Any]] = [{"type": "text", "text": text}]
        if data:
            parts.append({"type": "data", "data": data})
        params: dict[str, Any] = {"message": {"role": "user", "parts": parts}}
        if session_id:
            params["sessionId"] = session_id
        resp = self._request("POST", "/a2a", {"jsonrpc": "2.0", "id": 1, "method": "tasks/send", "params": params})
        return resp.get("result", resp)

    def memory_put(self, content: str, *, user_id: str = "", tier: str = "episodic", metadata: dict[str, Any] | None = None, ttl_seconds: int | None = None) -> dict[str, Any]:
        body: dict[str, Any] = {"content": content, "tier": tier}
        if user_id:
            body["user_id"] = user_id
        if metadata:
            body["metadata"] = metadata
        if ttl_seconds is not None:
            body["ttl_seconds"] = ttl_seconds
        return self._request("POST", "/v1/memory", body)

    def memory_search(self, query: str, *, user_id: str = "", tier: str | None = None, top_k: int = 5) -> dict[str, Any]:
        body: dict[str, Any] = {"query": query, "top_k": top_k}
        if user_id:
            body["user_id"] = user_id
        if tier:
            body["tier"] = tier
        return self._request("POST", "/v1/memory/search", body)

    def memory_forget(self, memory_id: str, *, user_id: str = "") -> dict[str, Any]:
        qs = f"?user_id={urllib.parse.quote(user_id)}" if user_id else ""
        return self._request("DELETE", f"/v1/memory/{urllib.parse.quote(memory_id)}{qs}")

    def create_session(self, *, app_name: str = "cloudsql-agent", user_id: str = "", state: dict[str, Any] | None = None) -> dict[str, Any]:
        body: dict[str, Any] = {"app_name": app_name, "state": state or {}}
        if user_id:
            body["user_id"] = user_id
        return self._request("POST", "/v1/sessions", body)

    def get_session(self, session_id: str, *, user_id: str = "") -> dict[str, Any]:
        qs = f"?user_id={urllib.parse.quote(user_id)}" if user_id else ""
        return self._request("GET", f"/v1/sessions/{urllib.parse.quote(session_id)}{qs}")

    def append_session_event(self, session_id: str, *, author: str, content: str, user_id: str = "", state_delta: dict[str, Any] | None = None) -> dict[str, Any]:
        body: dict[str, Any] = {"author": author, "content": content}
        if user_id:
            body["user_id"] = user_id
        if state_delta:
            body["state_delta"] = state_delta
        return self._request("POST", f"/v1/sessions/{urllib.parse.quote(session_id)}/events", body)

    def delete_session(self, session_id: str, *, user_id: str = "") -> dict[str, Any]:
        qs = f"?user_id={urllib.parse.quote(user_id)}" if user_id else ""
        return self._request("DELETE", f"/v1/sessions/{urllib.parse.quote(session_id)}{qs}")

    def federated_query(self, sql: str, *, max_bytes_billed: int | None = None) -> dict[str, Any]:
        body: dict[str, Any] = {"sql": sql}
        if max_bytes_billed is not None:
            body["max_bytes_billed"] = max_bytes_billed
        return self._request("POST", "/v1/federated/query", body)

    def finops_report(self, *, group_by: str = "tenant") -> dict[str, Any]:
        return self._request("GET", f"/v1/finops/attribution?group_by={urllib.parse.quote(group_by)}")

    def recommend_indexes(self) -> dict[str, Any]:
        return self._request("GET", "/v1/advisors/indexes")

    def dispatch_job(self, path: str, payload: dict[str, Any], *, workflow_id: str | None = None) -> dict[str, Any]:
        body: dict[str, Any] = {"path": path, "payload": payload}
        if workflow_id:
            body["workflow_id"] = workflow_id
        return self._request("POST", "/v1/jobs/dispatch", body)

    def anonymize_sandbox(self, sandbox_id: str) -> dict[str, Any]:
        return self._request("POST", f"/v1/sandboxes/{urllib.parse.quote(sandbox_id)}/anonymize", {})

    # --- v4.0 Polyglot KV (Redis/Valkey), Document Store & ClickHouse OLAP ---

    def kv_get(self, key: str) -> dict[str, Any]:
        return self._request("POST", "/v1/kv/get", {"key": key})

    def kv_set(self, key: str, value: str, *, ttl_seconds: int | None = None, dry_run: bool = False) -> dict[str, Any]:
        body: dict[str, Any] = {"key": key, "value": value, "dry_run": dry_run}
        if ttl_seconds is not None:
            body["ttl_seconds"] = ttl_seconds
        return self._request("POST", "/v1/kv/set", body)

    def kv_delete(self, key: str, *, dry_run: bool = False) -> dict[str, Any]:
        return self._request("DELETE", "/v1/kv/delete", {"key": key, "dry_run": dry_run})

    def kv_scan(self, pattern: str = "*", *, limit: int = 100) -> dict[str, Any]:
        qs = urllib.parse.urlencode({"pattern": pattern, "limit": limit})
        return self._request("GET", f"/v1/kv/keys?{qs}")

    def kv_command(self, command: str, args: list[str], *, dry_run: bool = False) -> dict[str, Any]:
        return self._request("POST", "/v1/kv/command", {"command": command, "args": args, "dry_run": dry_run})

    def doc_find(self, collection: str, flt: dict[str, Any] | None = None, *, projection: list[str] | None = None, limit: int = 50) -> dict[str, Any]:
        body: dict[str, Any] = {"collection": collection, "limit": limit}
        if flt:
            body["filter"] = flt
        if projection:
            body["projection"] = projection
        return self._request("POST", "/v1/docs/find", body)

    def doc_insert(self, collection: str, document: dict[str, Any], *, dry_run: bool = False) -> dict[str, Any]:
        return self._request("POST", "/v1/docs/insert", {"collection": collection, "document": document, "dry_run": dry_run})

    def doc_update(self, collection: str, flt: dict[str, Any], update: dict[str, Any], *, dry_run: bool = False) -> dict[str, Any]:
        return self._request("POST", "/v1/docs/update", {"collection": collection, "filter": flt, "update": update, "dry_run": dry_run})

    def doc_delete(self, collection: str, flt: dict[str, Any], *, dry_run: bool = False) -> dict[str, Any]:
        return self._request("POST", "/v1/docs/delete", {"collection": collection, "filter": flt, "dry_run": dry_run})

    def olap_query(self, sql: str, *, params: dict[str, str] | None = None, max_bytes_to_read: int | None = None) -> dict[str, Any]:
        body: dict[str, Any] = {"sql": sql}
        if params:
            body["params"] = params
        if max_bytes_to_read is not None:
            body["max_bytes_to_read"] = max_bytes_to_read
        return self._request("POST", "/v1/olap/query", body)

    def rls_audit(self) -> dict[str, Any]:
        return self._request("GET", "/v1/schema/rls-audit")

    def schema_drift(self) -> dict[str, Any]:
        return self._request("GET", "/v1/schema/drift")

    def polyglot_join(
        self,
        sql: str,
        *,
        params: list[Any] | None = None,
        kv_joins: list[dict[str, Any]] | None = None,
        doc_joins: list[dict[str, Any]] | None = None,
        max_rows: int = 50,
    ) -> dict[str, Any]:
        body: dict[str, Any] = {"sql": sql, "max_rows": max_rows}
        if params:
            body["params"] = params
        if kv_joins:
            body["kv_joins"] = kv_joins
        if doc_joins:
            body["doc_joins"] = doc_joins
        return self._request("POST", "/v1/polyglot/join", body)

    def summarize_rows(self, rows: list[dict[str, Any]], *, sample_size: int = 5) -> dict[str, Any]:
        return self._request("POST", "/v1/results/summarize", {"rows": rows, "sample_size": sample_size})

    def tripwire_status(self) -> dict[str, Any]:
        return self._request("GET", "/v1/security/tripwire")

    def tripwire_unblock(self, subject: str) -> dict[str, Any]:
        return self._request("POST", "/v1/security/tripwire/unblock", {"subject": subject})

    def mint_jit_token(
        self,
        sub: str,
        *,
        ticket_id: str = "",
        reason: str = "",
        ttl_seconds: int = 300,
        max_uses: int = 1,
        scopes: list[str] | None = None,
        attributes: dict[str, str] | None = None,
    ) -> dict[str, Any]:
        body: dict[str, Any] = {"sub": sub, "ttl_seconds": ttl_seconds, "max_uses": max_uses}
        if ticket_id:
            body["ticket_id"] = ticket_id
        if reason:
            body["reason"] = reason
        if scopes:
            body["scopes"] = scopes
        if attributes:
            body["attributes"] = attributes
        return self._request("POST", "/v1/tokens/jit", body)

    def revoke_jit_token(self, jti: str) -> dict[str, Any]:
        return self._request("DELETE", f"/v1/tokens/jit/{urllib.parse.quote(jti)}")

    def reject_proposal(self, approval_id: str, reason: str = "") -> dict[str, Any]:
        return self._request("POST", f"/v1/approvals/{urllib.parse.quote(approval_id)}/reject", {"reason": reason})

    def mcp(self, method: str, params: dict[str, Any] | None = None) -> Any:
        resp = self._request("POST", "/mcp", {"jsonrpc": "2.0", "id": 1, "method": method, "params": params or {}})
        if "error" in resp and resp["error"]:
            err = resp["error"]
            raise CloudSQLEdgeError(400, f"MCP_{err.get('code')}", str(err.get("message", "MCP error")))
        return resp.get("result")

    def _resolve_token(self) -> str | None:
        if self._token is None:
            return None
        return self._token() if callable(self._token) else self._token

    def _request(self, method: str, path: str, body: dict[str, Any] | None = None) -> Any:
        url = f"{self.base_url}{path}"
        headers = {"Accept": "application/json", **self._headers}
        data: bytes | None = None
        if body is not None:
            headers["Content-Type"] = "application/json"
            data = json.dumps(body).encode("utf-8")
        token = self._resolve_token()
        if token:
            headers["Authorization"] = f"Bearer {token}"

        req = urllib.request.Request(url, data=data, headers=headers, method=method)

        if self._opener is not None:
            status, raw = self._opener(req, self.timeout)
        else:
            try:
                with urllib.request.urlopen(req, timeout=self.timeout) as resp:
                    status = resp.status
                    raw = resp.read()
            except urllib.error.HTTPError as exc:
                status = exc.code
                raw = exc.read()

        parsed = json.loads(raw.decode("utf-8")) if raw else {}
        if status >= 400:
            err = parsed.get("error", {}) if isinstance(parsed, dict) else {}
            raise CloudSQLEdgeError(
                status=status,
                code=str(err.get("code", f"HTTP_{status}")),
                message=str(err.get("message", "request failed")),
                hint=str(err.get("hint", "")),
                retryable=bool(err.get("retryable", False)),
                sqlstate=str(err.get("sqlstate", "")),
                request_id=str(err.get("request_id", "")),
            )
        return parsed
