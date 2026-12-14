"""Drop-in Google ADK SessionService & MemoryService adapters backed by cloudsql-edge (Remote OR Embedded Zero-CLI)."""

from __future__ import annotations

from typing import Any


class CloudSQLEdgeSessionService:
    """Tenant-isolated Google ADK SessionService persisted via remote cloudsql-edge OR embedded zero-CLI runtime."""

    def __init__(self, client: Any, app_name: str = "cloudsql-agent") -> None:
        self._client = client
        self._app_name = app_name

    def create_session(self, user_id: str, state: dict[str, Any] | None = None) -> dict[str, Any]:
        return self._client.create_session(app_name=self._app_name, user_id=user_id, state=state)

    def get_session(self, session_id: str, user_id: str = "") -> dict[str, Any]:
        return self._client.get_session(session_id, user_id=user_id)

    def append_event(
        self,
        session_id: str,
        *,
        author: str,
        content: str,
        user_id: str = "",
        state_delta: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        return self._client.append_session_event(
            session_id,
            author=author,
            content=content,
            user_id=user_id,
            state_delta=state_delta,
        )

    def delete_session(self, session_id: str, user_id: str = "") -> dict[str, Any]:
        return self._client.delete_session(session_id, user_id=user_id)


class CloudSQLEdgeMemoryService:
    """Tenant-isolated multi-tier Agent Memory Bank adapter for Google ADK & LangGraph (Remote OR Embedded Zero-CLI)."""

    def __init__(self, client: Any) -> None:
        self._client = client

    def add_memory(
        self,
        content: str,
        *,
        user_id: str = "",
        tier: str = "episodic",
        metadata: dict[str, Any] | None = None,
        ttl_seconds: int | None = None,
    ) -> dict[str, Any]:
        return self._client.memory_put(
            content,
            user_id=user_id,
            tier=tier,
            metadata=metadata,
            ttl_seconds=ttl_seconds,
        )

    def search_memory(
        self,
        query: str,
        *,
        user_id: str = "",
        tier: str | None = None,
        top_k: int = 5,
    ) -> list[dict[str, Any]]:
        res = self._client.memory_search(query, user_id=user_id, tier=tier, top_k=top_k)
        return list(res.get("entries", []))

    def forget_memory(self, memory_id: str, *, user_id: str = "") -> dict[str, Any]:
        return self._client.memory_forget(memory_id, user_id=user_id)
