"""Google ADK, LangGraph, and OpenAI function-calling tool loaders for cloudsql-edge."""

from __future__ import annotations

from typing import Any, Callable

from .client import CloudSQLEdgeClient


def load_agent_tools(
    client: CloudSQLEdgeClient,
    *,
    allow_tools: list[str] | None = None,
    prefer_compact_text: bool = True,
) -> list[Callable[..., Any]]:
    """Discover MCP tools from cloudsql-edge and return plain Python callables
    with `__name__`, `__doc__`, and `input_schema` ready for Google ADK or LangGraph."""
    listed = client.mcp("tools/list") or {}
    allow_set = set(allow_tools) if allow_tools else None
    callables: list[Callable[..., Any]] = []

    for tool_def in listed.get("tools", []):
        name = str(tool_def["name"])
        if allow_set is not None and name not in allow_set:
            continue
        desc = str(tool_def.get("description", ""))
        schema = dict(tool_def.get("inputSchema", {}))

        def _make_fn(tool_name: str, tool_desc: str, tool_schema: dict[str, Any]) -> Callable[..., Any]:
            def _invoke(**kwargs: Any) -> Any:
                res = client.mcp("tools/call", {"name": tool_name, "arguments": kwargs}) or {}
                if prefer_compact_text and res.get("content"):
                    return res["content"][0].get("text", "")
                return res.get("structuredContent", res)

            _invoke.__name__ = tool_name
            _invoke.__doc__ = tool_desc
            setattr(_invoke, "input_schema", tool_schema)
            return _invoke

        callables.append(_make_fn(name, desc, schema))
    return callables


def load_openai_function_tools(
    client: CloudSQLEdgeClient,
    *,
    allow_tools: list[str] | None = None,
) -> list[dict[str, Any]]:
    """Return OpenAI/Gemini tool-calling JSON schema declarations directly from `/mcp`."""
    listed = client.mcp("tools/list") or {}
    allow_set = set(allow_tools) if allow_tools else None
    tools: list[dict[str, Any]] = []
    for t in listed.get("tools", []):
        if allow_set is not None and t["name"] not in allow_set:
            continue
        tools.append(
            {
                "type": "function",
                "function": {
                    "name": t["name"],
                    "description": t.get("description", ""),
                    "parameters": t.get("inputSchema", {"type": "object", "properties": {}}),
                },
            }
        )
    return tools
