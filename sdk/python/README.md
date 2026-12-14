# `cloudsql-edge` Python SDK

Zero-dependency Python 3.10+ client and **Google ADK / LangGraph / OpenAI** toolset loader for [`cloudsql-edge`](https://github.com/aBITnav/cloudsql-edge).

## Install

```bash
pip install ./sdk/python
```

## Quickstart

```python
import os
from cloudsql_edge import CloudSQLEdgeClient, load_agent_tools

client = CloudSQLEdgeClient(
    url=os.environ["CLOUDSQL_EDGE_URL"],
    token=os.environ["CLOUDSQL_EDGE_TOKEN"],
)

# Parameterized SQL with multi-DB routing & RYOW bookmark
rows = client.query("SELECT id, email FROM users WHERE active = $1", [True], database="default")

# 1-Call Text-to-Hybrid-RAG (server-side Gemini embedding + RLS pgvector + FTS)
matches = client.vector_search("knowledge_base", query_text="30-day refund policy", top_k=5)

# Verified Semantic KPI & Ephemeral PITR Sandbox
kpi = client.query_metric("active_tenant_users")
sbx = client.create_sandbox(ttl_minutes=30)

# Load MCP tools directly into Google ADK or LangGraph agents
tools = load_agent_tools(client)
```
