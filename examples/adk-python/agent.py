"""Zero-CLI Importable Google ADK Example using cloudsql-edge.

Run directly with Python — NO CLI binary and NO separate server required:
    PYTHONPATH=sdk/python python3 examples/adk-python/agent.py
"""

from types import SimpleNamespace

from cloudsql_edge import CloudSQLEdge, CloudSQLEdgeToolset, create_data_agent

# 1. Start completely in-process (works with SQLite, Cloud SQL, AWS RDS SigV4, Azure Entra ID, Redis/Valkey, DocStore & OLAP)
edge = CloudSQLEdge.embedded(
    engine="sqlite",
    dsn=":memory:",
    default_tenant="acme",
    default_role="support",
    pii_columns={"email": "mask", "ssn": "deny"},
    pii_exempt_roles={"email": {"billing_admin"}},
    require_approval_writes=True,
)

# 2. Construct a ready-to-use Google ADK LlmAgent (or standalone LocalDataAgent when google-adk is not installed)
agent = create_data_agent(edge, model="gemini-2.5-flash", name="multicloud_data_agent")

print("Registered ADK tools:", agent.tool_names)

# 3. Execute governed multi-engine calls via the ADK Toolset (with ToolContext tenant/role isolation)
ctx_acme = SimpleNamespace(user_id="alice", state={"tenant_id": "acme", "role": "support"})
print("\n[SQL + RLS + PII Masking]:", agent.call_tool("query_sql", tool_context=ctx_acme, sql="SELECT id, email, ssn FROM users"))
print("[Redis/KV + Tenant Prefix + PII]:", agent.call_tool("kv_get", tool_context=ctx_acme, key="session:u1"))
print("[DocStore + Anti-Spoof Tenant]:", agent.call_tool("doc_find", tool_context=ctx_acme, collection="customers", filter={"tenant_id": "globex"}))
print("[ClickHouse/OLAP Read-Only]:", agent.call_tool("olap_query", tool_context=ctx_acme, sql="SELECT count() FROM events"))
print("[FinOps Attribution]:", agent.call_tool("finops_report", group_by="tenant"))

# You can also attach CloudSQLEdgeToolset directly to your own google.adk.agents.LlmAgent:
#   from google.adk.agents import LlmAgent
#   my_agent = LlmAgent(name="analyst", model="gemini-2.5-flash", tools=[CloudSQLEdgeToolset(edge)])
_ = CloudSQLEdgeToolset(edge)
edge.close()
