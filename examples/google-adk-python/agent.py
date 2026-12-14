"""Example: Connecting a Google ADK / LangGraph Python agent to Cloud SQL via cloudsql-edge."""

import os
from cloudsql_edge import CloudSQLEdgeClient, load_agent_tools


def main() -> None:
    client = CloudSQLEdgeClient(
        url=os.environ.get("CLOUDSQL_EDGE_URL", "http://localhost:8080"),
        token=os.environ.get("CLOUDSQL_EDGE_TOKEN", ""),
    )

    # 1. Discover verified business KPIs without letting the agent invent ad-hoc SQL
    kpi = client.query_metric("active_tenant_users")
    print("Semantic KPI result:", kpi)

    # 2. 1-call server-side text-to-hybrid-RAG (RLS-enforced)
    matches = client.vector_search("knowledge_base", query_text="30-day refund policy", top_k=3)
    print("Hybrid RAG matches:", matches)

    # 3. Export ready-to-use callable tools for Google ADK / LangGraph
    tools = load_agent_tools(client)
    print(f"Loaded {len(tools)} Cloud SQL agent tools:", [t.__name__ for t in tools])


if __name__ == "__main__":
    main()
