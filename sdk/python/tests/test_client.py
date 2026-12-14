import json
import unittest
import urllib.request

from cloudsql_edge import (
    CloudSQLEdgeClient,
    CloudSQLEdgeError,
    CloudSQLEdgeMemoryService,
    CloudSQLEdgeSessionService,
    load_agent_tools,
    load_openai_function_tools,
)


class TestCloudSQLEdgePythonSDK(unittest.TestCase):
    def test_query_dry_run_vector_and_adk_tools(self) -> None:
        calls: list[tuple[str, str, dict]] = []

        def fake_opener(req: urllib.request.Request, _timeout: float) -> tuple[int, bytes]:
            body = json.loads(req.data.decode("utf-8")) if req.data else {}
            calls.append((req.get_method(), req.full_url, body))
            self.assertEqual(req.get_header("Authorization"), "Bearer py-tok")

            if req.full_url.endswith("/v1/query"):
                return 200, json.dumps({"rows": [{"id": 1}], "dry_run": body.get("dry_run", False), "rolled_back": body.get("dry_run", False)}).encode()
            if req.full_url.endswith("/v1/vector/search"):
                return 200, json.dumps({"collection": "docs", "matches": [{"id": 1, "content": "Acme policy", "score": 0.99}]}).encode()
            if req.full_url.endswith("/v1/metrics-catalog/active_users/query"):
                return 200, json.dumps({"metric": "active_users", "result": {"row_count": 2}}).encode()
            if req.full_url.endswith("/v1/sandboxes"):
                return 201, json.dumps({"sandbox_id": "sbx_123", "status": "ready"}).encode()
            if req.full_url.endswith("/v1/approvals/apr_1/revert"):
                return 200, json.dumps({"approval_id": "apr_1", "status": "reverted"}).encode()
            if req.full_url.endswith("/v1/events/publish"):
                return 200, json.dumps({"delivered": 1, "event": {"channel": "orders"}}).encode()
            if req.full_url.endswith("/v1/graphql"):
                return 200, json.dumps({"data": {"users": [{"id": 1, "email": "alice@example.com"}]}}).encode()
            if req.full_url.endswith("/v1/plans/regressions"):
                return 200, json.dumps({"enabled": True, "regressions": [], "baselines": []}).encode()
            if "/v1/approvals/apr_1/card" in req.full_url:
                return 200, json.dumps({"method": "elicitation/create"}).encode()
            if req.full_url.endswith("/a2a"):
                return 200, json.dumps({"jsonrpc": "2.0", "id": 1, "result": {"id": "a2a_1", "status": {"state": "completed"}}}).encode()
            if req.full_url.endswith("/v1/memory"):
                return 201, json.dumps({"memory_id": "mem_1", "content": body.get("content", "")}).encode()
            if req.full_url.endswith("/v1/memory/search"):
                return 200, json.dumps({"entries": [{"memory_id": "mem_1", "score": 0.98}], "count": 1}).encode()
            if "/v1/memory/mem_1" in req.full_url:
                return 200, json.dumps({"deleted": True}).encode()
            if req.full_url.endswith("/v1/sessions"):
                return 201, json.dumps({"session_id": "sess_1", "events": []}).encode()
            if "/v1/sessions/sess_1/events" in req.full_url:
                return 200, json.dumps({"session_id": "sess_1", "events": [{"author": "user", "content": "hi"}]}).encode()
            if "/v1/sessions/sess_1" in req.full_url:
                return 200, json.dumps({"session_id": "sess_1", "deleted": req.get_method() == "DELETE"}).encode()
            if req.full_url.endswith("/v1/federated/query"):
                return 200, json.dumps({"rows": [{"total": 42}], "row_count": 1}).encode()
            if "/v1/finops/attribution" in req.full_url:
                return 200, json.dumps({"group_by": "tenant", "buckets": [{"key": "acme"}]}).encode()
            if req.full_url.endswith("/v1/advisors/indexes"):
                return 200, json.dumps({"recommendations": [{"ddl": "CREATE INDEX CONCURRENTLY ..."}]}).encode()
            if req.full_url.endswith("/v1/jobs/dispatch"):
                return 202, json.dumps({"task_name": "projects/p/tasks/1"}).encode()
            if req.full_url.endswith("/v1/sandboxes/sbx_123/anonymize"):
                return 200, json.dumps({"sandbox_id": "sbx_123", "columns_scrubbed": ["users.email"]}).encode()
            if req.full_url.endswith("/mcp"):
                if body["method"] == "tasks/create":
                    return 200, json.dumps({"jsonrpc": "2.0", "id": 1, "result": {"task_id": "task_99", "status": "queued"}}).encode()
                if body["method"] == "tasks/get":
                    return 200, json.dumps({"jsonrpc": "2.0", "id": 1, "result": {"task_id": "task_99", "status": "completed"}}).encode()
                if body["method"] == "tools/list":
                    return 200, json.dumps({
                        "jsonrpc": "2.0",
                        "id": 1,
                        "result": {
                            "tools": [
                                {"name": "cloudsql_search_schema", "description": "Search schema", "inputSchema": {"type": "object", "properties": {"query": {"type": "string"}}}},
                            ]
                        },
                    }).encode()
                if body["method"] == "tools/call":
                    return 200, json.dumps({
                        "jsonrpc": "2.0",
                        "id": 1,
                        "result": {"content": [{"type": "text", "text": "users(id bigint PK)"}]},
                    }).encode()
            return 404, json.dumps({"error": {"code": "NOT_FOUND", "message": "missing", "hint": "check path"}}).encode()

        client = CloudSQLEdgeClient("https://edge.example.com", token="py-tok", opener=fake_opener)

        dr = client.dry_run("DELETE FROM users WHERE id = $1", [1])
        self.assertTrue(dr["dry_run"])
        self.assertTrue(dr["rolled_back"])

        vec = client.vector_search("docs", query_text="refund policy")
        self.assertEqual(vec["matches"][0]["score"], 0.99)

        metric = client.query_metric("active_users")
        self.assertEqual(metric["result"]["row_count"], 2)

        sbx = client.create_sandbox(ttl_seconds=600)
        self.assertEqual(sbx["sandbox_id"], "sbx_123")

        rev = client.revert_proposal("apr_1")
        self.assertEqual(rev["status"], "reverted")

        pub = client.publish_event("orders", {"id": 101})
        self.assertEqual(pub["delivered"], 1)

        gql = client.graphql("{ users { id email } }")
        self.assertEqual(gql["data"]["users"][0]["id"], 1)

        plans = client.plan_regressions()
        self.assertTrue(plans["enabled"])

        card = client.approval_card("apr_1", "elicitation")
        self.assertEqual(card["method"], "elicitation/create")

        t_created = client.mcp_task_create("cloudsql_search_schema", {"query": "users"})
        self.assertEqual(t_created["task_id"], "task_99")
        t_polled = client.mcp_task_get("task_99")
        self.assertEqual(t_polled["status"], "completed")

        # v3.0 A2A, ADK Session/Memory Services, Federated BigQuery, FinOps, Index Advisor & Sandbox Anonymizer
        a2a_res = client.a2a_send("Run KPI active_users")
        self.assertEqual(a2a_res["status"]["state"], "completed")

        mem_svc = CloudSQLEdgeMemoryService(client)
        stored = mem_svc.add_memory("User prefers USD", user_id="u1")
        self.assertEqual(stored["memory_id"], "mem_1")
        self.assertEqual(len(mem_svc.search_memory("USD", user_id="u1")), 1)
        self.assertTrue(mem_svc.forget_memory("mem_1", user_id="u1")["deleted"])

        sess_svc = CloudSQLEdgeSessionService(client, app_name="billing-agent")
        sess = sess_svc.create_session("u1", {"currency": "USD"})
        self.assertEqual(sess["session_id"], "sess_1")
        appended = sess_svc.append_event("sess_1", author="user", content="hi", user_id="u1")
        self.assertEqual(len(appended["events"]), 1)
        self.assertTrue(sess_svc.delete_session("sess_1", user_id="u1")["deleted"])

        self.assertEqual(client.federated_query("SELECT 42")["row_count"], 1)
        self.assertEqual(client.finops_report()["buckets"][0]["key"], "acme")
        self.assertEqual(len(client.recommend_indexes()["recommendations"]), 1)
        self.assertIn("tasks/1", client.dispatch_job("/v1/query", {"sql": "SELECT 1"})["task_name"])
        self.assertIn("users.email", client.anonymize_sandbox("sbx_123")["columns_scrubbed"])

        adk_tools = load_agent_tools(client)
        self.assertEqual(len(adk_tools), 1)
        self.assertEqual(adk_tools[0].__name__, "cloudsql_search_schema")
        self.assertEqual(adk_tools[0](query="users"), "users(id bigint PK)")

        fn_decls = load_openai_function_tools(client)
        self.assertEqual(fn_decls[0]["function"]["name"], "cloudsql_search_schema")

        with self.assertRaises(CloudSQLEdgeError) as ctx:
            client._request("GET", "/v1/does-not-exist")
        self.assertEqual(ctx.exception.code, "NOT_FOUND")
        self.assertEqual(ctx.exception.hint, "check path")


if __name__ == "__main__":
    unittest.main()
