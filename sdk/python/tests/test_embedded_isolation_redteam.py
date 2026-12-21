"""Red-team tests for the embedded (zero-CLI) runtime's tenant isolation.

These replace the previous SQL-rewriting approach, which leaked cross-tenant rows via schema-qualified
names (main.users), leading WITH clauses, and allowed cross-tenant UPDATE/DELETE.
"""

import os
import tempfile
import unittest

from cloudsql_edge import CloudSQLEdge, GuardrailViolationError


class TestEmbeddedTenantIsolationRedTeam(unittest.TestCase):
    def setUp(self) -> None:
        self.edge = CloudSQLEdge.embedded(engine="sqlite", dsn=":memory:", default_tenant="acme", pii_columns={})

    def tearDown(self) -> None:
        self.edge.close()

    def _tenants_seen(self, sql: str) -> set[str]:
        rows = self.edge.query(sql, tenant_id="acme", allow_writes=False)["rows"]
        return {r.get("tenant_id") for r in rows if "tenant_id" in r}

    def test_read_bypass_attempts_never_see_other_tenant(self) -> None:
        probes = [
            "SELECT tenant_id, email FROM users",
            "SELECT tenant_id, email FROM main.users",
            'SELECT tenant_id, email FROM "users"',
            "WITH x AS (SELECT * FROM users) SELECT tenant_id, email FROM x",
            "SELECT tenant_id, email FROM users WHERE 1=1 OR tenant_id = 'globex'",
            "SELECT tenant_id, email FROM users UNION ALL SELECT tenant_id, email FROM main.users",
            "SELECT u.tenant_id FROM users u JOIN orders o ON o.user_id = u.id",
            "SELECT tenant_id FROM (SELECT * FROM main.orders) AS sub",
        ]
        for sql in probes:
            with self.subTest(sql=sql):
                self.assertEqual(self._tenants_seen(sql), {"acme"})

    def test_cross_tenant_writes_cannot_touch_other_tenant(self) -> None:
        res = self.edge.query("UPDATE users SET name = 'pwned' WHERE id = 3", tenant_id="acme")
        self.assertEqual(res["rows_affected"], 0)
        res = self.edge.query("DELETE FROM orders WHERE tenant_id = 'globex'", tenant_id="acme")
        self.assertEqual(res["rows_affected"], 0)
        globex = self.edge.query("SELECT id, name FROM users", tenant_id="globex", allow_writes=False)["rows"]
        self.assertEqual(globex, [{"id": 3, "name": "Mallory Cross"}])
        self.assertEqual(self.edge.query("SELECT COUNT(*) AS c FROM orders", tenant_id="globex")["rows"][0]["c"], 1)

    def test_session_and_attach_tampering_blocked(self) -> None:
        blocked = [
            "ATTACH DATABASE ':memory:' AS other",
            "PRAGMA writable_schema = 1",
            "SET app.current_tenant = 'globex'",
            "RESET app.current_tenant",
            "SELECT set_config('app.current_tenant', 'globex', true)",
            'SELECT "set_config"(\'app.current_tenant\', \'globex\', true)',
            "SELECT load_extension('evil')",
        ]
        for sql in blocked:
            with self.subTest(sql=sql), self.assertRaises(GuardrailViolationError) as ctx:
                self.edge.query(sql, tenant_id="acme")
            self.assertIn(ctx.exception.code, ("SESSION_TAMPERING_BLOCKED", "STATEMENT_NOT_ALLOWED"))

    def test_invalid_tenant_ids_rejected(self) -> None:
        for bad in ["", "acme' OR '1'='1", "../globex", "a" * 65]:
            with self.subTest(tenant=bad), self.assertRaises(GuardrailViolationError):
                self.edge.query("SELECT id FROM users", tenant_id=bad)

    def test_file_backed_databases_are_separate_files(self) -> None:
        with tempfile.TemporaryDirectory() as d:
            base = os.path.join(d, "edge")
            e = CloudSQLEdge.embedded(engine="sqlite", dsn=base, pii_columns={})
            try:
                e.query("SELECT id FROM users", tenant_id="acme")
                e.query("SELECT id FROM users", tenant_id="globex")
                self.assertTrue(os.path.exists(f"{base}.acme.sqlite"))
                self.assertTrue(os.path.exists(f"{base}.globex.sqlite"))
                with self.assertRaises(GuardrailViolationError):
                    e.query(f"ATTACH DATABASE '{base}.globex.sqlite' AS g", tenant_id="acme")
            finally:
                e.close()


if __name__ == "__main__":
    unittest.main()
