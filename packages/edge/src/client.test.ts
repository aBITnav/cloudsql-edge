import { describe, expect, it, vi } from "vitest";
import { CloudSQLEdgeError, createClient, mysqlSql, sql } from "./index.js";

describe("@cloudsql/edge", () => {
  it("builds safe parameterized SQL with postgres and mysql placeholders", () => {
    const pg = sql`SELECT * FROM users WHERE email = ${"alice@example.com"} AND active = ${true}`;
    expect(pg.sql).toBe("SELECT * FROM users WHERE email = $1 AND active = $2");
    expect(pg.params).toEqual(["alice@example.com", true]);

    const my = mysqlSql`SELECT * FROM users WHERE id = ${42} AND active = ${true}`;
    expect(my.sql).toBe("SELECT * FROM users WHERE id = ? AND active = ?");
    expect(my.params).toEqual([42, true]);
  });

  it("executes parameterized queries and propagates bearer tokens", async () => {
    const fetchMock = vi.fn(async (input: RequestInfo | URL, init?: RequestInit) => {
      expect(String(input)).toBe("https://edge.example.com/v1/query");
      const headers = init?.headers as Record<string, string>;
      expect(headers.Authorization).toBe("Bearer tok_123");
      return new Response(
        JSON.stringify({
          columns: [{ name: "id", database_type: "int8" }],
          rows: [{ id: 1 }],
          row_count: 1,
          rows_affected: 0,
          truncated: false,
          duration_ms: 1.2,
          target: "replica",
        }),
        { status: 200, headers: { "Content-Type": "application/json" } },
      );
    });

    const client = createClient({
      url: "https://edge.example.com/",
      token: async () => "tok_123",
      fetch: fetchMock as unknown as typeof fetch,
    });

    const res = await client.query<{ id: number }>(sql`SELECT id FROM users WHERE id = ${1}`);
    expect(res.rows?.[0]?.id).toBe(1);
    expect(res.target).toBe("replica");
  });

  it("throws typed CloudSQLEdgeError with hint and sqlState", async () => {
    const fetchMock = vi.fn(async () =>
      new Response(
        JSON.stringify({
          error: {
            code: "READ_ONLY_VIOLATION",
            message: "writes blocked",
            hint: "Use a write-scoped token",
            retryable: false,
            sqlstate: "25006",
            request_id: "req-1",
          },
        }),
        { status: 403 },
      ),
    );

    const client = createClient({
      url: "https://edge.example.com",
      token: "ro_tok",
      fetch: fetchMock as unknown as typeof fetch,
    });

    await expect(client.query("DELETE FROM users")).rejects.toMatchObject({
      name: "CloudSQLEdgeError",
      status: 403,
      code: "READ_ONLY_VIOLATION",
      hint: "Use a write-scoped token",
      sqlState: "25006",
      requestId: "req-1",
    } satisfies Partial<CloudSQLEdgeError>);
  });

  it("builds browser-safe WebSocket subprotocol auth config", async () => {
    const client = createClient({
      url: "https://edge.example.com",
      token: "jwt_ws_abc",
    });
    const wsCfg = await client.wsDialConfig();
    expect(wsCfg.url).toBe("wss://edge.example.com/v1/ws");
    expect(wsCfg.protocols).toEqual(["cloudsql-edge.v1", "bearer.jwt_ws_abc"]);
  });
});
