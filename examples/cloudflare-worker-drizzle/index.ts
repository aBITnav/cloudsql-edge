import { createClient, sql } from "@cloudsql/edge";
import { drizzle } from "@cloudsql/drizzle";

export interface Env {
  CLOUDSQL_EDGE_URL: string;
  CLOUDSQL_EDGE_TOKEN: string;
}

export default {
  async fetch(request: Request, env: Env): Promise<Response> {
    const client = createClient({
      url: env.CLOUDSQL_EDGE_URL,
      token: env.CLOUDSQL_EDGE_TOKEN,
    });
    const db = drizzle(client);

    // 1. Cached regional read with SWR + tag invalidation
    const users = await client.query(
      sql`SELECT id, email, name FROM users WHERE active = ${true} LIMIT 25`,
      undefined,
      { mode: "read", cache: { ttlMs: 15_000, swrMs: 60_000, tags: ["users"] } }
    );

    // 2. Verified semantic KPI query
    const kpi = await client.queryMetric("active_tenant_users");

    // 3. 1-Call server-side text-to-hybrid-RAG search
    const rag = await client.vectorSearch({
      collection: "knowledge_base",
      queryText: "refund policy",
      topK: 3,
    });

    void db; // Ready for Drizzle schema queries: db.select().from(usersTable)
    return Response.json({
      users: users.rows,
      kpi: kpi.rows,
      rag: rag.matches,
    });
  },
};
