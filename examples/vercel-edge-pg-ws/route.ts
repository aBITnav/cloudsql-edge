import { Pool } from "@cloudsql/pg-ws";

export const runtime = "edge";

export async function GET(): Promise<Response> {
  const pool = new Pool({
    url: process.env.CLOUDSQL_EDGE_URL!,
    token: process.env.CLOUDSQL_EDGE_TOKEN!,
  });

  const client = await pool.connect();
  try {
    await client.query("BEGIN");
    const res = await client.query<{ id: number; email: string }>(
      "SELECT id, email FROM users WHERE active = $1 LIMIT 10",
      [true]
    );
    await client.query("COMMIT");
    return Response.json({ rows: res.rows, count: res.rowCount });
  } catch (err) {
    await client.query("ROLLBACK");
    return Response.json({ error: String(err) }, { status: 500 });
  } finally {
    client.release();
  }
}
