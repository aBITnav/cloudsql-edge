# `@cloudsql/edge`

Zero-dependency WinterCG TypeScript client for [`cloudsql-edge`](https://github.com/aBITnav/cloudsql-edge) (Cloudflare Workers, Vercel Edge, Deno, Bun, Node 18+).

## Usage

```ts
import { createClient, sql } from "@cloudsql/edge";

const client = createClient({
  url: env.CLOUDSQL_EDGE_URL,
  token: env.CLOUDSQL_EDGE_TOKEN,
});

const users = await client.query(sql`SELECT id, email FROM users WHERE active = ${true}`, undefined, {
  database: "default",
  cache: { ttlMs: 15_000, swrMs: 60_000, tags: ["users"] },
});

const rag = await client.vectorSearch({ collection: "knowledge_base", queryText: "refund policy", topK: 5 });
const kpi = await client.queryMetric("active_tenant_users");
```
