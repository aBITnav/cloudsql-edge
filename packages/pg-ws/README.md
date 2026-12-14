# `@cloudsql/pg-ws`

Drop-in `node-postgres` (`pg`) `Client` & `Pool` shim backed by [`cloudsql-edge`](https://github.com/aBITnav/cloudsql-edge) over HTTPS and authenticated WebSocket wire tunnels (`/v1/ws`). Works in Cloudflare Workers, Vercel Edge, Deno, Bun, and Node 18+.

## Usage

```ts
import { Pool } from "@cloudsql/pg-ws";

const pool = new Pool({
  url: env.CLOUDSQL_EDGE_URL,
  token: env.CLOUDSQL_EDGE_TOKEN,
});

const res = await pool.query("SELECT id, email FROM users WHERE active = $1", [true]);
console.log(res.rows);
```
