# `@cloudsql/ai-sdk`

Vercel AI SDK toolset adapter for [`cloudsql-edge`](https://github.com/aBITnav/cloudsql-edge) MCP & declarative Cloud SQL tools.

## Usage

```ts
import { createClient } from "@cloudsql/edge";
import { loadCloudSQLTools } from "@cloudsql/ai-sdk";

const client = createClient({ url: env.CLOUDSQL_EDGE_URL, token: env.CLOUDSQL_EDGE_TOKEN });
const tools = await loadCloudSQLTools(client);
```
