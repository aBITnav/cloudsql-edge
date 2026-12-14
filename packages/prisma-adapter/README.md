# `@cloudsql/prisma-adapter`

Prisma Driver Adapter for Google Cloud SQL over serverless HTTPS via [`cloudsql-edge`](https://github.com/aBITnav/cloudsql-edge).

## Usage

```ts
import { createClient } from "@cloudsql/edge";
import { PrismaCloudSQLEdgeAdapter } from "@cloudsql/prisma-adapter";
import { PrismaClient } from "@prisma/client";

const client = createClient({ url: env.CLOUDSQL_EDGE_URL, token: env.CLOUDSQL_EDGE_TOKEN });
export const prisma = new PrismaClient({ adapter: new PrismaCloudSQLEdgeAdapter(client) });
```
