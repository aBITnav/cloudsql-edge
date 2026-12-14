# `@cloudsql/drizzle`

Drop-in Drizzle ORM HTTP driver for Google Cloud SQL via [`cloudsql-edge`](https://github.com/aBITnav/cloudsql-edge).

## Usage

```ts
import { createClient } from "@cloudsql/edge";
import { drizzle } from "@cloudsql/drizzle";

const client = createClient({ url: env.CLOUDSQL_EDGE_URL, token: env.CLOUDSQL_EDGE_TOKEN });
export const db = drizzle(client);
```
