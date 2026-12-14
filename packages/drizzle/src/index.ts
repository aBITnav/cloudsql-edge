import { drizzle as drizzlePgProxy, type PgRemoteDatabase } from "drizzle-orm/pg-proxy";
import { drizzle as drizzleMysqlProxy, type MySqlRemoteDatabase } from "drizzle-orm/mysql-proxy";
import type { DrizzleConfig } from "drizzle-orm";
import {
  createClient,
  type ClientOptions,
  type CloudSQLEdgeClient,
  type QueryMode,
} from "@cloudsql/edge";

export interface CloudSQLDrizzleOptions<TSchema extends Record<string, unknown> = Record<string, never>>
  extends DrizzleConfig<TSchema> {
  /** Override query routing mode ("auto" | "read" | "write"). */
  mode?: QueryMode;
  /** Default row cap per query. */
  maxRows?: number;
}

/**
 * Create a Drizzle ORM PostgreSQL instance backed by a `@cloudsql/edge` HTTP client.
 *
 * Works natively on Cloudflare Workers, Vercel Edge Functions, Deno Deploy, and Bun.
 */
export function drizzle<TSchema extends Record<string, unknown> = Record<string, never>>(
  clientOrOptions: CloudSQLEdgeClient | ClientOptions,
  config?: CloudSQLDrizzleOptions<TSchema>,
): PgRemoteDatabase<TSchema> {
  const client = isEdgeClient(clientOrOptions) ? clientOrOptions : createClient(clientOrOptions);
  const { mode, maxRows, ...drizzleCfg } = config ?? {};

  return drizzlePgProxy(
    async (sql, params, method) => {
      const res = await client.queryArray(sql, params, { mode, maxRows });
      if (method === "get") {
        const first = res.array_rows[0];
        return { rows: first ? [first] : [] };
      }
      return { rows: res.array_rows };
    },
    async (queries) => {
      const batch = await client.batch(
        queries.map((q) => ({ sql: q.sql, params: q.params, max_rows: maxRows })),
        { atomic: true, rowFormat: "array" },
      );
      return batch.results.map((r, i) => {
        const rows = r.array_rows ?? [];
        const method = queries[i]?.method;
        if (method === "get") {
          return { rows: rows[0] ? [rows[0]] : [] };
        }
        return { rows };
      });
    },
    drizzleCfg as DrizzleConfig<TSchema>,
  );
}

/**
 * Create a Drizzle ORM MySQL instance backed by a `@cloudsql/edge` HTTP client.
 */
export function drizzleMySQL<TSchema extends Record<string, unknown> = Record<string, never>>(
  clientOrOptions: CloudSQLEdgeClient | ClientOptions,
  config?: CloudSQLDrizzleOptions<TSchema>,
): MySqlRemoteDatabase<TSchema> {
  const client = isEdgeClient(clientOrOptions)
    ? clientOrOptions
    : createClient({ ...clientOrOptions, dialect: "mysql" });
  const { mode, maxRows, ...drizzleCfg } = config ?? {};

  return drizzleMysqlProxy(
    async (sql, params, method) => {
      const res = await client.queryArray(sql, params, { mode, maxRows });
      if (method === "execute") {
        return { rows: [{ affectedRows: res.rows_affected }] };
      }
      return { rows: res.array_rows };
    },
    async (queries) => {
      const batch = await client.batch(
        queries.map((q) => ({ sql: q.sql, params: q.params, max_rows: maxRows })),
        { atomic: true, rowFormat: "array" },
      );
      return batch.results.map((r) => ({ rows: r.array_rows ?? [] }));
    },
    drizzleCfg as DrizzleConfig<TSchema>,
  );
}

function isEdgeClient(v: CloudSQLEdgeClient | ClientOptions): v is CloudSQLEdgeClient {
  return typeof (v as CloudSQLEdgeClient).queryArray === "function";
}
