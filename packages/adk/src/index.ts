import type { CloudSQLEdgeClient } from "@cloudsql/edge";

export interface ADKToolDeclaration {
  name: string;
  description: string;
  parameters: Record<string, unknown>;
  execute: (args: Record<string, unknown>) => Promise<unknown>;
}

export interface ADKToolsetOptions {
  allowTools?: string[];
  readOnly?: boolean;
}

/**
 * Importable TypeScript ADK / Gemini Toolset for cloudsql-edge — zero CLI required.
 * Exposes governed Multi-Cloud SQL, Redis/Valkey KV, Document Store, ClickHouse OLAP,
 * Agent Memory, and FinOps tools directly as typed function declarations.
 */
export class CloudSQLEdgeToolset {
  private readonly client: CloudSQLEdgeClient;
  private readonly allow?: Set<string>;
  private readonly readOnly: boolean;

  constructor(client: CloudSQLEdgeClient, opts: ADKToolsetOptions = {}) {
    this.client = client;
    this.allow = opts.allowTools ? new Set(opts.allowTools) : undefined;
    this.readOnly = Boolean(opts.readOnly);
  }

  getTools(): ADKToolDeclaration[] {
    const all: ADKToolDeclaration[] = [
      {
        name: "query_sql",
        description: "Execute a governed, RLS-scoped SQL query with PII redaction.",
        parameters: { type: "object", properties: { sql: { type: "string" }, params: { type: "array" } }, required: ["sql"] },
        execute: (a) => this.client.query(String(a.sql), Array.isArray(a.params) ? a.params : undefined),
      },
      {
        name: "dry_run_sql",
        description: "Preview a SQL mutation inside BEGIN ... ROLLBACK without committing.",
        parameters: { type: "object", properties: { sql: { type: "string" }, params: { type: "array" } }, required: ["sql"] },
        execute: (a) => this.client.dryRun(String(a.sql), Array.isArray(a.params) ? a.params : undefined),
      },
      {
        name: "lint_sql",
        description: "Statically lint SQL for safety hazards with zero database load.",
        parameters: { type: "object", properties: { sql: { type: "string" } }, required: ["sql"] },
        execute: (a) => this.client.lintSQL(String(a.sql)),
      },
      {
        name: "search_schema",
        description: "Token-budgeted schema search with 1-hop FK neighbors.",
        parameters: { type: "object", properties: { query: { type: "string" }, limit: { type: "integer" } }, required: ["query"] },
        execute: (a) => this.client.searchSchema(String(a.query), { limit: typeof a.limit === "number" ? a.limit : 8 }),
      },
      {
        name: "kv_get",
        description: "Read a tenant-isolated Redis/Valkey key with automatic PII redaction.",
        parameters: { type: "object", properties: { key: { type: "string" } }, required: ["key"] },
        execute: (a) => this.client.kvGet(String(a.key)),
      },
      {
        name: "kv_set",
        description: "Write a tenant-isolated Redis/Valkey key with optional TTL and dry_run.",
        parameters: { type: "object", properties: { key: { type: "string" }, value: { type: "string" }, ttl_seconds: { type: "integer" }, dry_run: { type: "boolean" } }, required: ["key", "value"] },
        execute: (a) => this.client.kvSet(String(a.key), String(a.value), { ttlSeconds: typeof a.ttl_seconds === "number" ? a.ttl_seconds : undefined, dryRun: Boolean(a.dry_run) }),
      },
      {
        name: "kv_scan",
        description: "Bounded tenant-scoped Redis SCAN (never executes global KEYS *).",
        parameters: { type: "object", properties: { pattern: { type: "string" }, limit: { type: "integer" } } },
        execute: (a) => this.client.kvScan(typeof a.pattern === "string" ? a.pattern : "*", typeof a.limit === "number" ? a.limit : 50),
      },
      {
        name: "doc_find",
        description: "Query a Firestore/MongoDB/Cosmos collection with mandatory server-side tenant_id isolation.",
        parameters: { type: "object", properties: { collection: { type: "string" }, filter: { type: "object" }, limit: { type: "integer" } }, required: ["collection"] },
        execute: (a) => this.client.docFind(String(a.collection), (a.filter as Record<string, unknown>) ?? undefined, { limit: typeof a.limit === "number" ? a.limit : 25 }),
      },
      {
        name: "doc_insert",
        description: "Insert a tenant-stamped document into an allowlisted collection (supports dry_run).",
        parameters: { type: "object", properties: { collection: { type: "string" }, document: { type: "object" }, dry_run: { type: "boolean" } }, required: ["collection", "document"] },
        execute: (a) => this.client.docInsert(String(a.collection), (a.document as Record<string, unknown>) ?? {}, { dryRun: Boolean(a.dry_run) }),
      },
      {
        name: "olap_query",
        description: "Execute a governed read-only ClickHouse / Multi-Cloud OLAP SQL query.",
        parameters: { type: "object", properties: { sql: { type: "string" }, max_bytes_to_read: { type: "integer" } }, required: ["sql"] },
        execute: (a) => this.client.olapQuery(String(a.sql), { maxBytesToRead: typeof a.max_bytes_to_read === "number" ? a.max_bytes_to_read : undefined }),
      },
      {
        name: "memory_put",
        description: "Store a tenant-isolated Working/Episodic/Semantic memory entry.",
        parameters: { type: "object", properties: { content: { type: "string" }, tier: { type: "string" } }, required: ["content"] },
        execute: (a) => this.client.memoryPut(String(a.content), { tier: (a.tier as "working" | "episodic" | "semantic") ?? "episodic" }),
      },
      {
        name: "memory_search",
        description: "Search tenant-isolated agent memory using recency-decayed retrieval.",
        parameters: { type: "object", properties: { query: { type: "string" }, top_k: { type: "integer" } }, required: ["query"] },
        execute: (a) => this.client.memorySearch(String(a.query), { topK: typeof a.top_k === "number" ? a.top_k : 5 }),
      },
      {
        name: "finops_report",
        description: "Fetch Agentic FinOps cost & cache-savings attribution report.",
        parameters: { type: "object", properties: { group_by: { type: "string", enum: ["tenant", "principal", "workflow"] } } },
        execute: (a) => this.client.finopsReport((a.group_by as "tenant" | "principal" | "workflow") ?? "tenant"),
      },
      {
        name: "polyglot_join",
        description: "Run one read-only SQL query and enrich each row from Redis/Valkey KV and/or Firestore/MongoDB DocStore.",
        parameters: { type: "object", properties: { sql: { type: "string" }, kv_joins: { type: "array" }, doc_joins: { type: "array" } }, required: ["sql"] },
        execute: (a) => this.client.polyglotJoin({
          sql: String(a.sql),
          kvJoins: a.kv_joins as Array<{ key_template: string; target_field: string; parse_json?: boolean }> | undefined,
          docJoins: a.doc_joins as Array<{ collection: string; foreign_field?: string; sql_field?: string; target_field: string; limit_per_row?: number }> | undefined,
        }),
      },
      {
        name: "rls_audit",
        description: "Audit multi-tenant tables for missing Row-Level Security policies and get remediation DDL.",
        parameters: { type: "object", properties: {} },
        execute: () => this.client.rlsAudit(),
      },
    ];

    const writeNames = new Set(["kv_set", "doc_insert"]);
    return all.filter((t) => {
      if (this.readOnly && writeNames.has(t.name)) return false;
      if (this.allow && !this.allow.has(t.name)) return false;
      return true;
    });
  }
}

export function createCloudSQLToolset(client: CloudSQLEdgeClient, opts?: ADKToolsetOptions): CloudSQLEdgeToolset {
  return new CloudSQLEdgeToolset(client, opts);
}
