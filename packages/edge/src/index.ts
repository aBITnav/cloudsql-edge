/**
 * @cloudsql/edge — Zero-dependency WinterCG client for cloudsql-edge.
 * Runs identically in Cloudflare Workers, Vercel Edge, Deno Deploy, Bun, Node 18+, and browsers.
 */

export type Dialect = "postgres" | "mysql" | "mock";
export type RowFormat = "object" | "array";
export type QueryMode = "auto" | "read" | "write";
export type IsolationLevel = "read_committed" | "repeatable_read" | "serializable";

export interface ColumnMeta {
  name: string;
  database_type?: string;
  oid?: number;
  nullable?: boolean;
}

export interface QueryResult<TRow = Record<string, unknown>> {
  columns: ColumnMeta[];
  rows?: TRow[];
  array_rows?: unknown[][];
  row_count: number;
  rows_affected: number;
  truncated: boolean;
  duration_ms: number;
  target: "primary" | "replica";
  command_tag?: string;
  dry_run?: boolean;
  rolled_back?: boolean;
}

export interface CacheDirective {
  /** Fresh cache TTL in milliseconds. */
  ttlMs?: number;
  /** Stale-While-Revalidate window in milliseconds. */
  swrMs?: number;
  /** Cache tags for targeted invalidation on writes. */
  tags?: string[];
}

export interface VectorSearchOptions {
  collection: string;
  embedding?: number[];
  /** Raw search text embedded server-side when vector.embedder is configured on the gateway. */
  queryText?: string;
  hybridQuery?: string;
  filter?: Record<string, unknown>;
  topK?: number;
}

export interface VectorMatch {
  id: unknown;
  content: string;
  score: number;
  metadata?: Record<string, unknown>;
}

export interface SchemaSearchResponse {
  query: string;
  total_tables_in_db: number;
  compact_ddl_context: string;
  matches: Array<{
    table: SchemaTable;
    columns: SchemaColumn[];
    score: number;
    compact_ddl: string;
  }>;
}

export interface ApprovalProposal {
  approval_id: string;
  approval_token?: string;
  status: "pending" | "approved" | "rejected" | "expired";
  tool_name?: string;
  requested_by: string;
  resolved_by?: string;
  sql: string;
  digest: string;
  dry_run_preview?: QueryResult;
  exec_result?: QueryResult;
  created_at: string;
  expires_at: string;
}

export interface AdvisorReport {
  dialect: Dialect;
  findings: Array<{
    category: string;
    severity: string;
    code: string;
    object: string;
    title: string;
    detail: string;
    recommendation: string;
  }>;
  slow_queries?: Array<{
    query: string;
    calls: number;
    mean_ms: number;
    total_ms: number;
    rows: number;
    cache_hit_percent?: number;
  }>;
}

export interface BatchStatement {
  sql: string;
  params?: unknown[];
  max_rows?: number;
}

export interface BatchOptions {
  atomic?: boolean;
  readOnly?: boolean;
  isolation?: IsolationLevel;
  rowFormat?: RowFormat;
  timeoutMs?: number;
}

export interface BatchResponse {
  atomic: boolean;
  results: QueryResult[];
}

export interface QueryOptions {
  rowFormat?: RowFormat;
  mode?: QueryMode;
  /** Target named multi-DB profile configured in gateway `databases` map. */
  database?: string;
  /** RYOW consistency bookmark returned after a previous write. */
  bookmark?: string;
  maxRows?: number;
  timeoutMs?: number;
  /** Execute inside BEGIN ... ROLLBACK to preview rows_affected without committing. */
  dryRun?: boolean;
  /** Regional SWR cache directive (read-only queries only; automatically tenant-scoped). */
  cache?: CacheDirective;
  /** Evict regional SWR cache entries tagged with these tags after query succeeds. */
  invalidateTags?: string[];
  /** Allow automatic retry on transient 502/503/504 errors. Defaults to true for mode="read", false otherwise. */
  retryable?: boolean;
}

export interface TxBeginOptions {
  readOnly?: boolean;
  isolation?: IsolationLevel;
}

export interface SchemaTable {
  schema: string;
  name: string;
  type: string;
  estimated_rows?: number;
  comment?: string;
}

export interface SchemaColumn {
  name: string;
  data_type: string;
  is_nullable: boolean;
  default_value?: string;
  is_primary_key: boolean;
}

export interface ClientOptions {
  /** Base HTTPS URL of the cloudsql-edge gateway (e.g. https://cloudsql-edge-xxx.a.run.app) */
  url: string;
  /** Static token or async token provider (ideal for refreshing Google OIDC tokens). */
  token?: string | (() => string | Promise<string>);
  /** Dialect used by the `sql` template helper for parameter placeholders ("postgres" -> $1, "mysql" -> ?). */
  dialect?: Dialect;
  /** Default per-request timeout in milliseconds (default: 15000). */
  timeoutMs?: number;
  /** Maximum retries on transient errors for retryable requests (default: 2). */
  maxRetries?: number;
  /** Custom WinterCG fetch implementation (defaults to globalThis.fetch). */
  fetch?: typeof fetch;
  /** Extra headers appended to every request. */
  headers?: Record<string, string>;
}

export interface APIErrorPayload {
  code: string;
  message: string;
  hint?: string;
  retryable?: boolean;
  sqlstate?: string;
  request_id?: string;
}

export class CloudSQLEdgeError extends Error {
  readonly code: string;
  readonly status: number;
  readonly hint?: string;
  readonly retryable: boolean;
  readonly sqlState?: string;
  readonly requestId?: string;

  constructor(status: number, payload: APIErrorPayload) {
    super(payload.hint ? `${payload.code}: ${payload.message} (Hint: ${payload.hint})` : `${payload.code}: ${payload.message}`);
    this.name = "CloudSQLEdgeError";
    this.status = status;
    this.code = payload.code;
    this.hint = payload.hint;
    this.retryable = Boolean(payload.retryable);
    this.sqlState = payload.sqlstate;
    this.requestId = payload.request_id;
  }
}

export interface ParameterizedSQL {
  readonly sql: string;
  readonly params: unknown[];
}

/**
 * Safe tagged template builder that produces parameterized SQL ($1..$N by default).
 * Prevents accidental SQL string concatenation.
 */
export function sql(strings: TemplateStringsArray, ...values: unknown[]): ParameterizedSQL {
  return buildParameterizedSQL("postgres", strings, values);
}

/** MySQL-style `?` placeholder tagged template builder. */
export function mysqlSql(strings: TemplateStringsArray, ...values: unknown[]): ParameterizedSQL {
  return buildParameterizedSQL("mysql", strings, values);
}

function buildParameterizedSQL(dialect: "postgres" | "mysql", strings: TemplateStringsArray, values: unknown[]): ParameterizedSQL {
  let text = "";
  const params: unknown[] = [];
  for (let i = 0; i < strings.length; i++) {
    text += strings[i] ?? "";
    if (i < values.length) {
      params.push(values[i]);
      text += dialect === "mysql" ? "?" : `$${params.length}`;
    }
  }
  return { sql: text, params };
}

export interface TransactionClient {
  readonly txId: string;
  readonly readOnly: boolean;
  readonly expiresAt: string;
  query<TRow = Record<string, unknown>>(
    statement: string | ParameterizedSQL,
    params?: unknown[],
    opts?: Pick<QueryOptions, "rowFormat" | "maxRows" | "timeoutMs">,
  ): Promise<QueryResult<TRow>>;
  commit(): Promise<void>;
  rollback(): Promise<void>;
}

export class CloudSQLEdgeClient {
  readonly baseUrl: string;
  readonly dialect: Dialect;
  private readonly tokenProvider?: string | (() => string | Promise<string>);
  private readonly timeoutMs: number;
  private readonly maxRetries: number;
  private readonly fetchImpl: typeof fetch;
  private readonly defaultHeaders: Record<string, string>;

  constructor(opts: ClientOptions) {
    if (!opts.url) {
      throw new Error("createClient: 'url' is required");
    }
    this.baseUrl = opts.url.replace(/\/+$/, "");
    this.dialect = opts.dialect ?? "postgres";
    this.tokenProvider = opts.token;
    this.timeoutMs = opts.timeoutMs ?? 15_000;
    this.maxRetries = opts.maxRetries ?? 2;
    this.fetchImpl = opts.fetch ?? globalThis.fetch.bind(globalThis);
    this.defaultHeaders = opts.headers ?? {};
  }

  /** Execute a single parameterized SQL query. */
  async query<TRow = Record<string, unknown>>(
    statement: string | ParameterizedSQL,
    params?: unknown[],
    opts: QueryOptions = {},
  ): Promise<QueryResult<TRow>> {
    const { sqlText, bindParams } = normalizeStatement(statement, params);
    const retryable = opts.retryable ?? opts.mode === "read";
    return this.request<QueryResult<TRow>>(
      "POST",
      "/v1/query",
      {
        sql: sqlText,
        params: bindParams,
        row_format: opts.rowFormat ?? "object",
        mode: opts.mode ?? "auto",
        ...(opts.database ? { database: opts.database } : {}),
        ...(opts.bookmark ? { bookmark: opts.bookmark } : {}),
        ...(opts.maxRows !== undefined ? { max_rows: opts.maxRows } : {}),
        ...(opts.timeoutMs !== undefined ? { timeout_ms: opts.timeoutMs } : {}),
        ...(opts.dryRun ? { dry_run: true } : {}),
        ...(opts.cache
          ? {
              cache: {
                ...(opts.cache.ttlMs !== undefined ? { ttl_ms: opts.cache.ttlMs } : {}),
                ...(opts.cache.swrMs !== undefined ? { swr_ms: opts.cache.swrMs } : {}),
                ...(opts.cache.tags ? { tags: opts.cache.tags } : {}),
              },
            }
          : {}),
        ...(opts.invalidateTags?.length ? { invalidate_tags: opts.invalidateTags } : {}),
      },
      { timeoutMs: opts.timeoutMs, retryable },
    );
  }

  /** Safely preview a mutation inside BEGIN ... ROLLBACK without committing changes. */
  async dryRun<TRow = Record<string, unknown>>(
    statement: string | ParameterizedSQL,
    params?: unknown[],
    opts: Omit<QueryOptions, "dryRun" | "cache"> = {},
  ): Promise<QueryResult<TRow>> {
    return this.query<TRow>(statement, params, { ...opts, dryRun: true, retryable: false });
  }

  /** Execute a single query returning compact array rows (ideal for ORM adapters). */
  async queryArray(
    statement: string | ParameterizedSQL,
    params?: unknown[],
    opts: Omit<QueryOptions, "rowFormat"> = {},
  ): Promise<QueryResult<never> & { array_rows: unknown[][] }> {
    const res = await this.query<never>(statement, params, { ...opts, rowFormat: "array" });
    return { ...res, array_rows: res.array_rows ?? [] };
  }

  /** Execute multiple parameterized statements (atomic single transaction by default). */
  async batch(statements: Array<BatchStatement | ParameterizedSQL>, opts: BatchOptions = {}): Promise<BatchResponse> {
    const normalized: BatchStatement[] = statements.map((s) => ({
      sql: s.sql,
      params: s.params,
      ...("max_rows" in s && s.max_rows !== undefined ? { max_rows: s.max_rows } : {}),
    }));
    return this.request<BatchResponse>(
      "POST",
      "/v1/batch",
      {
        atomic: opts.atomic ?? true,
        read_only: opts.readOnly ?? false,
        ...(opts.isolation ? { isolation: opts.isolation } : {}),
        row_format: opts.rowFormat ?? "object",
        ...(opts.timeoutMs !== undefined ? { timeout_ms: opts.timeoutMs } : {}),
        statements: normalized,
      },
      { timeoutMs: opts.timeoutMs, retryable: Boolean(opts.readOnly) },
    );
  }

  /** Start a manual pinned HTTP transaction. Prefer `transaction(fn)` for automatic commit/rollback. */
  async beginTransaction(opts: TxBeginOptions = {}): Promise<TransactionClient> {
    const created = await this.request<{
      tx_id: string;
      read_only: boolean;
      expires_at: string;
    }>("POST", "/v1/tx/begin", {
      read_only: opts.readOnly ?? false,
      ...(opts.isolation ? { isolation: opts.isolation } : {}),
    });

    const txId = created.tx_id;
    let closed = false;

    return {
      txId,
      readOnly: created.read_only,
      expiresAt: created.expires_at,
      query: async <TRow = Record<string, unknown>>(
        statement: string | ParameterizedSQL,
        params?: unknown[],
        qOpts: Pick<QueryOptions, "rowFormat" | "maxRows" | "timeoutMs"> = {},
      ) => {
        const { sqlText, bindParams } = normalizeStatement(statement, params);
        return this.request<QueryResult<TRow>>(
          "POST",
          `/v1/tx/${encodeURIComponent(txId)}/query`,
          {
            sql: sqlText,
            params: bindParams,
            row_format: qOpts.rowFormat ?? "object",
            ...(qOpts.maxRows !== undefined ? { max_rows: qOpts.maxRows } : {}),
            ...(qOpts.timeoutMs !== undefined ? { timeout_ms: qOpts.timeoutMs } : {}),
          },
          { timeoutMs: qOpts.timeoutMs, retryable: false },
        );
      },
      commit: async () => {
        if (closed) return;
        closed = true;
        await this.request("POST", `/v1/tx/${encodeURIComponent(txId)}/commit`);
      },
      rollback: async () => {
        if (closed) return;
        closed = true;
        await this.request("POST", `/v1/tx/${encodeURIComponent(txId)}/rollback`);
      },
    };
  }

  /** Run an async callback inside a pinned HTTP transaction with automatic commit & rollback-on-throw. */
  async transaction<T>(fn: (tx: TransactionClient) => Promise<T>, opts: TxBeginOptions = {}): Promise<T> {
    const tx = await this.beginTransaction(opts);
    try {
      const result = await fn(tx);
      await tx.commit();
      return result;
    } catch (err) {
      await tx.rollback().catch(() => undefined);
      throw err;
    }
  }

  /** Token-budgeted semantic schema search with 1-hop FK neighbor discovery. */
  async searchSchema(query: string, opts?: { limit?: number; neighbors?: boolean }): Promise<SchemaSearchResponse> {
    const params = new URLSearchParams({ q: query });
    if (opts?.limit !== undefined) params.set("limit", String(opts.limit));
    if (opts?.neighbors === false) params.set("neighbors", "false");
    return this.request("GET", `/v1/schema/search?${params.toString()}`, undefined, { retryable: true });
  }

  /** RLS-enforced hybrid pgvector similarity + optional full-text search. */
  async vectorSearch(opts: VectorSearchOptions): Promise<{ collection: string; matches: VectorMatch[] }> {
    return this.request(
      "POST",
      "/v1/vector/search",
      {
        collection: opts.collection,
        ...(opts.embedding ? { embedding: opts.embedding } : {}),
        ...(opts.queryText ? { query_text: opts.queryText } : {}),
        ...(opts.hybridQuery ? { hybrid_query: opts.hybridQuery } : {}),
        ...(opts.filter ? { filter: opts.filter } : {}),
        ...(opts.topK !== undefined ? { top_k: opts.topK } : {}),
      },
      { retryable: true },
    );
  }

  /** Live slow queries and automated security/performance advisor findings. */
  async advisors(limit?: number): Promise<AdvisorReport> {
    const qs = limit !== undefined ? `?limit=${limit}` : "";
    return this.request("GET", `/v1/advisors${qs}`, undefined, { retryable: true });
  }

  /** Evict regional SWR cache entries associated with any of the given tags. */
  async invalidateCache(tags: string[]): Promise<{ evicted: number; tags: string[] }> {
    return this.request("POST", "/v1/cache/invalidate", { tags });
  }

  /** List pending or resolved 2-phase human-in-the-loop mutation approvals. */
  async listApprovals(status?: ApprovalProposal["status"]): Promise<{ approvals: ApprovalProposal[]; count: number }> {
    const qs = status ? `?status=${encodeURIComponent(status)}` : "";
    return this.request("GET", `/v1/approvals${qs}`, undefined, { retryable: true });
  }

  /** Approve and commit a pending dry-run verified mutation proposal (pass approvalToken when signed-token enforcement is enabled). */
  async approveProposal(approvalId: string, approvalToken?: string): Promise<ApprovalProposal> {
    return this.request(
      "POST",
      `/v1/approvals/${encodeURIComponent(approvalId)}/approve`,
      approvalToken ? { approval_token: approvalToken } : {},
    );
  }

  /** Static SQL safety & performance linter (zero DB load). */
  async lintSQL(sqlText: string): Promise<{ valid: boolean; kind: string; safe_read: boolean; issues: Array<{ severity: string; code: string; message: string; suggestion: string }> }> {
    return this.request("POST", "/v1/sql/lint", { sql: sqlText }, { retryable: true });
  }

  /** Fetch secret-free recent query, guardrail, and MCP audit events. */
  async auditLog(opts?: { principal?: string; tenant?: string; status?: string; limit?: number }): Promise<{ events: Array<Record<string, unknown>>; count: number }> {
    const params = new URLSearchParams();
    if (opts?.principal) params.set("principal", opts.principal);
    if (opts?.tenant) params.set("tenant", opts.tenant);
    if (opts?.status) params.set("status", opts.status);
    if (opts?.limit !== undefined) params.set("limit", String(opts.limit));
    const qs = params.toString() ? `?${params.toString()}` : "";
    return this.request("GET", `/v1/audit${qs}`, undefined, { retryable: true });
  }

  /** Live normalized SQL fingerprint telemetry and per-tenant attribution. */
  async queryStats(limit?: number): Promise<{ fingerprints: Array<Record<string, unknown>>; tenants: Array<Record<string, unknown>> }> {
    const qs = limit !== undefined ? `?limit=${limit}` : "";
    return this.request("GET", `/v1/stats/queries${qs}`, undefined, { retryable: true });
  }

  /** Negotiate enabled gateway capabilities for SDKs and AI agents. */
  async capabilities(): Promise<Record<string, unknown>> {
    return this.request("GET", "/v1/capabilities", undefined, { retryable: true });
  }

  /** 1-click post-approval revert for an already-approved mutation. */
  async revertProposal(approvalId: string, opts?: { revertSql?: string; revertParams?: unknown[] }): Promise<ApprovalProposal> {
    return this.request("POST", `/v1/approvals/${encodeURIComponent(approvalId)}/revert`, {
      ...(opts?.revertSql ? { revert_sql: opts.revertSql } : {}),
      ...(opts?.revertParams ? { revert_params: opts.revertParams } : {}),
    });
  }

  /** List verified business KPIs from the Semantic Layer. */
  async listMetrics(): Promise<{ metrics: Array<Record<string, unknown>>; count: number }> {
    return this.request("GET", "/v1/metrics-catalog", undefined, { retryable: true });
  }

  /** Query a verified KPI metric with RLS & claim injection. */
  async queryMetric<TRow = Record<string, unknown>>(metricName: string, params?: Record<string, unknown>, database?: string): Promise<{ metric: string; result: QueryResult<TRow> }> {
    return this.request("POST", `/v1/metrics-catalog/${encodeURIComponent(metricName)}/query`, {
      ...(params ? { params } : {}),
      ...(database ? { database } : {}),
    });
  }

  /** Provision an ephemeral Cloud SQL PITR clone sandbox. */
  async createSandbox(opts?: { pointInTime?: string; ttlSeconds?: number }): Promise<Record<string, unknown>> {
    return this.request("POST", "/v1/sandboxes", {
      ...(opts?.pointInTime ? { point_in_time: opts.pointInTime } : {}),
      ...(opts?.ttlSeconds !== undefined ? { ttl_seconds: opts.ttlSeconds } : {}),
    });
  }

  /** Destroy an ephemeral Cloud SQL PITR sandbox immediately. */
  async deleteSandbox(sandboxId: string): Promise<Record<string, unknown>> {
    return this.request("DELETE", `/v1/sandboxes/${encodeURIComponent(sandboxId)}`);
  }

  /** Publish a realtime SSE notification to subscribers on a channel. */
  async publishEvent(channel: string, payload: unknown): Promise<{ event: Record<string, unknown>; delivered: number }> {
    return this.request("POST", "/v1/events/publish", { channel, payload });
  }

  /** Execute an auto-generated GraphQL query or mutation with RLS, Relay pagination, and batched FK joins. */
  async graphql<TData = Record<string, unknown>>(
    query: string,
    variables?: Record<string, unknown>,
    operationName?: string,
  ): Promise<{ data?: TData; errors?: Array<{ message: string; code?: string }> }> {
    return this.request("POST", "/v1/graphql", {
      query,
      ...(variables ? { variables } : {}),
      ...(operationName ? { operationName } : {}),
    });
  }

  /** Fetch detected EXPLAIN plan regressions and golden baseline snapshots. */
  async planRegressions(): Promise<{ enabled: boolean; regressions: Record<string, unknown>[]; baselines: Record<string, unknown>[] }> {
    return this.request("GET", "/v1/plans/regressions", undefined, { retryable: true });
  }

  /** Fetch an approval ChatOps card (Slack Block Kit, GitHub Markdown, or MCP Elicitation schema). */
  async approvalCard(approvalId: string, format: "slack" | "github" | "elicitation" = "elicitation"): Promise<Record<string, unknown>> {
    return this.request("GET", `/v1/approvals/${encodeURIComponent(approvalId)}/card?format=${encodeURIComponent(format)}`, undefined, { retryable: true });
  }

  /** Fetch RFC 9728 OAuth 2.1 Protected Resource Metadata for MCP 2026 discovery. */
  async oauthProtectedResource(): Promise<Record<string, unknown>> {
    return this.request("GET", "/.well-known/oauth-protected-resource", undefined, { retryable: true });
  }

  /** Create an asynchronous MCP 2026 task for a long-running tool execution. */
  async mcpTaskCreate(name: string, args: Record<string, unknown> = {}): Promise<Record<string, unknown>> {
    return this.mcp("tasks/create", { name, arguments: args });
  }

  /** Poll status/result of an asynchronous MCP 2026 task. */
  async mcpTaskGet(taskId: string): Promise<Record<string, unknown>> {
    return this.mcp("tasks/get", { task_id: taskId });
  }

  /** Delegate a task to cloudsql-edge's native Google A2A specialist data agent (`POST /a2a`). */
  async a2aSend(text: string, data?: Record<string, unknown>, sessionId?: string): Promise<Record<string, unknown>> {
    const parts: Array<Record<string, unknown>> = [{ type: "text", text }];
    if (data) parts.push({ type: "data", data });
    const resp = await this.request<{ result?: Record<string, unknown> }>("POST", "/a2a", {
      jsonrpc: "2.0",
      id: Date.now(),
      method: "tasks/send",
      params: { ...(sessionId ? { sessionId } : {}), message: { role: "user", parts } },
    });
    return resp.result ?? resp;
  }

  /** Store a tenant-isolated Working/Episodic/Semantic memory entry. */
  async memoryPut(content: string, opts?: { userId?: string; tier?: "working" | "episodic" | "semantic"; ttlSeconds?: number; metadata?: Record<string, unknown> }): Promise<Record<string, unknown>> {
    return this.request("POST", "/v1/memory", {
      content,
      tier: opts?.tier ?? "episodic",
      ...(opts?.userId ? { user_id: opts.userId } : {}),
      ...(opts?.ttlSeconds !== undefined ? { ttl_seconds: opts.ttlSeconds } : {}),
      ...(opts?.metadata ? { metadata: opts.metadata } : {}),
    });
  }

  /** Search tenant-isolated agent memory using time-decayed semantic + keyword ranking. */
  async memorySearch(query: string, opts?: { userId?: string; tier?: string; topK?: number }): Promise<{ entries: Record<string, unknown>[]; count: number }> {
    return this.request("POST", "/v1/memory/search", {
      query,
      top_k: opts?.topK ?? 5,
      ...(opts?.userId ? { user_id: opts.userId } : {}),
      ...(opts?.tier ? { tier: opts.tier } : {}),
    });
  }

  /** Execute a governed read-only Cloud SQL <-> BigQuery federated query. */
  async federatedQuery<TRow = Record<string, unknown>>(sqlText: string, maxBytesBilled?: number): Promise<QueryResult<TRow>> {
    return this.request("POST", "/v1/federated/query", {
      sql: sqlText,
      ...(maxBytesBilled !== undefined ? { max_bytes_billed: maxBytesBilled } : {}),
    });
  }

  /** Fetch Agentic FinOps cost & cache-savings attribution report. */
  async finopsReport(groupBy: "tenant" | "principal" | "workflow" = "tenant"): Promise<Record<string, unknown>> {
    return this.request("GET", `/v1/finops/attribution?group_by=${encodeURIComponent(groupBy)}`, undefined, { retryable: true });
  }

  /** Synthesize CREATE INDEX CONCURRENTLY recommendations from FKs, slow queries & plan regressions. */
  async recommendIndexes(): Promise<{ dialect: Dialect; recommendations: Record<string, unknown>[]; count: number }> {
    return this.request("GET", "/v1/advisors/indexes", undefined, { retryable: true });
  }

  /** Anonymize PII columns strictly inside an ephemeral PITR sandbox (`sbx_*`). */
  async anonymizeSandbox(sandboxId: string): Promise<Record<string, unknown>> {
    return this.request("POST", `/v1/sandboxes/${encodeURIComponent(sandboxId)}/anonymize`, {});
  }

  /** Read a tenant-isolated Redis / Valkey / Memorystore / ElastiCache key with automatic PII redaction. */
  async kvGet(key: string): Promise<Record<string, unknown>> {
    return this.request("POST", "/v1/kv/get", { key }, { retryable: true });
  }

  /** Write a tenant-isolated Redis / Valkey key with optional TTL and dry-run preview. */
  async kvSet(key: string, value: string, opts?: { ttlSeconds?: number; dryRun?: boolean }): Promise<Record<string, unknown>> {
    return this.request("POST", "/v1/kv/set", {
      key,
      value,
      ...(opts?.ttlSeconds !== undefined ? { ttl_seconds: opts.ttlSeconds } : {}),
      ...(opts?.dryRun ? { dry_run: true } : {}),
    });
  }

  /** Delete a tenant-isolated Redis / Valkey key with optional dry-run preview. */
  async kvDelete(key: string, opts?: { dryRun?: boolean }): Promise<Record<string, unknown>> {
    return this.request("DELETE", "/v1/kv/delete", { key, ...(opts?.dryRun ? { dry_run: true } : {}) });
  }

  /** Bounded tenant-scoped Redis SCAN (never runs global KEYS *). */
  async kvScan(pattern = "*", limit = 100): Promise<{ prefix: string; keys: string[]; count: number; truncated: boolean }> {
    const qs = new URLSearchParams({ pattern, limit: String(limit) });
    return this.request("GET", `/v1/kv/keys?${qs.toString()}`, undefined, { retryable: true });
  }

  /** Execute an allowlisted Redis/Valkey command with tenant prefix isolation. */
  async kvCommand(command: string, args: string[], opts?: { dryRun?: boolean }): Promise<Record<string, unknown>> {
    return this.request("POST", "/v1/kv/command", { command, args, ...(opts?.dryRun ? { dry_run: true } : {}) });
  }

  /** Query a governed Firestore / MongoDB / Cosmos collection with mandatory server-side tenant_id injection. */
  async docFind(collection: string, filter?: Record<string, unknown>, opts?: { projection?: string[]; limit?: number }): Promise<Record<string, unknown>> {
    return this.request("POST", "/v1/docs/find", {
      collection,
      ...(filter ? { filter } : {}),
      ...(opts?.projection ? { projection: opts.projection } : {}),
      ...(opts?.limit !== undefined ? { limit: opts.limit } : {}),
    }, { retryable: true });
  }

  /** Insert a tenant-stamped document into an allowlisted collection (supports dry-run preview). */
  async docInsert(collection: string, document: Record<string, unknown>, opts?: { dryRun?: boolean }): Promise<Record<string, unknown>> {
    return this.request("POST", "/v1/docs/insert", { collection, document, ...(opts?.dryRun ? { dry_run: true } : {}) });
  }

  /** Update matching tenant-scoped documents (blocks unfiltered updates and tenant_id mutation). */
  async docUpdate(collection: string, filter: Record<string, unknown>, update: Record<string, unknown>, opts?: { dryRun?: boolean }): Promise<Record<string, unknown>> {
    return this.request("POST", "/v1/docs/update", { collection, filter, update, ...(opts?.dryRun ? { dry_run: true } : {}) });
  }

  /** Delete matching tenant-scoped documents (blocks unfiltered collection wipes). */
  async docDelete(collection: string, filter: Record<string, unknown>, opts?: { dryRun?: boolean }): Promise<Record<string, unknown>> {
    return this.request("POST", "/v1/docs/delete", { collection, filter, ...(opts?.dryRun ? { dry_run: true } : {}) });
  }

  /** Execute a governed read-only ClickHouse / Multi-Cloud OLAP analytical query. */
  async olapQuery<TRow = Record<string, unknown>>(sqlText: string, opts?: { params?: Record<string, string>; maxBytesToRead?: number }): Promise<QueryResult<TRow>> {
    return this.request("POST", "/v1/olap/query", {
      sql: sqlText,
      ...(opts?.params ? { params: opts.params } : {}),
      ...(opts?.maxBytesToRead !== undefined ? { max_bytes_to_read: opts.maxBytesToRead } : {}),
    }, { retryable: true });
  }

  /** Audit multi-tenant tables for missing Row-Level Security policies & get remediation DDL. */
  async rlsAudit(): Promise<Record<string, unknown>> {
    return this.request("GET", "/v1/schema/rls-audit", undefined, { retryable: true });
  }

  /** Compare live schema & RLS posture against the stored golden baseline. */
  async schemaDrift(): Promise<Record<string, unknown>> {
    return this.request("GET", "/v1/schema/drift", undefined, { retryable: true });
  }

  /** Execute a read-only SQL query and enrich every row with tenant-scoped Redis/KV and/or DocStore lookups in one call. */
  async polyglotJoin(req: {
    sql: string;
    params?: unknown[];
    maxRows?: number;
    kvJoins?: Array<{ key_template: string; target_field: string; parse_json?: boolean }>;
    docJoins?: Array<{ collection: string; foreign_field?: string; sql_field?: string; target_field: string; limit_per_row?: number }>;
  }): Promise<Record<string, unknown>> {
    return this.request("POST", "/v1/polyglot/join", {
      sql: req.sql,
      ...(req.params ? { params: req.params } : {}),
      ...(req.maxRows !== undefined ? { max_rows: req.maxRows } : {}),
      ...(req.kvJoins ? { kv_joins: req.kvJoins } : {}),
      ...(req.docJoins ? { doc_joins: req.docJoins } : {}),
    });
  }

  /** Compute deterministic statistical summaries plus Vega-Lite v5 & Mermaid chart specs from query rows. */
  async summarizeRows(rows: Record<string, unknown>[], sampleSize = 5): Promise<Record<string, unknown>> {
    return this.request("POST", "/v1/results/summarize", { rows, sample_size: sampleSize });
  }

  /** Mint a time-boxed, ticket-bound, optionally single-use JIT break-glass token (requires admin scope). */
  async mintJITToken(req: { sub: string; ticket_id?: string; reason?: string; ttl_seconds?: number; max_uses?: number; scopes?: string[]; attributes?: Record<string, string> }): Promise<{ token: string; record: Record<string, unknown> }> {
    return this.request("POST", "/v1/tokens/jit", req);
  }

  /** Inspect Behavioral Anomaly & Data-Exfiltration Tripwire status (requires admin scope). */
  async tripwireStatus(): Promise<Record<string, unknown>> {
    return this.request("GET", "/v1/security/tripwire", undefined, { retryable: true });
  }

  /** Reject a pending mutation proposal. */
  async rejectProposal(approvalId: string, reason?: string): Promise<ApprovalProposal> {
    return this.request("POST", `/v1/approvals/${encodeURIComponent(approvalId)}/reject`, reason ? { reason } : {});
  }

  /** Read-only schema overview for developer tools and AI agents. */
  async schema(): Promise<{ dialect: Dialect; tables: SchemaTable[] }> {
    return this.request("GET", "/v1/schema", undefined, { retryable: true });
  }

  /** Describe columns of a single table (read-only). */
  async describeTable(table: string, schema?: string): Promise<{ schema: string; table: string; columns: SchemaColumn[] }> {
    const qs = schema ? `?schema=${encodeURIComponent(schema)}` : "";
    return this.request("GET", `/v1/schema/${encodeURIComponent(table)}${qs}`, undefined, { retryable: true });
  }

  /** Invoke an MCP JSON-RPC 2.0 method directly on `/mcp`. */
  async mcp<TResult = unknown>(method: string, params?: Record<string, unknown>): Promise<TResult> {
    const resp = await this.request<{ result?: TResult; error?: { code: number; message: string; data?: unknown } }>(
      "POST",
      "/mcp",
      { jsonrpc: "2.0", id: crypto.randomUUID ? crypto.randomUUID() : String(Date.now()), method, params: params ?? {} },
    );
    if (resp.error) {
      throw new CloudSQLEdgeError(400, {
        code: `MCP_${resp.error.code}`,
        message: resp.error.message,
      });
    }
    return resp.result as TResult;
  }

  /** Returns the WSS URL and subprotocols required to open a binary WebSocket wire tunnel. */
  async wsDialConfig(): Promise<{ url: string; protocols: string[] }> {
    const wsBase = this.baseUrl.replace(/^https:\/\//, "wss://").replace(/^http:\/\//, "ws://");
    const token = await this.resolveToken();
    const protocols = ["cloudsql-edge.v1"];
    if (token) {
      protocols.push(`bearer.${token}`);
    }
    return { url: `${wsBase}/v1/ws`, protocols };
  }

  /** Liveness probe (`/healthz`). */
  async health(): Promise<{ status: string; dialect: Dialect }> {
    return this.request("GET", "/healthz", undefined, { retryable: true, skipAuth: true });
  }

  /** Readiness probe (`/readyz`). */
  async ready(): Promise<Record<string, unknown>> {
    return this.request("GET", "/readyz", undefined, { retryable: true, skipAuth: true });
  }

  private async resolveToken(): Promise<string | undefined> {
    if (!this.tokenProvider) return undefined;
    return typeof this.tokenProvider === "function" ? await this.tokenProvider() : this.tokenProvider;
  }

  private async request<T>(
    method: string,
    path: string,
    body?: unknown,
    opts: { timeoutMs?: number; retryable?: boolean; skipAuth?: boolean } = {},
  ): Promise<T> {
    const maxAttempts = opts.retryable ? 1 + this.maxRetries : 1;
    let lastError: unknown;

    for (let attempt = 0; attempt < maxAttempts; attempt++) {
      if (attempt > 0) {
        const delayMs = Math.min(2000, 150 * 2 ** (attempt - 1));
        await new Promise((r) => setTimeout(r, delayMs));
      }

      const controller = new AbortController();
      const timeout = setTimeout(() => controller.abort(), opts.timeoutMs ?? this.timeoutMs);

      try {
        const headers: Record<string, string> = {
          Accept: "application/json",
          ...this.defaultHeaders,
        };
        if (body !== undefined) {
          headers["Content-Type"] = "application/json";
        }
        if (!opts.skipAuth) {
          const token = await this.resolveToken();
          if (token) {
            headers["Authorization"] = `Bearer ${token}`;
          }
        }

        const resp = await this.fetchImpl(`${this.baseUrl}${path}`, {
          method,
          headers,
          body: body !== undefined ? JSON.stringify(body) : undefined,
          signal: controller.signal,
        });

        const text = await resp.text();
        const parsed = text ? safeJsonParse(text) : undefined;

        if (!resp.ok) {
          const errPayload: APIErrorPayload =
            parsed && typeof parsed === "object" && "error" in parsed && typeof (parsed as { error?: unknown }).error === "object"
              ? ((parsed as { error: APIErrorPayload }).error)
              : {
                  code: `HTTP_${resp.status}`,
                  message: text || resp.statusText,
                  retryable: resp.status === 429 || resp.status >= 502,
                };
          const err = new CloudSQLEdgeError(resp.status, errPayload);
          if (opts.retryable && err.retryable && attempt + 1 < maxAttempts) {
            lastError = err;
            continue;
          }
          throw err;
        }

        return parsed as T;
      } catch (err) {
        if (err instanceof CloudSQLEdgeError) {
          throw err;
        }
        lastError = err;
        if (opts.retryable && attempt + 1 < maxAttempts) {
          continue;
        }
        throw new CloudSQLEdgeError(0, {
          code: "NETWORK_ERROR",
          message: err instanceof Error ? err.message : String(err),
          retryable: true,
        });
      } finally {
        clearTimeout(timeout);
      }
    }

    throw lastError;
  }
}

/** Factory function matching the documented `@cloudsql/edge` DX. */
export function createClient(opts: ClientOptions): CloudSQLEdgeClient {
  return new CloudSQLEdgeClient(opts);
}

function normalizeStatement(statement: string | ParameterizedSQL, params?: unknown[]): { sqlText: string; bindParams: unknown[] } {
  if (typeof statement === "string") {
    return { sqlText: statement, bindParams: params ?? [] };
  }
  return { sqlText: statement.sql, bindParams: statement.params };
}

function safeJsonParse(raw: string): unknown {
  try {
    return JSON.parse(raw);
  } catch {
    return undefined;
  }
}
