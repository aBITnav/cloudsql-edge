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
  maxRows?: number;
  timeoutMs?: number;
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
        ...(opts.maxRows !== undefined ? { max_rows: opts.maxRows } : {}),
        ...(opts.timeoutMs !== undefined ? { timeout_ms: opts.timeoutMs } : {}),
      },
      { timeoutMs: opts.timeoutMs, retryable },
    );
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
