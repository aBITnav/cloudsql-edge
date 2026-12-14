import {
  createClient,
  type ClientOptions,
  type CloudSQLEdgeClient,
  type TransactionClient,
} from "@cloudsql/edge";

export interface PGQueryConfig {
  text: string;
  values?: unknown[];
  rowMode?: "array";
}

export interface PGQueryResult<TRow = Record<string, unknown>> {
  command: string;
  rowCount: number;
  rows: TRow[];
  fields: Array<{ name: string; dataTypeID: number }>;
}

/**
 * Drop-in `node-postgres` (`pg.Client`) compatible shim backed by `cloudsql-edge`
 * (HTTPS JSON for stateless queries/transactions + optional raw WebSocket tunnel opener for `/v1/ws`).
 *
 * Works in Cloudflare Workers, Vercel Edge, Deno Deploy, and Bun with zero Node.js builtins.
 */
export class Client {
  private readonly edge: CloudSQLEdgeClient;
  private activeTx?: TransactionClient;
  private ws?: WebSocket;

  constructor(options: ClientOptions | CloudSQLEdgeClient) {
    this.edge = typeof (options as CloudSQLEdgeClient).query === "function"
      ? (options as CloudSQLEdgeClient)
      : createClient(options as ClientOptions);
  }

  /** Connects the client (no-op for stateless HTTP mode; call `openWireSocket()` for raw binary `/v1/ws`). */
  async connect(): Promise<void> {
    // Stateless by default to eliminate serverless TCP cold starts.
  }

  /** Opens a raw authenticated binary WebSocket wire tunnel to Cloud SQL via `GET /v1/ws`. */
  async openWireSocket(): Promise<WebSocket> {
    const cfg = await this.edge.wsDialConfig();
    const socket = new WebSocket(cfg.url, cfg.protocols);
    socket.binaryType = "arraybuffer";
    await new Promise<void>((resolve, reject) => {
      socket.addEventListener("open", () => resolve(), { once: true });
      socket.addEventListener("error", (ev) => reject(ev), { once: true });
    });
    this.ws = socket;
    return socket;
  }

  /** `pg.Client.query` compatible signature supporting BEGIN / COMMIT / ROLLBACK and parameterized SQL. */
  async query<TRow = Record<string, unknown>>(
    textOrConfig: string | PGQueryConfig,
    values?: unknown[],
  ): Promise<PGQueryResult<TRow>> {
    const text = typeof textOrConfig === "string" ? textOrConfig : textOrConfig.text;
    const params = typeof textOrConfig === "string" ? values ?? [] : textOrConfig.values ?? [];
    const arrayMode = typeof textOrConfig !== "string" && textOrConfig.rowMode === "array";
    const upper = text.trim().toUpperCase();

    if (upper === "BEGIN" || upper.startsWith("BEGIN ")) {
      this.activeTx = await this.edge.beginTransaction({
        readOnly: upper.includes("READ ONLY"),
        isolation: upper.includes("SERIALIZABLE")
          ? "serializable"
          : upper.includes("REPEATABLE READ")
            ? "repeatable_read"
            : "read_committed",
      });
      return { command: "BEGIN", rowCount: 0, rows: [], fields: [] };
    }
    if (upper === "COMMIT") {
      if (this.activeTx) {
        const tx = this.activeTx;
        this.activeTx = undefined;
        await tx.commit();
      }
      return { command: "COMMIT", rowCount: 0, rows: [], fields: [] };
    }
    if (upper === "ROLLBACK") {
      if (this.activeTx) {
        const tx = this.activeTx;
        this.activeTx = undefined;
        await tx.rollback();
      }
      return { command: "ROLLBACK", rowCount: 0, rows: [], fields: [] };
    }

    const res = this.activeTx
      ? await this.activeTx.query<TRow>(text, params, { rowFormat: arrayMode ? "array" : "object" })
      : await this.edge.query<TRow>(text, params, { rowFormat: arrayMode ? "array" : "object" });

    return {
      command: res.command_tag ?? "",
      rowCount: res.rows_affected > 0 ? res.rows_affected : res.row_count,
      rows: (arrayMode ? (res.array_rows ?? []) : (res.rows ?? [])) as TRow[],
      fields: res.columns.map((c) => ({ name: c.name, dataTypeID: c.oid ?? 0 })),
    };
  }

  async end(): Promise<void> {
    if (this.activeTx) {
      await this.activeTx.rollback().catch(() => undefined);
      this.activeTx = undefined;
    }
    if (this.ws && this.ws.readyState === WebSocket.OPEN) {
      this.ws.close();
      this.ws = undefined;
    }
  }
}

export interface PoolClient extends Client {
  release(): void;
}

/** Drop-in `pg.Pool` compatible shim for Edge runtimes. */
export class Pool {
  private readonly edge: CloudSQLEdgeClient;

  constructor(options: ClientOptions | CloudSQLEdgeClient) {
    this.edge = typeof (options as CloudSQLEdgeClient).query === "function"
      ? (options as CloudSQLEdgeClient)
      : createClient(options as ClientOptions);
  }

  async connect(): Promise<PoolClient> {
    const client = new Client(this.edge) as PoolClient;
    client.release = () => {
      void client.end();
    };
    return client;
  }

  async query<TRow = Record<string, unknown>>(
    textOrConfig: string | PGQueryConfig,
    values?: unknown[],
  ): Promise<PGQueryResult<TRow>> {
    const client = new Client(this.edge);
    return client.query<TRow>(textOrConfig, values);
  }

  async end(): Promise<void> {
    // Stateless HTTP client holds no persistent sockets.
  }
}
