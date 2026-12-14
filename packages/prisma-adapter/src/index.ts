import {
  ColumnTypeEnum,
  type ColumnType,
  type IsolationLevel as PrismaIsolationLevel,
  type SqlDriverAdapter,
  type SqlDriverAdapterFactory,
  type SqlQuery,
  type SqlResultSet,
  type Transaction,
  type TransactionOptions,
} from "@prisma/driver-adapter-utils";
import {
  createClient,
  type ClientOptions,
  type CloudSQLEdgeClient,
  type ColumnMeta,
  type IsolationLevel,
  type TransactionClient,
} from "@cloudsql/edge";

export interface PrismaCloudSQLEdgeOptions {
  /** Database provider ("postgres" or "mysql"). Defaults to client.dialect ("postgres"). */
  provider?: "postgres" | "mysql";
}

/**
 * Prisma Driver Adapter factory for `cloudsql-edge`.
 *
 * Example:
 * ```ts
 * import { PrismaClient } from "@prisma/client";
 * import { PrismaCloudSQLEdge } from "@cloudsql/prisma-adapter";
 *
 * const adapter = new PrismaCloudSQLEdge({ url: env.CLOUDSQL_EDGE_URL, token: env.CLOUDSQL_EDGE_TOKEN });
 * const prisma = new PrismaClient({ adapter });
 * ```
 */
export class PrismaCloudSQLEdge implements SqlDriverAdapterFactory {
  readonly provider: "postgres" | "mysql";
  readonly adapterName = "@cloudsql/prisma-adapter";
  private readonly client: CloudSQLEdgeClient;

  constructor(clientOrOptions: CloudSQLEdgeClient | ClientOptions, opts?: PrismaCloudSQLEdgeOptions) {
    this.client = isEdgeClient(clientOrOptions) ? clientOrOptions : createClient(clientOrOptions);
    const detected = this.client.dialect === "mysql" ? "mysql" : "postgres";
    this.provider = opts?.provider ?? detected;
  }

  async connect(): Promise<SqlDriverAdapter> {
    return new CloudSQLEdgeDriverAdapter(this.client, this.provider, this.adapterName);
  }
}

class CloudSQLEdgeDriverAdapter implements SqlDriverAdapter {
  constructor(
    private readonly client: CloudSQLEdgeClient,
    readonly provider: "postgres" | "mysql",
    readonly adapterName: string,
  ) {}

  async queryRaw(query: SqlQuery): Promise<SqlResultSet> {
    const res = await this.client.queryArray(query.sql, [...query.args]);
    return toPrismaResultSet(res.columns, res.array_rows);
  }

  async executeRaw(query: SqlQuery): Promise<number> {
    const res = await this.client.queryArray(query.sql, [...query.args]);
    return res.rows_affected;
  }

  async executeScript(script: string): Promise<void> {
    const statements = script
      .split(";")
      .map((s) => s.trim())
      .filter(Boolean)
      .map((sql) => ({ sql }));
    if (statements.length === 0) return;
    await this.client.batch(statements, { atomic: true });
  }

  async startTransaction(isolationLevel?: PrismaIsolationLevel): Promise<Transaction> {
    const tx = await this.client.beginTransaction({
      isolation: mapIsolationLevel(isolationLevel),
    });
    return new CloudSQLEdgePrismaTransaction(tx, this.provider, this.adapterName, {
      usePhantomQuery: false,
    });
  }

  async dispose(): Promise<void> {
    // Stateless HTTP client holds no persistent sockets to close.
  }
}

class CloudSQLEdgePrismaTransaction implements Transaction {
  constructor(
    private readonly tx: TransactionClient,
    readonly provider: "postgres" | "mysql",
    readonly adapterName: string,
    readonly options: TransactionOptions,
  ) {}

  async queryRaw(query: SqlQuery): Promise<SqlResultSet> {
    const res = await this.tx.query(query.sql, [...query.args], { rowFormat: "array" });
    return toPrismaResultSet(res.columns, res.array_rows ?? []);
  }

  async executeRaw(query: SqlQuery): Promise<number> {
    const res = await this.tx.query(query.sql, [...query.args], { rowFormat: "array" });
    return res.rows_affected;
  }

  async commit(): Promise<void> {
    await this.tx.commit();
  }

  async rollback(): Promise<void> {
    await this.tx.rollback();
  }
}

function toPrismaResultSet(columns: ColumnMeta[], rows: unknown[][]): SqlResultSet {
  return {
    columnNames: columns.map((c) => c.name),
    columnTypes: columns.map(mapColumnType),
    rows,
  };
}

function mapColumnType(col: ColumnMeta): ColumnType {
  // Postgres OID fast path
  switch (col.oid) {
    case 16:
      return ColumnTypeEnum.Boolean;
    case 17:
      return ColumnTypeEnum.Bytes;
    case 20:
      return ColumnTypeEnum.Int64;
    case 21:
    case 23:
      return ColumnTypeEnum.Int32;
    case 700:
      return ColumnTypeEnum.Float;
    case 701:
      return ColumnTypeEnum.Double;
    case 1700:
      return ColumnTypeEnum.Numeric;
    case 1082:
      return ColumnTypeEnum.Date;
    case 1114:
    case 1184:
      return ColumnTypeEnum.DateTime;
    case 2950:
      return ColumnTypeEnum.Uuid;
    case 114:
    case 3802:
      return ColumnTypeEnum.Json;
    case 25:
    case 1043:
      return ColumnTypeEnum.Text;
  }

  // Fallback by database type name (Postgres & MySQL)
  const dbType = (col.database_type ?? "").toLowerCase();
  if (dbType.includes("bool")) return ColumnTypeEnum.Boolean;
  if (dbType.includes("bigint") || dbType === "int8") return ColumnTypeEnum.Int64;
  if (dbType.includes("int")) return ColumnTypeEnum.Int32;
  if (dbType.includes("double") || dbType === "float8") return ColumnTypeEnum.Double;
  if (dbType.includes("float") || dbType.includes("real")) return ColumnTypeEnum.Float;
  if (dbType.includes("numeric") || dbType.includes("decimal")) return ColumnTypeEnum.Numeric;
  if (dbType.includes("timestamp") || dbType.includes("datetime")) return ColumnTypeEnum.DateTime;
  if (dbType === "date") return ColumnTypeEnum.Date;
  if (dbType.includes("json")) return ColumnTypeEnum.Json;
  if (dbType.includes("uuid")) return ColumnTypeEnum.Uuid;
  if (dbType.includes("byte") || dbType.includes("blob") || dbType.includes("binary")) return ColumnTypeEnum.Bytes;
  return ColumnTypeEnum.Text;
}

function mapIsolationLevel(level?: PrismaIsolationLevel): IsolationLevel | undefined {
  switch (level) {
    case "READ COMMITTED":
      return "read_committed";
    case "REPEATABLE READ":
      return "repeatable_read";
    case "SERIALIZABLE":
      return "serializable";
    default:
      return undefined;
  }
}

function isEdgeClient(v: CloudSQLEdgeClient | ClientOptions): v is CloudSQLEdgeClient {
  return typeof (v as CloudSQLEdgeClient).queryArray === "function";
}
