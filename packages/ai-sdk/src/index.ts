import type { CloudSQLEdgeClient } from "@cloudsql/edge";

export interface MCPToolDescriptor {
  name: string;
  description: string;
  inputSchema: Record<string, unknown>;
}

/**
 * Portable AI SDK / OpenAI / Anthropic tool definition compatible with Vercel AI SDK
 * `jsonSchema(...)` / `tool(...)` without forcing a specific Zod or AI SDK major version.
 */
export interface EdgeAgentTool {
  description: string;
  inputSchema: Record<string, unknown>;
  execute: (args: Record<string, unknown>) => Promise<unknown>;
}

export interface LoadToolsOptions {
  /** Optional allowlist of MCP tool names to expose to the LLM. */
  allowTools?: string[];
  /** Optional denylist of MCP tool names to exclude. */
  denyTools?: string[];
  /** Return raw compact fenced text (optimal for token efficiency) instead of structuredContent. Default: true. */
  preferCompactText?: boolean;
}

/**
 * Dynamically discovers tools from `cloudsql-edge`'s `/mcp` endpoint (including built-in
 * `cloudsql_search_schema`, `cloudsql_dry_run_mutation`, `cloudsql_semantic_search`,
 * `cloudsql_health_advisors`, and declarative YAML tools) and returns a keyed tool map.
 */
export async function loadCloudSQLTools(
  client: CloudSQLEdgeClient,
  opts: LoadToolsOptions = {},
): Promise<Record<string, EdgeAgentTool>> {
  const listed = await client.mcp<{ tools: MCPToolDescriptor[] }>("tools/list");
  const allow = opts.allowTools ? new Set(opts.allowTools) : undefined;
  const deny = opts.denyTools ? new Set(opts.denyTools) : undefined;
  const preferCompact = opts.preferCompactText ?? true;

  const out: Record<string, EdgeAgentTool> = {};
  for (const t of listed.tools ?? []) {
    if (allow && !allow.has(t.name)) continue;
    if (deny && deny.has(t.name)) continue;

    out[t.name] = {
      description: t.description,
      inputSchema: t.inputSchema,
      execute: async (args: Record<string, unknown>) => {
        const res = await client.mcp<{
          content?: Array<{ type: string; text: string }>;
          structuredContent?: unknown;
          isError?: boolean;
        }>("tools/call", {
          name: t.name,
          arguments: args,
        });
        if (preferCompact && res.content?.[0]?.text) {
          return res.content[0].text;
        }
        return res.structuredContent ?? res.content?.[0]?.text ?? res;
      },
    };
  }
  return out;
}
