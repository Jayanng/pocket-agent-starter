import type { ServiceSummary } from "./types.js";

export const POCKET_MCP_URL = "https://agent.pocket.network/mcp";
export const POCKET_SERVICES_URL = "https://agent.pocket.network/services";

type FetchFn = typeof fetch;

interface McpResponse {
  result?: {
    structuredContent?: unknown;
    content?: Array<{ type?: string; text?: string }>;
  };
  error?: { message?: string };
}

export class PocketMcpClient {
  readonly #url: string;
  readonly #fetchFn: FetchFn;
  #nextId = 1;

  constructor(url = POCKET_MCP_URL, fetchFn: FetchFn = fetch) {
    this.#url = url;
    this.#fetchFn = fetchFn;
  }

  async #callTool(name: string, args: Record<string, unknown>): Promise<unknown> {
    const response = await this.#fetchFn(this.#url, {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        Accept: "application/json, text/event-stream",
      },
      body: JSON.stringify({
        jsonrpc: "2.0",
        id: this.#nextId++,
        method: "tools/call",
        params: { name, arguments: args },
      }),
    });
    if (!response.ok) throw new Error(`MCP ${name} failed with HTTP ${response.status}`);
    const payload = (await response.json()) as McpResponse;
    if (payload.error) throw new Error(`MCP ${name} error: ${payload.error.message ?? "unknown"}`);
    if (payload.result?.structuredContent !== undefined) return payload.result.structuredContent;
    const text = payload.result?.content?.find((item) => item.type === "text")?.text;
    if (text) {
      try { return JSON.parse(text) as unknown; } catch { return text; }
    }
    return payload.result;
  }

  /** Free. Search the live catalogue in plain words. */
  async searchServices(query: string, limit = 5): Promise<{ count: number; total: number; services: ServiceSummary[] }> {
    const result = (await this.#callTool("search_services", { query, limit })) as {
      count: number; total: number; services: ServiceSummary[];
    };
    return result;
  }

  /** Free. Price, schemas, operations, and a captured example for one service. */
  async describeService(serviceId: string): Promise<unknown> {
    return this.#callTool("describe_service", { serviceId });
  }
}
