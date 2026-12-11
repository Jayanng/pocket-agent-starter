import { fetchTextBounded, type HttpLimits } from "./http.js";
import type { ServiceSummary } from "./types.js";

export const POCKET_MCP_URL = "https://agent.pocket.network/mcp";
export const POCKET_SERVICES_URL = "https://agent.pocket.network/services";

export class McpProtocolError extends Error {
  readonly code = "MCP_PROTOCOL_ERROR";
  constructor(message: string) {
    super(message);
    this.name = "McpProtocolError";
  }
}

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

function optionalString(
  record: Record<string, unknown>,
  field: string,
  label: string,
): string | undefined {
  const value = record[field];
  if (value === undefined || value === null) return undefined;
  if (typeof value !== "string") {
    throw new McpProtocolError(`MCP ${label} field ${field} is not a string`);
  }
  return value;
}

export interface ServiceSearchResult {
  count: number;
  total: number;
  services: ServiceSummary[];
}

function parseSearchResult(value: unknown): ServiceSearchResult {
  if (!isRecord(value)) throw new McpProtocolError("MCP search_services result is not an object");
  const { count, total, services } = value;
  if (!Number.isSafeInteger(count) || (count as number) < 0) {
    throw new McpProtocolError("MCP search_services count is not a non-negative integer");
  }
  if (!Number.isSafeInteger(total) || (total as number) < 0) {
    throw new McpProtocolError("MCP search_services total is not a non-negative integer");
  }
  if (!Array.isArray(services)) {
    throw new McpProtocolError("MCP search_services services is not an array");
  }
  if (count !== services.length) {
    throw new McpProtocolError("MCP search_services count does not match services length");
  }
  if ((total as number) < (count as number)) {
    throw new McpProtocolError("MCP search_services total is smaller than count");
  }
  const parsed = services.map((service, index) => {
    if (!isRecord(service)) {
      throw new McpProtocolError(`MCP search_services services[${index}] is not an object`);
    }
    const serviceId = service.serviceId;
    if (typeof serviceId !== "string" || serviceId.trim().length === 0) {
      throw new McpProtocolError(`MCP search_services services[${index}] has no serviceId`);
    }
    const summary: ServiceSummary = { serviceId };
    const name = optionalString(service, "name", "search_services");
    const description = optionalString(service, "description", "search_services");
    const category = optionalString(service, "category", "search_services");
    const priceUsd = optionalString(service, "priceUsd", "search_services");
    if (name !== undefined) summary.name = name;
    if (description !== undefined) summary.description = description;
    if (category !== undefined) summary.category = category;
    if (priceUsd !== undefined) summary.priceUsd = priceUsd;
    return summary;
  });
  return { count: count as number, total: total as number, services: parsed };
}

export interface PocketMcpClientOptions extends HttpLimits {
  url?: string;
  fetchFn?: typeof fetch;
}

function parseMcpBody(text: string, contentType: string | null, name: string, id: number): unknown {
  const trimmed = text.trim();
  if (trimmed.length === 0) throw new McpProtocolError(`MCP ${name} response is empty`);
  const looksSse = (contentType ?? "").includes("text/event-stream") || /^data:/m.test(trimmed);
  if (!looksSse) {
    try {
      return JSON.parse(trimmed) as unknown;
    } catch {
      throw new McpProtocolError(`MCP ${name} response is not valid JSON`);
    }
  }
  const messages: unknown[] = [];
  for (const line of trimmed.split(/\r?\n/)) {
    if (!line.startsWith("data:")) continue;
    const data = line.slice(5).trim();
    if (!data || data === "[DONE]") continue;
    try {
      messages.push(JSON.parse(data) as unknown);
    } catch {
      throw new McpProtocolError(`MCP ${name} event stream contains invalid JSON`);
    }
  }
  const match = messages.find((message) => isRecord(message) && message.id === id);
  if (match) return match;
  const last = messages[messages.length - 1];
  if (last) return last;
  throw new McpProtocolError(`MCP ${name} event stream contained no message`);
}

export class PocketMcpClient {
  readonly #url: string;
  readonly #fetchFn: typeof fetch;
  readonly #limits: HttpLimits;
  #nextId = 1;

  constructor(
    urlOrOptions: string | PocketMcpClientOptions = POCKET_MCP_URL,
    fetchFn: typeof fetch = fetch,
    limits: HttpLimits = {},
  ) {
    if (typeof urlOrOptions === "string") {
      this.#url = urlOrOptions;
      this.#fetchFn = fetchFn;
      this.#limits = limits;
    } else {
      this.#url = urlOrOptions.url ?? POCKET_MCP_URL;
      this.#fetchFn = urlOrOptions.fetchFn ?? fetch;
      this.#limits = urlOrOptions;
    }
  }

  async #callTool(name: string, args: Record<string, unknown>): Promise<unknown> {
    const id = this.#nextId++;
    const { response, text } = await fetchTextBounded(
      this.#fetchFn,
      this.#url,
      {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          Accept: "application/json, text/event-stream",
        },
        body: JSON.stringify({
          jsonrpc: "2.0",
          id,
          method: "tools/call",
          params: { name, arguments: args },
        }),
      },
      this.#limits,
    );
    if (!response.ok) throw new McpProtocolError(`MCP ${name} failed with HTTP ${response.status}`);
    const json = parseMcpBody(text, response.headers.get("content-type"), name, id);
    if (!isRecord(json)) throw new McpProtocolError(`MCP ${name} response is not a JSON object`);
    if (json.jsonrpc !== undefined && json.jsonrpc !== "2.0") {
      throw new McpProtocolError(`MCP ${name} response is not JSON-RPC 2.0`);
    }
    if (json.id !== undefined && json.id !== id) {
      throw new McpProtocolError(`MCP ${name} response id does not match the request id`);
    }
    if (json.error !== undefined && json.error !== null) {
      const message =
        isRecord(json.error) && typeof json.error.message === "string"
          ? json.error.message.slice(0, 300)
          : "unknown error";
      throw new McpProtocolError(`MCP ${name} error: ${message}`);
    }
    if (!isRecord(json.result)) {
      throw new McpProtocolError(`MCP ${name} response has no result object`);
    }
    const result = json.result;
    if (result.isError === true) {
      let detail = "tool reported an error";
      if (Array.isArray(result.content)) {
        const text = result.content.find(
          (item): item is Record<string, unknown> =>
            isRecord(item) && item.type === "text" && typeof item.text === "string",
        )?.text;
        if (typeof text === "string" && text.length > 0) detail = text.slice(0, 300);
      }
      throw new McpProtocolError(`MCP ${name} error: ${detail}`);
    }
    if (result.structuredContent !== undefined) return result.structuredContent;
    if (Array.isArray(result.content)) {
      const text = result.content.find(
        (item): item is Record<string, unknown> =>
          isRecord(item) && item.type === "text" && typeof item.text === "string",
      )?.text;
      if (typeof text === "string" && text.length > 0) {
        try {
          return JSON.parse(text) as unknown;
        } catch {
          return text;
        }
      }
    }
    return result;
  }

  /** Free. Search the live catalogue in plain words. */
  async searchServices(query: string, limit = 5): Promise<ServiceSearchResult> {
    if (typeof query !== "string" || query.trim().length === 0) {
      throw new McpProtocolError("MCP search query must be a non-empty string");
    }
    if (!Number.isSafeInteger(limit) || limit <= 0 || limit > 100) {
      throw new McpProtocolError("MCP search limit must be an integer from 1 to 100");
    }
    return parseSearchResult(await this.#callTool("search_services", { query, limit }));
  }

  /** Free. Price, schemas, operations, and a captured example for one service. */
  async describeService(serviceId: string): Promise<unknown> {
    if (typeof serviceId !== "string" || serviceId.trim().length === 0) {
      throw new McpProtocolError("MCP serviceId must be a non-empty string");
    }
    const result = await this.#callTool("describe_service", { serviceId });
    if (!isRecord(result)) {
      throw new McpProtocolError("MCP describe_service result is not an object");
    }
    const describedId = result.serviceId ?? result.id;
    if (describedId !== undefined && describedId !== serviceId) {
      throw new McpProtocolError("MCP describe_service result is for a different service");
    }
    return result;
  }
}
