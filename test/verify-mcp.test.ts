import assert from "node:assert/strict";
import test from "node:test";
import { McpProtocolError, PocketMcpClient } from "../src/mcp.js";
import { verifyLiteratureWorks } from "../src/verify.js";

const work = {
  title: "Inhibition of Prostaglandin Synthesis as a Mechanism of Action for Aspirin-like Drugs",
  year: 1971,
  doi: "https://doi.org/10.1038/newbio231232a0",
  cited_by: 8640,
};

test("MCP search parses structured content", async () => {
  const fakeFetch = async () =>
    Response.json({
      jsonrpc: "2.0",
      id: 1,
      result: {
        structuredContent: {
          count: 1,
          total: 16,
          services: [{ serviceId: "agentsearch-web-search-v1", name: "AgentSearch", priceUsd: "0.005000" }],
        },
      },
    });
  const client = new PocketMcpClient("https://example.invalid/mcp", fakeFetch as typeof fetch);
  const result = await client.searchServices("web search", 5);
  assert.equal(result.services[0]?.serviceId, "agentsearch-web-search-v1");
  assert.equal(result.services[0]?.priceUsd, "0.005000");
});

test("MCP tool errors throw instead of returning as results", async () => {
  const fakeFetch = async () =>
    Response.json({
      jsonrpc: "2.0",
      id: 1,
      result: { isError: true, content: [{ type: "text", text: "unknown service" }] },
    });
  const client = new PocketMcpClient("https://example.invalid/mcp", fakeFetch as typeof fetch);
  await assert.rejects(client.searchServices("web search"), McpProtocolError);
});

test("MCP malformed search results throw clean protocol errors", async () => {
  for (const structuredContent of [
    { count: "1", total: 16, services: [] },
    { count: 2, total: 16, services: [{ serviceId: "a" }] },
    { count: 1, total: 0, services: [{ serviceId: "a" }] },
    { count: 1, total: 16, services: [{ name: "no id" }] },
    { count: 1, total: 16, services: "nope" },
  ]) {
    const fakeFetch = async () =>
      Response.json({ jsonrpc: "2.0", id: 1, result: { structuredContent } });
    const client = new PocketMcpClient("https://example.invalid/mcp", fakeFetch as typeof fetch);
    await assert.rejects(client.searchServices("web search"), McpProtocolError);
  }
});

test("MCP event-stream responses are parsed and id-matched", async () => {
  const payload = {
    jsonrpc: "2.0",
    id: 1,
    result: {
      structuredContent: {
        count: 1,
        total: 1,
        services: [{ serviceId: "agentsearch-web-search-v1", priceUsd: "0.005000" }],
      },
    },
  };
  const fakeFetch = async () =>
    new Response(`event: message\ndata: ${JSON.stringify(payload)}\n\n`, {
      headers: { "content-type": "text/event-stream" },
    });
  const client = new PocketMcpClient("https://example.invalid/mcp", fakeFetch as typeof fetch);
  const result = await client.searchServices("web search");
  assert.equal(result.total, 1);
});

test("MCP describe for a different service throws", async () => {
  const fakeFetch = async () =>
    Response.json({
      jsonrpc: "2.0",
      id: 1,
      result: { structuredContent: { serviceId: "someone-else" } },
    });
  const client = new PocketMcpClient("https://example.invalid/mcp", fakeFetch as typeof fetch);
  await assert.rejects(client.describeService("agentsearch-web-search-v1"), McpProtocolError);
});

test("literature verification matches exactly title, year, and DOI", async () => {
  const fakeFetch = async () =>
    Response.json({
      display_name: work.title,
      publication_year: 1971,
      doi: "https://doi.org/10.1038/newbio231232a0",
      cited_by_count: 9999,
    });
  const result = await verifyLiteratureWorks([work], fakeFetch as typeof fetch);
  assert.equal(result.status, "PASS");
  assert.equal(result.items[0]?.liveCitedBy, 9999);
  assert.match(result.note, /Exactly title, year, and DOI/);
});

test("empty verification input fails instead of passing", async () => {
  const result = await verifyLiteratureWorks([]);
  assert.equal(result.status, "FAIL");
  assert.equal(result.items.length, 0);
});

test("malformed works and DOIs fail closed without a lookup", async () => {
  let calls = 0;
  const fakeFetch = async () => {
    calls += 1;
    return Response.json({});
  };
  const result = await verifyLiteratureWorks(
    [
      { title: "", year: 1971, doi: work.doi },
      { title: work.title, year: 1971, doi: "not a doi" },
      { title: work.title, year: 1971.5, doi: work.doi },
    ] as never,
    fakeFetch as typeof fetch,
  );
  assert.equal(result.status, "FAIL");
  assert.equal(calls, 0);
});

test("mismatch and OpenAlex failure fail verification", async () => {
  const mismatch = async () =>
    Response.json({ display_name: "Another paper", publication_year: 2000, doi: work.doi });
  assert.equal((await verifyLiteratureWorks([work], mismatch as typeof fetch)).status, "FAIL");
  const down = async () => new Response("down", { status: 503 });
  assert.equal((await verifyLiteratureWorks([work], down as typeof fetch)).status, "FAIL");
  const throwing = async () => {
    throw new Error("network down");
  };
  assert.equal((await verifyLiteratureWorks([work], throwing as typeof fetch)).status, "FAIL");
});

test("DOI path segments are encoded in the OpenAlex lookup", async () => {
  let seenUrl = "";
  const fakeFetch = async (input: string | URL | Request) => {
    seenUrl = String(input);
    return Response.json({
      display_name: work.title,
      publication_year: 1971,
      doi: "https://doi.org/10.1000/a?b#c",
    });
  };
  await verifyLiteratureWorks(
    [{ title: work.title, year: 1971, doi: "10.1000/a?b#c" }],
    fakeFetch as typeof fetch,
  );
  assert.ok(seenUrl.includes("10.1000/a%3Fb%23c"), seenUrl);
});
