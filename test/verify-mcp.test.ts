import assert from "node:assert/strict";
import test from "node:test";
import { PocketMcpClient } from "../src/mcp.js";
import { verifyLiteratureWorks } from "../src/verify.js";

test("MCP search parses structured content", async () => {
  const fakeFetch = async () =>
    Response.json({
      jsonrpc: "2.0",
      id: 1,
      result: {
        structuredContent: {
          count: 1,
          total: 16,
          services: [
            {
              serviceId: "agentsearch-web-search-v1",
              name: "AgentSearch",
              priceUsd: "0.005000",
            },
          ],
        },
      },
    });
  const client = new PocketMcpClient("https://example.invalid/mcp", fakeFetch as typeof fetch);
  const result = await client.searchServices("web search", 5);
  assert.equal(result.services[0]?.serviceId, "agentsearch-web-search-v1");
  assert.equal(result.services[0]?.priceUsd, "0.005000");
});

test("literature verification matches title, year, and DOI", async () => {
  const fakeFetch = async () =>
    Response.json({
      display_name:
        "Inhibition of Prostaglandin Synthesis as a Mechanism of Action for Aspirin-like Drugs",
      publication_year: 1971,
      doi: "https://doi.org/10.1038/newbio231232a0",
      cited_by_count: 9999,
    });
  const result = await verifyLiteratureWorks(
    [
      {
        title:
          "Inhibition of Prostaglandin Synthesis as a Mechanism of Action for Aspirin-like Drugs",
        year: 1971,
        doi: "https://doi.org/10.1038/newbio231232a0",
        cited_by: 8640,
      },
    ],
    fakeFetch as typeof fetch,
  );
  assert.equal(result.status, "PASS");
  assert.equal(result.items[0]?.liveCitedBy, 9999);
});
