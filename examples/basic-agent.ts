import { createPocketAgentFromEnv, WEB_SEARCH_ENDPOINT } from "../src/index.js";
import { capturedLiteratureResponse, CAPTURED_LITERATURE_LABEL } from "../src/fixtures.js";
import { verifyLiteratureWorks, type LiteratureWork } from "../src/verify.js";

/**
 * Minimal example to copy into your own agent.
 * Dry-run by default: free, no wallet, nothing charged.
 * Caps come from POCKET_MAX_PER_CALL_ATOMIC and
 * POCKET_MAX_TOTAL_ATOMIC through the env factory. For live mode, set
 * POCKET_PRIVATE_KEY in your environment and call
 * agent.buyLiveFromEnv(...) with the same options. Use a dedicated
 * wallet holding only what your agent may spend. Never commit a key.
 */
const agent = createPocketAgentFromEnv();

const services = await agent.discover("web search", 3);
console.log(services.services.map((service) => service.serviceId));

const terms = await agent.priceCheck(WEB_SEARCH_ENDPOINT, { query: "Pocket Network" });
console.log(`Web Search costs ${terms.selected.amount} atomic USDC on ${terms.selected.network}`);

const result = await agent.buyDryRun({
  serviceId: "literature-search",
  endpoint: "https://agent.pocket.network/v1/literature-search/v1/literature",
  body: { query: "aspirin", limit: 2 },
  capturedResponse: capturedLiteratureResponse,
  capturedLabel: CAPTURED_LITERATURE_LABEL,
  capturedBinding: {
    serviceId: "literature-search",
    endpoint: "https://agent.pocket.network/v1/literature-search/v1/literature",
    body: { query: "aspirin", limit: 2 },
  },
  requiredDataFields: ["works"],
  verify: async (data) =>
    verifyLiteratureWorks((data as { works: LiteratureWork[] }).works),
});
console.log(result.validation.status, result.verification?.status, result.receipt.id);
console.log("Data present:", result.data !== undefined);
