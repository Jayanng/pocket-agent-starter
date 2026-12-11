import { PocketAgent, SpendCap, WEB_SEARCH_ENDPOINT } from "../src/index.js";
import { capturedLiteratureResponse, CAPTURED_LITERATURE_LABEL } from "../src/fixtures.js";
import { verifyLiteratureWorks, type LiteratureWork } from "../src/verify.js";

/**
 * Minimal example to copy into your own agent.
 * Dry-run by default: free, no wallet, nothing charged.
 * For live mode, read POCKET_PRIVATE_KEY from your environment and
 * call agent.buyLive(...) with the same options. Use a dedicated
 * wallet holding only what your agent may spend. Never commit a key.
 */
const agent = new PocketAgent({
  cap: new SpendCap(
    BigInt(process.env.POCKET_MAX_PER_CALL_ATOMIC ?? "5000"),
    BigInt(process.env.POCKET_MAX_TOTAL_ATOMIC ?? "50000"),
  ),
});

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
  requiredDataFields: ["works"],
  verify: async (data) =>
    verifyLiteratureWorks((data as { works: LiteratureWork[] }).works),
});
console.log(result.validation.status, result.verification?.status, result.receipt.id);
