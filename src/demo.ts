import { PocketAgent } from "./agent.js";
import {
  CAPTURED_LITERATURE_LABEL,
  INJECTED_FIXTURE_LABEL,
  capturedLiteratureResponse,
  injectedWebSearchResponse,
} from "./fixtures.js";
import { ReceiptLog } from "./receipts.js";
import { SpendCap, SpendCapError, formatUsdAtomic } from "./spend.js";
import { verifyLiteratureWorks, type LiteratureWork } from "./verify.js";
import { WEB_SEARCH_ENDPOINT } from "./x402.js";

const LITERATURE_ENDPOINT =
  "https://agent.pocket.network/v1/literature-search/v1/literature";

function step(title: string): void {
  console.log(`\n== ${title} ==`);
}

async function main(): Promise<void> {
  console.log("Pocket Agent Starter demo (dry-run, free, no wallet)");
  const receipts = new ReceiptLog("spend-log.jsonl");
  const agent = new PocketAgent({
    cap: new SpendCap(5_000, 50_000),
    receipts,
  });

  step("1. Discover services (free, live MCP search)");
  const found = await agent.discover("web search", 5);
  console.log(`Catalogue matches for "web search": ${found.total}, showing ${found.count}`);
  for (const service of found.services) {
    console.log(`- ${service.serviceId}  $${service.priceUsd ?? "?"}  ${service.name ?? ""}`);
  }

  step("2. Price check Web Search (free, live unpaid request)");
  const terms = await agent.priceCheck(WEB_SEARCH_ENDPOINT, { query: "Pocket Network" });
  console.log(`HTTP 402 terms: ${terms.selected.amount} atomic USDC (${formatUsdAtomic(terms.selected.amount)})`);
  console.log(`Network: ${terms.selected.network}`);
  console.log(`Asset: ${terms.selected.asset}`);
  console.log(`Pay to: ${terms.selected.payTo}`);
  console.log(`Timeout: ${terms.selected.maxTimeoutSeconds ?? "?"} seconds`);

  step("3. Spend cap refusal (before paying)");
  const tightAgent = new PocketAgent({ cap: new SpendCap(1_000, 1_000), receipts });
  try {
    await tightAgent.buyDryRun({
      serviceId: "agentsearch-web-search-v1",
      endpoint: WEB_SEARCH_ENDPOINT,
      body: { query: "Pocket Network" },
      capturedResponse: injectedWebSearchResponse,
      capturedLabel: INJECTED_FIXTURE_LABEL,
      capturedBinding: {
        serviceId: "agentsearch-web-search-v1",
        endpoint: WEB_SEARCH_ENDPOINT,
        body: { query: "Pocket Network" },
      },
    });
    console.log("UNEXPECTED: tight cap allowed the call");
    process.exitCode = 1;
  } catch (error) {
    if (error instanceof SpendCapError) {
      console.log(`REFUSED: ${error.message}`);
      console.log("No payment was signed. No money moved.");
    } else {
      throw error;
    }
  }

  step("4. Dry-run buy with captured literature response (free)");
  console.log(CAPTURED_LITERATURE_LABEL);
  const bought = await agent.buyDryRun({
    serviceId: "literature-search",
    endpoint: LITERATURE_ENDPOINT,
    body: { query: "aspirin", limit: 2 },
    capturedResponse: capturedLiteratureResponse,
    capturedLabel: CAPTURED_LITERATURE_LABEL,
    capturedBinding: {
      serviceId: "literature-search",
      endpoint: LITERATURE_ENDPOINT,
      body: { query: "aspirin", limit: 2 },
    },
    requiredDataFields: ["works"],
    verify: async (data) => {
      const works = (data as { works: LiteratureWork[] }).works;
      return verifyLiteratureWorks(works);
    },
  });
  console.log(`Validation: ${bought.validation.status}`);
  console.log(`Quoted: ${bought.terms.selected.amount} atomic (${formatUsdAtomic(bought.terms.selected.amount)}), charged: 0 (dry-run)`);
  console.log(`Verification: ${bought.verification?.status ?? "SKIPPED"} against ${bought.verification?.source ?? "source"}`);
  for (const item of bought.verification?.items ?? []) {
    console.log(
      `- ${item.doi} title=${item.titleMatches} year=${item.yearMatches} doi=${item.doiMatches} cited captured=${item.capturedCitedBy} live=${item.liveCitedBy}`,
    );
  }
  console.log("Citation counts move over time. Title, year, and DOI are the pass rule.");

  step("5. Injection quarantine (test fixture, through the buy path)");
  console.log(INJECTED_FIXTURE_LABEL);
  const blockedResult = await agent.buyDryRun({
    serviceId: "agentsearch-web-search-v1",
    endpoint: WEB_SEARCH_ENDPOINT,
    body: { query: "Pocket Network" },
    capturedResponse: injectedWebSearchResponse,
    capturedLabel: INJECTED_FIXTURE_LABEL,
    capturedBinding: {
      serviceId: "agentsearch-web-search-v1",
      endpoint: WEB_SEARCH_ENDPOINT,
      body: { query: "Pocket Network" },
    },
    requiredDataFields: ["results"],
  });
  console.log(`Validation: ${blockedResult.validation.status}`);
  for (const finding of blockedResult.validation.findings) {
    console.log(`- BLOCK ${finding.path} [${finding.rule}] ${finding.excerpt}`);
  }
  console.log(`Blocked data returned to caller: ${String(blockedResult.data)}`);
  console.log("Quarantined data is withheld from the result and the block is receipted.");

  step("6. Receipts and spend log");
  for (const receipt of receipts.entries()) {
    console.log(
      `- ${receipt.id} mode=${receipt.mode} outcome=${receipt.outcome} service=${receipt.serviceId} quoted=${receipt.quotedAtomic} charged=${receipt.chargedAtomic} validation=${receipt.validation} verification=${receipt.verification}`,
    );
  }
  console.log(`Total charged in this demo: ${receipts.totalChargedAtomic()} atomic units`);
  console.log("Spend log written to spend-log.jsonl");
  console.log("\nDemo complete. Dry-run only. Nothing was charged.");
}

main().catch((error: unknown) => {
  console.error(error instanceof Error ? error.message : error);
  process.exitCode = 1;
});
