import assert from "node:assert/strict";
import test from "node:test";
import {
  BASE_USDC,
  decodePaymentRequired,
  fetchPaymentTerms,
  selectBaseUsdcTerm,
} from "../src/x402.js";

const termsObject = {
  x402Version: 2,
  resource: { url: "https://agent.pocket.network/v1/agentsearch-web-search-v1" },
  accepts: [
    {
      scheme: "exact",
      network: "eip155:8453",
      amount: "5000",
      asset: BASE_USDC,
      payTo: "0xF732ea490c5766071785a2310523f7fA2CEbB829",
      maxTimeoutSeconds: 60,
    },
  ],
};

test("decodePaymentRequired selects the Base USDC term", () => {
  const header = Buffer.from(JSON.stringify(termsObject)).toString("base64");
  const terms = decodePaymentRequired(header);
  assert.equal(terms.selected.amount, "5000");
  assert.equal(terms.selected.network, "eip155:8453");
  assert.equal(terms.selected.payTo, "0xF732ea490c5766071785a2310523f7fA2CEbB829");
});

test("selectBaseUsdcTerm rejects missing or unsafe terms", () => {
  assert.throws(() => selectBaseUsdcTerm([]), /No exact USDC/);
  assert.throws(
    () => selectBaseUsdcTerm([{ ...termsObject.accepts[0], payTo: "not-an-address" }]),
    /not an EVM address/,
  );
});

test("fetchPaymentTerms expects HTTP 402 and decodes terms", async () => {
  const header = Buffer.from(JSON.stringify(termsObject)).toString("base64");
  const fakeFetch = async () =>
    new Response("{}", { status: 402, headers: { "payment-required": header } });
  const terms = await fetchPaymentTerms("https://example.invalid/search", {}, fakeFetch as typeof fetch);
  assert.equal(terms.selected.amount, "5000");

  const okFetch = async () => new Response("{}", { status: 200 });
  await assert.rejects(
    fetchPaymentTerms("https://example.invalid/search", {}, okFetch as typeof fetch),
    /Expected HTTP 402/,
  );
});
