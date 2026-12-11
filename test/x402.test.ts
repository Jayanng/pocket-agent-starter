import assert from "node:assert/strict";
import test from "node:test";
import {
  PaymentTermsError,
  createExactQuotePolicy,
  decodePaymentRequired,
  fetchPaymentTerms,
  selectBaseUsdcTerm,
} from "../src/x402.js";
import { ENDPOINT, OTHER_PAY_TO, RESOURCE_URL, SERVICE_ID, makeTerm, termsHeader } from "./helpers.js";

test("decodePaymentRequired selects the Base USDC term", () => {
  const terms = decodePaymentRequired(termsHeader(makeTerm()), {
    endpoint: ENDPOINT,
    serviceId: SERVICE_ID,
  });
  assert.equal(terms.selected.amount, "5000");
  assert.equal(terms.selected.network, "eip155:8453");
  assert.equal(terms.selected.payTo, "0xF732ea490c5766071785a2310523f7fA2CEbB829");
  assert.equal(terms.resource.url, RESOURCE_URL);
});

test("x402 version other than 2 is refused", () => {
  const header = Buffer.from(
    JSON.stringify({ x402Version: 99, resource: { url: RESOURCE_URL }, accepts: [makeTerm()] }),
  ).toString("base64");
  assert.throws(() => decodePaymentRequired(header), /requires version 2/);
});

test("malformed terms throw clean payment errors, never raw type errors", () => {
  const badTerms: unknown[] = [
    { ...makeTerm(), asset: undefined },
    { ...makeTerm(), amount: "five" },
    { ...makeTerm(), amount: "0" },
    { ...makeTerm(), payTo: "not-an-address" },
    { ...makeTerm(), maxTimeoutSeconds: "60" },
    { ...makeTerm(), maxTimeoutSeconds: 0 },
    { ...makeTerm(), network: "base" },
    "not an object",
  ];
  for (const bad of badTerms) {
    const header = Buffer.from(
      JSON.stringify({ x402Version: 2, resource: { url: RESOURCE_URL }, accepts: [bad] }),
    ).toString("base64");
    assert.throws(() => decodePaymentRequired(header), PaymentTermsError);
  }
  assert.throws(() => decodePaymentRequired("!!!not-base64!!!"), PaymentTermsError);
  assert.throws(() => selectBaseUsdcTerm([]), /No exact USDC/);
});

test("ambiguous exact USDC options are refused", () => {
  assert.throws(
    () => selectBaseUsdcTerm([makeTerm(), makeTerm({ amount: "6000" })]),
    /ambiguous/,
  );
});

test("402 resource must bind to the requested endpoint and service", () => {
  assert.throws(
    () =>
      decodePaymentRequired(
        termsHeader(makeTerm(), "https://agent.pocket.network/v1/other-service"),
        { endpoint: ENDPOINT, serviceId: SERVICE_ID },
      ),
    /not bound|does not contain/,
  );
  assert.throws(
    () =>
      decodePaymentRequired(termsHeader(makeTerm(), "https://evil.example/v1/agentsearch-web-search-v1"), {
        endpoint: ENDPOINT,
        serviceId: SERVICE_ID,
      }),
    /not bound/,
  );
});

test("fetchPaymentTerms expects HTTP 402 and supports GET requests", async () => {
  const fakeFetch = async (_input: string | URL | Request, init: RequestInit = {}) => {
    assert.equal(init.method, "GET");
    return new Response("{}", {
      status: 402,
      headers: { "payment-required": termsHeader(makeTerm()) },
    });
  };
  const terms = await fetchPaymentTerms(
    ENDPOINT,
    { method: "GET" },
    fakeFetch as typeof fetch,
    { serviceId: SERVICE_ID },
  );
  assert.equal(terms.selected.amount, "5000");

  const okFetch = async () => new Response("{}", { status: 200 });
  await assert.rejects(
    fetchPaymentTerms(ENDPOINT, {}, okFetch as typeof fetch, { serviceId: SERVICE_ID }),
    /Expected HTTP 402/,
  );
});

test("exact quote policy refuses any changed signing term", () => {
  const quote = {
    serviceId: SERVICE_ID,
    endpoint: ENDPOINT,
    resourceUrl: RESOURCE_URL,
    term: makeTerm(),
  };
  const policy = createExactQuotePolicy(quote);
  assert.equal(policy(2, [makeTerm() as never]).length, 1);
  const changed = [
    makeTerm({ amount: "6000" }),
    makeTerm({ amount: "4000" }),
    makeTerm({ payTo: OTHER_PAY_TO }),
    makeTerm({ scheme: "upto" }),
    makeTerm({ network: "eip155:4217" }),
    makeTerm({ asset: OTHER_PAY_TO }),
    makeTerm({ maxTimeoutSeconds: 61 }),
    makeTerm({ extra: { name: "USD Coin", version: "3" } }),
  ];
  for (const term of changed) {
    assert.equal(policy(2, [term as never]).length, 0, `changed term must be filtered: ${JSON.stringify(term)}`);
  }
  assert.equal(policy(1, [makeTerm() as never]).length, 0);
});
