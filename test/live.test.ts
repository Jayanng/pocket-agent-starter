import assert from "node:assert/strict";
import { join } from "node:path";
import { tmpdir } from "node:os";
import test from "node:test";
import { generatePrivateKey } from "viem/accounts";
import { LiveCallError, PocketAgent } from "../src/agent.js";
import { injectedWebSearchResponse } from "../src/fixtures.js";
import { ReceiptLog, ReceiptPersistenceError } from "../src/receipts.js";
import { SpendCap } from "../src/spend.js";
import {
  ENDPOINT,
  OTHER_PAY_TO,
  SERVICE_ID,
  cleanEnvelope,
  makeTerm,
  mockPocket,
  paymentResponseHeader,
  type MockPocketOptions,
} from "./helpers.js";

function liveAgent(options: MockPocketOptions = {}, cap = new SpendCap(10_000, 50_000), receipts = new ReceiptLog()) {
  const mock = mockPocket(options);
  const agent = new PocketAgent({ cap, receipts, fetchFn: mock.fetchFn });
  return { agent, mock, receipts };
}

function buy(agent: PocketAgent) {
  return agent.buyLive({
    serviceId: SERVICE_ID,
    endpoint: ENDPOINT,
    body: { query: "Pocket Network" },
    requiredDataFields: ["results"],
    privateKey: generatePrivateKey(),
  });
}

test("mocked end-to-end x402: quote, sign exact term, paid retry, settlement, receipt", async () => {
  const { agent, mock, receipts } = liveAgent();
  const result = await buy(agent);
  assert.equal(result.validation.status, "PASS");
  assert.ok(result.data !== undefined);
  assert.equal(result.receipt.mode, "live");
  assert.equal(result.receipt.outcome, "settled");
  assert.equal(result.receipt.chargedAtomic, "5000");
  assert.equal(mock.calls.paid, 1);
  const payload = mock.calls.paymentPayloads[0] as { accepted: unknown; resource: { url: string } };
  assert.deepEqual(payload.accepted, makeTerm());
  assert.equal(payload.resource.url, "https://agent.pocket.network/v1/agentsearch-web-search-v1");
  assert.equal(agent.cap.committedAtomic, 5_000n);
  assert.equal(agent.cap.reservedAtomic, 0n);
  assert.equal(receipts.totalChargedAtomic(), 5_000n);
});

test("changed amount at signing is refused before signing, even inside the cap", async () => {
  const { agent, mock, receipts } = liveAgent({ liveTerm: makeTerm({ amount: "6000" }) });
  await assert.rejects(buy(agent), LiveCallError);
  assert.equal(mock.calls.paid, 0);
  assert.equal(agent.cap.committedAtomic, 0n);
  assert.equal(agent.cap.remainingAtomic, 50_000n);
  assert.equal(receipts.entries()[0]?.chargedAtomic, "0");
  assert.ok(["not-signed", "failed-before-settlement"].includes(receipts.entries()[0]?.outcome ?? ""));
});

test("changed payee at signing is refused before signing", async () => {
  const { agent, mock, receipts } = liveAgent({ liveTerm: makeTerm({ payTo: OTHER_PAY_TO }) });
  await assert.rejects(buy(agent), LiveCallError);
  assert.equal(mock.calls.paid, 0);
  assert.equal(agent.cap.remainingAtomic, 50_000n);
  assert.equal(receipts.entries()[0]?.chargedAtomic, "0");
});

test("changed resource at signing is refused before signing", async () => {
  const { agent, mock } = liveAgent({
    liveResourceUrl: "https://agent.pocket.network/v1/agentsearch-web-search-v1/other",
  });
  await assert.rejects(buy(agent), LiveCallError);
  assert.equal(mock.calls.paid, 0);
  assert.equal(agent.cap.remainingAtomic, 50_000n);
});

test("HTTP 500 after signing holds spend as settlement-unknown with a receipt", async () => {
  const { agent, receipts } = liveAgent({
    onPaid: () => new Response("boom", { status: 500 }),
  });
  await assert.rejects(buy(agent), (error: unknown) => {
    assert.ok(error instanceof LiveCallError);
    assert.equal(error.outcome, "signed-settlement-unknown");
    return true;
  });
  assert.equal(agent.cap.committedAtomic, 5_000n);
  assert.equal(agent.cap.remainingAtomic, 45_000n);
  assert.equal(receipts.entries()[0]?.mode, "failed");
  assert.equal(receipts.entries()[0]?.outcome, "signed-settlement-unknown");
  assert.equal(receipts.entries()[0]?.chargedAtomic, "5000");
});

test("network failure after signing holds spend and records a receipt", async () => {
  const { agent, receipts } = liveAgent({
    onPaid: () => {
      throw new TypeError("socket reset");
    },
  });
  await assert.rejects(buy(agent), LiveCallError);
  assert.equal(agent.cap.committedAtomic, 5_000n);
  assert.equal(receipts.entries()[0]?.outcome, "signed-settlement-unknown");
});

test("success without settlement proof holds spend and withholds data", async () => {
  const { agent, receipts } = liveAgent({
    onPaid: () => Response.json(cleanEnvelope()),
  });
  await assert.rejects(buy(agent), LiveCallError);
  assert.equal(agent.cap.committedAtomic, 5_000n);
  assert.equal(receipts.entries()[0]?.outcome, "signed-settlement-unknown");
});

test("settled invalid JSON commits spend and records a failed receipt", async () => {
  const { agent, receipts } = liveAgent({
    onPaid: () =>
      new Response("not json", { headers: { "payment-response": paymentResponseHeader(true) } }),
  });
  await assert.rejects(buy(agent), (error: unknown) => {
    assert.ok(error instanceof LiveCallError);
    assert.equal(error.outcome, "settled");
    return true;
  });
  assert.equal(agent.cap.committedAtomic, 5_000n);
  assert.equal(receipts.entries()[0]?.outcome, "settled");
  assert.equal(receipts.entries()[0]?.validation, "NOT_RUN");
});

test("settled blocked response withholds data and commits spend", async () => {
  const { agent, receipts } = liveAgent({
    onPaid: () =>
      Response.json(injectedWebSearchResponse, {
        headers: { "payment-response": paymentResponseHeader(true) },
      }),
  });
  const result = await buy(agent);
  assert.equal(result.validation.status, "BLOCK");
  assert.equal(result.data, undefined);
  assert.equal(result.receipt.mode, "blocked");
  assert.equal(result.receipt.outcome, "settled");
  assert.equal(agent.cap.committedAtomic, 5_000n);
  assert.equal(receipts.entries().length, 1);
});

test("settled verifier exception commits spend and records a failed receipt", async () => {
  const { agent, receipts } = liveAgent();
  await assert.rejects(
    agent.buyLive({
      serviceId: SERVICE_ID,
      endpoint: ENDPOINT,
      body: { query: "Pocket Network" },
      requiredDataFields: ["results"],
      privateKey: generatePrivateKey(),
      verify: async () => {
        throw new Error("verifier exploded");
      },
    }),
    LiveCallError,
  );
  assert.equal(agent.cap.committedAtomic, 5_000n);
  assert.equal(receipts.entries()[0]?.outcome, "settled");
  assert.equal(receipts.entries()[0]?.verification, "NOT_RUN");
});

test("receipt-write failure after settlement keeps spend committed and surfaces", async () => {
  const receipts = new ReceiptLog(join(tmpdir(), "pocket-agent-starter-missing-dir", "log.jsonl"));
  const { agent } = liveAgent({}, new SpendCap(10_000, 50_000), receipts);
  await assert.rejects(buy(agent), ReceiptPersistenceError);
  assert.equal(agent.cap.committedAtomic, 5_000n);
  assert.equal(agent.cap.reservedAtomic, 0n);
});

test("invalid key fails before signing, releases, and records a receipt", async () => {
  const { agent, mock, receipts } = liveAgent();
  await assert.rejects(
    agent.buyLive({
      serviceId: SERVICE_ID,
      endpoint: ENDPOINT,
      body: { query: "Pocket Network" },
      privateKey: "not-a-key",
    }),
    LiveCallError,
  );
  assert.equal(mock.calls.paid, 0);
  assert.equal(agent.cap.remainingAtomic, 50_000n);
  assert.equal(receipts.entries()[0]?.outcome, "failed-before-settlement");
  assert.equal(receipts.entries()[0]?.chargedAtomic, "0");
});

test("buyLiveFromEnv reads the key from the environment only", async () => {
  const { agent } = liveAgent();
  await assert.rejects(
    agent.buyLiveFromEnv({ serviceId: SERVICE_ID, endpoint: ENDPOINT, body: { query: "Pocket Network" } }, {}),
    /POCKET_PRIVATE_KEY is not set/,
  );
  const result = await agent.buyLiveFromEnv(
    {
      serviceId: SERVICE_ID,
      endpoint: ENDPOINT,
      body: { query: "Pocket Network" },
      requiredDataFields: ["results"],
    },
    { POCKET_PRIVATE_KEY: generatePrivateKey() },
  );
  assert.equal(result.receipt.outcome, "settled");
});

test("live timeout after signing holds spend as settlement-unknown", async () => {
  const mock = mockPocket({ onPaid: () => new Promise<Response>(() => undefined) });
  const receipts = new ReceiptLog();
  const agent = new PocketAgent({
    cap: new SpendCap(10_000, 50_000),
    receipts,
    fetchFn: mock.fetchFn,
    httpLimits: { timeoutMs: 50 },
  });
  await assert.rejects(buy(agent), LiveCallError);
  assert.equal(agent.cap.committedAtomic, 5_000n);
  assert.equal(receipts.entries()[0]?.outcome, "signed-settlement-unknown");
});

test("oversized live response after signing holds spend as settlement-unknown", async () => {
  const mock = mockPocket({
    onPaid: () =>
      new Response("x".repeat(5_000), {
        headers: { "payment-response": paymentResponseHeader(true) },
      }),
  });
  const receipts = new ReceiptLog();
  const agent = new PocketAgent({
    cap: new SpendCap(10_000, 50_000),
    receipts,
    fetchFn: mock.fetchFn,
    httpLimits: { maxResponseBytes: 1_000 },
  });
  await assert.rejects(buy(agent), LiveCallError);
  assert.equal(agent.cap.committedAtomic, 5_000n);
  assert.equal(receipts.entries()[0]?.outcome, "signed-settlement-unknown");
});
