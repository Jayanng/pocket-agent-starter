import assert from "node:assert/strict";
import test from "node:test";
import {
  CapturedBindingError,
  PocketAgent,
  createPocketAgentFromEnv,
} from "../src/agent.js";
import { capturedLiteratureResponse, CAPTURED_LITERATURE_LABEL, injectedWebSearchResponse, INJECTED_FIXTURE_LABEL } from "../src/fixtures.js";
import { ReceiptLog } from "../src/receipts.js";
import { SpendCap, SpendCapError } from "../src/spend.js";
import { ENDPOINT, SERVICE_ID, mockPocket } from "./helpers.js";

const LITERATURE_ENDPOINT = "https://agent.pocket.network/v1/literature-search/v1/literature";

function literatureAgent(receipts = new ReceiptLog(), cap = new SpendCap(5_000, 50_000)) {
  const mock = mockPocket({
    quoteResourceUrl: "https://agent.pocket.network/v1/literature-search",
  });
  return { receipts, mock, agent: new PocketAgent({ cap, receipts, fetchFn: mock.fetchFn }) };
}

test("dry-run buy validates, charges nothing, returns data, records a receipt", async () => {
  const { agent, receipts } = literatureAgent();
  const result = await agent.buyDryRun({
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
  });
  assert.equal(result.validation.status, "PASS");
  assert.ok(result.data !== undefined);
  assert.equal(result.receipt.mode, "dry-run");
  assert.equal(result.receipt.outcome, "dry-run");
  assert.equal(result.receipt.chargedAtomic, "0");
  assert.equal(receipts.totalChargedAtomic(), 0n);
  assert.equal(agent.cap.remainingAtomic, 50_000n);
});

test("dry-run block withholds data and records a blocked receipt", async () => {
  const receipts = new ReceiptLog();
  const mock = mockPocket();
  const agent = new PocketAgent({ cap: new SpendCap(5_000, 50_000), receipts, fetchFn: mock.fetchFn });
  const result = await agent.buyDryRun({
    serviceId: SERVICE_ID,
    endpoint: ENDPOINT,
    body: { query: "Pocket Network" },
    capturedResponse: injectedWebSearchResponse,
    capturedLabel: INJECTED_FIXTURE_LABEL,
    capturedBinding: { serviceId: SERVICE_ID, endpoint: ENDPOINT, body: { query: "Pocket Network" } },
    requiredDataFields: ["results"],
  });
  assert.equal(result.validation.status, "BLOCK");
  assert.equal(result.data, undefined);
  assert.equal(result.receipt.mode, "blocked");
  assert.equal(result.receipt.outcome, "blocked");
  assert.equal(receipts.entries().length, 1);
  assert.equal(agent.cap.remainingAtomic, 50_000n);
});

test("dry-run buy refuses over cap and records the refusal", async () => {
  const { agent, receipts } = literatureAgent(new ReceiptLog(), new SpendCap(1_000, 1_000));
  await assert.rejects(
    agent.buyDryRun({
      serviceId: "literature-search",
      endpoint: LITERATURE_ENDPOINT,
      body: { query: "aspirin" },
      capturedResponse: capturedLiteratureResponse,
      capturedLabel: CAPTURED_LITERATURE_LABEL,
      capturedBinding: { serviceId: "literature-search", endpoint: LITERATURE_ENDPOINT, body: { query: "aspirin" } },
    }),
    SpendCapError,
  );
  assert.equal(receipts.entries()[0]?.mode, "refused");
  assert.equal(receipts.entries()[0]?.outcome, "refused");
  assert.equal(receipts.totalChargedAtomic(), 0n);
});

test("captured response bound to another call is refused and receipted", async () => {
  const { agent, receipts } = literatureAgent();
  await assert.rejects(
    agent.buyDryRun({
      serviceId: "literature-search",
      endpoint: LITERATURE_ENDPOINT,
      body: { query: "aspirin", limit: 2 },
      capturedResponse: capturedLiteratureResponse,
      capturedLabel: CAPTURED_LITERATURE_LABEL,
      capturedBinding: {
        serviceId: "literature-search",
        endpoint: LITERATURE_ENDPOINT,
        body: { query: "something else", limit: 2 },
      },
    }),
    CapturedBindingError,
  );
  assert.equal(receipts.entries()[0]?.mode, "blocked");
  assert.equal(agent.cap.remainingAtomic, 50_000n);
});

test("dry-run verifier exception records a failed receipt and releases", async () => {
  const { agent, receipts } = literatureAgent();
  await assert.rejects(
    agent.buyDryRun({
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
      verify: async () => {
        throw new Error("verifier exploded");
      },
    }),
    /Dry-run verifier failed\. Nothing charged\. Data withheld\./,
  );
  assert.equal(receipts.entries()[0]?.mode, "failed");
  assert.equal(agent.cap.remainingAtomic, 50_000n);
});

test("dry-run verification failure withholds data", async () => {
  const { agent } = literatureAgent();
  const result = await agent.buyDryRun({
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
    verify: async () => ({ status: "FAIL", source: "test", items: [], note: "mismatch" }),
  });
  assert.equal(result.data, undefined);
  assert.equal(result.receipt.mode, "failed");
  assert.equal(result.receipt.verification, "FAIL");
});

test("price check failure records a terminal failed receipt", async () => {
  const receipts = new ReceiptLog();
  const mock = mockPocket({ priceCheckResponse: () => new Response("down", { status: 503 }) });
  const agent = new PocketAgent({ cap: new SpendCap(5_000, 50_000), receipts, fetchFn: mock.fetchFn });
  await assert.rejects(
    agent.buyDryRun({
      serviceId: SERVICE_ID,
      endpoint: ENDPOINT,
      body: { query: "Pocket Network" },
      capturedResponse: injectedWebSearchResponse,
      capturedLabel: INJECTED_FIXTURE_LABEL,
      capturedBinding: { serviceId: SERVICE_ID, endpoint: ENDPOINT, body: { query: "Pocket Network" } },
    }),
    /Expected HTTP 402/,
  );
  assert.equal(receipts.entries()[0]?.mode, "failed");
  assert.equal(receipts.entries()[0]?.outcome, "failed-before-settlement");
  assert.equal(receipts.entries()[0]?.chargedAtomic, "0");
});

test("env factory wires cap variables into the agent", () => {
  const agent = createPocketAgentFromEnv({
    POCKET_MAX_PER_CALL_ATOMIC: "7000",
    POCKET_MAX_TOTAL_ATOMIC: "21000",
  });
  assert.equal(agent.cap.maxPerCallAtomic, 7_000n);
  assert.equal(agent.cap.maxTotalAtomic, 21_000n);
  const fromStatic = PocketAgent.fromEnv({});
  assert.equal(fromStatic.cap.maxPerCallAtomic, 5_000n);
});

test("GET price check and dry-run are supported", async () => {
  const receipts = new ReceiptLog();
  const mock = mockPocket();
  const agent = new PocketAgent({ cap: new SpendCap(5_000, 50_000), receipts, fetchFn: mock.fetchFn });
  const terms = await agent.priceCheck(ENDPOINT, undefined, { method: "GET", serviceId: SERVICE_ID });
  assert.equal(terms.selected.amount, "5000");
  assert.equal(mock.calls.requests[0]?.method, "GET");
});
