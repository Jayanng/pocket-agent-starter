import assert from "node:assert/strict";
import { mkdtemp, rm } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import test from "node:test";
import { PocketAgent } from "../src/agent.js";
import { capturedLiteratureResponse, CAPTURED_LITERATURE_LABEL } from "../src/fixtures.js";
import { ReceiptLog } from "../src/receipts.js";
import { SpendCap, SpendCapError } from "../src/spend.js";
import { BASE_USDC } from "../src/x402.js";

function termsFetch(): typeof fetch {
  const header = Buffer.from(
    JSON.stringify({
      x402Version: 2,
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
    }),
  ).toString("base64");
  return (async () =>
    new Response("{}", {
      status: 402,
      headers: { "payment-required": header },
    })) as typeof fetch;
}

test("dry-run buy validates, charges nothing, and records a receipt", async () => {
  const receipts = new ReceiptLog();
  const agent = new PocketAgent({
    cap: new SpendCap(5_000, 50_000),
    receipts,
    fetchFn: termsFetch(),
  });
  const result = await agent.buyDryRun({
    serviceId: "literature-search",
    endpoint: "https://example.invalid/literature",
    body: { query: "aspirin", limit: 2 },
    capturedResponse: capturedLiteratureResponse,
    capturedLabel: CAPTURED_LITERATURE_LABEL,
    requiredDataFields: ["works"],
  });
  assert.equal(result.validation.status, "PASS");
  assert.equal(result.receipt.mode, "dry-run");
  assert.equal(result.receipt.chargedAtomic, "0");
  assert.equal(receipts.totalChargedAtomic(), 0n);
  assert.equal(agent.cap.remainingAtomic, 50_000n);
});

test("dry-run buy refuses over cap and records the refusal", async () => {
  const receipts = new ReceiptLog();
  const agent = new PocketAgent({
    cap: new SpendCap(1_000, 1_000),
    receipts,
    fetchFn: termsFetch(),
  });
  await assert.rejects(
    agent.buyDryRun({
      serviceId: "literature-search",
      endpoint: "https://example.invalid/literature",
      body: { query: "aspirin" },
      capturedResponse: capturedLiteratureResponse,
      capturedLabel: CAPTURED_LITERATURE_LABEL,
    }),
    SpendCapError,
  );
  assert.equal(receipts.entries()[0]?.mode, "refused");
  assert.equal(receipts.totalChargedAtomic(), 0n);
});

test("receipt log writes and reads JSON lines", async () => {
  const dir = await mkdtemp(join(tmpdir(), "pocket-agent-starter-"));
  try {
    const file = join(dir, "spend-log.jsonl");
    const log = new ReceiptLog(file);
    await log.record({
      id: "rcpt_test",
      at: "2026-12-11T00:00:00.000Z",
      mode: "dry-run",
      serviceId: "literature-search",
      endpoint: "https://example.invalid/literature",
      quotedAtomic: "5000",
      chargedAtomic: "0",
      network: "eip155:8453",
      payTo: "0xF732ea490c5766071785a2310523f7fA2CEbB829",
      validation: "PASS",
      verification: "SKIPPED",
      note: "test",
    });
    const entries = await ReceiptLog.readFile(file);
    assert.equal(entries.length, 1);
    assert.equal(entries[0]?.id, "rcpt_test");
  } finally {
    await rm(dir, { recursive: true, force: true });
  }
});
