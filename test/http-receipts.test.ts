import assert from "node:assert/strict";
import { mkdtemp, rm, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import test from "node:test";
import { HttpTimeoutError, ResponseTooLargeError, boundedFetch, fetchJsonBounded } from "../src/http.js";
import { ReceiptLog, ReceiptPersistenceError } from "../src/receipts.js";
import type { Receipt } from "../src/types.js";

function receipt(id: string): Receipt {
  return {
    id,
    at: "2026-12-11T00:00:00.000Z",
    mode: "dry-run",
    outcome: "dry-run",
    serviceId: "literature-search",
    endpoint: "https://agent.pocket.network/v1/literature-search/v1/literature",
    quotedAtomic: "5000",
    chargedAtomic: "0",
    network: "eip155:8453",
    payTo: "0xF732ea490c5766071785a2310523f7fA2CEbB829",
    validation: "PASS",
    verification: "SKIPPED",
    note: "test",
  };
}

test("bounded fetch times out even when the server ignores abort", async () => {
  const hanging = (() => new Promise<Response>(() => undefined)) as typeof fetch;
  await assert.rejects(
    boundedFetch(hanging, { timeoutMs: 25 })("https://example.invalid/"),
    HttpTimeoutError,
  );
});

test("bounded fetch rejects oversized responses by header and by stream", async () => {
  const declared = (async () =>
    new Response("small", { headers: { "content-length": "999999" } })) as typeof fetch;
  await assert.rejects(
    boundedFetch(declared, { maxResponseBytes: 100 })("https://example.invalid/"),
    ResponseTooLargeError,
  );
  const streamed = (async () => new Response("x".repeat(500))) as typeof fetch;
  await assert.rejects(
    fetchJsonBounded(streamed, "https://example.invalid/", {}, { maxResponseBytes: 100 }),
    ResponseTooLargeError,
  );
});

test("receipt log writes, reads, and serializes concurrent records", async () => {
  const dir = await mkdtemp(join(tmpdir(), "pocket-agent-starter-"));
  try {
    const file = join(dir, "spend-log.jsonl");
    const log = new ReceiptLog(file);
    await Promise.all([log.record(receipt("rcpt_1")), log.record(receipt("rcpt_2")), log.record(receipt("rcpt_3"))]);
    const entries = await ReceiptLog.readFile(file);
    assert.deepEqual(entries.map((entry) => entry.id), ["rcpt_1", "rcpt_2", "rcpt_3"]);
    assert.deepEqual(log.entries().map((entry) => entry.id), ["rcpt_1", "rcpt_2", "rcpt_3"]);
  } finally {
    await rm(dir, { recursive: true, force: true });
  }
});

test("receipt persistence failure holds a memory-only terminal record", async () => {
  const log = new ReceiptLog(join(tmpdir(), "pocket-agent-starter-missing-dir", "log.jsonl"));
  await assert.rejects(log.record(receipt("rcpt_fail")), ReceiptPersistenceError);
  assert.equal(log.entries().length, 1);
  assert.equal(log.unpersistedEntries().length, 1);
  assert.equal(log.unpersistedEntries()[0]?.id, "rcpt_fail");
});

test("invalid receipts and malformed log lines are rejected loudly", async () => {
  const log = new ReceiptLog();
  await assert.rejects(log.record({ ...receipt("rcpt_bad"), chargedAtomic: "-5" }));
  assert.equal(log.entries().length, 0);
  const dir = await mkdtemp(join(tmpdir(), "pocket-agent-starter-"));
  try {
    const file = join(dir, "bad.jsonl");
    await writeFile(file, "{not json}\n", "utf8");
    await assert.rejects(ReceiptLog.readFile(file), /not valid JSON/);
  } finally {
    await rm(dir, { recursive: true, force: true });
  }
});
