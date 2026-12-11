import assert from "node:assert/strict";
import { execFile } from "node:child_process";
import {
  mkdtemp,
  readFile,
  readdir,
  rm,
  writeFile,
} from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import test from "node:test";
import { promisify } from "node:util";
import {
  DuplicateReceiptError,
  ReceiptLog,
  ReceiptPersistenceError,
} from "../src/receipts.js";
import type { Receipt } from "../src/types.js";
import { ENDPOINT, PAY_TO, SERVICE_ID } from "./helpers.js";

const execFileAsync = promisify(execFile);
const ASSET = "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913";
const PAYER = "0x1111111111111111111111111111111111111111";
const TX_HASH = `0x${"ab".repeat(32)}`;

type ReceiptWithIdentity = Receipt & { asset?: string; payer?: string };

function failedReceipt(id: string): Receipt {
  return {
    id,
    at: "2026-12-11T00:00:00.000Z",
    mode: "failed",
    outcome: "failed-before-settlement",
    serviceId: SERVICE_ID,
    endpoint: ENDPOINT,
    quotedAtomic: "0",
    chargedAtomic: "0",
    network: "unknown",
    payTo: "unknown",
    validation: "NOT_RUN",
    verification: "NOT_RUN",
    note: "test",
  } as Receipt;
}

function unknownReceipt(
  id: string,
  paymentResponse: unknown,
): ReceiptWithIdentity {
  return {
    id,
    at: "2026-12-11T00:00:00.000Z",
    mode: "failed",
    outcome: "signed-settlement-unknown",
    serviceId: SERVICE_ID,
    endpoint: ENDPOINT,
    quotedAtomic: "5000",
    chargedAtomic: "5000",
    network: "eip155:8453",
    payTo: PAY_TO,
    asset: ASSET,
    payer: PAYER,
    validation: "NOT_RUN",
    verification: "NOT_RUN",
    paymentResponse,
    note: "test",
  } as ReceiptWithIdentity;
}

function settledReceipt(
  id: string,
  paymentResponse: unknown,
): ReceiptWithIdentity {
  return {
    ...unknownReceipt(id, paymentResponse),
    mode: "live",
    outcome: "settled",
    validation: "PASS",
    verification: "SKIPPED",
  } as ReceiptWithIdentity;
}

async function withDir(run: (dir: string) => Promise<void>): Promise<void> {
  const dir = await mkdtemp(join(tmpdir(), "pocket-agent-starter-seventh-"));
  try {
    await run(dir);
  } finally {
    await rm(dir, { recursive: true, force: true });
  }
}

test("same-size interleaved rewrite cannot poison the receipt id cache", async () => {
  await withDir(async (dir) => {
    // A large seeded log keeps validation parsing for a few hundred
    // milliseconds after the file bytes are read. A child process
    // watches for the append lock, waits until validation is under
    // way, then rewrites the first receipt id in place with a
    // same-length id, ignoring every lock. The file size never
    // changes, so a post-append check that compares only device,
    // inode, and size sees exactly the file it expects and caches
    // the validated id set, which still names the seed id, under a
    // stat describing a file that now names the rewritten id. The
    // next append of the rewritten id then lands as a duplicate.
    // With content verification sandwiched by stats, the prefix no
    // longer matches the validated bytes, the cache entry is
    // dropped, the next append re-reads the log, and the duplicate
    // is refused. Wherever exactly the rewrite lands, before the
    // validation read, during parsing, or after the append, the
    // rewritten id is refused afterwards and appears once.
    const seedLines: string[] = [];
    for (let index = 0; index < 40_000; index += 1) {
      seedLines.push(
        JSON.stringify(
          failedReceipt(`rcpt_seed_${String(index).padStart(6, "0")}`),
        ),
      );
    }
    const file = join(dir, "race.jsonl");
    await writeFile(file, `${seedLines.join("\n")}\n`, "utf8");
    const log = new ReceiptLog(file);
    const script = `
      import { existsSync, openSync, writeSync, closeSync } from "node:fs";
      const [file, lockPath, offset, replacement, delay] =
        process.argv.slice(1);
      while (!existsSync(lockPath)) {}
      await new Promise((resolveSleep) =>
        setTimeout(resolveSleep, Number(delay)),
      );
      const handle = openSync(file, "r+");
      writeSync(handle, replacement, Number(offset), "utf8");
      closeSync(handle);
    `;
    const firstLine = seedLines[0] as string;
    const offset = firstLine.indexOf("rcpt_seed_000000");
    assert.ok(offset > 0);
    const child = execFileAsync(
      process.execPath,
      [
        "--input-type=module",
        "-e",
        script,
        file,
        `${file}.lock`,
        String(offset),
        "rcpt_evil_000000",
        "150",
      ],
      { timeout: 20_000 },
    );
    await Promise.all([child, log.record(failedReceipt("rcpt_main_race"))]);
    const afterMain = await readFile(file, "utf8");
    assert.equal(afterMain.split('"id":"rcpt_evil_000000"').length - 1, 1);
    assert.equal(afterMain.split('"id":"rcpt_main_race"').length - 1, 1);
    await assert.rejects(
      log.record(failedReceipt("rcpt_evil_000000")),
      DuplicateReceiptError,
    );
    const text = await readFile(file, "utf8");
    assert.equal(text.split('"id":"rcpt_evil_000000"').length - 1, 1);
    assert.deepEqual(
      (await readdir(dir)).filter((entry) => entry.endsWith(".lock")),
      [],
    );
  });
});

test("settlement-unknown payment response shape is validated in receipts", async () => {
  const evilResponses: Array<{ name: string; value: unknown }> = [
    {
      name: "audit-example",
      value: {
        success: false,
        transaction: "EVIL-TEXT",
        network: "not caip",
        asset: "garbage",
        errorReason: "server secret text",
        nested: { x: "y" },
      },
    },
    { name: "unknown-field", value: { success: false, nested: { x: "y" } } },
    { name: "unknown-string", value: { success: false, memo: "hello" } },
    { name: "bad-hash", value: { success: true, txHash: "0x1234" } },
    { name: "bad-network", value: { success: false, network: "eip155" } },
    { name: "bad-address", value: { success: false, payer: "evil-payer" } },
    { name: "bad-scheme", value: { success: false, scheme: "evil scheme!" } },
    { name: "bad-amount-string", value: { success: false, amount: "lots" } },
    { name: "bad-amount-negative", value: { success: false, amount: -5 } },
    { name: "bad-amount-float", value: { success: false, value: 1.5 } },
    { name: "bad-chain-string", value: { success: false, chainId: "evil" } },
    { name: "bad-chain-zero", value: { success: false, networkId: 0 } },
    {
      name: "raw-error-text",
      value: { success: false, errorReason: "server secret text" },
    },
    { name: "empty-error", value: { success: false, error: "" } },
    { name: "null-error", value: { success: false, errorMessage: null } },
    {
      name: "bad-resource-scheme",
      value: { success: false, resource: "javascript:alert(1)" },
    },
    {
      name: "resource-extra-key",
      value: {
        success: false,
        resource: { url: "https://example.com/x", extra: "y" },
      },
    },
    { name: "resource-number", value: { success: false, url: 12345 } },
    {
      name: "resource-with-credentials",
      value: { success: false, resourceUrl: "https://user:pass@example.com/x" },
    },
    { name: "malformed-with-success", value: { malformed: true, success: false } },
  ];

  await withDir(async (dir) => {
    for (const { name, value } of evilResponses) {
      const log = new ReceiptLog();
      const error = await log
        .record(unknownReceipt(`rcpt_evil_${name}`, value))
        .then(
          () => undefined,
          (caught: unknown) => caught,
        );
      assert.ok(error instanceof Error, name);
      assert.ok(!(error instanceof ReceiptPersistenceError), name);
      assert.match((error as Error).message, /payment response/, name);
      assert.ok(
        !(error as Error).message.includes("server secret text"),
        name,
      );
      assert.equal(log.entries().length, 0, name);

      const file = join(dir, `${name}.jsonl`);
      await writeFile(
        file,
        `${JSON.stringify(unknownReceipt(`rcpt_evil_file_${name}`, value))}\n`,
        "utf8",
      );
      await assert.rejects(ReceiptLog.readFile(file), /payment response/, name);
    }
  });

  // Conforming values, the fixed invalid marker, and the fixed
  // error marker are exactly what the agent retains, so they stay
  // accepted through both record and readFile.
  const accepted: Array<{ name: string; value: unknown }> = [
    {
      name: "conforming",
      value: {
        success: false,
        transaction: TX_HASH,
        network: "eip155:1",
        asset: ASSET,
        payer: PAYER,
        payTo: PAY_TO,
        scheme: "exact",
        amount: "5000",
        amountAtomic: 5000,
        chainId: "8453",
        networkId: 8453,
        errorReason: "error reported",
        resource: "https://agent.pocket.network/v1/agentsearch-web-search-v1",
        resourceUrl: {
          url: "https://agent.pocket.network/v1/agentsearch-web-search-v1",
        },
      },
    },
    {
      name: "markers",
      value: {
        success: true,
        transaction: "[invalid]",
        txHash: "[invalid]",
        transactionHash: "[invalid]",
        network: "[invalid]",
        payer: "[invalid]",
        payerAddress: "[invalid]",
        from: "[invalid]",
        asset: "[invalid]",
        token: "[invalid]",
        tokenAddress: "[invalid]",
        payTo: "[invalid]",
        payee: "[invalid]",
        recipient: "[invalid]",
        to: "[invalid]",
        scheme: "[invalid]",
        amount: "[invalid]",
        amountAtomic: "[invalid]",
        value: "[invalid]",
        chainId: "[invalid]",
        networkId: "[invalid]",
        errorReason: "error reported",
        error: "error reported",
        errorMessage: "error reported",
        resource: "[invalid]",
        resourceUrl: { url: "[invalid]" },
        url: "[invalid]",
      },
    },
    { name: "malformed", value: { malformed: true } },
    { name: "bare-success", value: { success: false } },
  ];
  await withDir(async (dir) => {
    const file = join(dir, "accepted.jsonl");
    const log = new ReceiptLog(file);
    for (const { name, value } of accepted) {
      await log.record(unknownReceipt(`rcpt_ok_${name}`, value));
    }
    const entries = await ReceiptLog.readFile(file);
    assert.deepEqual(
      entries.map((entry) => entry.id),
      accepted.map(({ name }) => `rcpt_ok_${name}`),
    );
    assert.deepEqual(entries[1]?.paymentResponse, accepted[1]?.value);
  });
});

test("settled payment response known fields stay consistency checked", async () => {
  const good = {
    success: true,
    transaction: TX_HASH,
    network: "eip155:8453",
  };
  const log = new ReceiptLog();
  await log.record(settledReceipt("rcpt_settled_good", good));
  // Unknown extra fields on a settled response remain bounded exact
  // JSON, as earlier audit rounds established.
  await log.record(
    settledReceipt("rcpt_settled_extra", { ...good, extra: { nested: [1, 2] } }),
  );
  const bad: Array<{ name: string; value: unknown }> = [
    { name: "marker-hash", value: { ...good, transaction: "[invalid]" } },
    { name: "marker-network", value: { ...good, network: "[invalid]" } },
    { name: "raw-error", value: { ...good, errorReason: "server secret text" } },
    { name: "error-marker", value: { ...good, errorReason: "error reported" } },
    { name: "empty-error", value: { ...good, error: "" } },
    { name: "null-error", value: { ...good, errorMessage: null } },
    { name: "bad-amount", value: { ...good, amount: "lots" } },
    { name: "bad-address", value: { ...good, payer: "garbage" } },
  ];
  for (const { name, value } of bad) {
    const error = await log
      .record(settledReceipt(`rcpt_settled_bad_${name}`, value))
      .then(
        () => undefined,
        (caught: unknown) => caught,
      );
    assert.ok(error instanceof Error, name);
    assert.ok(
      !(error as Error).message.includes("server secret text"),
      name,
    );
  }
  assert.equal(log.entries().length, 2);

  await withDir(async (dir) => {
    const file = join(dir, "settled-bad.jsonl");
    await writeFile(
      file,
      `${JSON.stringify(
        settledReceipt("rcpt_settled_file_bad", {
          ...good,
          errorReason: "server secret text",
        }),
      )}\n`,
      "utf8",
    );
    await assert.rejects(ReceiptLog.readFile(file), /payment response/);
  });
});

test("lock name refusal covers case variants and the bare stem", async () => {
  await withDir(async (dir) => {
    const seed = `${JSON.stringify(failedReceipt("rcpt_seed"))}\n`;
    const names = [
      "x.LOCK",
      "x.Lock",
      ".pocket-receipts-123-456",
      ".POCKET-RECEIPTS-123-456",
      ".pocket-receipts-00123-00456",
      ".pocket-receipts-123-456.lock",
    ];
    for (const name of names) {
      await writeFile(join(dir, name), seed, "utf8");
    }
    const listingBefore = (await readdir(dir)).sort();
    for (const [index, name] of names.entries()) {
      const target = join(dir, name);
      const log = new ReceiptLog(target);
      const error = await log.record(failedReceipt(`rcpt_refused_${index}`)).then(
        () => undefined,
        (caught: unknown) => caught,
      );
      assert.ok(error instanceof ReceiptPersistenceError, name);
      assert.match((error as Error).message, /lock file name/, name);
      assert.equal(await readFile(target, "utf8"), seed, name);
    }
    assert.deepEqual((await readdir(dir)).sort(), listingBefore);
  });
});
