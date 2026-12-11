import assert from "node:assert/strict";
import { execFile } from "node:child_process";
import {
  mkdtemp,
  readFile,
  readdir,
  rename,
  rm,
  stat,
  utimes,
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
import { createPocketAgentFromEnv } from "../src/agent.js";
import type { Receipt } from "../src/types.js";
import { ENDPOINT, SERVICE_ID } from "./helpers.js";

const execFileAsync = promisify(execFile);

function failedReceipt(id: string, note = "test"): Receipt {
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
    note,
  } as Receipt;
}

async function withDir(run: (dir: string) => Promise<void>): Promise<void> {
  const dir = await mkdtemp(join(tmpdir(), "pocket-agent-starter-locking-"));
  try {
    await run(dir);
  } finally {
    await rm(dir, { recursive: true, force: true });
  }
}

test("throwing receipt field getters refuse with a fixed message", async () => {
  const secret = "getter-secret-text-that-must-not-propagate";
  for (const field of ["note", "id", "paymentResponse", "asset"]) {
    const log = new ReceiptLog();
    const receipt: Record<string, unknown> = { ...failedReceipt("rcpt_getter") };
    Object.defineProperty(receipt, field, {
      enumerable: true,
      get: () => {
        throw new Error(secret);
      },
    });
    const error = await log.record(receipt as unknown as Receipt).then(
      () => undefined,
      (caught: unknown) => caught,
    );
    assert.ok(error instanceof Error, field);
    assert.equal(
      (error as Error).message,
      `Receipt ${field} field could not be read`,
      field,
    );
    assert.ok(!(error as Error).message.includes(secret), field);
    assert.equal(log.entries().length, 0, field);
  }

  // A proxy trap inside the payment response is likewise replaced,
  // while ordinary clone refusals keep their specific messages.
  const log = new ReceiptLog();
  const trapped = new Proxy(
    {},
    {
      ownKeys: () => {
        throw new Error(secret);
      },
    },
  );
  const receipt = {
    ...failedReceipt("rcpt_getter_proxy"),
    mode: "failed",
    outcome: "signed-settlement-unknown",
    quotedAtomic: "5000",
    chargedAtomic: "5000",
    network: "eip155:8453",
    payTo: "0x1111111111111111111111111111111111111111",
    paymentResponse: trapped,
  };
  const error = await log.record(receipt as unknown as Receipt).then(
    () => undefined,
    (caught: unknown) => caught,
  );
  assert.ok(error instanceof Error);
  assert.equal(
    (error as Error).message,
    "Receipt paymentResponse field could not be read",
  );
  assert.equal(log.entries().length, 0);
});

test("empty receipt file path refuses instead of memory-only mode", async () => {
  assert.throws(
    () => new ReceiptLog(""),
    /^Error: Receipt log file path must be a non-empty string when provided$/,
  );
  await assert.rejects(
    ReceiptLog.readFile(""),
    /Receipt log file path must be a non-empty string/,
  );
  assert.throws(
    () => createPocketAgentFromEnv({ POCKET_RECEIPT_LOG: "" }),
    /^Error: POCKET_RECEIPT_LOG must be a non-empty string path$/,
  );
  // Omitting the path remains the explicit memory-only mode.
  const log = new ReceiptLog();
  await log.record(failedReceipt("rcpt_memory_only"));
  assert.equal(log.entries().length, 1);
});

test("lock file names refuse as receipt targets before anything is touched", async () => {
  await withDir(async (dir) => {
    const seed = `${JSON.stringify(failedReceipt("rcpt_seed"))}\n`;
    const old = new Date(Date.now() - 60_000);

    // Variant 1: canonical basename matches the inode lock pattern.
    const patternFile = join(dir, ".pocket-receipts-123-456.lock");
    await writeFile(patternFile, seed, "utf8");
    await utimes(patternFile, old, old);

    // Variant 2: the inode lock path equals the canonical path,
    // constructed by renaming a seeded file onto its own inode
    // lock name. Its old mtime and unparsable holder pid would
    // otherwise make it look like a stealable stale lock.
    const ownSeed = join(dir, "own-seed.jsonl");
    await writeFile(ownSeed, seed, "utf8");
    const ownInfo = await stat(ownSeed);
    const ownLockFile = join(
      dir,
      `.pocket-receipts-${ownInfo.dev}-${ownInfo.ino}.lock`,
    );
    await rename(ownSeed, ownLockFile);
    await utimes(ownLockFile, old, old);

    // Variant 3: the path lock would equal the inode lock, which
    // happens for the bare inode lock stem of the file itself.
    const stemSeed = join(dir, "stem-seed.jsonl");
    await writeFile(stemSeed, seed, "utf8");
    const stemInfo = await stat(stemSeed);
    const stemFile = join(dir, `.pocket-receipts-${stemInfo.dev}-${stemInfo.ino}`);
    await rename(stemSeed, stemFile);
    await utimes(stemFile, old, old);

    // Variant 4: another log's path lock used as a receipt target.
    const pathLockFile = join(dir, "x.jsonl.lock");
    await writeFile(pathLockFile, seed, "utf8");
    await utimes(pathLockFile, old, old);

    const targets = [patternFile, ownLockFile, stemFile, pathLockFile];
    const listingBefore = (await readdir(dir)).sort();
    for (const [index, target] of targets.entries()) {
      const log = new ReceiptLog(target);
      const started = Date.now();
      const error = await log.record(failedReceipt(`rcpt_refused_${index}`)).then(
        () => undefined,
        (caught: unknown) => caught,
      );
      assert.ok(error instanceof ReceiptPersistenceError, target);
      assert.match(
        (error as Error).message,
        /lock file name|collides with its own lock/,
        target,
      );
      assert.ok(Date.now() - started < 4_000, `refused promptly: ${target}`);
      assert.equal(log.unpersistedEntries().length, 1, target);
      // The seed is intact, byte for byte.
      assert.equal(await readFile(target, "utf8"), seed, target);
    }
    // Nothing was created, renamed, or removed in the directory.
    assert.deepEqual((await readdir(dir)).sort(), listingBefore);
  });
});

test("invalid UTF-8, BOM, and duplicate keys refuse in readFile and append", async () => {
  await withDir(async (dir) => {
    const goodLine = JSON.stringify(failedReceipt("rcpt_existing"));
    const duplicateIdLine = goodLine.replace(
      '"note":"test"',
      '"note":"test","id":"rcpt_other"',
    );
    const duplicateEscapedLine = goodLine.replace(
      '"note":"test"',
      '"note":"test","\\u0069d":"rcpt_other"',
    );
    const duplicateNestedLine = JSON.stringify({
      ...failedReceipt("rcpt_existing"),
      mode: "failed",
      outcome: "signed-settlement-unknown",
      quotedAtomic: "5000",
      chargedAtomic: "5000",
      network: "eip155:8453",
      payTo: "0x1111111111111111111111111111111111111111",
      paymentResponse: { success: false },
    }).replace('"success":false', '"success":false,"success":true');
    const cases: Array<{ name: string; bytes: Buffer; pattern: RegExp }> = [
      {
        name: "invalid-utf8",
        bytes: Buffer.concat([
          Buffer.from(`${goodLine.slice(0, -2)}`, "utf8"),
          Buffer.from([0xff, 0xfe]),
          Buffer.from('"}\n', "utf8"),
        ]),
        pattern: /not valid UTF-8/,
      },
      {
        name: "bom",
        bytes: Buffer.concat([
          Buffer.from([0xef, 0xbb, 0xbf]),
          Buffer.from(`${goodLine}\n`, "utf8"),
        ]),
        pattern: /byte order mark/,
      },
      {
        name: "bom-second-line",
        bytes: Buffer.concat([
          Buffer.from(`${goodLine}\n`, "utf8"),
          Buffer.from([0xef, 0xbb, 0xbf]),
          Buffer.from(
            `${JSON.stringify(failedReceipt("rcpt_second"))}\n`,
            "utf8",
          ),
        ]),
        pattern: /not valid JSON/,
      },
      {
        name: "duplicate-id-key",
        bytes: Buffer.from(`${duplicateIdLine}\n`, "utf8"),
        pattern: /duplicate JSON keys/,
      },
      {
        name: "duplicate-escaped-key",
        bytes: Buffer.from(`${duplicateEscapedLine}\n`, "utf8"),
        pattern: /duplicate JSON keys/,
      },
      {
        name: "duplicate-nested-key",
        bytes: Buffer.from(`${duplicateNestedLine}\n`, "utf8"),
        pattern: /duplicate JSON keys/,
      },
    ];
    for (const { name, bytes, pattern } of cases) {
      const file = join(dir, `${name}.jsonl`);
      await writeFile(file, bytes);
      await assert.rejects(ReceiptLog.readFile(file), pattern, name);
      const log = new ReceiptLog(file);
      const error = await log.record(failedReceipt(`rcpt_new_${name}`)).then(
        () => undefined,
        (caught: unknown) => caught,
      );
      assert.ok(error instanceof ReceiptPersistenceError, name);
      assert.match((error as Error).message, pattern, name);
      assert.deepEqual(await readFile(file), bytes, name);
      assert.deepEqual(
        (await readdir(dir)).filter((entry) => entry.endsWith(".lock")),
        [],
        name,
      );
    }

    // Key-like text inside a string value is not a duplicate key,
    // and a byte order mark character inside a note is content.
    const trickyFile = join(dir, "tricky.jsonl");
    const tricky = failedReceipt(
      "rcpt_tricky",
      '{"id":1,"id":2} \uFEFF inside a string',
    );
    await writeFile(trickyFile, `${JSON.stringify(tricky)}\n`, "utf8");
    const entries = await ReceiptLog.readFile(trickyFile);
    assert.equal(entries[0]?.id, "rcpt_tricky");
    const log = new ReceiptLog(trickyFile);
    await log.record(failedReceipt("rcpt_after_tricky"));
    assert.deepEqual(
      (await ReceiptLog.readFile(trickyFile)).map((entry) => entry.id),
      ["rcpt_tricky", "rcpt_after_tricky"],
    );
  });
});

test("interleaving lock-ignoring writer cannot poison the id cache", async () => {
  await withDir(async (dir) => {
    // A large seeded log makes validation parse for a few hundred
    // milliseconds. A child process watches for the append lock,
    // then appends its own receipt without taking any lock, landing
    // while the main append is still validating or appending. The
    // post-append stat then describes a file containing the
    // external line, while the validated id set does not. Before
    // the fix that id set was cached under that stat and the
    // external id could be appended again as a duplicate. With the
    // fix the size mismatch deletes the cache entry, the next
    // record re-reads the log, and the duplicate is refused. The
    // outcome is the same wherever exactly the external append
    // lands, so the test does not depend on winning a narrow race.
    const seedLines: string[] = [];
    for (let index = 0; index < 10_000; index += 1) {
      seedLines.push(
        JSON.stringify(
          failedReceipt(`rcpt_seed_${String(index).padStart(6, "0")}`),
        ),
      );
    }
    const seedText = `${seedLines.join("\n")}\n`;
    for (const [iteration, delayMs] of [0, 60].entries()) {
      const file = join(dir, `race-${iteration}.jsonl`);
      await writeFile(file, seedText, "utf8");
      const log = new ReceiptLog(file);
      const external = failedReceipt("rcpt_external_race");
      const script = `
        import { appendFileSync, existsSync } from "node:fs";
        const [file, lockPath, line, delay] = process.argv.slice(1);
        while (!existsSync(lockPath)) {}
        await new Promise((resolveSleep) =>
          setTimeout(resolveSleep, Number(delay)),
        );
        appendFileSync(file, line);
      `;
      const child = execFileAsync(
        process.execPath,
        [
          "--input-type=module",
          "-e",
          script,
          file,
          `${file}.lock`,
          `${JSON.stringify(external)}\n`,
          String(delayMs),
        ],
        { timeout: 15_000 },
      );
      await Promise.all([child, log.record(failedReceipt("rcpt_main_race"))]);
      await assert.rejects(
        log.record(failedReceipt("rcpt_external_race")),
        DuplicateReceiptError,
        `iteration ${iteration}`,
      );
      const text = await readFile(file, "utf8");
      assert.equal(
        text.split('"id":"rcpt_external_race"').length - 1,
        1,
        `iteration ${iteration}`,
      );
      assert.equal(
        text.split('"id":"rcpt_main_race"').length - 1,
        1,
        `iteration ${iteration}`,
      );
      await rm(file, { force: true });
    }
    assert.deepEqual(
      (await readdir(dir)).filter((entry) => entry.endsWith(".lock")),
      [],
    );
  });
});
