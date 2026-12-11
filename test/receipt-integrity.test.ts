import assert from "node:assert/strict";
import { execFile, spawnSync } from "node:child_process";
import {
  appendFile,
  link,
  mkdtemp,
  mkdir,
  readFile,
  readdir,
  rm,
  stat,
  symlink,
  unlink,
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
import type { Receipt } from "../src/types.js";
import { ENDPOINT, OTHER_PAY_TO, PAY_TO, SERVICE_ID, makeTerm } from "./helpers.js";

const execFileAsync = promisify(execFile);
const ASSET = makeTerm().asset;
const PAYER = "0x1111111111111111111111111111111111111111";
const OTHER_ASSET = "0x2222222222222222222222222222222222222222";
const OTHER_PAYER = "0x3333333333333333333333333333333333333333";

type ReceiptWithIdentity = Receipt & { asset?: string; payer?: string };
type ReceiptOverrides = Partial<Omit<ReceiptWithIdentity, "asset" | "payer">> & {
  asset?: string | undefined;
  payer?: string | undefined;
};

function failedReceipt(
  id: string,
  overrides: ReceiptOverrides = {},
): ReceiptWithIdentity {
  const receipt = {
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
    ...overrides,
  } as ReceiptWithIdentity;
  if (overrides.asset === undefined && "asset" in overrides) delete receipt.asset;
  if (overrides.payer === undefined && "payer" in overrides) delete receipt.payer;
  return receipt;
}

function settledReceipt(
  id: string,
  overrides: ReceiptOverrides = {},
): ReceiptWithIdentity {
  const receipt = {
    id,
    at: "2026-12-11T00:00:00.000Z",
    mode: "live",
    outcome: "settled",
    serviceId: SERVICE_ID,
    endpoint: ENDPOINT,
    quotedAtomic: "5000",
    chargedAtomic: "5000",
    network: "eip155:8453",
    payTo: PAY_TO,
    asset: ASSET,
    payer: PAYER,
    validation: "PASS",
    verification: "SKIPPED",
    paymentResponse: {
      success: true,
      transaction: `0x${"ab".repeat(32)}`,
      network: "eip155:8453",
    },
    note: "test",
    ...overrides,
  } as ReceiptWithIdentity;
  if (overrides.asset === undefined && "asset" in overrides) delete receipt.asset;
  if (overrides.payer === undefined && "payer" in overrides) delete receipt.payer;
  return receipt;
}

async function withDir(run: (dir: string) => Promise<void>): Promise<void> {
  const dir = await mkdtemp(join(tmpdir(), "pocket-agent-starter-receipts-"));
  try {
    await run(dir);
  } finally {
    await rm(dir, { recursive: true, force: true });
  }
}

test("settled asset and payer aliases must match the receipt identity", async () => {
  const log = new ReceiptLog();
  const good = {
    success: true,
    transaction: `0x${"ab".repeat(32)}`,
    network: "eip155:8453",
  };
  await log.record(
    settledReceipt("rcpt_identity_match", {
      paymentResponse: {
        ...good,
        asset: ASSET.toLowerCase(),
        token: ASSET,
        payer: PAYER.toUpperCase().replace("0X", "0x"),
        from: PAYER,
      },
    }),
  );
  const stored = log.entries()[0] as ReceiptWithIdentity;
  assert.equal(stored.asset, ASSET);
  assert.equal(stored.payer, PAYER);

  const mismatches: ReceiptOverrides[] = [
    { paymentResponse: { ...good, asset: OTHER_ASSET } },
    { paymentResponse: { ...good, tokenAddress: OTHER_ASSET } },
    { paymentResponse: { ...good, payer: OTHER_PAYER } },
    { paymentResponse: { ...good, payerAddress: OTHER_PAYER } },
    { paymentResponse: { ...good, from: OTHER_PAYER } },
    { paymentResponse: { ...good, asset: "not-an-address" } },
    { asset: undefined, paymentResponse: { ...good, asset: ASSET } },
    { asset: "unknown", paymentResponse: { ...good, token: ASSET } },
    { payer: undefined, paymentResponse: { ...good, payer: PAYER } },
    { payer: "unknown", paymentResponse: { ...good, from: PAYER } },
    { asset: "not-an-address" },
    { payer: "0x1234" },
  ];
  for (const [index, overrides] of mismatches.entries()) {
    await assert.rejects(
      log.record(settledReceipt(`rcpt_identity_bad_${index}`, overrides)),
      /asset|payer/,
    );
  }
  assert.equal(log.entries().length, 1);

  // A response carrying no asset or payer alias binds nothing, and a
  // settlement-unknown response may carry mismatched evidence.
  await log.record(settledReceipt("rcpt_identity_absent_in_response"));
  await log.record(
    settledReceipt("rcpt_identity_unknown_outcome", {
      mode: "failed",
      outcome: "signed-settlement-unknown",
      validation: "NOT_RUN",
      verification: "NOT_RUN",
      paymentResponse: { success: false, asset: OTHER_ASSET, payer: OTHER_PAYER },
    }),
  );
  assert.equal(log.entries().length, 3);
});

test("asset and payer survive a file round trip", async () => {
  await withDir(async (dir) => {
    const file = join(dir, "log.jsonl");
    const log = new ReceiptLog(file);
    await log.record(settledReceipt("rcpt_identity_file"));
    await log.record(failedReceipt("rcpt_identity_unknown", { asset: "unknown", payer: "unknown" }));
    const entries = (await ReceiptLog.readFile(file)) as ReceiptWithIdentity[];
    assert.equal(entries[0]?.asset, ASSET);
    assert.equal(entries[0]?.payer, PAYER);
    assert.equal(entries[1]?.asset, "unknown");
    assert.equal(entries[1]?.payer, "unknown");
  });
});

test("clone refuses values JSON cannot carry exactly", async () => {
  const log = new ReceiptLog();
  const good = {
    success: true,
    transaction: `0x${"ab".repeat(32)}`,
    network: "eip155:8453",
  };
  let getterCalls = 0;
  const accessor: Record<string, unknown> = { ...good };
  Object.defineProperty(accessor, "extra", {
    enumerable: true,
    get: () => {
      getterCalls += 1;
      return 1;
    },
  });
  const nonEnumerable: Record<string, unknown> = { ...good };
  Object.defineProperty(nonEnumerable, "extra", { enumerable: false, value: 1 });
  const sparse: unknown[] = [];
  sparse.length = 3;
  sparse[1] = "x";
  const extraArray = ["x"] as unknown[] & { extra?: number };
  extraArray.extra = 1;
  class Box {
    value = 1;
  }
  const circular: Record<string, unknown> = { ...good };
  circular.self = circular;
  const badExtras: unknown[] = [
    new Date(0),
    new Map([["a", 1]]),
    new Set([1]),
    /pattern/,
    new Uint8Array([1, 2]),
    new ArrayBuffer(4),
    -0,
    Number.NaN,
    Number.POSITIVE_INFINITY,
    5000n,
    undefined,
    () => 1,
    Symbol("extra"),
    { [Symbol("key")]: 1 },
    sparse,
    extraArray,
    new Box(),
    new String("boxed"),
    Promise.resolve(1),
  ];
  for (const [index, extra] of badExtras.entries()) {
    await assert.rejects(
      log.record(
        settledReceipt(`rcpt_clone_bad_${index}`, {
          paymentResponse: { ...good, extra },
        }),
      ),
      Error,
    );
  }
  await assert.rejects(
    log.record(settledReceipt("rcpt_clone_accessor", { paymentResponse: accessor })),
  );
  assert.equal(getterCalls, 0);
  await assert.rejects(
    log.record(settledReceipt("rcpt_clone_nonenum", { paymentResponse: nonEnumerable })),
  );
  await assert.rejects(
    log.record(settledReceipt("rcpt_clone_circular", { paymentResponse: circular })),
  );
  assert.equal(log.entries().length, 0);

  // A null-prototype object and a __proto__ key are exact JSON and
  // are stored without polluting any prototype.
  const nullProto = Object.create(null) as Record<string, unknown>;
  nullProto.value = 1;
  const protoKey = JSON.parse('{"__proto__":{"polluted":true}}') as Record<string, unknown>;
  await log.record(
    settledReceipt("rcpt_clone_exact", {
      paymentResponse: { ...good, nullProto, protoKey },
    }),
  );
  const stored = log.entries()[0]?.paymentResponse as {
    nullProto: { value: number };
    protoKey: Record<string, unknown>;
  };
  assert.equal(stored.nullProto.value, 1);
  assert.deepEqual(Object.keys(stored.protoKey), ["__proto__"]);
  assert.equal(({} as Record<string, unknown>).polluted, undefined);
});

test("deep and huge payment responses refuse cleanly and entries stay readable", async () => {
  const log = new ReceiptLog();
  const good = {
    success: true,
    transaction: `0x${"ab".repeat(32)}`,
    network: "eip155:8453",
  };
  const nest = (depth: number): unknown => {
    let value: unknown = "leaf";
    for (let index = 0; index < depth; index += 1) value = [value];
    return value;
  };
  await log.record(
    settledReceipt("rcpt_deep_ok", { paymentResponse: { ...good, extra: nest(50) } }),
  );
  const entries = log.entries();
  assert.equal(entries.length, 1);
  let cursor: unknown = (entries[0]?.paymentResponse as { extra: unknown }).extra;
  for (let index = 0; index < 50; index += 1) {
    assert.ok(Object.isFrozen(cursor));
    cursor = (cursor as unknown[])[0];
  }
  assert.equal(cursor, "leaf");

  const tooDeep = await log
    .record(settledReceipt("rcpt_deep_bad", { paymentResponse: { ...good, extra: nest(500) } }))
    .then(
      () => undefined,
      (error: unknown) => error,
    );
  assert.ok(tooDeep instanceof Error);
  assert.ok(!(tooDeep instanceof RangeError));
  assert.match((tooDeep as Error).message, /depth/);

  await assert.rejects(
    log.record(
      settledReceipt("rcpt_nodes_bad", {
        paymentResponse: { ...good, extra: new Array(20_000).fill(1) },
      }),
    ),
    /nodes/,
  );
  await assert.rejects(
    log.record(
      settledReceipt("rcpt_string_bad", {
        paymentResponse: { ...good, extra: "x".repeat(1_000_001) },
      }),
    ),
    /string characters/,
  );
  assert.equal(log.entries().length, 1);
  assert.equal(log.totalChargedAtomic(), 5000n);
});

test("receipt fields are snapshotted once against flipping getters", async () => {
  const log = new ReceiptLog();
  const first: Record<string, unknown> = {
    ...settledReceipt("rcpt_getter_snapshot"),
  };
  const flipped: Record<string, unknown> = {
    ...failedReceipt("rcpt_getter_flipped"),
    mode: "dry-run",
    outcome: "dry-run",
    chargedAtomic: "0",
    asset: OTHER_ASSET,
    payer: OTHER_PAYER,
    paymentResponse: { success: false },
  };
  const calls = new Map<string, number>();
  const receipt: Record<string, unknown> = {};
  for (const field of Object.keys(first)) {
    Object.defineProperty(receipt, field, {
      enumerable: true,
      get: () => {
        const count = (calls.get(field) ?? 0) + 1;
        calls.set(field, count);
        return count === 1 ? first[field] : flipped[field];
      },
    });
  }
  const stored = (await log.record(receipt as unknown as Receipt)) as ReceiptWithIdentity;
  assert.equal(stored.id, "rcpt_getter_snapshot");
  assert.equal(stored.mode, "live");
  assert.equal(stored.outcome, "settled");
  assert.equal(stored.chargedAtomic, "5000");
  assert.equal(stored.asset, ASSET);
  assert.equal(stored.payer, PAYER);
  assert.deepEqual(stored.paymentResponse, first.paymentResponse);
  for (const [field, count] of calls) {
    assert.equal(count, 1, `${field} read ${count} times`);
  }
  assert.equal(log.totalChargedAtomic(), 5000n);
  assert.equal(log.entries()[0]?.chargedAtomic, "5000");
});

test("append refuses a corrupt existing log and leaves it untouched", async () => {
  await withDir(async (dir) => {
    const cases: Array<{ name: string; text: string }> = [
      {
        name: "duplicates",
        text: `${JSON.stringify(failedReceipt("rcpt_existing"))}\n${JSON.stringify(failedReceipt("rcpt_existing"))}\n`,
      },
      {
        name: "invalid-receipt",
        text: `${JSON.stringify({ ...failedReceipt("rcpt_existing"), mode: "live" })}\n`,
      },
      { name: "invalid-json", text: "{not json}\n" },
      {
        name: "partial-final",
        text: `${JSON.stringify(failedReceipt("rcpt_existing"))}\n{"id":"rcpt_partial"`,
      },
      { name: "partial-only", text: '{"id":"rcpt_partial"' },
    ];
    for (const { name, text } of cases) {
      const file = join(dir, `${name}.jsonl`);
      await writeFile(file, text, "utf8");
      const log = new ReceiptLog(file);
      await assert.rejects(
        log.record(failedReceipt(`rcpt_new_${name}`)),
        ReceiptPersistenceError,
      );
      assert.equal(await readFile(file, "utf8"), text);
      assert.equal(log.entries().length, 1);
      assert.equal(log.unpersistedEntries().length, 1);
    }
  });
});

test("append after a complete final line without newline prepends one", async () => {
  await withDir(async (dir) => {
    const file = join(dir, "log.jsonl");
    await writeFile(file, JSON.stringify(failedReceipt("rcpt_first")), "utf8");
    const log = new ReceiptLog(file);
    await log.record(failedReceipt("rcpt_second"));
    const raw = await readFile(file, "utf8");
    assert.equal(raw.trim().split("\n").length, 2);
    assert.deepEqual(
      (await ReceiptLog.readFile(file)).map((entry) => entry.id),
      ["rcpt_first", "rcpt_second"],
    );
    // Blank lines in the existing log are tolerated the same way.
    await appendFile(file, "\n\n", "utf8");
    await log.record(failedReceipt("rcpt_third"));
    assert.deepEqual(
      (await ReceiptLog.readFile(file)).map((entry) => entry.id),
      ["rcpt_first", "rcpt_second", "rcpt_third"],
    );
  });
});

test("error types separate invalid, duplicate, and persistence failures", async () => {
  await withDir(async (dir) => {
    const file = join(dir, "log.jsonl");
    const log = new ReceiptLog(file);
    const invalid = await log
      .record({ ...failedReceipt("rcpt_invalid"), chargedAtomic: "-5" })
      .then(
        () => undefined,
        (error: unknown) => error,
      );
    assert.ok(invalid instanceof Error);
    assert.ok(!(invalid instanceof ReceiptPersistenceError));
    assert.ok(!(invalid instanceof DuplicateReceiptError));
    assert.equal(log.entries().length, 0);

    await log.record(failedReceipt("rcpt_kept"));
    const duplicate = await log.record(failedReceipt("rcpt_kept")).then(
      () => undefined,
      (error: unknown) => error,
    );
    assert.ok(duplicate instanceof DuplicateReceiptError);
    assert.ok(!(duplicate instanceof ReceiptPersistenceError));
    assert.equal(log.entries().length, 1);
    assert.equal(log.unpersistedEntries().length, 0);

    // A persistence failure holds the receipt, so a same-instance
    // retry is a duplicate; a fresh instance can record it once the
    // file is repaired because the file never contained its id.
    const corrupt = join(dir, "corrupt.jsonl");
    await writeFile(corrupt, "{not json}\n", "utf8");
    const blocked = new ReceiptLog(corrupt);
    await assert.rejects(blocked.record(failedReceipt("rcpt_retry")), ReceiptPersistenceError);
    await assert.rejects(blocked.record(failedReceipt("rcpt_retry")), DuplicateReceiptError);
    await writeFile(corrupt, "", "utf8");
    const fresh = new ReceiptLog(corrupt);
    await fresh.record(failedReceipt("rcpt_retry"));
    assert.deepEqual(
      (await ReceiptLog.readFile(corrupt)).map((entry) => entry.id),
      ["rcpt_retry"],
    );
  });
});

test("dangling symlink and target share queue, lock, and file", async () => {
  await withDir(async (dir) => {
    const target = join(dir, "real", "log.jsonl");
    await mkdir(join(dir, "real"));
    const linkPath = join(dir, "link.jsonl");
    await symlink(target, linkPath);
    const viaLink = new ReceiptLog(linkPath);
    const viaTarget = new ReceiptLog(target);
    const results = await Promise.allSettled([
      viaLink.record(failedReceipt("rcpt_symlink_race")),
      viaTarget.record(failedReceipt("rcpt_symlink_race")),
    ]);
    assert.equal(results.filter((result) => result.status === "fulfilled").length, 1);
    const rejected = results.find((result) => result.status === "rejected");
    assert.ok(rejected?.status === "rejected" && rejected.reason instanceof DuplicateReceiptError);
    assert.deepEqual(
      (await ReceiptLog.readFile(target)).map((entry) => entry.id),
      ["rcpt_symlink_race"],
    );
    assert.deepEqual(
      (await readdir(join(dir, "real"))).filter((name) => name.endsWith(".lock")),
      [],
    );
    assert.deepEqual(
      (await readdir(dir)).filter((name) => name.endsWith(".lock")),
      [],
    );
  });
});

test("hardlink aliases share the in-process queue and same-directory lock", async () => {
  await withDir(async (dir) => {
    const file = join(dir, "log.jsonl");
    const alias = join(dir, "alias.jsonl");
    const first = new ReceiptLog(file);
    await first.record(failedReceipt("rcpt_hardlink_seed"));
    await link(file, alias);
    const one = new ReceiptLog(file);
    const two = new ReceiptLog(alias);
    const results = await Promise.allSettled([
      one.record(failedReceipt("rcpt_hardlink_race")),
      two.record(failedReceipt("rcpt_hardlink_race")),
    ]);
    assert.equal(results.filter((result) => result.status === "fulfilled").length, 1);
    const rejected = results.find((result) => result.status === "rejected");
    assert.ok(rejected?.status === "rejected" && rejected.reason instanceof DuplicateReceiptError);
    await Promise.all([
      one.record(failedReceipt("rcpt_hardlink_one")),
      two.record(failedReceipt("rcpt_hardlink_two")),
    ]);
    const ids = (await ReceiptLog.readFile(alias)).map((entry) => entry.id);
    assert.equal(ids.length, 4);
    assert.equal(new Set(ids).size, 4);
    assert.deepEqual(
      (await readdir(dir)).filter((name) => name.endsWith(".lock")),
      [],
    );

    // A second process appending through the alias while this process
    // appends through the original name stays duplicate-free.
    const childModule = new URL("../src/receipts.js", import.meta.url).href;
    const script = `
      import { ReceiptLog } from ${JSON.stringify(childModule)};
      const log = new ReceiptLog(${JSON.stringify(alias)});
      await log.record(${JSON.stringify(failedReceipt("rcpt_hardlink_child"))});
      console.log("child-ok");
    `;
    const [child] = await Promise.all([
      execFileAsync(process.execPath, ["--input-type=module", "-e", script]),
      one.record(failedReceipt("rcpt_hardlink_parent")),
    ]);
    assert.match(child.stdout, /child-ok/);
    const afterIds = (await ReceiptLog.readFile(file)).map((entry) => entry.id);
    assert.equal(afterIds.length, 6);
    assert.equal(new Set(afterIds).size, 6);
    assert.deepEqual(
      (await readdir(dir)).filter((name) => name.endsWith(".lock")),
      [],
    );
  });
});

test("fresh lock is waited on, stale dead lock is stolen", async () => {
  await withDir(async (dir) => {
    const file = join(dir, "log.jsonl");
    const lockPath = `${file}.lock`;
    await writeFile(lockPath, `${process.pid} fresh\n`, "utf8");
    const log = new ReceiptLog(file);
    const recording = log.record(failedReceipt("rcpt_fresh_lock"));
    await new Promise((resolveSleep) => setTimeout(resolveSleep, 150));
    await unlink(lockPath);
    await recording;
    assert.deepEqual(
      (await ReceiptLog.readFile(file)).map((entry) => entry.id),
      ["rcpt_fresh_lock"],
    );

    const dead = spawnSync(process.execPath, ["-e", ""]);
    assert.ok(typeof dead.pid === "number");
    const staleFile = join(dir, "stale.jsonl");
    await writeFile(`${staleFile}.lock`, `${dead.pid} crashed\n`, "utf8");
    const old = new Date(Date.now() - 60_000);
    await utimes(`${staleFile}.lock`, old, old);
    const staleLog = new ReceiptLog(staleFile);
    await staleLog.record(failedReceipt("rcpt_stale_lock"));
    assert.deepEqual(
      (await ReceiptLog.readFile(staleFile)).map((entry) => entry.id),
      ["rcpt_stale_lock"],
    );
    assert.deepEqual(
      (await readdir(dir)).filter((name) => name.endsWith(".lock")),
      [],
    );
  });
});

test("live stale lock and stale directory lock block to the deadline unremoved", async () => {
  await withDir(async (dir) => {
    const liveFile = join(dir, "live.jsonl");
    await writeFile(`${liveFile}.lock`, `${process.pid} hung\n`, "utf8");
    const old = new Date(Date.now() - 60_000);
    await utimes(`${liveFile}.lock`, old, old);
    const dirFile = join(dir, "dirlock.jsonl");
    await mkdir(`${dirFile}.lock`);
    await utimes(`${dirFile}.lock`, old, old);

    const liveLog = new ReceiptLog(liveFile);
    const dirLog = new ReceiptLog(dirFile);
    const started = Date.now();
    const results = await Promise.allSettled([
      liveLog.record(failedReceipt("rcpt_live_lock")),
      dirLog.record(failedReceipt("rcpt_dir_lock")),
    ]);
    const elapsed = Date.now() - started;
    assert.ok(elapsed >= 4_500, `deadline respected, elapsed ${elapsed}`);
    assert.ok(elapsed < 20_000, `deadline bounded, elapsed ${elapsed}`);
    for (const result of results) {
      assert.equal(result.status, "rejected");
      assert.ok(
        result.status === "rejected" && result.reason instanceof ReceiptPersistenceError,
      );
    }
    assert.equal(liveLog.unpersistedEntries().length, 1);
    assert.equal(dirLog.unpersistedEntries().length, 1);
    // Neither foreign lock was removed or stolen.
    assert.match(await readFile(`${liveFile}.lock`, "utf8"), new RegExp(`^${process.pid} `));
    assert.ok((await stat(`${dirFile}.lock`)).isDirectory());
  });
});

test("id cache invalidates on external append and same-size rewrite", async () => {
  await withDir(async (dir) => {
    const file = join(dir, "log.jsonl");
    const log = new ReceiptLog(file);
    await log.record(failedReceipt("rcpt_cache_one"));
    await log.record(failedReceipt("rcpt_cache_two"));

    // External append changes size and mtime: the next record must
    // see the externally added id instead of trusting the cache.
    await appendFile(file, `${JSON.stringify(failedReceipt("rcpt_external"))}\n`, "utf8");
    await assert.rejects(log.record(failedReceipt("rcpt_external")), DuplicateReceiptError);

    // External corrupt append is likewise seen and refuses appends.
    await appendFile(file, "{not json}\n", "utf8");
    await assert.rejects(log.record(failedReceipt("rcpt_after_corrupt")), ReceiptPersistenceError);
    assert.equal(log.unpersistedEntries().length, 1);

    // Same-size rewrite with mtime restored still invalidates through
    // ctime, so the rewritten id is the one duplicate-checked.
    const rewriteFile = join(dir, "rewrite.jsonl");
    const rewriteLog = new ReceiptLog(rewriteFile);
    await rewriteLog.record(failedReceipt("rcpt_rewrite_a"));
    const before = await stat(rewriteFile);
    const original = await readFile(rewriteFile, "utf8");
    const rewritten = original.replace("rcpt_rewrite_a", "rcpt_rewrite_b");
    assert.equal(rewritten.length, original.length);
    await writeFile(rewriteFile, rewritten, "utf8");
    await utimes(rewriteFile, before.atime, before.mtime);
    await assert.rejects(
      rewriteLog.record(failedReceipt("rcpt_rewrite_b")),
      DuplicateReceiptError,
    );
  });
});

test("bounded cache eviction still duplicate-checks evicted files", async () => {
  await withDir(async (dir) => {
    const firstFile = join(dir, "log-0.jsonl");
    for (let index = 0; index < 40; index += 1) {
      const log = new ReceiptLog(join(dir, `log-${index}.jsonl`));
      await log.record(failedReceipt(`rcpt_many_${index}`));
    }
    const restarted = new ReceiptLog(firstFile);
    await assert.rejects(restarted.record(failedReceipt("rcpt_many_0")), DuplicateReceiptError);
    await restarted.record(failedReceipt("rcpt_many_new"));
    assert.deepEqual(
      (await ReceiptLog.readFile(firstFile)).map((entry) => entry.id),
      ["rcpt_many_0", "rcpt_many_new"],
    );
    assert.deepEqual(
      (await readdir(dir)).filter((name) => name.endsWith(".lock")),
      [],
    );
  });
});

test("settled payee alias still binds and other payee refuses", async () => {
  const log = new ReceiptLog();
  const good = {
    success: true,
    transaction: `0x${"ab".repeat(32)}`,
    network: "eip155:8453",
  };
  await log.record(
    settledReceipt("rcpt_payee_match", { paymentResponse: { ...good, recipient: PAY_TO } }),
  );
  await assert.rejects(
    log.record(
      settledReceipt("rcpt_payee_bad", { paymentResponse: { ...good, to: OTHER_PAY_TO } }),
    ),
    /payee/,
  );
});

test("a later getter cannot mutate the cloned payment response", async () => {
  const log = new ReceiptLog();
  const response: Record<string, unknown> = {
    success: true,
    transaction: `0x${"ab".repeat(32)}`,
    network: "eip155:8453",
  };
  const receipt: Record<string, unknown> = {
    ...settledReceipt("rcpt_getter_mutation"),
    paymentResponse: response,
  };
  Object.defineProperty(receipt, "note", {
    enumerable: true,
    get: () => {
      response.success = false;
      return "mutating getter";
    },
  });
  const stored = await log.record(receipt as unknown as Receipt);
  assert.equal((stored.paymentResponse as { success: boolean }).success, true);
  await assert.rejects(
    log.record(failedReceipt("rcpt_huge_note", { note: "x".repeat(10_001) })),
    /note field exceeds/,
  );
  assert.equal(log.entries().length, 1);
});

test("deeply nested log line refuses without a RangeError", async () => {
  await withDir(async (dir) => {
    const file = join(dir, "deep.jsonl");
    await writeFile(file, `${"[".repeat(5_000)}${"]".repeat(5_000)}\n`, "utf8");
    const error = await ReceiptLog.readFile(file).then(
      () => undefined,
      (caught: unknown) => caught,
    );
    assert.ok(error instanceof Error);
    assert.ok(!(error instanceof RangeError));
    const log = new ReceiptLog(file);
    await assert.rejects(log.record(failedReceipt("rcpt_after_deep")), ReceiptPersistenceError);
  });
});
