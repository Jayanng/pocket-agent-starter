import { realpathSync } from "node:fs";
import { appendFile, open, readFile, stat, unlink, type FileHandle } from "node:fs/promises";
import { basename, dirname, join, resolve } from "node:path";
import type { Receipt } from "./types.js";

export class ReceiptPersistenceError extends Error {
  readonly code = "RECEIPT_PERSISTENCE_FAILED";
  readonly receipt: Receipt;
  constructor(receipt: Receipt, cause: unknown) {
    super(
      `Receipt ${receipt.id} could not be persisted to the receipt file; ` +
        `it is held in memory only and must be reconciled: ${
          cause instanceof Error ? cause.message : String(cause)
        }`,
    );
    this.name = "ReceiptPersistenceError";
    this.receipt = receipt;
  }
}

export class DuplicateReceiptError extends Error {
  readonly code = "RECEIPT_DUPLICATE_ID";
  constructor(id: string) {
    super(`Receipt id ${id} is already recorded; duplicate receipts are refused`);
    this.name = "DuplicateReceiptError";
  }
}

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

function deepFreeze<T>(value: T): T {
  if (value !== null && typeof value === "object") {
    for (const item of Object.values(value as Record<string, unknown>)) deepFreeze(item);
    Object.freeze(value);
  }
  return value;
}

/**
 * Clone a value through JSON, rejecting anything JSON cannot carry
 * exactly: circular references, BigInt, functions, symbols, undefined
 * object members, and non-finite numbers. A receipt that cannot be
 * serialized cannot be persisted, so it is refused before recording.
 */
function cloneJson(value: unknown, label: string): unknown {
  const seen = new Set<object>();
  const check = (item: unknown): void => {
    if (item === null || typeof item === "string" || typeof item === "boolean") return;
    if (typeof item === "number") {
      if (!Number.isFinite(item)) throw new Error(`${label} contains a non-finite number`);
      return;
    }
    if (Array.isArray(item)) {
      if (seen.has(item)) throw new Error(`${label} contains a circular reference`);
      seen.add(item);
      for (const entry of item) check(entry);
      seen.delete(item);
      return;
    }
    if (isRecord(item)) {
      if (seen.has(item)) throw new Error(`${label} contains a circular reference`);
      seen.add(item);
      for (const entry of Object.values(item)) check(entry);
      seen.delete(item);
      return;
    }
    throw new Error(`${label} is not JSON-serializable`);
  };
  check(value);
  return JSON.parse(JSON.stringify(value)) as unknown;
}

const MODES = ["dry-run", "live", "refused", "blocked", "failed"] as const;
const OUTCOMES = [
  "not-signed",
  "failed-before-settlement",
  "signed-settlement-unknown",
  "settled",
  "dry-run",
  "refused",
  "blocked",
] as const;
const VALIDATIONS = ["PASS", "BLOCK", "NOT_RUN"] as const;
const VERIFICATIONS = ["PASS", "FAIL", "SKIPPED", "NOT_RUN"] as const;
const EVM_ADDRESS = /^0x[0-9a-fA-F]{40}$/;
const TX_HASH = /^0x[0-9a-fA-F]{64}$/;

function presentFields(
  record: Record<string, unknown>,
  names: string[],
): unknown[] {
  return names.filter((name) => record[name] !== undefined).map((name) => record[name]);
}

function hasNonEmptyErrorValue(value: unknown): boolean {
  if (value === undefined || value === null || value === false) return false;
  if (typeof value === "string") return value.trim().length > 0;
  if (typeof value === "number") return value !== 0;
  if (Array.isArray(value)) return value.length > 0;
  if (isRecord(value)) return Object.keys(value).length > 0;
  return true;
}

/**
 * Payment-response consistency for caller-constructed receipts. A
 * settled receipt must carry a payment response that proves
 * settlement against the receipt itself: success with no non-empty
 * error field, the exact receipt network, one well-formed transaction
 * hash, and every amount, payee, asset, payer, scheme, chain, or
 * resource field present matching the quoted amount, payee, network,
 * service, and endpoint. A settlement-unknown receipt may carry the
 * decoded response that failed to prove settlement, including the
 * malformed marker, but it must have the decoded shape: a record with
 * a boolean success field, or exactly the malformed marker. Any other
 * outcome must carry no payment response at all. This checks internal
 * consistency only; it does not verify the transaction on chain.
 */
function validatePaymentResponse(receipt: Receipt, value: unknown, where: string): void {
  if (receipt.outcome === "settled") {
    if (!isRecord(value) || value.success !== true) {
      throw new Error(`${where} settled receipt needs a successful payment response`);
    }
    for (const field of ["errorReason", "error", "errorMessage"] as const) {
      if (hasNonEmptyErrorValue(value[field])) {
        throw new Error(`${where} settled payment response carries an error field`);
      }
    }
    if (value.network !== receipt.network) {
      throw new Error(`${where} settled payment response network does not match the receipt`);
    }
    const hashes = presentFields(value, ["transaction", "txHash", "transactionHash"]);
    if (
      hashes.length === 0 ||
      !hashes.every((hash) => typeof hash === "string" && TX_HASH.test(hash)) ||
      new Set((hashes as string[]).map((hash) => hash.toLowerCase())).size !== 1
    ) {
      throw new Error(`${where} settled payment response needs one well-formed transaction hash`);
    }
    for (const amount of presentFields(value, ["amount", "amountAtomic", "value"])) {
      const matches =
        typeof amount === "string"
          ? /^\d+$/.test(amount) && BigInt(amount) === BigInt(receipt.chargedAtomic)
          : typeof amount === "number" &&
            Number.isSafeInteger(amount) &&
            BigInt(amount) === BigInt(receipt.chargedAtomic);
      if (!matches) {
        throw new Error(`${where} settled payment response amount does not match the charge`);
      }
    }
    for (const payee of presentFields(value, ["payTo", "payee", "recipient", "to"])) {
      if (
        typeof payee !== "string" ||
        !EVM_ADDRESS.test(payee) ||
        payee.toLowerCase() !== receipt.payTo.toLowerCase()
      ) {
        throw new Error(`${where} settled payment response payee does not match the receipt`);
      }
    }
    for (const address of presentFields(value, [
      "asset",
      "token",
      "tokenAddress",
      "payer",
      "payerAddress",
      "from",
    ])) {
      if (typeof address !== "string" || !EVM_ADDRESS.test(address)) {
        throw new Error(`${where} settled payment response has a malformed address field`);
      }
    }
    for (const scheme of presentFields(value, ["scheme"])) {
      if (scheme !== "exact") {
        throw new Error(`${where} settled payment response scheme is not exact`);
      }
    }
    const expectedChainId = receipt.network.startsWith("eip155:")
      ? Number(receipt.network.slice("eip155:".length))
      : undefined;
    for (const chainId of presentFields(value, ["chainId", "networkId"])) {
      const parsed =
        typeof chainId === "string" && /^\d+$/.test(chainId) ? Number(chainId) : chainId;
      if (expectedChainId === undefined || parsed !== expectedChainId) {
        throw new Error(`${where} settled payment response chain does not match the receipt`);
      }
    }
    for (const resource of presentFields(value, ["resource", "resourceUrl", "url"])) {
      const resourceUrl = isRecord(resource) ? resource.url : resource;
      let bound = false;
      if (typeof resourceUrl === "string") {
        try {
          const resourceParsed = new URL(resourceUrl);
          const endpointParsed = new URL(receipt.endpoint);
          const resourcePath = resourceParsed.pathname.replace(/\/+$/, "");
          const endpointPath = endpointParsed.pathname.replace(/\/+$/, "");
          const segments = resourceParsed.pathname
            .split("/")
            .filter(Boolean)
            .map((segment) => {
              try {
                return decodeURIComponent(segment);
              } catch {
                return segment;
              }
            });
          bound =
            resourceParsed.protocol === "https:" &&
            resourceParsed.origin === endpointParsed.origin &&
            resourcePath.length > 1 &&
            (endpointPath === resourcePath || endpointPath.startsWith(`${resourcePath}/`)) &&
            segments.includes(receipt.serviceId);
        } catch {
          bound = false;
        }
      }
      if (!bound) {
        throw new Error(`${where} settled payment response resource is not bound to the receipt`);
      }
    }
    return;
  }
  if (receipt.outcome === "signed-settlement-unknown") {
    if (value === undefined) return;
    const malformedMarker =
      isRecord(value) && value.malformed === true && Object.keys(value).length === 1;
    if (!malformedMarker && (!isRecord(value) || typeof value.success !== "boolean")) {
      throw new Error(
        `${where} settlement-unknown payment response must be a decoded response or the malformed marker`,
      );
    }
    return;
  }
  if (value !== undefined) {
    throw new Error(`${where} payment response is only allowed on settled or settlement-unknown receipts`);
  }
}

/**
 * Validate and normalize a receipt into a frozen clone holding only
 * the known receipt fields. Mutating the caller's object afterwards
 * cannot change the stored receipt or its totals.
 */
function normalizeReceipt(value: unknown, line: number): Receipt {
  const where = line > 0 ? `Receipt log line ${line}` : "Receipt";
  if (!isRecord(value)) throw new Error(`${where} is not a JSON object`);
  const stringFields = [
    "id", "at", "mode", "outcome", "serviceId", "endpoint",
    "quotedAtomic", "chargedAtomic", "network", "payTo",
    "validation", "verification", "note",
  ] as const;
  for (const field of stringFields) {
    if (typeof value[field] !== "string") {
      throw new Error(`${where} has no string ${field} field`);
    }
  }
  const receipt = value as unknown as Receipt;
  if (receipt.id.trim().length === 0 || /[\s\u0000-\u001f\u007f]/.test(receipt.id)) {
    throw new Error(`${where} has an invalid id`);
  }
  if (Number.isNaN(Date.parse(receipt.at))) {
    throw new Error(`${where} has an invalid at timestamp`);
  }
  if (!MODES.includes(receipt.mode)) throw new Error(`${where} has an unknown mode`);
  if (!OUTCOMES.includes(receipt.outcome)) throw new Error(`${where} has an unknown outcome`);
  if (!VALIDATIONS.includes(receipt.validation)) {
    throw new Error(`${where} has an unknown validation value`);
  }
  if (!VERIFICATIONS.includes(receipt.verification)) {
    throw new Error(`${where} has an unknown verification value`);
  }
  if (!/^\d+$/.test(receipt.quotedAtomic) || !/^\d+$/.test(receipt.chargedAtomic)) {
    throw new Error(`${where} has a non-atomic amount`);
  }
  if (receipt.serviceId.trim().length === 0 || receipt.endpoint.trim().length === 0) {
    throw new Error(`${where} has an empty serviceId or endpoint`);
  }
  if (receipt.payTo !== "unknown" && !EVM_ADDRESS.test(receipt.payTo)) {
    throw new Error(`${where} payTo is neither unknown nor an EVM address`);
  }
  // Mode, outcome, validation, verification, and amounts must form a
  // combination the agent can actually produce. A caller-constructed
  // receipt cannot claim, for example, a dry-run that settled, a live
  // call that charged nothing, or a charge above the quote.
  const allowedOutcomes: Record<Receipt["mode"], readonly Receipt["outcome"][]> = {
    "dry-run": ["dry-run"],
    live: ["settled"],
    refused: ["refused"],
    blocked: ["blocked", "settled"],
    failed: [
      "not-signed",
      "failed-before-settlement",
      "dry-run",
      "signed-settlement-unknown",
      "settled",
    ],
  };
  if (!allowedOutcomes[receipt.mode].includes(receipt.outcome)) {
    throw new Error(`${where} has an impossible mode and outcome combination`);
  }
  const quoted = BigInt(receipt.quotedAtomic);
  const charged = BigInt(receipt.chargedAtomic);
  if (charged > quoted) {
    throw new Error(`${where} chargedAtomic exceeds quotedAtomic`);
  }
  if (receipt.outcome === "settled" || receipt.outcome === "signed-settlement-unknown") {
    if (quoted === 0n || charged !== quoted) {
      throw new Error(`${where} settled or held charge must equal a positive quote`);
    }
  } else if (charged !== 0n) {
    throw new Error(`${where} chargedAtomic must be zero when nothing settled or is held`);
  }
  if (quoted === 0n) {
    if (receipt.network !== "unknown" || receipt.payTo !== "unknown") {
      throw new Error(`${where} zero quote must have unknown network and payTo`);
    }
  } else if (!/^[a-z0-9]+:[^\s]+$/i.test(receipt.network) || !EVM_ADDRESS.test(receipt.payTo)) {
    throw new Error(`${where} positive quote needs a CAIP-2 network and EVM payTo`);
  }
  const validationPairOk = (() => {
    switch (receipt.mode) {
      case "dry-run":
      case "live":
        return (
          receipt.validation === "PASS" &&
          (receipt.verification === "PASS" || receipt.verification === "SKIPPED")
        );
      case "refused":
        return receipt.validation === "NOT_RUN" && receipt.verification === "NOT_RUN";
      case "blocked":
        return receipt.outcome === "settled"
          ? receipt.validation === "BLOCK" && receipt.verification === "SKIPPED"
          : (receipt.validation === "BLOCK" && receipt.verification === "SKIPPED") ||
              (receipt.validation === "NOT_RUN" && receipt.verification === "NOT_RUN");
      case "failed":
        if (receipt.outcome === "dry-run") {
          return (
            (receipt.validation === "PASS" &&
              (receipt.verification === "FAIL" || receipt.verification === "NOT_RUN")) ||
            (receipt.validation === "NOT_RUN" && receipt.verification === "NOT_RUN")
          );
        }
        if (receipt.outcome === "settled") {
          return (
            ((receipt.validation === "NOT_RUN" || receipt.validation === "PASS") &&
              (receipt.verification === "NOT_RUN" || receipt.verification === "FAIL")) ||
            (receipt.validation === "BLOCK" && receipt.verification === "SKIPPED")
          );
        }
        return receipt.validation === "NOT_RUN" && receipt.verification === "NOT_RUN";
    }
  })();
  if (!validationPairOk) {
    throw new Error(`${where} has an impossible validation and verification combination`);
  }
  const normalized: Receipt = {
    id: receipt.id,
    at: receipt.at,
    mode: receipt.mode,
    outcome: receipt.outcome,
    serviceId: receipt.serviceId,
    endpoint: receipt.endpoint,
    quotedAtomic: receipt.quotedAtomic,
    chargedAtomic: receipt.chargedAtomic,
    network: receipt.network,
    payTo: receipt.payTo,
    validation: receipt.validation,
    verification: receipt.verification,
    note: receipt.note,
  };
  if (value.paymentResponse !== undefined) {
    normalized.paymentResponse = cloneJson(value.paymentResponse, `${where} paymentResponse`);
  }
  validatePaymentResponse(normalized, normalized.paymentResponse, where);
  return deepFreeze(normalized);
}

const sharedFileQueues = new Map<string, { queue: Promise<void> }>();

/**
 * Canonical path for queue and lock identity, so relative, absolute,
 * and symlinked spellings of the same receipt file share one queue
 * and one lock.
 */
function canonicalReceiptPath(filePath: string): string {
  const absolute = resolve(filePath);
  try {
    return realpathSync(absolute);
  } catch {
    try {
      return join(realpathSync(dirname(absolute)), basename(absolute));
    } catch {
      return absolute;
    }
  }
}

function sharedQueueFor(filePath: string): { queue: Promise<void> } {
  let shared = sharedFileQueues.get(filePath);
  if (!shared) {
    shared = { queue: Promise.resolve() };
    sharedFileQueues.set(filePath, shared);
  }
  return shared;
}

async function readExistingReceiptIds(filePath: string): Promise<Set<string>> {
  let text: string;
  try {
    text = await readFile(filePath, "utf8");
  } catch (error) {
    if ((error as NodeJS.ErrnoException).code === "ENOENT") return new Set();
    throw error;
  }
  const ids = new Set<string>();
  const lines = text.split("\n");
  for (let index = 0; index < lines.length; index += 1) {
    const line = lines[index]?.trim() ?? "";
    if (line.length === 0) continue;
    let parsed: unknown;
    try {
      parsed = JSON.parse(line) as unknown;
    } catch {
      throw new Error(`Receipt log line ${index + 1} is not valid JSON`);
    }
    if (!isRecord(parsed) || typeof parsed.id !== "string" || parsed.id.trim().length === 0) {
      throw new Error(`Receipt log line ${index + 1} has no valid id`);
    }
    ids.add(parsed.id);
  }
  return ids;
}

interface ReceiptFileLock {
  release: () => Promise<void>;
}

/**
 * Cross-process append lock: an exclusively created lock file beside
 * the receipt file, held only while existing ids are read, the
 * duplicate check runs, and the line is appended. A lock older than
 * 30 seconds is treated as abandoned by a crashed writer and removed.
 * If the lock cannot be taken within 5 seconds the append fails as a
 * persistence error and the receipt is held in memory only.
 */
async function acquireReceiptFileLock(filePath: string): Promise<ReceiptFileLock> {
  const lockPath = `${filePath}.lock`;
  const deadline = Date.now() + 5_000;
  for (;;) {
    let handle: FileHandle;
    try {
      handle = await open(lockPath, "wx");
    } catch (error) {
      if ((error as NodeJS.ErrnoException).code !== "EEXIST") throw error;
      try {
        const info = await stat(lockPath);
        if (Date.now() - info.mtimeMs > 30_000) {
          await unlink(lockPath).catch(() => undefined);
          continue;
        }
      } catch {
        continue;
      }
      if (Date.now() >= deadline) {
        throw new Error(`Receipt file lock ${lockPath} could not be taken within 5 seconds`);
      }
      await new Promise((resolveSleep) => setTimeout(resolveSleep, 10));
      continue;
    }
    try {
      await handle.writeFile(`${process.pid} ${new Date().toISOString()}\n`, "utf8");
    } catch {
      // The lock is the file's existence. Its contents are diagnostic.
    }
    let released = false;
    return {
      release: async () => {
        if (released) return;
        released = true;
        await handle.close().catch(() => undefined);
        await unlink(lockPath).catch(() => undefined);
      },
    };
  }
}

/**
 * Receipt log. Every terminal receipt is validated for a possible
 * mode, outcome, validation, verification, amount, and
 * payment-response combination, including charged never exceeding
 * quoted and settled receipts carrying a consistent payment response,
 * then cloned, frozen, and held in memory. Records are serialized
 * within this process, and instances pointing at the same file share
 * one append queue, so memory order matches file order. Before every
 * file append the existing receipt ids are loaded from the file under
 * a cross-process lock file, so a restart or a second instance or
 * process cannot append an id that is already present. When a file is
 * configured the receipt is appended as JSON lines; if that append
 * fails, the receipt stays held in memory as a memory-only terminal
 * record, is listed by unpersistedEntries(), and a
 * ReceiptPersistenceError carrying the frozen receipt is thrown so
 * the failure surfaces instead of vanishing. Duplicate receipt ids
 * are refused and are not added to memory or the file.
 * entries() and totalChargedAtomic() cover
 * this instance only, not receipts loaded from the file. A crash
 * during append can leave a partial final line which readFile rejects
 * loudly, a crashed writer can leave a lock file that blocks appends
 * until it is 30 seconds old, and a memory-only receipt does not
 * survive process exit. Reconcile unpersisted entries before trusting
 * the file alone.
 */
export class ReceiptLog {
  readonly #filePath: string | undefined;
  readonly #entries: Receipt[] = [];
  readonly #ids = new Set<string>();
  readonly #unpersistedIds = new Set<string>();
  #queue: Promise<void> = Promise.resolve();

  constructor(filePath?: string) {
    this.#filePath = filePath;
  }

  async record(receipt: Receipt): Promise<Receipt> {
    const stored = normalizeReceipt(receipt, 0);
    const task = this.#queue.then(() => this.#recordSerialized(stored));
    this.#queue = task.then(
      () => undefined,
      () => undefined,
    );
    return task;
  }

  async #recordSerialized(stored: Receipt): Promise<Receipt> {
    if (this.#ids.has(stored.id)) throw new DuplicateReceiptError(stored.id);
    if (!this.#filePath) {
      this.#ids.add(stored.id);
      this.#entries.push(stored);
      return stored;
    }
    const filePath = this.#filePath;
    const canonicalPath = canonicalReceiptPath(filePath);
    const shared = sharedQueueFor(canonicalPath);
    const task = shared.queue.then(async () => {
      if (this.#ids.has(stored.id)) throw new DuplicateReceiptError(stored.id);
      let lock: ReceiptFileLock | undefined;
      let heldInMemory = false;
      const holdInMemoryOnly = () => {
        if (heldInMemory) return;
        heldInMemory = true;
        this.#ids.add(stored.id);
        this.#entries.push(stored);
        this.#unpersistedIds.add(stored.id);
      };
      try {
        lock = await acquireReceiptFileLock(canonicalPath);
        const existingIds = await readExistingReceiptIds(filePath);
        if (existingIds.has(stored.id)) throw new DuplicateReceiptError(stored.id);
        this.#ids.add(stored.id);
        this.#entries.push(stored);
        heldInMemory = true;
        await appendFile(filePath, `${JSON.stringify(stored)}\n`, "utf8");
        return stored;
      } catch (error) {
        if (error instanceof DuplicateReceiptError) throw error;
        if (!heldInMemory) {
          holdInMemoryOnly();
        } else {
          this.#unpersistedIds.add(stored.id);
        }
        throw new ReceiptPersistenceError(stored, error);
      } finally {
        await lock?.release();
      }
    });
    shared.queue = task.then(
      () => undefined,
      () => undefined,
    );
    return task;
  }

  /** Frozen copies. Mutating a returned receipt cannot change the log. */
  entries(): Receipt[] {
    return this.#entries.map((entry) => deepFreeze(cloneJson(entry, "Receipt") as Receipt));
  }

  /** Terminal receipts held in memory because the file append failed. */
  unpersistedEntries(): Receipt[] {
    return this.entries().filter((entry) => this.#unpersistedIds.has(entry.id));
  }

  totalChargedAtomic(): bigint {
    return this.#entries.reduce((sum, entry) => sum + BigInt(entry.chargedAtomic), 0n);
  }

  static async readFile(filePath: string): Promise<Receipt[]> {
    const text = await readFile(filePath, "utf8");
    const receipts = text
      .split("\n")
      .map((line, index) => ({ line: line.trim(), number: index + 1 }))
      .filter(({ line }) => line.length > 0)
      .map(({ line, number }) => {
        let parsed: unknown;
        try {
          parsed = JSON.parse(line) as unknown;
        } catch {
          throw new Error(`Receipt log line ${number} is not valid JSON`);
        }
        return normalizeReceipt(parsed, number);
      });
    const seen = new Set<string>();
    for (const receipt of receipts) {
      if (seen.has(receipt.id)) throw new DuplicateReceiptError(receipt.id);
      seen.add(receipt.id);
    }
    return receipts;
  }
}

export function newReceiptId(): string {
  return `rcpt_${Date.now().toString(36)}_${Math.random().toString(36).slice(2, 10)}`;
}
