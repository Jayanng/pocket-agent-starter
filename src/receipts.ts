import { appendFile, readFile } from "node:fs/promises";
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
  return deepFreeze(normalized);
}

/**
 * Receipt log. Every terminal receipt is validated for a possible
 * mode, outcome, validation, verification, and amount combination,
 * including charged never exceeding quoted, then cloned, frozen, and held in
 * memory, and records are serialized within this process so memory
 * order matches file order. When a file is configured the receipt is
 * appended as JSON lines; if that append fails, the receipt stays
 * held in memory as a memory-only terminal record, is listed by
 * unpersistedEntries(), and a ReceiptPersistenceError carrying the
 * frozen receipt is thrown so the failure surfaces instead of
 * vanishing. Duplicate receipt ids are refused.
 * It does not coordinate across processes, a
 * crash during append can leave a partial final line which readFile
 * rejects loudly, and a memory-only receipt does not survive process
 * exit. Reconcile unpersisted entries before trusting the file alone.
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
    const task = this.#queue.then(async () => {
      if (this.#ids.has(stored.id)) throw new DuplicateReceiptError(stored.id);
      this.#ids.add(stored.id);
      this.#entries.push(stored);
      if (this.#filePath) {
        try {
          await appendFile(this.#filePath, `${JSON.stringify(stored)}\n`, "utf8");
        } catch (error) {
          this.#unpersistedIds.add(stored.id);
          throw new ReceiptPersistenceError(stored, error);
        }
      }
      return stored;
    });
    this.#queue = task.then(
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
