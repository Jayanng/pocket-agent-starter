import { appendFile, readFile } from "node:fs/promises";
import type { Receipt } from "./types.js";

export class ReceiptPersistenceError extends Error {
  readonly code = "RECEIPT_PERSISTENCE_FAILED";
  readonly receipt: Receipt;
  constructor(receipt: Receipt, cause: unknown) {
    super(
      `Receipt ${receipt.id} could not be persisted: ${
        cause instanceof Error ? cause.message : String(cause)
      }`,
    );
    this.name = "ReceiptPersistenceError";
    this.receipt = receipt;
  }
}

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

function parseReceipt(value: unknown, line: number): Receipt {
  if (!isRecord(value)) throw new Error(`Receipt log line ${line} is not a JSON object`);
  const stringFields = [
    "id", "at", "mode", "outcome", "serviceId", "endpoint",
    "quotedAtomic", "chargedAtomic", "network", "payTo",
    "validation", "verification", "note",
  ] as const;
  for (const field of stringFields) {
    if (typeof value[field] !== "string") {
      throw new Error(`Receipt log line ${line} has no string ${field} field`);
    }
  }
  const modes = ["dry-run", "live", "refused", "blocked", "failed"];
  const outcomes = [
    "not-signed", "failed-before-settlement", "signed-settlement-unknown",
    "settled", "dry-run", "refused", "blocked",
  ];
  if (!modes.includes(value.mode as string) || !outcomes.includes(value.outcome as string)) {
    throw new Error(`Receipt log line ${line} has an unknown mode or outcome`);
  }
  if (!/^\d+$/.test(value.quotedAtomic as string) || !/^\d+$/.test(value.chargedAtomic as string)) {
    throw new Error(`Receipt log line ${line} has a non-atomic amount`);
  }
  return value as unknown as Receipt;
}

/**
 * Receipt log with one consistency rule: a receipt appears in memory
 * only after its JSON-lines append succeeds, and records are serialized
 * within this process so memory order matches file order. Limits,
 * stated plainly: this is a local append-only file, not a transactional
 * database. It does not coordinate across processes, and a crash during
 * append can leave a partial final line, which readFile rejects loudly
 * instead of guessing.
 */
export class ReceiptLog {
  readonly #filePath: string | undefined;
  readonly #entries: Receipt[] = [];
  #queue: Promise<void> = Promise.resolve();

  constructor(filePath?: string) {
    this.#filePath = filePath;
  }

  async record(receipt: Receipt): Promise<Receipt> {
    parseReceipt(receipt, 0);
    const task = this.#queue.then(async () => {
      if (this.#filePath) {
        try {
          await appendFile(this.#filePath, `${JSON.stringify(receipt)}\n`, "utf8");
        } catch (error) {
          throw new ReceiptPersistenceError(receipt, error);
        }
      }
      this.#entries.push(receipt);
      return receipt;
    });
    this.#queue = task.then(
      () => undefined,
      () => undefined,
    );
    return task;
  }

  entries(): Receipt[] {
    return [...this.#entries];
  }

  totalChargedAtomic(): bigint {
    return this.#entries.reduce((sum, entry) => sum + BigInt(entry.chargedAtomic), 0n);
  }

  static async readFile(filePath: string): Promise<Receipt[]> {
    const text = await readFile(filePath, "utf8");
    return text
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
        return parseReceipt(parsed, number);
      });
  }
}

export function newReceiptId(): string {
  return `rcpt_${Date.now().toString(36)}_${Math.random().toString(36).slice(2, 10)}`;
}
