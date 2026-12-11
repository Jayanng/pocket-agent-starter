import { appendFile, readFile } from "node:fs/promises";
import type { Receipt } from "./types.js";

export class ReceiptLog {
  readonly #filePath?: string;
  readonly #entries: Receipt[] = [];

  constructor(filePath?: string) {
    this.#filePath = filePath;
  }

  async record(receipt: Receipt): Promise<Receipt> {
    this.#entries.push(receipt);
    if (this.#filePath) {
      await appendFile(this.#filePath, `${JSON.stringify(receipt)}\n`, "utf8");
    }
    return receipt;
  }

  entries(): Receipt[] {
    return [...this.#entries];
  }

  totalChargedAtomic(): bigint {
    return this.#entries.reduce((sum, entry) => sum + BigInt(entry.chargedAtomic), 0n);
  }

  static async readFile(filePath: string): Promise<Receipt[]> {
    const text = await readFile(filePath, "utf8");
    return text.split("\n").filter(Boolean).map((line) => JSON.parse(line) as Receipt);
  }
}

export function newReceiptId(): string {
  return `rcpt_${Date.now().toString(36)}_${Math.random().toString(36).slice(2, 10)}`;
}
