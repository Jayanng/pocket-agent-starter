export class SpendCapError extends Error {
  readonly code = "SPEND_CAP_REFUSED";
  constructor(message: string) {
    super(message);
    this.name = "SpendCapError";
  }
}

/**
 * Hard spend cap in atomic USDC units. USDC has 6 decimals, so
 * 5000 atomic units is $0.005. authorize() reserves budget before any
 * payment is signed. commit() keeps the reservation after a successful
 * call. release() returns it after a failed or blocked call.
 */
export class SpendCap {
  readonly maxPerCallAtomic: bigint;
  readonly maxTotalAtomic: bigint;
  #committedAtomic = 0n;
  #reservedAtomic = 0n;

  constructor(maxPerCallAtomic: bigint | number | string, maxTotalAtomic: bigint | number | string) {
    this.maxPerCallAtomic = BigInt(maxPerCallAtomic);
    this.maxTotalAtomic = BigInt(maxTotalAtomic);
    if (this.maxPerCallAtomic <= 0n) throw new Error("maxPerCallAtomic must be positive");
    if (this.maxTotalAtomic < this.maxPerCallAtomic) {
      throw new Error("maxTotalAtomic must be at least maxPerCallAtomic");
    }
  }

  get committedAtomic(): bigint { return this.#committedAtomic; }
  get reservedAtomic(): bigint { return this.#reservedAtomic; }
  get remainingAtomic(): bigint {
    return this.maxTotalAtomic - this.#committedAtomic - this.#reservedAtomic;
  }

  authorize(amountAtomic: bigint | number | string): void {
    const amount = BigInt(amountAtomic);
    if (amount <= 0n) throw new SpendCapError("Refused: payment amount must be positive.");
    if (amount > this.maxPerCallAtomic) {
      throw new SpendCapError(
        `Refused before paying: ${amount} atomic units exceeds the per-call cap of ${this.maxPerCallAtomic}.`,
      );
    }
    if (amount > this.remainingAtomic) {
      throw new SpendCapError(
        `Refused before paying: ${amount} atomic units exceeds the remaining total budget of ${this.remainingAtomic} (total cap ${this.maxTotalAtomic}).`,
      );
    }
    this.#reservedAtomic += amount;
  }

  commit(amountAtomic: bigint | number | string): void {
    const amount = BigInt(amountAtomic);
    if (amount > this.#reservedAtomic) throw new Error("Cannot commit more than was reserved");
    this.#reservedAtomic -= amount;
    this.#committedAtomic += amount;
  }

  release(amountAtomic: bigint | number | string): void {
    const amount = BigInt(amountAtomic);
    if (amount > this.#reservedAtomic) throw new Error("Cannot release more than was reserved");
    this.#reservedAtomic -= amount;
  }
}

export function formatUsdAtomic(amountAtomic: bigint | number | string): string {
  const amount = BigInt(amountAtomic);
  const whole = amount / 1_000_000n;
  const fraction = (amount % 1_000_000n).toString().padStart(6, "0").replace(/0+$/, "");
  return fraction ? `$${whole}.${fraction}` : `$${whole}`;
}
