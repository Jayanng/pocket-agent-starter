export class SpendCapError extends Error {
  readonly code = "SPEND_CAP_REFUSED";
  constructor(message: string) {
    super(message);
    this.name = "SpendCapError";
  }
}

export class ReservationError extends Error {
  readonly code = "RESERVATION_INVALID";
  constructor(message: string) {
    super(message);
    this.name = "ReservationError";
  }
}

type ReservationState = "reserved" | "committed" | "released" | "settlement-unknown";

/**
 * Opaque reservation token. Only the SpendCap that issued it can settle
 * or release it, exactly once. Callers cannot settle another call's
 * reservation by passing an amount, and zero or negative settlement is
 * impossible because the amount is fixed at authorization time.
 */
export class Reservation {
  readonly amountAtomic: bigint;

  /** Internal: reservations are issued by SpendCap.authorize only. */
  constructor(amountAtomic: bigint) {
    this.amountAtomic = amountAtomic;
    Object.freeze(this);
  }
}

/**
 * Parse an atomic amount from exactly the documented runtime types:
 * bigint, safe-integer number, or integer string. Every other
 * JavaScript value is refused, including boolean, null, undefined,
 * arrays, objects, symbols, and functions, even where BigInt would
 * coerce some of them to a number. Integer strings are length
 * bounded so a hostile value cannot force an unbounded conversion.
 */
function parseAtomic(value: bigint | number | string, label: string): bigint {
  let parsed: bigint;
  try {
    if (typeof value === "bigint") {
      parsed = value;
    } else if (typeof value === "number") {
      if (!Number.isSafeInteger(value)) throw new Error("not a safe integer");
      parsed = BigInt(value);
    } else if (typeof value === "string") {
      const trimmed = value.trim();
      if (trimmed.length > 100 || !/^-?\d+$/.test(trimmed)) {
        throw new Error("not an integer string");
      }
      parsed = BigInt(trimmed);
    } else {
      throw new Error("unsupported atomic amount type");
    }
  } catch {
    throw new SpendCapError(`${label} must be an integer atomic amount`);
  }
  return parsed;
}

/**
 * Hard spend cap in atomic USDC units. USDC has 6 decimals, so
 * 5000 atomic units is $0.005. authorize() reserves budget before any
 * payment is signed and returns an opaque token. commit(token) keeps
 * the spend after settlement is proven. holdSettlementUnknown(token)
 * keeps the spend committed when signing may have happened but
 * settlement is unproven. release(token) returns the budget only when
 * nothing was signed. Invariant at all times: committed plus reserved
 * never exceeds the total cap, and remaining is never negative.
 */
export class SpendCap {
  readonly maxPerCallAtomic: bigint;
  readonly maxTotalAtomic: bigint;
  #committedAtomic = 0n;
  #reservedAtomic = 0n;
  readonly #states = new WeakMap<Reservation, ReservationState>();

  constructor(maxPerCallAtomic: bigint | number | string, maxTotalAtomic: bigint | number | string) {
    this.maxPerCallAtomic = parseAtomic(maxPerCallAtomic, "maxPerCallAtomic");
    this.maxTotalAtomic = parseAtomic(maxTotalAtomic, "maxTotalAtomic");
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

  #assertInvariant(): void {
    if (
      this.#committedAtomic < 0n ||
      this.#reservedAtomic < 0n ||
      this.#committedAtomic + this.#reservedAtomic > this.maxTotalAtomic ||
      this.remainingAtomic < 0n ||
      this.remainingAtomic > this.maxTotalAtomic
    ) {
      throw new ReservationError("Spend cap invariant violated");
    }
  }

  authorize(amountAtomic: bigint | number | string): Reservation {
    const amount = parseAtomic(amountAtomic, "payment amount");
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
    const reservation = new Reservation(amount);
    this.#states.set(reservation, "reserved");
    this.#reservedAtomic += amount;
    this.#assertInvariant();
    return reservation;
  }

  #takeReservation(reservation: Reservation): bigint {
    let issued = false;
    try {
      // instanceof and WeakMap access throw on a revoked proxy;
      // that is simply a reservation this cap did not issue.
      issued =
        reservation instanceof Reservation && this.#states.has(reservation);
    } catch {
      issued = false;
    }
    if (!issued) {
      throw new ReservationError("Reservation was not issued by this spend cap");
    }
    const state = this.#states.get(reservation);
    if (state !== "reserved") {
      throw new ReservationError(`Reservation is already ${state}`);
    }
    if (reservation.amountAtomic <= 0n || reservation.amountAtomic > this.#reservedAtomic) {
      throw new ReservationError("Reservation amount is outside the reserved budget");
    }
    return reservation.amountAtomic;
  }

  reservationState(reservation: Reservation): ReservationState {
    let state: ReservationState | undefined;
    try {
      state = this.#states.get(reservation);
    } catch {
      state = undefined;
    }
    if (!state) throw new ReservationError("Reservation was not issued by this spend cap");
    return state;
  }

  commit(reservation: Reservation): void {
    const amount = this.#takeReservation(reservation);
    this.#states.set(reservation, "committed");
    this.#reservedAtomic -= amount;
    this.#committedAtomic += amount;
    this.#assertInvariant();
  }

  /**
   * Signing may have happened but settlement is unproven. The amount
   * stays committed so later calls cannot spend the same budget twice.
   * A human reconciles it against the wallet and payment response.
   */
  holdSettlementUnknown(reservation: Reservation): void {
    const amount = this.#takeReservation(reservation);
    this.#states.set(reservation, "settlement-unknown");
    this.#reservedAtomic -= amount;
    this.#committedAtomic += amount;
    this.#assertInvariant();
  }

  release(reservation: Reservation): void {
    const amount = this.#takeReservation(reservation);
    this.#states.set(reservation, "released");
    this.#reservedAtomic -= amount;
    this.#assertInvariant();
  }
}

export function formatUsdAtomic(amountAtomic: bigint | number | string): string {
  const amount = parseAtomic(amountAtomic, "amount");
  if (amount < 0n) throw new SpendCapError("amount must not be negative");
  const whole = amount / 1_000_000n;
  const fraction = (amount % 1_000_000n).toString().padStart(6, "0").replace(/0+$/, "");
  return fraction ? `$${whole}.${fraction}` : `$${whole}`;
}
