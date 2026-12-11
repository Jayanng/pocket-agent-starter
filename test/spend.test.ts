import assert from "node:assert/strict";
import test from "node:test";
import { Reservation, ReservationError, SpendCap, SpendCapError, formatUsdAtomic } from "../src/spend.js";

test("spend cap refuses over the per-call limit before paying", () => {
  const cap = new SpendCap(1_000, 50_000);
  assert.throws(() => cap.authorize(5_000), SpendCapError);
  assert.equal(cap.remainingAtomic, 50_000n);
});

test("spend cap enforces the total across calls with reservation tokens", () => {
  const cap = new SpendCap(5_000, 12_000);
  cap.commit(cap.authorize(5_000));
  cap.commit(cap.authorize(5_000));
  assert.throws(() => cap.authorize(5_000), /remaining total budget/);
  assert.equal(cap.committedAtomic, 10_000n);
  assert.equal(cap.remainingAtomic, 2_000n);
});

test("release returns a reservation, commit keeps spend", () => {
  const cap = new SpendCap(5_000, 10_000);
  cap.release(cap.authorize(5_000));
  assert.equal(cap.remainingAtomic, 10_000n);
  cap.commit(cap.authorize(5_000));
  assert.equal(cap.committedAtomic, 5_000n);
  assert.equal(cap.remainingAtomic, 5_000n);
});

test("zero and negative amounts can never enter or corrupt accounting", () => {
  const cap = new SpendCap(5_000, 5_000);
  assert.throws(() => cap.authorize(0), SpendCapError);
  assert.throws(() => cap.authorize(-5_000), SpendCapError);
  assert.throws(() => cap.authorize("0"), SpendCapError);
  assert.throws(() => cap.authorize("-1"), SpendCapError);
  assert.throws(() => cap.authorize(1.5), SpendCapError);
  cap.commit(cap.authorize(5_000));
  assert.equal(cap.remainingAtomic, 0n);
  assert.throws(() => cap.authorize(1), SpendCapError);
  assert.ok(cap.remainingAtomic >= 0n && cap.remainingAtomic <= cap.maxTotalAtomic);
});

test("double commit, double release, and cross-settlement are refused", () => {
  const cap = new SpendCap(5_000, 20_000);
  const first = cap.authorize(5_000);
  const second = cap.authorize(5_000);
  cap.commit(first);
  assert.throws(() => cap.commit(first), ReservationError);
  assert.throws(() => cap.release(first), ReservationError);
  cap.release(second);
  assert.throws(() => cap.release(second), ReservationError);
  assert.throws(() => cap.commit(second), ReservationError);
  assert.equal(cap.committedAtomic, 5_000n);
  assert.equal(cap.reservedAtomic, 0n);
  assert.equal(cap.remainingAtomic, 15_000n);
});

test("forged and foreign reservation tokens are refused", () => {
  const cap = new SpendCap(5_000, 10_000);
  const other = new SpendCap(5_000, 10_000);
  assert.throws(() => cap.commit(other.authorize(5_000)), ReservationError);
  assert.throws(() => cap.release(new Reservation(5_000n)), ReservationError);
  assert.equal(cap.remainingAtomic, 10_000n);
});

test("settlement-unknown holds spend and cannot be released afterwards", () => {
  const cap = new SpendCap(5_000, 10_000);
  const reservation = cap.authorize(5_000);
  cap.holdSettlementUnknown(reservation);
  assert.equal(cap.reservationState(reservation), "settlement-unknown");
  assert.equal(cap.committedAtomic, 5_000n);
  assert.throws(() => cap.release(reservation), ReservationError);
});

test("concurrent authorizations preserve the cap invariant", async () => {
  const cap = new SpendCap(5_000, 15_000);
  const attempts = await Promise.all(
    Array.from({ length: 10 }, async () => {
      await Promise.resolve();
      try {
        return cap.authorize(5_000);
      } catch (error) {
        assert.ok(error instanceof SpendCapError);
        return undefined;
      }
    }),
  );
  const granted = attempts.filter((item) => item !== undefined);
  assert.equal(granted.length, 3);
  assert.equal(cap.reservedAtomic, 15_000n);
  assert.equal(cap.remainingAtomic, 0n);
  for (const reservation of granted) cap.commit(reservation);
  assert.equal(cap.committedAtomic + cap.reservedAtomic, cap.maxTotalAtomic);
});

test("formatUsdAtomic renders USDC amounts and rejects negatives", () => {
  assert.equal(formatUsdAtomic(5_000), "$0.005");
  assert.equal(formatUsdAtomic(1_000_000), "$1");
  assert.equal(formatUsdAtomic(1_500_000), "$1.5");
  assert.throws(() => formatUsdAtomic(-1), SpendCapError);
});
