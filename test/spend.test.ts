import assert from "node:assert/strict";
import test from "node:test";
import { SpendCap, SpendCapError, formatUsdAtomic } from "../src/spend.js";

test("spend cap refuses over the per-call limit before paying", () => {
  const cap = new SpendCap(1_000, 50_000);
  assert.throws(() => cap.authorize(5_000), SpendCapError);
  assert.equal(cap.remainingAtomic, 50_000n);
});

test("spend cap enforces the total across calls", () => {
  const cap = new SpendCap(5_000, 12_000);
  cap.authorize(5_000);
  cap.commit(5_000);
  cap.authorize(5_000);
  cap.commit(5_000);
  assert.throws(() => cap.authorize(5_000), /remaining total budget/);
});

test("release returns a reservation, commit keeps spend", () => {
  const cap = new SpendCap(5_000, 10_000);
  cap.authorize(5_000);
  cap.release(5_000);
  assert.equal(cap.remainingAtomic, 10_000n);
  cap.authorize(5_000);
  cap.commit(5_000);
  assert.equal(cap.committedAtomic, 5_000n);
  assert.equal(cap.remainingAtomic, 5_000n);
});

test("formatUsdAtomic renders USDC amounts", () => {
  assert.equal(formatUsdAtomic(5_000), "$0.005");
  assert.equal(formatUsdAtomic(1_000_000), "$1");
  assert.equal(formatUsdAtomic(1_500_000), "$1.5");
});
