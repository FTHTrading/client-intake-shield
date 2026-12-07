import test from 'node:test';
import assert from 'node:assert/strict';
import { scoreClientIntake } from '../src/intake-score.mjs';

test('approves established corporate client meeting all integer thresholds', () => {
  const result = scoreClientIntake({
    paymentVerified: true,
    totalSpendCents: 2_500_000n, // $25,000.00
    hireRateBps: 7_500n, // 75.00%
    accountAgeDays: 420n,
    verifiedReviews: 14n,
  });
  assert.equal(result.verdict, 'APPROVE_SCOPING');
  assert.equal(result.requiresSandbox, false);
  assert.equal(result.riskPoints, '0');
});

test('assigns SANDBOX_ONLY for payment-verified newer or lower-spend client without red flags', () => {
  const result = scoreClientIntake({
    paymentVerified: true,
    totalSpendCents: 250_000n, // $2,500.00
    hireRateBps: 4_000n, // 40.00%
    accountAgeDays: 45n,
    verifiedReviews: 2n,
  });
  assert.equal(result.verdict, 'SANDBOX_ONLY');
  assert.equal(result.requiresSandbox, true);
});

test('rejects pre-contract local execution request regardless of spend', () => {
  const result = scoreClientIntake({
    paymentVerified: true,
    totalSpendCents: 5_000_000n,
    hireRateBps: 9_000n,
    accountAgeDays: 900n,
    verifiedReviews: 20n,
    requestsLocalExecutionPreContract: true,
  });
  assert.equal(result.verdict, 'REJECT');
  assert.equal(BigInt(result.riskPoints) >= 100n, true);
});

test('rejects brand-new zero-spend account even if payment method is verified', () => {
  const result = scoreClientIntake({
    paymentVerified: true,
    totalSpendCents: 0n,
    hireRateBps: 0n,
    accountAgeDays: 9n,
    verifiedReviews: 0n,
  });
  assert.equal(result.verdict, 'REJECT');
  assert.equal(result.requiresSandbox, true);
});

test('rejects float inputs to enforce integer-only accounting', () => {
  assert.throws(
    () =>
      scoreClientIntake({
        paymentVerified: true,
        totalSpendCents: 100.5,
        hireRateBps: 5000,
        accountAgeDays: 60,
        verifiedReviews: 1,
      }),
    TypeError,
  );
});
