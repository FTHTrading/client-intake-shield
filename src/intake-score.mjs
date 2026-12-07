#!/usr/bin/env node
/**
 * Deterministic, integer-only (BigInt) zero-trust client intake vetting scorer.
 * Currency uses integer USD cents; hire rates use integer basis points (0..10000).
 * Zero floating-point arithmetic is used in any scoring or threshold calculation.
 */

import fs from 'node:fs';
import path from 'node:path';
import { pathToFileURL } from 'node:url';

const CORPORATE_MIN_SPEND_CENTS = 1_000_000n; // $10,000.00
const CORPORATE_MIN_HIRE_RATE_BPS = 5_000n; // 50.00%
const MIN_MATURE_AGE_DAYS = 30n;

function toBigIntField(value, fieldName) {
  if (typeof value === 'bigint') return value;
  if (typeof value === 'number') {
    if (!Number.isInteger(value)) {
      throw new TypeError(`${fieldName} must be an integer, received float ${value}`);
    }
    return BigInt(value);
  }
  if (typeof value === 'string' && /^-?\d+$/.test(value.trim())) {
    return BigInt(value.trim());
  }
  throw new TypeError(`${fieldName} must be a BigInt or integer string`);
}

function toBoolField(value, fieldName) {
  if (typeof value === 'boolean') return value;
  if (value === 'true') return true;
  if (value === 'false') return false;
  throw new TypeError(`${fieldName} must be a boolean`);
}

/**
 * Evaluate a prospective client intake record using strict integer-only thresholds.
 * @param {object} intake
 * @returns {{verdict: 'APPROVE_SCOPING'|'SANDBOX_ONLY'|'REJECT', riskPoints: string, reasons: string[], requiresSandbox: boolean}}
 */
export function scoreClientIntake(intake) {
  const paymentVerified = toBoolField(intake.paymentVerified ?? false, 'paymentVerified');
  const totalSpendCents = toBigIntField(intake.totalSpendCents ?? 0n, 'totalSpendCents');
  const hireRateBps = toBigIntField(intake.hireRateBps ?? 0n, 'hireRateBps');
  const accountAgeDays = toBigIntField(intake.accountAgeDays ?? 0n, 'accountAgeDays');
  const verifiedReviews = toBigIntField(intake.verifiedReviews ?? 0n, 'verifiedReviews');

  if (totalSpendCents < 0n || accountAgeDays < 0n || verifiedReviews < 0n) {
    throw new RangeError('Spend, account age, and reviews must be non-negative integers');
  }
  if (hireRateBps < 0n || hireRateBps > 10_000n) {
    throw new RangeError('hireRateBps must be between 0 and 10000 basis points');
  }

  const requestsLocalExecutionPreContract = toBoolField(
    intake.requestsLocalExecutionPreContract ?? false,
    'requestsLocalExecutionPreContract',
  );
  const pushesOffPlatformPreCall = toBoolField(
    intake.pushesOffPlatformPreCall ?? false,
    'pushesOffPlatformPreCall',
  );
  const brandImpersonationMismatch = toBoolField(
    intake.brandImpersonationMismatch ?? false,
    'brandImpersonationMismatch',
  );
  const unsolicitedArchiveOrMacro = toBoolField(
    intake.unsolicitedArchiveOrMacro ?? false,
    'unsolicitedArchiveOrMacro',
  );

  let riskPoints = 0n;
  const reasons = [];

  if (requestsLocalExecutionPreContract) {
    riskPoints += 100n;
    reasons.push('Hard reject: requests local code execution or dependency install prior to contract.');
  }
  if (pushesOffPlatformPreCall) {
    riskPoints += 100n;
    reasons.push('Hard reject: pushes off-platform messaging before verified scoping call.');
  }
  if (brandImpersonationMismatch) {
    riskPoints += 100n;
    reasons.push('Hard reject: enterprise brand claim mismatches account history or domain.');
  }
  if (unsolicitedArchiveOrMacro) {
    riskPoints += 100n;
    reasons.push('Hard reject: sends unsolicited archives, executables, or macro-enabled documents.');
  }

  if (!paymentVerified) {
    riskPoints += 50n;
    reasons.push('Payment method is unverified.');
  }
  if (totalSpendCents < CORPORATE_MIN_SPEND_CENTS) {
    riskPoints += 20n;
    reasons.push('Historical platform spend is below the $10,000.00 corporate threshold.');
  }
  if (hireRateBps < CORPORATE_MIN_HIRE_RATE_BPS) {
    riskPoints += 15n;
    reasons.push('Client hire rate is below 50.00% (5000 bps).');
  }
  if (accountAgeDays < MIN_MATURE_AGE_DAYS) {
    riskPoints += 25n;
    reasons.push('Client account age is under 30 days.');
  }
  if (verifiedReviews === 0n) {
    riskPoints += 10n;
    reasons.push('Zero verified prior contractor reviews.');
  }

  const hasHardRedFlag =
    requestsLocalExecutionPreContract ||
    pushesOffPlatformPreCall ||
    brandImpersonationMismatch ||
    unsolicitedArchiveOrMacro;

  let verdict;
  if (hasHardRedFlag || !paymentVerified || (totalSpendCents === 0n && accountAgeDays < MIN_MATURE_AGE_DAYS)) {
    verdict = 'REJECT';
  } else if (
    paymentVerified &&
    totalSpendCents >= CORPORATE_MIN_SPEND_CENTS &&
    hireRateBps >= CORPORATE_MIN_HIRE_RATE_BPS &&
    accountAgeDays >= MIN_MATURE_AGE_DAYS
  ) {
    verdict = 'APPROVE_SCOPING';
  } else {
    verdict = 'SANDBOX_ONLY';
  }

  return {
    verdict,
    riskPoints: riskPoints.toString(),
    reasons,
    requiresSandbox: verdict !== 'APPROVE_SCOPING',
  };
}

function parseCliArgs(argv) {
  const input = {};
  let inputFile = null;

  for (let i = 0; i < argv.length; i++) {
    const arg = argv[i];
    if (arg === '--input' && i + 1 < argv.length) {
      inputFile = argv[++i];
    } else if (arg === '--payment-verified' && i + 1 < argv.length) {
      input.paymentVerified = argv[++i];
    } else if (arg === '--spend-cents' && i + 1 < argv.length) {
      input.totalSpendCents = argv[++i];
    } else if (arg === '--hire-rate-bps' && i + 1 < argv.length) {
      input.hireRateBps = argv[++i];
    } else if (arg === '--age-days' && i + 1 < argv.length) {
      input.accountAgeDays = argv[++i];
    } else if (arg === '--reviews' && i + 1 < argv.length) {
      input.verifiedReviews = argv[++i];
    } else if (arg === '--local-exec') {
      input.requestsLocalExecutionPreContract = true;
    } else if (arg === '--off-platform') {
      input.pushesOffPlatformPreCall = true;
    } else if (arg === '--brand-mismatch') {
      input.brandImpersonationMismatch = true;
    } else if (arg === '--unsolicited-archive') {
      input.unsolicitedArchiveOrMacro = true;
    }
  }

  if (inputFile) {
    const parsed = JSON.parse(fs.readFileSync(path.resolve(inputFile), 'utf8'));
    return { ...parsed, ...input };
  }
  return input;
}

function main() {
  try {
    const intake = parseCliArgs(process.argv.slice(2));
    const result = scoreClientIntake(intake);
    console.log(JSON.stringify(result, null, 2));
    process.exit(result.verdict === 'REJECT' ? 2 : 0);
  } catch (err) {
    console.error(`[client-intake-shield] Error: ${err.message}`);
    process.exit(1);
  }
}

if (process.argv[1] && import.meta.url === pathToFileURL(path.resolve(process.argv[1])).href) {
  main();
}
