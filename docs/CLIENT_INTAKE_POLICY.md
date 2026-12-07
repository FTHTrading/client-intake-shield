# Corporate Zero-Trust Client Intake Policy

**Applies To:** All engineering engagements accepted by UnyKorn LLC and FTH Trading across freelance marketplaces and direct B2B channels.

## 1. Mandatory Pre-Contract Screening Gates

Every prospective client account must pass deterministic vetting before any codebase is inspected or any local tooling is invoked:

| Tier | Criteria (Integer Accounting) | Action |
|---|---|---|
| **Corporate Baseline (`APPROVE_SCOPING`)** | Payment Verified + `>= $10,000.00` (`1,000,000` cents) historical spend + `>= 50.00%` (`5000` bps) hire rate + `>= 30` days account age | Proceed to live video/scoping call and written milestone SOW |
| **Conditional (`SANDBOX_ONLY`)** | Payment Verified + no hard red flags, below corporate baseline | Require live identity/company verification + read-only browser/sandbox inspection only |
| **Hard Rejection (`REJECT`)** | Any disqualifier below, unverified payment, or `$0` spend with `< 30` days age | Decline and report via platform Trust & Safety |

## 2. Automatic Disqualifiers

1. **Pre-Contract Execution Pressure:** Asking the engineer to run `npm install`, `yarn`, `pnpm`, `python`, `cargo`, Docker, or a "quick trial build" before an executed contract and funded milestone exist.
2. **Off-Platform Migration Prior to Scoping:** Pushing immediate migration to encrypted consumer chat apps or external scheduling executables prior to initial platform verification.
3. **Brand Impersonation Mismatch:** Claiming to represent a known financial institution or enterprise while operating from an unverified, brand-new account with zero history.
4. **Unsolicited Archives or Obfuscated Specs:** Sending unsolicited `.zip`/`.rar` archives, macro-enabled documents, or HTML/config files with off-screen whitespace padding.

## 3. Code Review Containment Standard

- Phase 1 inspection occurs **in the browser** or via `intake-scan` (`src/scan-repo.mjs`) with zero package installation and zero IDE auto-tasks enabled.
- Phase 2 inspection (only after contract execution) runs inside an offline (`--network none`), read-only, non-root Docker container (`sandbox/Dockerfile`).
- All financial, settlement, and token math delivered to clients enforces **integer-only arithmetic** (`BigInt` / `uint256` / `u128`) and non-custodial software boundaries.
