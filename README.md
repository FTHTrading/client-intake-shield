# Client Intake Shield

Zero-trust client intake vetting, deterministic integer-only risk scoring, and zero-execution static pre-flight repository malware scanner maintained by **UnyKorn LLC / FTH Trading**.

## Why This Exists

Remote engineers in FinTech, AI, and Web3 are routinely targeted by fake-recruiter campaigns ("Contagious Interview") that lure contractors into cloning and running trojanized trial repositories—often hiding payloads inside `package.json` lifecycle scripts, `vite.config.*`, `tailwind.config.*`, `.vscode/tasks.json`, or HTML guides.

`client-intake-shield` enforces two hard pre-contract gates:
1. **Deterministic Client Vetting (`src/intake-score.mjs`):** Scores prospective client accounts using **integer-only arithmetic** (`BigInt` USD cents and basis points—zero floating-point math) and enforces automatic rejection on pre-contract local-execution demands or brand-impersonation mismatches.
2. **Zero-Execution Pre-Flight Repo Scanner (`src/scan-repo.mjs`):** Inspects cloned files statically before `npm install`, build tools, or IDE tasks ever run.

## Quickstart

Requires Node.js `>= 20.0.0` (zero third-party runtime dependencies).

```bash
# Run unit tests
npm test

# Self-scan repository source, docs, and sandbox scripts
npm run scan:self

# Static scan an untrusted repository directory (read-only)
node src/scan-repo.mjs /path/to/untrusted-repo

# Score a prospective client intake record
node src/intake-score.mjs --payment-verified true --spend-cents 2500000 --hire-rate-bps 7500 --age-days 365 --reviews 8
```

## Scanner Rules (`src/scan-repo.mjs`)

| Rule ID | Severity | Detection Target |
|---|---|---|
| `CI-001` | `CRITICAL` | Dangerous `package.json` lifecycle scripts (`preinstall`/`postinstall`/`prepare`) or `child_process` primitives inside build/IDE configs |
| `CI-002` | `CRITICAL` | Dynamic code execution combined with base64/hex/charCode obfuscation in JS/TS/HTML/config files |
| `CI-003` | `HIGH` | Outbound network calls (`fetch`, `http.get`, `axios`, `WebSocket`) inside build, style, or IDE config files |
| `CI-004` | `HIGH` | Hidden Unicode BiDi or zero-width Trojan Source characters |
| `CI-005` | `HIGH` | Credential, SSH key, AWS, browser profile, or wallet path harvesting strings |
| `CI-006` | `MEDIUM` | Oversized single-line blobs (`> 2000` chars) concealing off-screen payloads |

## Isolated Sandbox Inspection (`sandbox/`)

When a client passes vetting and contract execution, inspect third-party code inside an offline (`--network none`), read-only, non-root Docker container:

- Windows PowerShell: `./sandbox/review.ps1 -RepoPath C:\path\to\repo`
- Linux/macOS: `./sandbox/review.sh /path/to/repo`

## Documentation

- [Corporate Zero-Trust Client Intake Policy](docs/CLIENT_INTAKE_POLICY.md)
- [Anonymized Containment Case Study](docs/CASE_STUDY_CONTAINMENT.md)
- [Security Policy](SECURITY.md)

## License

Copyright (c) 2026 UnyKorn LLC / FTH Trading All rights reserved, see [LICENSE](LICENSE).
