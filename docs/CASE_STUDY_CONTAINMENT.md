# Anonymized Containment Case Study: Multi-Cluster Fake-Recruiter Malware Campaign

**Organization:** UnyKorn LLC / FTH Trading  
**Observation Window:** 30-day marketplace onboarding period (2026)  
**Outcome:** **Zero workstation compromise; zero credentials or wallets exposed; all 7 threat clusters contained prior to execution.**

## 1. Executive Summary

During an initial 30-day engineering onboarding period on a major freelance marketplace, automated intake monitoring and manual diligence identified a recurring pattern of social-engineered malware lures targeting blockchain and FinTech engineers (consistent with documented "Contagious Interview" tactics). Because all engagements were subjected to a strict zero-execution intake gate, **every threat was neutralized prior to local code execution**.

## 2. Anonymized Threat Cluster Matrix

| Cluster ID | Lure Vector | Observed Indicators | Containment Outcome |
|---|---|---|---|
| `Cluster-01` | Blockchain Lead Role | Job removed for Terms of Service violation; post-hoc platform malware notice issued | Zero execution; blocked |
| `Cluster-02` | AI Marketplace Engineering | Unsolicited specification PDFs paired with immediate request for engineer's private repo; job purged | Zero execution; blocked |
| `Cluster-03` | Decentralized E-Commerce | Brand-new zero-hire account; post-hoc platform malware notice issued | Zero execution; blocked |
| `Cluster-04` | Crypto Prediction Platform | Brand-new account; 8 messages stripped by platform risk filter while pushing a pre-contract repo review; client suspended after escalation | Refused local execution in writing; contained |
| `Cluster-05` | Senior Blockchain Role | Brand-new zero-hire account using templated invite; restricted by platform within 24 hours | Zero interaction beyond initial reply |
| `Cluster-06` | Institutional Digital Asset Role | Brand-new zero-review account claiming major financial brand identity; restricted by platform | Zero execution; flagged |
| `Cluster-07` | Battery Service-Record Contract | Low-hourly trial contract pushed to run a cloned front-end repository (`vite.config` / `tailwind.config` / guide HTML obfuscation patterns) | Forensics extracted read-only; repo taken down by host within 29 minutes; client later suspended |

## 3. Key Defensive Lessons

1. **Platform automated moderation lags real-time threats:** In two documented incidents (`Cluster-04` and `Cluster-07`), automated platform reviews initially dismissed reports within minutes before suspending the same accounts days later after forensic artifacts were escalated.
2. **Never trust build or style configs:** Threat actors routinely hide `child_process` execution, obfuscated `Function`/`eval` loaders, or outbound `fetch` calls inside `vite.config.*`, `tailwind.config.*`, `postcss.config.*`, or `.vscode/tasks.json`—meaning even `npm run dev` or opening a folder in an IDE with automatic tasks enabled can trigger execution.
3. **Deterministic vetting stops the funnel early:** Filtering out `$0`-spend accounts under 30 days old and rejecting any pre-contract local execution request eliminates nearly 100% of this attack surface before a repository is ever cloned.
