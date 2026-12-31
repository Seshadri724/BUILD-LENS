# BuildLens Postmortems

Blameless, factual incident and engineering failure reports. Every postmortem records exact root cause, impact, fix commit, and preventative guardrail.

| ID | Date | Title | Severity | Status |
| :--- | :--- | :--- | :--- | :--- |
| [001](001-uncommitted-phase2-4-sprawl.md) | 2026-12-31 | Uncommitted Phase 2–4 SaaS sprawl & unsafe host detonation | High (process/security) | Archived (`7417ba7`) |
| [002](002-sudo-0600-permission-denied.md) | 2026-12-31 | `0o600` root-owned event files broke non-root scoring (Run #35) | High (CI/functional) | Fixed (`eae6eef`) |
| [003](003-gauntlet-40min-hang.md) | 2026-12-31 | Adversarial gauntlet hung CI for 40m 30s (Run #36) | Medium (CI/cost) | Fixed (`b47ecd8`) |
| [004](004-gauntlet-false-pass-and-noise.md) | 2026-12-31 | False `PASS` on documented IPC blind spot & bare `canary` noise (Run #37) | High (integrity/accuracy) | Fixed (`6215c87`) |
| [005](005-fp-validation-bugs-and-install-egress-ux.md) | 2026-12-31 | Broken `fp-validation` harness, `express-npm` `rc=1`, & `INSTALL_SCRIPT_EGRESS` UX (`52949442262`) | Medium (validation/UX) | Fixed |
| [006](006-cp03-compare-block-timeout-and-ux-bugs.md) | 2026-12-31 | `cp03-compare` `harden-runner-block` timeout & UX/redaction bugs (`52949442154`) | Low–Medium (benchmark/UX) | Fixed (awaiting CI; `cimon` SHA pin deferred) |
