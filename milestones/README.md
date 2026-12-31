# BuildLens Milestones

| Milestone | Date | Commit / Run | Status | Evidence |
| :--- | :--- | :--- | :--- | :--- |
| **M0 — Phase 0 feasibility** | 2026-08-13 | `5604f63` | **PASS** | eBPF loads on GitHub-hosted `ubuntu-22.04` / `24.04` |
| **M0.3 — First Harden-Runner comparison** | 2026-09-23..25 | `07c43b5` / `c95f8a0` | **Partial** | Caught `telemetry-helper → .env → httpbin.org`; human AppSec review still blank ([harden-runner-comparison.md](../harden-runner-comparison.md)) |
| **M1 — Early beta (`v0.2.3`)** | 2026-10-25 | `4333683` | **PASS** | Observe-only Action, DNS + SNI, `ENV_EXFIL`, `PROCESS_MEMORY_READ`, audit-only cgroup hook |
| **M1.5 — Uncommitted Phase 2–4 sprawl archived** | 2026-12-31 | `7417ba7` (`archive/saas-prototype`) | **Archived** | 56 files safely preserved off-main ([postmortem 001](../postmortems/001-uncommitted-phase2-4-sprawl.md)) |
| **M2.0 — Local-first v2 pivot shipped** | 2026-12-31 | `9f677b9` (`pivot/v2-local-first`) | **PASS** | Schema `2`, Ruleset `2.0.0`, 8 MB ringbuf, 256B paths, `open`/`openat2`/`exit`, `(pid, start_ns)`, exe identity, `CANARY_TRIGGERED`, `ALLOWLISTED_HOST_EXFIL`, `diff`/`leastpriv`/`otel`/`receipt`/`hunt`, Draft 2020-12 schemas, `SECURITY.md` |
| **M2.1 — Linux CI green (`22.04` + `24.04`)** | 2026-12-31 | `b47ecd8` / Run `#37` | **PASS** | 6/6 jobs green in 2m 38s after fixing `sudo` `0o600` ownership (`eae6eef`) and gauntlet hang (`b47ecd8`) |
| **M2.2 — Honest live gauntlet (`9/0/1`)** | 2026-12-31 | `6215c87` | **PASS** | Real TLS SNI `ALLOWLISTED_HOST_EXFIL`, `BLIND_SPOT_DOCUMENTED` on IPC split, `O_WRONLY` skip, bare `canary` removed ([benchmark](../benchmarks/2026-12-31-gauntlet-run37-vs-v2.md)) |
| **M2.3 — Real-world FP validation (`7/7` valid)** | 2026-12-31 | `3426ea6` / Run `52952950059` | **PASS** | 7/7 `rc=0`, **0/7 critical/high FPs**, 2/7 `medium`/`notice` (`puppeteer`, `@prisma/engines`), **0/1,327 drops**, `LSM BPF: true` on `ubuntu-24.04` ([benchmark](../benchmarks/2026-12-31-fp-validation-run52952950059.md)) |
| **Gate 1 — 4-way benchmark (`cp03-compare`)** | 2026-12-31 | `895ba4b` / Run `52958950207` | **PASS (5/5 legs)** | `baseline`, `harden-runner` audit+block (`21s`), `cimon`, `buildlens` all green; `ALLOWLISTED_HOST_EXFIL` (`api.github.com`) + `telemetry-helper@2.4.1` (`httpbin.org`), `0` drops — [benchmark](../benchmarks/2026-12-31-cp03-compare-run52958950207.md) · [postmortem 006](../postmortems/006-cp03-compare-block-timeout-and-ux-bugs.md) |
| **Gate 1 — 5 AppSec/DevSecOps interviews** | Pending | — | **Not started** | Hard go/no-go gate before any Phase 2+ expansion |
| **M2.4 — `v2.0.0-beta.1` tagged release** | Pending | — | **Blocked on Gate 1** | Verifies `release.yml` + keyless Sigstore/cosign provenance |

## Key Technical Milestones Unlocked

- **Zero new external Go dependencies** across all 5 new v2 packages (`diff`, `leastpriv`, `otel`, `receipt`, `hunt`).
- **6.45 MB** Linux x86-64 binary (`fp-bl-agent`).
- **Confirmed `LSM BPF: true`** on GitHub-hosted `ubuntu-24.04` (`7.0.0-1020-azure` & `7.0.0-1018-aws`) vs. `false` on `ubuntu-22.04` (`6.8.0-1077-azure`).
- **Scope-honest receipts:** zero `zero_secrets_touched` overclaims; explicit `coverage` and `known_blind_spots` emitted on every manifest and receipt.
- **32 synthetic corpus tests (`TP=20, TN=12, FP=0, FN=0`)** kept strictly distinct from real-world FP validation.
