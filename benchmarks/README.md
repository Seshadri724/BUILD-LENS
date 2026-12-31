# BuildLens Benchmarks

Empirical, reproducible measurements only. No projected numbers, no synthetic pass rates presented as real-world accuracy, and failed/aborted installs are always explicitly excluded.

## Reports

| Date | Report | Environment | Key Finding |
| :--- | :--- | :--- | :--- |
| 2026-12-31 | [CP-0.3 4-Way Compare Run `52958950207`](2026-12-31-cp03-compare-run52958950207.md) *(latest)* | `ubuntu-22.04` (`6.8.0-1077-azure`) | **5/5 legs PASS**: Harden-Runner block stopped `httpbin.org` (`unknown`) but missed TLS SNI `api.github.com`; Cimon flagged `15` unknown `registry.npmjs.org` events; BuildLens caught both (`telemetry-helper@2.4.1` + `ALLOWLISTED_HOST_EXFIL` `api.github.com`, `0` registry noise, `0` drops) |
| 2026-12-31 | [CP-0.3 4-Way Compare Run `52949442154`](2026-12-31-cp03-compare-run52949442154.md) *(prior)* | `ubuntu-22.04` (`6.8.0-1077-azure`) | Partial (4/5 legs; `harden-runner-block` timed out at `10m0s`) |
| 2026-12-31 | [Gauntlet Run #37 & post-fix (`6215c87`)](2026-12-31-gauntlet-run37-vs-v2.md) | `ubuntu-22.04` (`6.8.0-1077-azure`) | **`PASS: 9 \| MISS: 0 \| BLIND_SPOT_DOCUMENTED: 1`**; `lsm_bpf: false`; 0 drops/overflows |
| 2026-12-31 | [FP Validation Run `52952950059`](2026-12-31-fp-validation-run52952950059.md) *(latest)* | `ubuntu-24.04` (`7.0.0-1020-azure` & `7.0.0-1018-aws`) | **7/7 valid (`rc=0`)**; **0/7** critical/high FPs; **2/7 (28.6%)** `medium` `notice` (`puppeteer`, `@prisma/engines`); **0/1,327 drops**; **`lsm_bpf: true`** |
| 2026-12-31 | [FP Validation Run `52949442262`](2026-12-31-fp-validation-run52949442262.md) *(prior)* | `ubuntu-24.04` (`7.0.0-1020-azure` & `7.0.0-1018-aws`) | **0/6** critical FPs; **2/6 (33%)** `high` `INSTALL_SCRIPT_EGRESS` FPs; `express-npm` excluded (`rc=1`) |

## Prior Competitive Benchmark

- [../harden-runner-comparison.md](../harden-runner-comparison.md) — CP-0.3 comparison vs. StepSecurity Harden-Runner v2.21.1 (runs #1–#3, `ubuntu-22.04`, pre-v2).

## Raw Data

- [data/2026-12-31-gauntlet-run37.json](data/2026-12-31-gauntlet-run37.json) — raw JSON from Run #37 (`b47ecd8`, **pre-fix**; see postmortem `004` for why Scenario `10` falsely reported `PASS` in that run).
