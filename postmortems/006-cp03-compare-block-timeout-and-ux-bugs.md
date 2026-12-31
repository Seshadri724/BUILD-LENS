# Postmortem 006 — `cp03-compare` `harden-runner-block` Timeout & UX/Redaction Bugs (`52949442154`)

- **Date:** 2026-12-31
- **Status:** Closed — verified in Run [`52958950207`](https://github.com/Seshadri724/BUILD-LENS/actions/runs/52958950207) (`895ba4b`, 6/6 jobs green); `cimon-action` SHA pin remains a merge-time TODO pending approval to query Cycode's repo.
- **Severity:** Low–Medium (benchmark completeness & summary UX)

## What Happened

During `cp03-compare #5` (`bbcacff`), 5 of 6 jobs succeeded (`build-agent`, `baseline`, `harden-runner`, `cimon`, `buildlens`), while `harden-runner-block` stalled until its `10m0s` job timeout (total run duration `15m 9s`, job status `Cancelled`). The `buildlens` job succeeded in `13s` and detected both the `telemetry-helper@2.4.1` exfil and the allowlisted-host sim, but exposed 4 minor defects.

## Root Causes

1. **`harden-runner-block` incomplete allowlist (`.github/workflows/cp03-compare.yml:206-210`):**
   Only `api.github.com:443`, `github.com:443`, `objects.githubusercontent.com:443`, and `registry.npmjs.org:443` were allowed. Both `harden-runner` audit and `buildlens` recorded required runner/action endpoints that were missing: `release-assets.githubusercontent.com:443` (called by `actions/setup-node`) and `results-receiver.actions.githubusercontent.com:443` (called by `Runner.Worker`). Blocking those likely triggered retry loops until timeout.
2. **`npm uninstall unknown` in SARIF summary (`pkg/sarif/sarif.go:327`):**
   `triage.Render` (`pkg/triage/narrative.go:131`) already handles `pkg.IsUnknown()` with `"Identify the responsible dependency..."`, but `RenderSummary` fell straight into `npm uninstall <pkg.Name> && npm install --package-lock-only` when `pkg.IsUnknown()`.
3. **Over-redaction of ordinary 20+ char path/filename tokens (`pkg/correlate/correlate.go:1544-1575`):**
   `isHighEntropyToken` only exempts lowercase+hyphen kebab-case (`hasLower && !hasUpper && !hasDigit && !strings.ContainsAny(tok, "_+=")`) and skips snake_case or lowercase+digit+hyphen identifiers, causing `gauntlet-02-p9mund8m` and `02_allowlisted_host_exfil` to be masked as `***` in summaries (while the raw path `/tmp/gauntlet-02-p9mund8m/.git/config` appeared unredacted in the workflow annotation).
4. **Step marker & sim fidelity:**
   - `action/main.js:89` writes `process.env.GITHUB_ACTION || 'buildlens'`, which resolves to `__self` inside the first composite/local step (`Step: __self`).
   - `.github/workflows/cp03-compare.yml` still runs `02_allowlisted_host_exfil.py` over plain HTTP loopback (`127.0.0.1`, `unknown`) rather than the attributed TLS SNI fixture used in gauntlet `02` (so it does not exercise `ALLOWLISTED_HOST_EXFIL`).
   - `CycodeLabs/cimon-action@v1` is still on a floating tag rather than a pinned 40-char commit SHA (pending explicit approval before querying Cycode's repo).

## Impact

- `harden-runner-block` did not produce a result in Run `52949442154` (5/6 jobs completed).
- No loss of detection accuracy or coverage on `buildlens` (`0` dropped events, `heartbeat_verified: true`).
- Minor credibility drag on Finding 1's `Recommended Action: npm uninstall unknown`, `***` masking on benign filenames, and `Step: __self` — all important to tidy before sending live screenshots to external AppSec reviewers.

## Remediation Checklist

- [x] Add `release-assets.githubusercontent.com:443` and `results-receiver.actions.githubusercontent.com:443` to `harden-runner-block`, lower job `timeout-minutes: 4`, and wrap `npm ci` in `timeout-minutes: 2` + `timeout 60`.
- [x] Guard `pkg.IsUnknown()` in `pkg/sarif/sarif.go` (`RenderSummary` and `advice`) to match `pkg/triage/narrative.go:131`.
- [x] Refine `isHighEntropyToken` in `pkg/correlate/correlate.go` via `isReadableIdentifier` (exempts readable kebab/snake_case phrases like `02_allowlisted_host_exfil` while keeping mixed alphanumeric tokens like `gauntlet-02-p9mund8m` redacted), and scrub `Path`, `ProcessChain`, and `Agent` in `cmd/bl-agent/main.go` workflow annotations for consistency.
- [x] Map `GITHUB_ACTION === '__self'` to `GITHUB_JOB || 'buildlens'` in `action/main.js` (`resolveStepName`, unit-tested in `action/main.test.js`).
- [x] Upgrade `cp03-compare.yml` loopback sim via `spike/fixtures/cp03-sim.sh` to TLS SNI `:443` (`api.github.com`) + `node_modules/gauntlet-allowlisted-pkg` so `ALLOWLISTED_HOST_EXFIL` is exercised identically to gauntlet `02` (with plain HTTP fallback).
- [ ] Pin `CycodeLabs/cimon-action` to a 40-char commit SHA before merging `pivot/v2-local-first` to `master` *(deferred pending explicit approval to query Cycode's public repo)*.

## Verification (`cp03-compare #6`, Run `52958950207`, `895ba4b`)

- `harden-runner-block` succeeded in **`21s`** (`npm ci`: `1481 ms`, `rc=0`, `httpbin.org` blocked).
- `buildlens` emitted `ALLOWLISTED_HOST_EXFIL` on `gauntlet-allowlisted-pkg` → `api.github.com` (`127.0.0.1:443`, `841 B`, `2 ms`) with `Step: buildlens`, readable `02_allowlisted_host_exfil.py`, zero `npm uninstall unknown`, and identical summary/annotation paths.
- Two tiny non-blocking polish items noted in [benchmark](../benchmarks/2026-12-31-cp03-compare-run52958950207.md) (`lifecycle: build` matched repo path `BUILD-LENS`, and `triage.Render` uses a brief fallback for `ALLOWLISTED_HOST_EXFIL`).
