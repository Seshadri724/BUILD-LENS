# Postmortem 003: Adversarial Gauntlet Hung CI for 40m 30s

- **Date:** 2026-12-31
- **Affected run:** `agent-ci` Run `#36` (`eae6eef`)
- **Fix commit:** `b47ecd8`

## Impact

Steps A, B, and C passed on Run `#36`, then Step D (`bash gauntlet/run.sh`) hung on scenario `01_classic_env_exfil` for 40m 30s before manual cancellation.

## Root cause

Three compounding omissions in `gauntlet/run.sh` and `.github/workflows/agent-ci.yml`:
1. `sudo -n "$AGENT_BIN" record` launched without `setsid`, without `</dev/null`, and without `-duration`, followed by `sudo -n kill -SIGINT -- "$agent_pid"` (single PID, not process group). On non-TTY Linux, `sudo` does not guarantee clean signal teardown of a detached child.
2. Bare `wait "$agent_pid"` had no timeout, blocking forever once `SIGINT` failed to stop capture.
3. Neither `action-integration` nor Step D set `timeout-minutes` in GitHub Actions.

## Fix

- Switched `gauntlet/run.sh` to `setsid sudo -n "$AGENT_BIN" record -duration 20s ... </dev/null` (matches Step A; guarantees self-exit within 20s).
- Wrapped payloads and `score` in `timeout 15`.
- Used `sudo -n kill -0` for root-PID liveness checks (non-root `kill -0` returns `EPERM` on a `sudo` PID) and escalated `SIGINT` → `SIGTERM` → `SIGKILL` across the process group before `wait`.
- Added live per-scenario progress logs, `timeout-minutes: 5` on Step D, and `timeout-minutes: 10` on `action-integration` (and subsequently every job in `cp03-compare.yml` and `fp-validation.yml`).

## Verification

Run `#37` (`b47ecd8`) completed **6/6 jobs green in 2m 38s**.
