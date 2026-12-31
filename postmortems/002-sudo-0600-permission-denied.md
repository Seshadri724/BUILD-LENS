# Postmortem 002: `0o600` Root-Owned Event Files Broke Non-Root Scoring

- **Date:** 2026-12-31
- **Affected run:** `agent-ci` Run `#35` (`9f677b9`)
- **Fix commit:** `eae6eef`

## Impact

5/6 jobs passed (`Cross-Platform Unit Tests`, `Schema & Ruleset Version Consistency`, `ubuntu-22.04` & `ubuntu-24.04` eBPF builds, `Chaos & Fail-Open`). `Live eBPF Capture & Action Integration` failed at Step B with:

```json
"status": "degraded",
"degraded_reason": "event_file_error: open /tmp/live-agent-events.jsonl: permission denied"
```

(BuildLens properly refused to report `clean` — fail-safe behavior worked as designed.)

## Root cause

As part of v2 confidentiality hardening, `pkg/agent/agent_linux.go` tightened artifact creation from default umask to `0o600` / `0o700`. Because `bl-agent record` runs under `sudo -n` (effective UID `0`), every file it created (`events.jsonl`, `agent-stats.json`, `agent.heartbeat`, `.ready`, `.done`) was owned by `root:root` mode `0o600`, locking out the non-root `runner` user executing `bl-agent score` / `action/post.js`.

## Fix

- Added pure, unit-tested `ParseSudoOwner(uidStr, gidStr)` in `pkg/agent/agent.go` (rejects invalid, negative, or root UID `0`).
- Added `writeFilePrivate` / `mkdirPrivate` / `chownFileToSudoCaller` in `pkg/agent/agent_linux.go` to retain mode `0o600` (`0o700` on newly created dirs only — never touching pre-existing `/tmp`) while transferring ownership to `SUDO_UID:SUDO_GID`.

## Verification

Run `#36` (`eae6eef`) passed Step A, Step B, and Step C live on Linux.
