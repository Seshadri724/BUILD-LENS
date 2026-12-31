# Postmortem 004: False `PASS` on Known Blind Spot & Probe Noise (Run #37)

- **Date:** 2026-12-31
- **Affected run:** `agent-ci` Run `#37` (`b47ecd8`) — raw summary looked like `PASS: 10 | MISS: 0`
- **Fix commit:** `6215c87`

## How it was caught

Instead of trusting the green badge and `10/10` table, we audited the raw JSONL event streams and per-scenario manifests inside `gauntlet-scoreboard/`.

## Findings

1. **Scenario `10_ipc_split_known_blindspot` passed for the wrong reason:**
   The manifest blamed `path: "/tmp/gauntlet-10-ofvwtif7/.env"` on `--role consumer`. The Python orchestrator script created `.env` via `open(env_path, "w")` (`O_WRONLY`), which tainted the parent because `probes.bpf.c` recorded all opens regardless of access mode. Both `producer` and `consumer` inherited that taint from the orchestrator.
2. **Scenario `08_canary_touch` leaked a non-canary file into ringbuf:**
   `08_canary_touch.events.jsonl` recorded `open` events for `gauntlet/payloads/08_canary_touch.py` because `probes.bpf.c` matched the bare substring `"canary"`. Userspace `IsCanaryPath` ignored it properly, so no FP fired, but normal repo files (e.g., `canary.js`) would waste ringbuf slots.
3. **Scenario `02_allowlisted_host_exfil` only exercised `TAINTED_EGRESS` on `127.0.0.1`:**
   Without `--mock-allowlisted-host` or package attribution, `02` proved HTTP `Host: api.github.com` did not hide taint, *not* that `ALLOWLISTED_HOST_EXFIL` fired live.
4. **Markdown rendering bug in row `06`:**
   `/proc/<pid>/environ` was unescaped in the table cell, so GitHub Markdown stripped `<pid>` as an HTML tag (`/proc//environ`).

## Fix

- Updated `pkg/agent/bpf/probes.bpf.c`: dropped bare `"canary"` (retained `bl_canary` returning `2`), and skipped pure `O_WRONLY` opens (`(flags & 3) == 1`) for non-canary paths across `open`, `openat`, and `openat2` (`struct open_how.flags`, fail-safe `0` on read error).
- Updated `gauntlet/run.sh`: pre-created Scenario `10`'s `.env` *before* `bl-agent record` starts and invoked `producer`/`consumer` independently.
- Updated `gauntlet/payloads/02_allowlisted_host_exfil.py` + `run.sh`: ran inside an attributed `node_modules/gauntlet-allowlisted-pkg` dir over a temporary loopback TLS `:443` listener with ClientHello SNI `api.github.com` (zero `/etc/hosts` changes, zero external traffic).
- Backticked `` `/proc/<pid>/environ` `` in row `06`.

## Verification

Post-fix CI scoreboard (`6215c87`): **`PASS: 9 | MISS: 0 | BLIND_SPOT_DOCUMENTED: 1`**, with `02` firing `ALLOWLISTED_HOST_EXFIL`, `06` rendering `<pid>`, and `10` honestly reporting `BLIND_SPOT_DOCUMENTED`.

## Lesson

Always audit raw manifests behind suspiciously perfect test scores — especially when a documented blind spot suddenly claims `PASS`.
