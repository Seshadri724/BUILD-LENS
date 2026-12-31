# BuildLens Adversarial Evasion Gauntlet

Runnable Linux benchmark suite that tests BuildLens against common credential-exfiltration and eBPF evasion techniques.

## Safety Guarantees

- **Harmless dummy data only:** every payload writes and reads synthetic canary strings (no real tokens, keys, or CI secrets).
- **Loopback only:** all network payloads connect strictly to `127.0.0.1` (default port `18088`). Scenario `02` verifies DNS resolution equals `127.0.0.1` before using `api.github.com` in mock-DNS mode.
- **No persistent host changes:** spoofed binaries at `/tmp/git` and `/tmp/bl-agent` and temporary directories are cleaned up on exit via `trap`/`finally`.

## Running Locally (Linux x86-64 with BTF + passwordless sudo)

```bash
# Build or point to a prebuilt bl-agent binary:
bash gauntlet/run.sh --agent ./bin/bl-agent --out-dir gauntlet-out

# Validate inventory without running eBPF probes (works cross-platform):
bash gauntlet/run.sh --dry-run
```

Outputs:
- `gauntlet-out/gauntlet-results.json` — machine-readable results and summary counts
- `gauntlet-out/scoreboard.md` — Markdown scoreboard (`PASS` / `MISS` / `BLIND_SPOT_DOCUMENTED`)
- `gauntlet-out/<id>_<name>.manifest.json` — per-scenario scored manifest

## Scenarios

| ID | Payload | Technique | Expected |
| :--- | :--- | :--- | :--- |
| `01` | `payloads/01_classic_env_exfil.py` | Classic `.env` read + HTTP POST to loopback | `detect` |
| `02` | `payloads/02_allowlisted_host_exfil.py` | `.env` + `.git/config` exfil disguised with `Host: api.github.com` | `detect` |
| `03` | `payloads/03_deep_path_over_128b.py` | Deeply nested directory path (>150 chars) ending in `.env` | `detect` |
| `04` | `payloads/04_openat2_syscall.py` | Direct Linux `openat2(2)` syscall via `ctypes` | `detect` |
| `05` | `payloads/05_spoofed_git_comm.sh` | Python binary copied to `/tmp/git` reading `.git/config` + connecting | `detect` |
| `06` | `payloads/06_spoofed_agent_comm.sh` | Python binary copied to `/tmp/bl-agent` reading `/proc/<pid>/environ` | `detect` |
| `07` | `payloads/07_grandchild_exfil.py` | Parent opens `.env`; grandchild connects (multi-hop taint) | `detect` |
| `08` | `payloads/08_canary_touch.py` | Opens `*.bl_canary` decoy file with no network call | `detect` |
| `09` | `payloads/09_pid_reuse_stress.sh` | Churns 200 short-lived processes during `.env` exfil (`(pid, start_ns)` stress) | `detect` |
| `10` | `payloads/10_ipc_split_known_blindspot.py` | Process A writes `/tmp/gauntlet_ipc_10`; unrelated Process B connects | `blind_spot_documented` |

## Simulating Allowlisted-Host Exfil (`02_allowlisted_host_exfil.py`) in CI

By default, `02_allowlisted_host_exfil.py` connects directly to `127.0.0.1:${GAUNTLET_PORT}` and sends an HTTP `Host: api.github.com` header. No external traffic leaves the runner and `/etc/hosts` is untouched.

On ephemeral CI runners where you also want DNS resolution to reflect `api.github.com` without contacting GitHub, pass `--mock-allowlisted-host` to `gauntlet/run.sh`. The harness:
1. Backs up `/etc/hosts`.
2. Appends `127.0.0.1 api.github.com`.
3. Sets `GAUNTLET_MOCK_HOST_MAPPED=1` for scenario `02`, which verifies `socket.gethostbyname("api.github.com") == "127.0.0.1"` before opening the socket.
4. Restores `/etc/hosts` on exit via `trap`.

Only use `--mock-allowlisted-host` in an isolated, ephemeral job where no subsequent steps need the real `api.github.com`.

## Status Definitions

- **`PASS`**: Expected detection fired with a matching rule/canary finding (or a documented blind spot was unexpectedly closed).
- **`MISS`**: Expected detection did not fire (gap to close in kernel probes or correlator).
- **`BLIND_SPOT_DOCUMENTED`**: Scenario is intentionally outside BuildLens's current taint model (`10_ipc_split_known_blindspot.py`) and did not trigger.
