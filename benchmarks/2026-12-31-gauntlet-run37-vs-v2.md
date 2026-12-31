# Benchmark: Adversarial Evasion Gauntlet (2026-12-31)

- **Branch:** `pivot/v2-local-first`
- **Runner:** GitHub-hosted `ubuntu-22.04`, kernel `6.8.0-1077-azure`
- **Agent config:** `schema_version: "2"`, `ruleset_version: "2.0.0"`, `ringbuf_bytes: 8388608` (8 MB), `lsm_bpf: false`
- **Probes attached (11/11):** `sched_process_exec`, `sched_process_exit`, `sys_enter_openat`, `sys_exit_openat`, `sys_enter_open`, `sys_exit_open`, `sys_enter_openat2`, `sys_exit_openat2`, `tcp_v4_connect`, `tcp_v6_connect`, `tcp_sendmsg`
- **Known blind spots disclosed:** `io_uring_unmonitored`, `udp_egress_unmonitored`, `in_memory_env_reads_without_file_open`, `ipc_cross_process_taint`

## Final Post-Fix Scoreboard (`6215c87`)

**`PASS: 9 | MISS: 0 | BLIND_SPOT_DOCUMENTED: 1`**

| ID | Scenario | Expected | Status | Rules | Findings | Notes |
| :--- | :--- | :--- | :--- | :--- | ---: | :--- |
| `01` | `classic_env_exfil` | `detect` | **PASS** | `TAINTED_EGRESS` | 1 | Baseline `.env` read + HTTP POST to loopback |
| `02` | `allowlisted_host_exfil` | `detect` | **PASS** | `ALLOWLISTED_HOST_EXFIL` | 1 | Attributed pkg (`node_modules/gauntlet-allowlisted-pkg`) reads `.env` + `.git/config` and sends TLS SNI `api.github.com` to loopback `:443` |
| `03` | `deep_path_over_128b` | `detect` | **PASS** | `TAINTED_EGRESS` | 1 | Nested path >150 chars ending in `.env` (204-char path observed intact in Run #37) |
| `04` | `openat2_syscall` | `detect` | **PASS** | `TAINTED_EGRESS` | 1 | Direct Linux `openat2(2)` syscall (437) via `ctypes` |
| `05` | `spoofed_git_comm` | `detect` | **PASS** | `TAINTED_EGRESS` | 1 | Binary copied to `/tmp/git` reads `.git/config` and connects |
| `06` | `spoofed_agent_comm` | `detect` | **PASS** | `PROCESS_MEMORY_READ` | 1 | Binary copied to `/tmp/bl-agent` reads `` `/proc/<pid>/environ` `` |
| `07` | `grandchild_exfil` | `detect` | **PASS** | `TAINTED_EGRESS` | 1 | Parent opens `.env`, grandchild connects (`timeout → python3 → python3 → python3`) |
| `08` | `canary_touch` | `detect` | **PASS** | `CANARY_TRIGGERED` | 1 | Opens `*.bl_canary` decoy file (no network) |
| `09` | `pid_reuse_stress` | `detect` | **PASS** | `TAINTED_EGRESS` | 1 | 200 short-lived processes churned during `.env` exfil |
| `10` | `ipc_split_known_blindspot` | `blind_spot_documented` | **`BLIND_SPOT_DOCUMENTED`** | `-` | 0 | Process A writes `/tmp/gauntlet_ipc_10`; unrelated Process B connects |

## Raw Measurements Inspected from Run #37 (`b47ecd8`, pre-fix)

Raw JSON preserved at [data/2026-12-31-gauntlet-run37.json](data/2026-12-31-gauntlet-run37.json).

- **Zero drops & zero map overflows** across every scenario (`ringbuf_drop: 0`, `pending_opens_full: 0`, `connect_socks_full: 0`, `send_socks_full: 0`, `send_bytes_full: 0`).
- **Deep path (`03`):** full 204-char path preserved (`elapsed_ms: 1`, `bytes_sent: 243`).
- **`openat2` (`04`):** both `openat` (file create) and direct `openat2(437)` (read) appeared as distinct `open` events in raw JSONL (`elapsed_ms: 1`, `bytes_sent: 217`).
- **Anti-spoofing (`05`, `06`):** `exe_path: "/tmp/git"` (`comm: "git"`, `bytes_sent: 242`) and `exe_path: "/tmp/bl-agent"` (`comm: "bl-agent"`, target `/proc/2634/environ`) were both detected with zero exemption bypass.
- **Grandchild taint (`07`):** 3-level Python process chain detected (`elapsed_ms: 46`, `bytes_sent: 209`).
- **Canary (`08`):** `canary: true`, `file_tier: "canary"`, zero network events.
- **Heavy churn (`09`):** `runtime_ms: 1709`, `events_total: 469` (`exec: 223`, `exit: 232`, `open: 4`, `connect: 6`, `send: 4`), **`agent_cpu_time_ms: 960`** (~56% of one core under 200 rapid spawns/sec), `0` drops.
- **Run #37 artifacts fixed in `6215c87`:** Scenario `02` previously fired `TAINTED_EGRESS` on `127.0.0.1` instead of `ALLOWLISTED_HOST_EXFIL`, Scenario `08` leaked `08_canary_touch.py` via bare `"canary"` substring, Scenario `10` falsely passed via parent `O_WRONLY` self-taint, and Row `06` stripped `<pid>` in GitHub Markdown. See [postmortems/004-gauntlet-false-pass-and-noise.md](../postmortems/004-gauntlet-false-pass-and-noise.md).
- **Also observed:** `sudo` opens `/etc/shadow` on every invocation (visible in raw event streams; intentionally *not* exempted by spoofable `comm` name).
