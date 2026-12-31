# Security Policy

## Supported Versions

| Version | Support Status |
| :--- | :--- |
| `v2.x` | Supported — security fixes and runtime ruleset updates |
| `v1.x` | Security fixes only (upgrade to `v2.x` recommended) |
| `v0.x` | End of life — no longer maintained |

## Reporting a Vulnerability

Do **not** open a public GitHub issue for security vulnerabilities.

Report vulnerabilities privately through **GitHub Security Advisories** for this repository (`Security` → `Advisories` → `Report a vulnerability`).

- **Triage SLA:** initial acknowledgment and triage within **48 hours**.
- **Include:** affected version/tag, kernel version (`uname -r`), minimal reproduction steps, and impact (e.g., evasion, privilege escalation, secret leakage, or denial of service).
- **Disclosure:** we coordinate fixes and release advisories before publishing technical details.

## Root & eBPF Threat Model

BuildLens runs `bl-agent` with `sudo -n` on Linux CI runners because loading eBPF programs, reading `/sys/kernel/btf/vmlinux`, and opening `AF_PACKET` sockets for DNS/TLS-SNI observation require elevated capabilities (`CAP_BPF`, `CAP_PERFMON`, `CAP_NET_ADMIN` / `CAP_NET_RAW`).

### Security Boundaries & Assumptions

- **Trusted runner kernel and root:** BuildLens protects CI builds against untrusted dependencies, install scripts, and prompt-injected coding agents executing inside the job. An attacker who already holds root privileges or kernel code execution on the runner can unload, tamper with, or bypass any in-host eBPF monitor.
- **Fail-open observability vs. silent blindness:** Missing BTF, verifier rejection, missing `.sha256` / stats files, or mid-run `kill -9` of `bl-agent` never break the user's build, and must mark the manifest `status: "degraded"` so an unmonitored run is never reported as `clean`.
- **Structural separation of enforce-audit:** The optional cgroup hook lives in a separate BPF object (`pkg/agent/bpf/enforce.bpf.c`) loaded only under `-enforce audit`. Every verdict in `audit_connect` returns `1` (allow), so verifier or attach failures cannot disturb observation or break builds.
- **Ring-buffer overflow accounting:** Kernel ring-buffer drops are counted in `drop_stats` (and `enforce_drop_stats`) and force `agent_health.degraded = true` and `status = "degraded"`.
- **Executable identity vs. spoofable `comm`:** Process names (`comm`) are attacker-controllable (e.g., copying a helper to `/tmp/git` or `/tmp/bl-agent`). Evasion regression scenarios live in `gauntlet/` and drive hardening toward resolved executable identity (`exe_path`, `exe_inode`, `exe_dev`) and `(pid, start_ns)` tracking.
- **Binary integrity:** Release tags ship `SHA256SUMS`, `bl-agent-linux-amd64.sha256`, and Sigstore cosign keyless bundles generated via OIDC (`id-token: write`).

### Explicit Non-Goals & Known Blind Spots

- **Split-process filesystem IPC:** Process A reading a secret file and writing it to a temp file that unrelated Process B later exfiltrates (`gauntlet/payloads/10_ipc_split_known_blindspot.py`).
- **Pure in-memory `process.env` reads:** Secrets already present in a process's environment require no `openat` syscall; BuildLens mitigates this heuristically by recording sensitive variable *names* (never values) at `exec` for `ENV_EXFIL`.
- **Non-Linux runners and kernels without BTF:** Operate in fail-open `degraded` mode.
- **Shared-host / runner-escape threats:** Out of scope for a single-job runtime monitor.

## Auditing BuildLens in 5 Minutes

You can verify BuildLens's kernel footprint, procfs access, zero-payload invariant, and network surface directly from source in under five minutes.

### 1. Kernel Probe Hooks (`pkg/agent/bpf/probes.bpf.c` & `enforce.bpf.c`)

`pkg/agent/bpf/probes.bpf.c` attaches only read-only observation hooks (8 MB `events` ring buffer, 256-byte `MAX_PATH_LEN` via per-CPU `open_scratch`, 8-slot `drop_stats` map):

- `SEC("tp/sched/sched_process_exec")` — process exec metadata (`pid`, `ppid`, `start_ns`, `comm`)
- `SEC("tp/sched/sched_process_exit")` — process exit (`EVT_EXIT`) and per-TID map cleanup
- `SEC("tracepoint/syscalls/sys_enter_open")` / `SEC("tracepoint/syscalls/sys_exit_open")` — legacy `open(2)` sensitive path filter
- `SEC("tracepoint/syscalls/sys_enter_openat")` / `SEC("tracepoint/syscalls/sys_exit_openat")` — `openat(2)` sensitive path filter (drops non-sensitive opens in-kernel before reserving ring-buffer space; matches credential paths plus `bl_canary` / `canary`)
- `SEC("tracepoint/syscalls/sys_enter_openat2")` / `SEC("tracepoint/syscalls/sys_exit_openat2")` — `openat2(2)` sensitive path filter
- `SEC("kprobe/tcp_v4_connect")` / `SEC("kretprobe/tcp_v4_connect")` — IPv4 connect endpoints
- `SEC("kprobe/tcp_v6_connect")` / `SEC("kretprobe/tcp_v6_connect")` — IPv6 connect endpoints
- `SEC("kprobe/tcp_sendmsg")` / `SEC("kretprobe/tcp_sendmsg")` — per-flow accepted byte count (`ret` only)

Optional audit-only object `pkg/agent/bpf/enforce.bpf.c` (only loaded with `-enforce audit`):

- `SEC("cgroup/connect4")` / `SEC("cgroup/connect6")` — logs `EVT_WOULDBLOCK` and unconditionally returns `1` (allow)

```bash
grep -n 'SEC(' pkg/agent/bpf/probes.bpf.c pkg/agent/bpf/enforce.bpf.c
```

### 2. `/proc` Reads (`pkg/agent/proc_linux.go` & `pkg/agent/agent.go`)

Every procfs read in the agent is confined to these files:

- `pkg/agent/proc_linux.go`:
  - `/proc/<pid>/cmdline` (`ReadProcessCmdline`) — argv string for attribution
  - `/proc/<pid>/cwd` (`ReadProcessCwd`) — working directory symlink for attribution
  - `/proc/<pid>/exe` (`ReadProcessExeMeta`) — resolved executable path, device, and inode (prevents `comm` spoofing)
  - `/proc/<pid>/environ` (`ReadProcessEnvMeta` / `ReadProcessEnvNames`) — **names only** (each entry is truncated at the first `=`; secret values are discarded immediately; only the non-secret `BUILDLENS_TOOL_CALL_ID` span identifier is extracted)
  - `/proc/sys/kernel/osrelease` (`ReadKernelVersion`) — kernel version string for run health metadata
  - `/proc/<pid>/stat` (`ReadProcessCPUTimeMs`) — agent CPU accounting
- `pkg/agent/agent.go`:
  - `/proc/self/cgroup` (`JobCgroupPath`) — scopes the optional audit hook to the current job cgroup only (never the machine root)

```bash
grep -rn '/proc/' pkg/ cmd/
```

### 3. Zero-Payload Invariant

BuildLens **never** captures, stores, logs, or transmits secret values, file contents, or network request/response bodies:

- `probes.bpf.c` never reads file buffers or `msghdr`/`iovec` payloads — only pathnames, socket addresses/ports, and `tcp_sendmsg`'s integer return value.
- `ReadProcessEnvMeta` / `ReadProcessEnvNames` in `pkg/agent/proc_linux.go` keep only bytes before `=` (plus the non-secret `BUILDLENS_TOOL_CALL_ID` span identifier); secret values are never materialized.
- `pkg/agent/dns_linux.go` and `pkg/agent/sni_linux.go` attach kernel socket filters (`AF_PACKET` + `SO_ATTACH_FILTER`) and extract only DNS answer hostnames/IPs and TLS ClientHello SNI hostnames — never TLS ciphertext or HTTP bodies.
- `schema/digest-v1.schema.json` enforces `additionalProperties: false` so repo names, file paths, SHAs, usernames, and command lines cannot enter aggregatable behavior digests.

### 4. Outbound Network Surfaces (Zero Phone-Home)

BuildLens performs **zero phone-home**, zero usage telemetry, and zero external API calls by default. Outbound network traffic occurs **only** when explicitly opted in by workflow configuration:

- **`upload-sarif: 'true'`** (`action/post.js` `uploadSarif`) — sends the gzipped SARIF report to `${GITHUB_API_URL}/repos/${GITHUB_REPOSITORY}/code-scanning/sarifs` using the caller's token.
- **`otlp-endpoint`** (opt-in) — exports OpenTelemetry runtime spans/events strictly to the user-configured collector URL; disabled when unset.

```bash
grep -rnE 'http\.|https\.|fetch\(|net\.Dial' pkg/ cmd/ action/
```
