# BuildLens v2 early beta contract

BuildLens v2 is a **local-first, zero-custody, observe-only** runtime diff and evidence tool for Linux GitHub Actions. Findings are correlated kernel evidence — not proof that file contents were read or transmitted.

## Supported scope

- GitHub Actions on Linux x86-64 with kernel BTF (`/sys/kernel/btf/vmlinux`) and passwordless `sudo -n`. CI builds and tests both `ubuntu-22.04` and `ubuntu-24.04`.
- Attribution lockfiles: `package-lock.json`, `pnpm-lock.yaml`, `yarn.lock`, `uv.lock`, `poetry.lock`, and `requirements.txt`.
- Modes: `observe` (default) and `audit` (appends aggregate egress records on clean runs; never blocks traffic). The optional cgroup audit hook logs `wouldblock` and always returns allow.
- Release binary integrity: tagged prebuilt binaries require a matching `.sha256` file unless `dev-unsigned: true` is set explicitly for development.

## What the agent observes

- Process `exec` and `exit` events keyed by `(pid, start_ns)`, plus `/proc/<pid>/cmdline`, `/proc/<pid>/cwd`, and resolved `/proc/<pid>/exe` metadata (`exe_path`, `exe_dev`, `exe_inode`).
- Successful `open`, `openat`, and `openat2` calls matching selected sensitive paths (up to 256 bytes via per-CPU scratch) and optional decoy canary paths (`bl_canary` / `canary-paths`).
- IPv4/IPv6 TCP connections and aggregate `tcp_sendmsg` byte counts accepted by the kernel.
- Plain UDP DNS responses and plaintext TLS ClientHello SNI when capture succeeds.
- Sensitive-looking environment variable **names** at `exec` (bytes before `=`, plus non-secret `BUILDLENS_TOOL_CALL_ID`). Secret values are never materialized.

Every manifest and receipt discloses `coverage` and `known_blind_spots`:
- `io_uring_unmonitored`
- `udp_egress_unmonitored`
- `in_memory_env_reads_without_file_open`
- `ipc_cross_process_taint`

## Data handling & confidentiality

- **Zero vendor custody / zero phone-home.** No BuildLens backend exists in v2.
- Raw events stay in a `0o700` temp dir (`0o600` files) on the runner. Set `encrypt-events-key-env` to write an AES-256-GCM `.blenc` archive for customer-owned storage and local `bl-agent hunt`.
- `buildlens-digest.json` adheres to [schema/digest-v1.schema.json](schema/digest-v1.schema.json) (`additionalProperties: false`) — no file paths, repo names, SHAs, usernames, or command lines.
- Step summaries default to `minimal` on public repos (`summary-detail: auto`), hiding raw command lines, process chains, and absolute paths. Pattern-aware redaction scrubs secret tokens before rendering verbose output.
- Opt-in outbound paths only: `upload-sarif: true` (GitHub Code Scanning) and `otlp-endpoint` (customer-configured OTLP/HTTP collector).
- `buildlens-receipt.json` is an in-toto v1 evidence receipt reporting `observed_sensitive_opens` and `known_blind_spots`; it never asserts `zero_secrets_touched`.

## Monitoring status & fail-open guarantees

- Unsupported platform, missing BTF, missing/bad `.sha256`, missing stats, missing heartbeat, `kill -9` mid-run, or any ring-buffer/map overflow marks the run `degraded` (with machine-readable `degraded_reasons`) and exits `0`.
- A `degraded` run must never be treated as `clean`.

## Before expanding production rollout

Verify the latest `agent-ci` Linux matrix (`ubuntu-22.04` and `ubuntu-24.04`), review the `gauntlet/` scoreboard, and measure false positives and overhead on your target repos via `.github/workflows/fp-validation.yml`. See [SECURITY.md](SECURITY.md) for the root/eBPF threat model and disclosure SLA.
