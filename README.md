# BuildLens

**Local-first runtime diff, secret least-privilege, and credential-exfiltration proof for CI dependencies and AI coding agents.**

BuildLens runs as the first step of a Linux CI job, attaches read-only CO-RE eBPF probes to the runner kernel, and answers three questions with **zero SaaS custody**:

1. **What changed?** Base-vs-PR dependency runtime behavior diff (`buildlens-digest.json`) — silent on clean bumps.
2. **Which secrets were over-exposed?** Step-level `env` variable *names* inherited unnecessarily, with ready-to-review least-privilege YAML recommendations (never secret values).
3. **Did untrusted code cross into credentials or an allowed host?** Package- and agent-attributed taint correlation (`TAINTED_EGRESS`, `ALLOWLISTED_HOST_EXFIL`, `CANARY_TRIGGERED`, `ENV_EXFIL`, `PROCESS_MEMORY_READ`).

No TLS interception. No proxy. No vendor backend. No phone-home.

---

## How it works

```mermaid
graph LR
    A["CI step / dependency / AI agent"] -->|"open / openat / openat2<br/>exec / exit / TCP connect"| K["CO-RE eBPF probes<br/>(8 MB ringbuf, 256B path filter)"]
    K --> C["Deterministic Correlator<br/>(pid, start_ns) + exe identity"]
    C --> D["Engines:<br/>• Taint & Canary Rules<br/>• Behavior Diff & Least-Priv<br/>• OTLP Spans & Honest Receipt"]
    D --> G["Job Summary + SARIF +<br/>Digest + Receipt + Local Hunt"]
```

- **Kernel probes (`pkg/agent/bpf/probes.bpf.c`):** capture `sched_process_exec`, `sched_process_exit`, successful `open`/`openat`/`openat2` of selected sensitive paths (plus `bl_canary`/`canary` decoys), IPv4/IPv6 `tcp_connect`, and per-flow `tcp_sendmsg` byte totals. Process identity carries `(pid, start_ns)` and resolved `/proc/<pid>/exe` metadata so exemptions never rely on spoofable `comm` names.
- **Hostnames:** resolved from plain UDP DNS answers and plaintext TLS ClientHello SNI (matched on TCP 4-tuple within a short window; conflicting names remain IPs rather than guessing).
- **Zero-payload invariant:** never reads file contents, socket payloads, or environment variable *values* — only variable names before `=` (plus the non-secret `BUILDLENS_TOOL_CALL_ID` span ID). See [SECURITY.md](SECURITY.md) for the 5-minute audit guide.
- **Zero-custody outputs:** local `buildlens-manifest.json`, `buildlens.sarif`, strictly aggregatable `buildlens-digest.json` (no paths, repo names, SHAs, or argv), and scope-honest in-toto v1 `buildlens-receipt.json` (reports `observed_sensitive_opens` and `known_blind_spots` — never claims `zero_secrets_touched`).

---

## Quick start (GitHub Actions)

```yaml
jobs:
  build:
    runs-on: ubuntu-latest
    steps:
      - uses: Seshadri724/BUILD-LENS@v2
        with:
          canary: true # optional zero-FP decoy files inside the isolated run dir
      - uses: actions/checkout@v5
      - run: npm ci && npm test
```

Opt-in extras (all off by default — nothing leaves the runner unless you enable them):

- `upload-sarif: true` — upload gzipped SARIF to GitHub Code Scanning (needs `security-events: write`).
- `otlp-endpoint: https://...` — export vendor-neutral OTLP/HTTP trace spans linking `tool_call_id → package → file_tier → dest_host` to Datadog, Splunk, Honeycomb, or your own collector.
- `base-digest: path/to/base-digest.json` — emit a PR behavior diff (silent when unchanged).
- `encrypt-events-key-env: MY_PASSPHRASE_ENV` — encrypt raw `events.jsonl` into AES-256-GCM `.blenc` for BYO-bucket incident response with `bl-agent hunt`.

If the agent cannot load (non-Linux runner, missing BTF, no passwordless `sudo`, missing/invalid `.sha256` checksum), it warns, writes a `degraded` manifest, and **exits 0**. Builds are never broken, and incomplete runs are never reported as clean.

### Runner requirements

| Requirement | Why | If missing |
|---|---|---|
| Linux x86-64 (`ubuntu-22.04` / `ubuntu-24.04` matrix in CI) | eBPF; `linux-amd64` binary only | warning, `degraded`, exit 0 |
| Kernel with BTF (`/sys/kernel/btf/vmlinux`, 5.8+) | CO-RE probes | warning, `degraded`, exit 0 |
| Passwordless `sudo -n` | loading eBPF & `AF_PACKET` sockets | warning, `degraded`, exit 0 |
| Valid `.sha256` alongside prebuilt `bl-agent` | integrity gate before `sudo` exec | warning, `degraded`, exit 0 (override only with `dev-unsigned: true`) |
| Lockfile (`package-lock.json`, `pnpm-lock.yaml`, `yarn.lock`, `uv.lock`, `poetry.lock`, `requirements.txt`) | package attribution | findings say `unknown` |

### Action inputs

| Input | Default | Description |
|---|---|---|
| `mode` | `observe` | `observe`, or `audit` to append egress observations to `.buildlens/observed.jsonl` on clean runs |
| `lockfile` | `package-lock.json` | Lockfile path for attribution |
| `allow-hosts` | `""` | Comma-separated extra hosts install scripts may contact |
| `canary` | `false` | Drop harmless decoy canary files inside the isolated run dir (`0o700`) and fire `CANARY_TRIGGERED` on access |
| `summary-detail` | `auto` | `auto` (minimal on public repos), `minimal`, or `verbose` |
| `base-digest` | `""` | Base-branch `buildlens-digest.json` for behavior diffing |
| `otlp-endpoint` | `""` | Optional OTLP/HTTP trace collector endpoint |
| `encrypt-events-key-env` | `""` | Env var holding passphrase to write `events.jsonl.blenc` (AES-256-GCM) |
| `manifest` | `buildlens-manifest.json` | Manifest JSON path (Schema v2) |
| `sarif` | `buildlens.sarif` | SARIF 2.1.0 output path |
| `digest` | `buildlens-digest.json` | Aggregatable behavior digest output path |
| `receipt` | `buildlens-receipt.json` | Scope-honest in-toto v1 evidence receipt output path |
| `dev-unsigned` | `false` | Development only: allow running prebuilt `bl-agent` without `.sha256` |
| `debug` | `false` | Verbose daemon event logging |
| `upload-sarif` | `false` | Upload SARIF to GitHub Code Scanning |
| `token` | `${{ github.token }}` | Token for SARIF upload |

**Outputs:** `manifest`, `sarif`, `digest`, `receipt`, `status` (`clean` / `findings` / `degraded`), `findings_count`, `has_behavior_diff`.

---

## CLI (`bl-agent`)

```bash
bl-agent version [-json]                               # print agent, ruleset, and schema versions
bl-agent score -in events.jsonl -out manifest.json \   # deterministic replay & scoring
  [-sarif out.sarif] [-digest-out digest.json] [-receipt-out receipt.json] \
  [-otlp-endpoint URL] [-canary-paths a,b] [-summary-detail minimal|verbose]
bl-agent diff -base base-digest.json -head pr-digest.json [-format markdown|json]
bl-agent leastpriv -manifest manifest.json [-sandbox-out srt-policy.json]
bl-agent receipt -manifest manifest.json -out receipt.json [-subject artifact] [-bypassed]
bl-agent encrypt -in events.jsonl -out events.blenc -passphrase-env KEY_VAR
bl-agent hunt -in ./archives -pkg evil-pkg -host api.github.com [-passphrase-env KEY_VAR]
bl-agent policy -in .buildlens/observed.jsonl -out .buildlens/policy.yml
```

See [quickstart.md](quickstart.md) for local walkthroughs without Linux eBPF.

---

## Rules (ruleset `2.0.0`, schema `2`)

| Rule | Severity | Trigger |
|---|---|---|
| `CANARY_TRIGGERED` | critical | Any access to an explicit decoy canary path (`bl_canary` / `canary-paths`). |
| `ALLOWLISTED_HOST_EXFIL` | critical | Tainted dependency (or AI agent subprocess) connects to an exfil-capable allowlisted platform host (`api.github.com`, gists, `registry.npmjs.org`, Slack/Discord webhooks, GCS/S3, `*.workers.dev`). |
| `TAINTED_EGRESS` | critical | Process (or descendant) opens a sensitive path then connects within the taint window. |
| `PROCESS_MEMORY_READ` | critical | Process opens another process's `/proc/<pid>/mem` or `/proc/<pid>/environ` (excludes verified self/agent binary). |
| `ENV_EXFIL` | high | Install script holding secret-named env variables contacts an unexpected host. |
| `INSTALL_SCRIPT_EGRESS` | medium | Untainted install script with no sensitive env vars contacts a non-registry host (suggests `allow-hosts` review). |

---

## Schemas, security & validation

- **JSON Schemas (Draft 2020-12):** [schema/manifest-v2.schema.json](schema/manifest-v2.schema.json) and [schema/digest-v1.schema.json](schema/digest-v1.schema.json) (`additionalProperties: false` enforces the aggregation boundary).
- **Security & 5-minute audit guide:** [SECURITY.md](SECURITY.md)
- **Live adversarial evasion gauntlet:** [gauntlet/README.md](gauntlet/README.md) — 10 runnable Linux payloads (`openat2`, paths >128B, spoofed `/tmp/git` & `/tmp/bl-agent`, grandchild exfil, canary touch, PID reuse, and documented IPC split blind spot).
- **Regression corpus:** 32 synthetic JSONL fixtures in `testdata/corpus/` (`TP=20, TN=12, FP=0, FN=0`), plus byte-identical replay and reversed-order invariance checks. **Note:** synthetic corpus pass rates are *not* real-world accuracy estimates. Live multi-repo validation runs via `.github/workflows/fp-validation.yml`.
- **4-way competitive benchmark:** `.github/workflows/cp03-compare.yml` compares `baseline`, `buildlens`, `harden-runner` (audit + block), and `CycodeLabs/cimon-action` on both `.env → httpbin.org` and loopback allowlisted-host exfil simulation.

---

## Honest limitations & non-goals

- **Linux x86-64 with BTF only.** macOS, Windows, ARM, and BTF-less kernels run fail-open (`degraded`).
- **Known blind spots (disclosed in every manifest & receipt):** `io_uring_unmonitored`, `udp_egress_unmonitored`, `in_memory_env_reads_without_file_open`, and `ipc_cross_process_taint`.
- **Not a global IP-blocking firewall:** the optional `enforce.bpf.c` object is audit-only (`wouldblock`); it always returns allow.
- **Not a SaaS platform, CVE scanner, or host-side detonation tool:** BuildLens deliberately stays local-first with zero vendor custody. (An earlier Phase 2–4 SaaS/dashboard/AI-triage/global-block prototype is archived on branch `archive/saas-prototype`.)
- **Linux BPF verifier status:** v2 probe changes (`256B` path scan via per-CPU scratch, `8 MB` ringbuf, `open`/`openat2`/`exit`) pass Go compilation and Windows unit tests; `clang` + `bpf2go` + verifier acceptance run in GitHub Actions Linux CI (`ubuntu-22.04` / `ubuntu-24.04`).

---

## License

[Apache-2.0](LICENSE). In-kernel eBPF programs (`*.bpf.c`) are dual-licensed BSD/GPL as required for GPL-only BPF helpers.
