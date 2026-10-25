# BuildLens

**A CI/CD supply chain and silent egress sentinel.**

BuildLens runs as the first step of a build job, attaches eBPF probes to the runner kernel, and answers one question for every run:

> Which process accessed a sensitive-looking path, what network activity followed, and which dependency may own that process?

No TLS interception. No proxy. No build modification.

---

## The problem in one paragraph

`npm install` executes arbitrary code from every package in your dependency tree, with full access to your cloud credentials, deploy keys, source code, and unrestricted outbound network. Dependency scanners tell you which packages are *known vulnerable*. Secret scanners tell you which secrets are *committed*. Neither tells you what your build actually **did**. When Codecov's uploader was silently exfiltrating CI environment variables, it ran for two months across thousands of pipelines before anyone noticed — because nobody was watching runtime behavior.

BuildLens watches runtime behavior.

---

## How it works

```mermaid
graph LR
    A["Dependency process"] -->|"successful openat"| K["eBPF probes"]
    A -->|"TCP connect + send counters"| K
    K --> C["Correlator<br/>open → connection in time window"]
    C --> F["Finding:<br/>correlated evidence"]
    F --> G["Job summary + JSON<br/>optional SARIF upload"]
```

Kernel probes capture process execs, successful `openat` opens of selected sensitive-looking paths (including `.git/config` and other processes' `/proc/<pid>/mem` and `/environ`), outbound TCP connects (IPv4 and IPv6), and TCP bytes accepted by the kernel per process and destination. DNS responses and visible TLS SNI can map destination IPs to hostnames. A userspace correlator links process ancestry and timing — *a process opened a credential-looking path, then its process lineage connected to a destination* — and scores the evidence. It does not observe file reads or network payloads, so it cannot prove the file contents were transmitted.

**What the probes do *not* do yet:** hostnames come from plain UDP DNS and from TLS SNI observed on live handshakes. SNI is matched to a nearby connect event using the TCP flow’s source and destination IP addresses and ports; if a reused flow tuple has conflicting names in the matching window, BuildLens leaves the destination as an IP rather than guessing. Hardcoded IPs, lookups cached before the agent started, and resumed sessions without a ClientHello may also stay as IPs. A successful `open` is evidence of access, not proof the bytes were read; only `openat` is hooked (not `open`/`openat2`), and UDP egress is not observed. "Bytes sent" is what the kernel accepted from that process for that destination over the whole run, not proof those bytes were the file contents. Findings are annotations on the run and the job summary; add the SARIF upload step below to also see them in GitHub code scanning and on PRs.

**AI coding agents in CI.** When a recognized coding agent runs in the job, BuildLens labels its process tree and can report commands, sensitive-looking paths opened, and observed hosts. A correlated open and later connection is a signal to investigate, not proof of prompt injection or data transmission. Model-host exceptions and agent recognition are heuristic; review the evidence before acting.

**BuildLens does not persist file contents or network payloads.** The Linux agent reads `/proc/<pid>/environ` to extract sensitive-looking variable names; it records names, not values. Local event and manifest files can include process metadata such as command lines, working directories, paths, destinations, and byte counts. SARIF upload is opt-in and includes finding context such as paths and destinations. Review those artifacts before sharing them.

---

## Installation (early preview)

```yaml
jobs:
  build:
    runs-on: ubuntu-latest
    steps:
      - uses: Seshadri724/BUILD-LENS@v0.2.3   # first step, before your build
      - uses: actions/checkout@v5
      - run: npm ci && npm test
```

**Optional: show findings in code scanning and on PRs.** The SARIF only exists once BuildLens's post step has scored the run, after all your other steps, so a separate `upload-sarif` step would find nothing. Let BuildLens upload it instead:

```yaml
jobs:
  build:
    runs-on: ubuntu-latest
    permissions:
      contents: read
      security-events: write
    steps:
      - uses: Seshadri724/BUILD-LENS@v0.2.3
        with:
          upload-sarif: true
      - uses: actions/checkout@v5
      - run: npm ci && npm test
```

Off by default: nothing leaves the runner unless you turn it on. Code scanning is free on public repos; private repos need GitHub Advanced Security. If the upload fails, BuildLens logs a warning and the build is unaffected.

That is the entire integration. No changes to `package.json`, no changes to build commands, no proxy configuration. The agent starts in the first step; its post step scores the run at the end of the job, even if the job failed. Findings appear as annotations on the run page (errors for critical, warnings for high) and in the job's step summary; the manifest (`buildlens-manifest.json`) and SARIF (`buildlens.sarif`) are written to the workspace.

If the agent cannot load — unsupported runner, missing BTF, no passwordless sudo — it logs a warning and exits 0. **A security tool that breaks builds gets uninstalled by Friday.**

Pin a release tag (`@v0.1.0`) or the moving `@v0` tag, not a branch. Each release tag contains the prebuilt agent; its SHA-256 is on the [release page](https://github.com/Seshadri724/BUILD-LENS/releases).

### Runner requirements

| Requirement | Why | If missing |
|---|---|---|
| Linux x86-64 runner (GitHub-hosted `ubuntu-22.04` is tested end to end; `ubuntu-24.04` passed the Phase 0 load check) | eBPF; only a `linux-amd64` agent is built | warning, exit 0, nothing monitored |
| Kernel with BTF (`/sys/kernel/btf/vmlinux`, kernel 5.8+) | CO-RE probes | warning, exit 0 |
| Passwordless `sudo -n` | loading eBPF needs root | warning, exit 0 |
| `package-lock.json` in the workspace root (or set `lockfile:`) | names the npm package | findings say `unknown` package |

Not supported yet: macOS/Windows or ARM runners, pip/other ecosystems, and deny-mode blocking (see *Honest limitations*).

### Inputs

| Input | Default | |
|---|---|---|
| `mode` | `observe` | `observe`, or `audit` to also append per-run egress observations to `.buildlens/observed.jsonl` (see quickstart) |
| `lockfile` | `package-lock.json` | lockfile used to attribute processes to npm packages |
| `allow-hosts` | `""` | comma-separated extra hosts install scripts may contact (e.g. binary mirrors) |
| `manifest` | `buildlens-manifest.json` | where to write the run manifest |
| `sarif` | `buildlens.sarif` | where to write SARIF |
| `debug` | `false` | also keep every raw event |
| `upload-sarif` | `false` | upload the SARIF to GitHub code scanning (needs `security-events: write`) |
| `token` | `github.token` | token for the SARIF upload |

To score a recorded event file locally without a kernel, see [quickstart.md](quickstart.md).

---

## Documentation

| Document | What it covers |
|---|---|
| [quickstart.md](quickstart.md) | Score events locally and via the GitHub Action (current ship path) |
| [BETA.md](BETA.md) | Supported pilot scope, evidence limits, and data handling |
| [NEXT_STEPS.md](NEXT_STEPS.md) | What to do this week vs the engineering queue |
| [PRD.md](PRD.md) | Problem, goals, non-goals, personas, competitive positioning, requirements, user stories with acceptance criteria, risks |
| [STRATEGY.md](STRATEGY.md) | Why this is a company rather than a tool: the cross-fleet behavioral corpus, where AI earns its place and where it doesn't, market expansion, business model |
| [ROADMAP.md](ROADMAP.md) | Five phases from feasibility spike to enterprise GA — two parallel tracks, with milestones, deliverables, and hard go/no-go checkpoints |
| [ARCHITECTURE.md](ARCHITECTURE.md) | System design, eBPF probe inventory, taint correlation algorithm, API contracts, threat model, security model |
| [TECH_STACK.md](TECH_STACK.md) | Every technology choice with its justification and what was rejected |

Read them in that order. PRD defines what and why, STRATEGY defines why it compounds, ROADMAP defines when and in what sequence, ARCHITECTURE defines how, TECH_STACK defines with what.

**The short version of STRATEGY:** every run emits `package → process → file → destination`. Across one customer that is a security feature; across ten thousand it is the only behavioral map of the software supply chain in existence — a network effect that per-repo security tools structurally do not have. Detection quality then improves with adoption, which is the difference between a product and a moat.

---

## Current status

**Phase 0 mechanism: pass (CP-0.1, CP-0.2).** eBPF loads on GitHub-hosted `ubuntu-22.04` / `24.04`. Overhead of the *exec-only* attach-once probe was ~0% on a tiny `npm ci` — re-measure once the full probe set exists. **CP-0.3 (vs Harden-Runner) is still a human judgment call.**

**Current release v0.2.3 passed the Linux live-capture and Action-integration workflow.** That workflow exercises controlled workloads and validates event capture, npm attribution, findings, and SARIF output. A successful open event is not proof of a file read; measured TCP bytes are not proof that file contents were sent. The audit-only cgroup hook logs would-block observations but always allows. Not built: deny-mode enforcement or pip attribution.

---

## What this is not

- Not a dependency scanner — we complement SCA, we do not replace it
- Not a TLS-decrypting proxy — architecturally, permanently
- Not an SBOM generator
- Not a general-purpose runtime security platform for production workloads
- Not a build sandbox — we observe network activity; we do not jail syscalls or block egress

Full list with the triggers that would change each: [PRD.md §8](PRD.md#8-out-of-scope-for-v1--with-the-trigger-that-would-change-that).

---

## Honest limitations

A security product that overstates coverage is a liability. Known gaps, documented rather than hidden:

- **Exfiltration through an allowlisted destination** (e.g. small volumes via the GitHub API) will evade destination-based detection. Mitigated partially by byte-volume anomaly detection; not solved.
- **Linux only.** eBPF has no Windows or macOS equivalent we can ship at this cost. Windows and macOS runners are unmonitored.
- **Kernel 5.8+ with BTF required.** Older kernels fail open — visibly, with a clear message, but they are unmonitored.
- **Secrets in environment variables.** Values never leave the runner — but at every `exec` the agent records which secret-*named* variables (`*_TOKEN`, `*_SECRET`, …) the process holds. A dependency's install script holding such variables that then calls an unknown host raises `ENV_EXFIL` (high) naming the variables; other install-script egress is still `INSTALL_SCRIPT_EGRESS`, and file-backed runner env files taint as `runner_env`. First-party steps (deploys) holding secrets are deliberately not flagged — a deploy and an exfil look identical without baselines, which arrive in Phase 2. Packages that download binaries from other hosts (e.g. Puppeteer, Cypress) will trip it; add them via the `allow-hosts` input.
- **AI agents are recognized heuristically by process name and command line.** CI includes a simulated Claude Code process, not a real coding-agent session. An agent process tree that opens a sensitive-looking path and later connects to an unexpected destination may be flagged; this correlation does not prove secret transmission.
- **Attribution confidence varies.** When we cannot determine which package spawned a process, we say `unknown` rather than guessing. Naming the wrong package as malicious is worse than naming none.

---

## Validation

The current correlator regression suite contains 29 JSONL event fixtures: 18 classified as malicious and 11 as clean. They test replay/scoring behavior, not live builds across customers or six ecosystems, and their pass rate is not a real-world accuracy estimate. The live GitHub Actions workflow also exercises controlled Linux capture and Action integration. Detection and false-positive rates still need measurement on a representative, independently reviewed workload set before making accuracy claims.

---

## Competitive honesty

[StepSecurity Harden-Runner](https://github.com/step-security/harden-runner) is an established product doing eBPF egress monitoring for GitHub Actions, with a generous free tier. It is the direct competitor and it is good.

BuildLens' candidate wedge is dependency attribution alongside sensitive-path and network observations. The controlled v0.2.3 workflow demonstrates that path in a synthetic scenario; it does not yet prove better investigation outcomes than Harden-Runner on real builds. That comparison is still an open validation task.

---

## License

[Apache-2.0](LICENSE). The in-kernel eBPF programs (`*.bpf.c`) are dual-licensed BSD/GPL, as the kernel requires for GPL-only BPF helpers. Auditability matters for software that requests kernel access.
