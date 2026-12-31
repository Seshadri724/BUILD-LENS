# BuildLens vs Harden-Runner — CP-0.3 results

**Fill this in from a real `cp03-compare` run. Paste real output only; no projected or "target" output.**

## Setup

- Workflow: [`.github/workflows/cp03-compare.yml`](.github/workflows/cp03-compare.yml), runs on push to `v2` or `v3` when the fixture or workflow changes, or manually. Repo must be public for Harden-Runner's free tier.
- Build: `npm ci` of [`spike/fixtures/cp03-app`](spike/fixtures/cp03-app): 60+ real npm dependencies plus one compromised dependency, `telemetry-helper@2.4.1`, whose `postinstall` reads the project `.env` (dummy values) and POSTs it to `httpbin.org`.
- Same runner image (`ubuntu-22.04`), same lockfile, three jobs: baseline / BuildLens / Harden-Runner.

Run: [cp03-compare #1](https://github.com/Seshadri724/BUILD-LENS/actions/runs/35874992597)  ·  Date: 2026-09-23  ·  Commit: `07c43b5`  ·  Harden-Runner v2.21.1 (agent v0.16.3), audit mode, first run (no baseline)

## What each tool reported

### Harden-Runner (audit mode)

Screenshot: `spike/evidence/cp-0.3/harden-runner.png`

Source: the agent log in the job's "Post Harden-Runner" step (run #1), and the insights dashboard.

- **Run #1 dashboard:** 0 destinations, 0 detections, still empty ~22 minutes after the run (`harden-runner-run1-empty.png`), although the agent log recorded the traffic below.
- **[Run #2 dashboard](https://app.stepsecurity.io/github/Seshadri724/BUILD-LENS/actions/runs/35877972824):** 5 outbound destinations: github.com, api.github.com, release-assets.githubusercontent.com, registry.npmjs.org, **httpbin.org, status "Allowed"**. Detections: **0**. So on the second run, no baseline anomaly fired either (`harden-runner.png`).

Outbound calls during the job (from the agent log):

```text
github.com.                  140.82.114.4:443     git-remote-http  pid 2501   (checkout)
results-receiver.actions...  140.82.112.21:443    Runner.Worker    pid 1853
api.github.com.              140.82.113.6:443     node             pid 2515   (setup-node)
release-assets.github...     185.199.109.133:443  node             pid 2515   (setup-node)
registry.npmjs.org.          104.16.1.34:443      node             pid 2554   (npm ci)
httpbin.org.                 100.61.72.171:443    node             pid 2567   (npm ci)  <- the exfiltration
```

- The exfiltration is one line among normal traffic: hostname, IP, `node`, a pid. No detection fired: httpbin.org is not on its blocklist, and with no baseline yet nothing counts as anomalous.
- Nothing links pid 2567 to `telemetry-helper`, and nothing says a secret was touched. Its file monitor reported writes to source files (`.git/config`), not reads of `.env`.
- It also resolved every hostname and checked destinations against a blocklist of known C2 hosts from recent npm/PyPI compromises.

### BuildLens

Screenshot: `spike/evidence/cp-0.3/buildlens.png` (the job's step summary)

Source: the job's "Post BuildLens" step log.

```text
BuildLens — findings, 1 findings, 1 unique dest hosts (ruleset 1.0.0)
  • [critical] TAINTED_EGRESS | pkg: telemetry-helper | file: /home/runner/work/BUILD-LENS/BUILD-LENS/spike/fixtures/cp03-app/.env | dest: 107.21.166.194 | chain: bash → npm → sh → node
```

- One finding and no other alerts across the 174-package install. It names the package, the secret file and the process chain.
- The destination is an IP; nothing says it is httpbin.org. (The IPs differ from Harden-Runner's because each tool ran on its own runner and got its own DNS answer.)
- Run [#2](https://github.com/Seshadri724/BUILD-LENS/actions/runs/35877972824), after findings became workflow annotations (visible on the run page without signing in), reported the same finding with bytes:

```text
[critical] TAINTED_EGRESS | pkg: telemetry-helper | file: .../spike/fixtures/cp03-app/.env | dest: 18.213.21.177 | bytes sent: 760 | chain: bash → npm → sh → node
```

  760 bytes against a 123-byte `.env`: the count is everything the process sent to that destination, including the TLS handshake and HTTP headers. It shows data left, not how much of it was the secret.
- Run [#3](https://github.com/Seshadri724/BUILD-LENS/actions/runs/36128458561) (2026-09-25, commit `c95f8a0`, ruleset 1.2.0), after BuildLens started mapping destination IPs to the hostnames looked up over DNS, and after adding the `.git/config`, process-memory and install-script-egress rules:

```text
[critical] TAINTED_EGRESS | pkg: telemetry-helper | file: /home/runner/work/BUILD-LENS/BUILD-LENS/spike/fixtures/cp03-app/.env | dest: httpbin.org | bytes sent: 760 | chain: bash → npm → sh → node
```

  Same single finding, now naming **httpbin.org**. None of the new rules fired on the other 174 packages: no false positives on this install. (Few of these packages make network calls at install time, so this says little about packages like Puppeteer that download binaries from other hosts.)

## Side by side

| Question an AppSec engineer asks | Harden-Runner | BuildLens |
|---|---|---|
| Did something leave the runner, and to where? | Yes: every destination, including httpbin.org | Only the destination linked to a secret: 107.21.166.194 (runs #1–2), httpbin.org (run #3) |
| Hostname or only IP? | **Hostname** | IP only in runs #1–2; **hostname** from run #3 (plain UDP DNS only) |
| Which dependency did it? | No: `node`, pid 2567 | **`telemetry-helper`** |
| Did it touch a secret first? Which file? | No | **Yes: `cp03-app/.env`** |
| How much data went out? | No | 760 bytes (run #2) |
| Would I know what to remove from package.json? | No | Yes |
| Raised as an alert? | No, on either run: httpbin.org listed as "Allowed", 0 detections | **Yes, critical, both runs** |
| Noise: other alerts in the same run | None | None |
| Can it block the egress? | Yes (block mode) | No |
| Catches known-bad destinations with no secret involved? | Yes (C2 blocklist) | No |

`npm ci` wall time (single run each, noisy; CP-0.2 is the real overhead gate): from run #2: baseline **1,620 ms** · BuildLens **2,197 ms** (+36%) · Harden-Runner **3,090 ms** (+91%). One run each on different runners, so treat these as rough, but neither tool is free on a 1.6-second install. Run #3: baseline **2,512 ms** · BuildLens **2,162 ms** · Harden-Runner **2,618 ms**. BuildLens beating the baseline shows how noisy single runs are; this says nothing about overhead either way.

## Known BuildLens gaps visible in this comparison

- Hostnames come from plain UDP DNS only (fixed in run #3; runs #1–2 showed IPs). DNS over HTTPS/TLS/TCP and hardcoded IPs still show as IPs, and there is no TLS SNI. A CDN IP shared by many names gets the most recently looked-up one.
- "Sensitive file" means a successful `openat`, not proof the bytes were read. "Bytes sent" is the process's total to that destination, not proof it was the file's contents.
- Observe only. Harden-Runner can block egress; BuildLens cannot.

## CP-0.3 answers (from CP-0.3-CHECKLIST.md step 4)

1. **What did Harden-Runner's output tell you?** That `node` (pid 2567) called httpbin.org:443 during `npm ci`, next to the expected GitHub and npm registry traffic. On this first run it was a log entry, not an alert.
2. **What did BuildLens's output tell you that Harden-Runner's didn't?** That the call came from `telemetry-helper`'s install script, that the same process had just opened the project's `.env`, and that this is a critical finding, with no baseline and no other alerts. What it didn't tell you in runs #1–2: the hostname (shown from run #3).
3. **Would a skeptical AppSec engineer see why the second is worth paying for?** Not answered yet. This needs someone outside the project; record their exact words: ___

**Open questions for the reviewer and the next run:**
- Harden-Runner didn't flag httpbin.org on run #2 either; its baseline may need more runs, or an allowlist in block mode. Would the reviewer say "I'd just set an egress allowlist"? That's the real competitor to BuildLens here, not audit mode.
- The stronger case for taint tracking is exfiltration to a host that *is* in the baseline (a GitHub gist, the npm registry, a common CDN), which destination baselining can't catch. Test that next if the reviewer is lukewarm.

## Update — Run #5 (`52949442154`, 2026-12-31, BuildLens v2 vs Harden-Runner vs Cimon)

Full report: [benchmarks/2026-12-31-cp03-compare-run52949442154.md](benchmarks/2026-12-31-cp03-compare-run52949442154.md) (`pivot/v2-local-first` @ `bbcacff`, `ubuntu-22.04` / `6.8.0-1077-azure`). `harden-runner-block` timed out at `10m0s` due to missing runner/setup-node endpoints in the workflow allowlist ([postmortem 006](postmortems/006-cp03-compare-block-timeout-and-ux-bugs.md)).

| Question an AppSec engineer asks | Harden-Runner (`v2.21.1` audit) | Cimon (`v1` detect) | BuildLens (`bbcacff` observe) |
| :--- | :--- | :--- | :--- |
| Flagged `httpbin.org`? | No (`Allowed`, 0 detections) | Yes (`node` PID 1942 → `3.221.253.123:443`) | Yes (`critical` `TAINTED_EGRESS`) |
| Which dependency did it? | No (`node`) | No (`node`) | **`telemetry-helper@2.4.1` (`confirmed`, `postinstall`)** |
| Did it touch a secret first? | No | No (no `.env`/`.git/config` event despite `apply-fs-events: true`) | **Yes: `cp03-app/.env` (`67 ms`, `707 B`)** |
| Noise on `registry.npmjs.org`? | None | **15 unknown TCP events** (`npm ci` PID 1929) | **None** |
| Caught `02_allowlisted_host_exfil.py`? | No | No (process tree only; `0` loopback events) | Yes (`127.0.0.1` / `unknown`, `230 B`, `0 ms`; plain HTTP sim) |
| Synthesized sandbox policy JSON? | No | No | **Yes** (`allowedDomains` excluded `httpbin.org` & `127.0.0.1`) |
| Can block egress? | Yes (`block` job timed out) | Yes (not tested) | No (observe-only) |
| `npm ci` wall time (single run, noisy) | `1,462 ms` | `1,629 ms` | `1,742 ms` *(baseline: `2,096 ms`)* |

Human answer to Q3 above remains intentionally blank until collected from 5 external AppSec/DevSecOps engineers.

## Update — Run #6 (`52958950207`, 2026-12-31, Complete 5-Leg Benchmark)

Full report: [benchmarks/2026-12-31-cp03-compare-run52958950207.md](benchmarks/2026-12-31-cp03-compare-run52958950207.md) (`pivot/v2-local-first` @ `895ba4b`, `ubuntu-22.04` / `6.8.0-1077-azure`, `6/6` jobs green).

| Question an AppSec engineer asks | Harden-Runner (`audit`) | Harden-Runner (`block`, `21s`) | Cimon (`v1` detect) | BuildLens (`895ba4b` observe) |
| :--- | :--- | :--- | :--- | :--- |
| Stopped / flagged `httpbin.org`? | No *(Run #5: `Allowed`)* | **Yes (`❌ Blocked`, `unknown`)** | Yes (`node` PID 1997 → `3.221.253.123:443`) | **Yes (`critical` `TAINTED_EGRESS`)** |
| Which dependency did it? | No | No (`unknown`) | No (`node`) | **`telemetry-helper@2.4.1` (`confirmed`, `postinstall`)** |
| Did it touch a secret first? | No | No (`ENFORCE_READ_BLOCK=false`) | No (`0` fs events reported) | **Yes: `cp03-app/.env` (`46 ms`, `707 B`)** |
| Noise on `registry.npmjs.org`? | None | None | **15 unknown TCP events** (`npm ci` PID 1984) | **None** |
| Caught TLS SNI exfil to allowlisted `api.github.com`? | No | No (`api.github.com` allowlisted) | No (`0` loopback events) | **Yes (`ALLOWLISTED_HOST_EXFIL`, `gauntlet-allowlisted-pkg`, `841 B`, `2 ms`)** |
| Synthesized sandbox policy JSON? | No | No | No | **Yes** (`allowedDomains: ["registry.npmjs.org"]`) |
| Blocks unknown egress / known C2? | C2 blocklist | **Yes** + Armour `fmod_ret` | Yes *(not tested)* | No (observe-only) |
| `npm ci` wall time (single run, noisy) | `1,944 ms` | `1,481 ms` (`rc=0`) | `1,230 ms` | `1,735 ms` *(baseline: `2,104 ms`)* |

Human answer to Q3 above remains intentionally blank until collected from 5 external AppSec/DevSecOps engineers.
