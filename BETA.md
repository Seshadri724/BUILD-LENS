# BuildLens early beta contract

BuildLens is an **observe-only early beta** for teams that want runtime context around dependency behavior in GitHub Actions. Findings are investigation leads, not proof that a secret was read or transmitted.

## Supported pilot scope

- GitHub Actions on Linux x86-64. The verified live integration run used Ubuntu 22.04; other runner/kernel combinations need their own validation.
- Linux kernel with BTF and passwordless `sudo` for loading eBPF probes.
- npm package attribution when a compatible lockfile is available.
- `observe` mode. `audit` records observations; it does not block network traffic. There is no deny-mode enforcement in this beta.
- Begin with a disposable or non-sensitive repository. Do not treat a clean result as proof that a build is safe.

## What the agent observes

- Process starts and process metadata, including command line and working directory when `/proc` allows it.
- Successful `openat` calls for selected sensitive-looking paths. This is evidence that a path was opened, not that its contents were read.
- IPv4 and IPv6 TCP connections and aggregate TCP bytes accepted by the kernel for a process and destination over the run.
- DNS responses and visible TLS SNI when capture succeeds; some destinations remain IP addresses.
- Sensitive-looking environment variable names at process start. The agent reads `/proc/<pid>/environ` to extract names; it does not intentionally write variable values to event records.

BuildLens does not inspect file contents or network payloads. A file open followed by a connection is a time/process correlation, not data-flow proof. UDP egress other than the DNS response observation path is not monitored.

## Data handling

- Raw events are written to the runner's temporary directory. The manifest and SARIF are written to the workspace.
- Local event and manifest artifacts may contain process IDs, command lines, working directories, file paths, host/IP destinations, and byte counts. Review them before sharing.
- SARIF upload is disabled by default. If enabled, finding context—including paths, destinations, process chains, package attribution, and secret-looking variable names when relevant—is sent to GitHub Code Scanning.
- No BuildLens backend upload is part of this beta.

## Monitoring status

- If the platform, kernel, permissions, probe loading, or event stream is unsupported or incomplete, the Action must report `degraded` and continue the build without claiming a clean observation.
- Ring-buffer drops make the run degraded. A degraded run means findings may be incomplete.
- BuildLens is fail-open and does not block egress in this beta.

## Before expanding the beta

Measure package-attribution accuracy, false positives on clean workloads, missed controlled scenarios, event drops, and runtime overhead. Compare the same workflows with an existing runner-security tool. Set acceptable thresholds with pilot users before claiming detection rates or moving beyond observe-only mode.

## Validation status

Release `v0.2.3` passed the repository's Linux eBPF generation/build and live capture/Action integration workflow. That validates the workflow's controlled scenario on that release, not general detection accuracy. Any later source changes need their own passing `agent-ci` run before being treated as beta-ready.
