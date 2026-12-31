# BuildLens v2 quickstart

Run BuildLens locally (no Linux kernel needed) or in GitHub Actions. See [BETA.md](BETA.md) for scope and data handling, and [SECURITY.md](SECURITY.md) to audit the agent in 5 minutes.

## Local (Windows / macOS / Linux, no eBPF)

```bash
go test ./...
node --test action/main.test.js action/post.test.js

# Check versions (ruleset 2.0.0, schema 2)
go run ./cmd/bl-agent version -json

# Score a corpus trace into manifest, SARIF, digest, and honest evidence receipt
go run ./cmd/bl-agent score \
  -in testdata/corpus/tainted-env-post/events.jsonl \
  -out buildlens-manifest.json \
  -sarif buildlens.sarif \
  -digest-out buildlens-digest.json \
  -receipt-out buildlens-receipt.json
```

## Base-vs-PR behavior diff (silent when unchanged)

```bash
go run ./cmd/bl-agent diff \
  -base base-digest.json \
  -head buildlens-digest.json \
  -format markdown
```

## Secret least-privilege & sandbox policy suggestion

```bash
go run ./cmd/bl-agent leastpriv \
  -manifest buildlens-manifest.json \
  -sandbox-out srt-policy.json
```

Outputs step-level env scoping guidance (variable *names* only) and a minimal `@anthropic-ai/sandbox-runtime` style policy JSON.

## Encrypt archives & hunt locally (zero SaaS custody)

```bash
# PowerShell: $env:BL_KEY = "strong-passphrase"
# bash:       export BL_KEY="strong-passphrase"

go run ./cmd/bl-agent encrypt \
  -in testdata/corpus/tainted-env-post/events.jsonl \
  -out run.blenc \
  -passphrase-env BL_KEY

go run ./cmd/bl-agent hunt \
  -in ./run.blenc \
  -pkg unknown \
  -passphrase-env BL_KEY
```

`hunt` accepts directories or files matching `*.jsonl`, `*.jsonl.gz`, and `*.blenc` and replays them deterministically with `pkg/correlate`.

## GitHub Action

```yaml
permissions:
  contents: read

jobs:
  build:
    runs-on: ubuntu-latest
    steps:
      - uses: Seshadri724/BUILD-LENS@v2
        with:
          canary: true
          summary-detail: auto
      - uses: actions/checkout@v5
      - run: npm ci && npm test
```

## From `observe` to `audit`

Audit mode remains observe-only (never blocks connections) and records aggregate egress observations on clean runs:

```yaml
- uses: Seshadri724/BUILD-LENS@v2
  with:
    mode: audit
```

After 5+ clean runs on your default branch:

```bash
go run ./cmd/bl-agent policy -in .buildlens/observed.jsonl -out .buildlens/policy.yml
```

Review `.buildlens/policy.yml` carefully — **observed is not approved**.

## Live Linux evasion gauntlet

On a Linux runner with a built `bl-agent` binary:

```bash
bash gauntlet/run.sh ./bin/bl-agent
```

Outputs `gauntlet-results.json` and `scoreboard.md` across all 10 live scenarios (including documented IPC split blind spot). See [gauntlet/README.md](gauntlet/README.md).
