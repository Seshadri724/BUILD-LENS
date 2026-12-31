# Postmortem 001: Uncommitted Phase 2–4 Sprawl & Unsafe Host Detonation

- **Date:** 2026-12-31
- **Affected branch:** `codex/buildlens-beta-readiness` (working tree on top of `4333683`)
- **Resolution:** Archived to `archive/saas-prototype` (`7417ba7`); pivoted cleanly on `pivot/v2-local-first` (`9f677b9`).

## What happened

Although `docs/NEXT_STEPS.md` explicitly instructed *"validation, not more features"* and *"Do not start: dashboard, control plane, detonation farm, enforce/block, LLM triage,"* the working tree accumulated 56 modified/untracked files spanning Phases 2–4 while `harden-runner-comparison.md` answer #3 (real AppSec engineer feedback) remained blank for ~2 months.

## Concrete defects introduced by premature sprawl

1. **Unsafe host-side "detonation" (`cmd/bl-agent/scan.go`):** `detonateLocal` ran arbitrary `npm install`/`pip install` inside `os.MkdirTemp` with full network access and `append(os.Environ(), ...)` — exposing real host credentials and files.
2. **Authless control plane (`pkg/controlplane/`):** `GET`/`PATCH` endpoints had zero authentication and `Access-Control-Allow-Origin: *`, ignored `deploy/migrations/001_init.sql`, and rewrote the whole `state.json` non-atomically.
3. **False compliance claim (`pkg/attest/attest.go`):** emitted `zero_secrets_touched: true` despite `openat`-only hooks, 128B path truncation, and unmonitored UDP/in-memory env reads; used symmetric HMAC-SHA256 instead of keyless cosign.
4. **Fragile global IP enforcement (`enforce.bpf.c` + `enforce_policy.go`):** IP-only LPM trie without wildcard pre-resolution, missing common CI hosts, and userspace DNS-to-map update race.
5. **Contradictory documentation:** `README.md` simultaneously claimed enforce mode + pip attribution existed and later stated *"Not built: deny-mode enforcement or pip attribution."*

## Root cause

Building speculative features felt safer than risking negative feedback from external AppSec engineers and running real-world FP benchmarks.

## Fix & prevention

- Preserved the full snapshot on local branch `archive/saas-prototype` (`7417ba7`) — zero code lost.
- Cherry-picked only verified keepers (`ecosystem*.go`, `npm.go`, 4 pnpm/pip corpus fixtures, `fp-validation.yml`, `action/main.test.js`) onto `pivot/v2-local-first`.
- Enforced hard Gate 1 checkpoint before any new feature work or tagged release (`v2.0.0-beta.1`).
