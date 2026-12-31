# Postmortem 005: `fp-validation` Harness Bugs & `INSTALL_SCRIPT_EGRESS` UX

- **Date:** 2026-12-31
- **Affected run:** `fp-validation` Run [`52949442262`](https://github.com/Seshadri724/BUILD-LENS/actions/runs/52949442262) (`bbcacff`)
- **Status:** Harness fixes shipped in `bbcacff`; `express-npm` & `INSTALL_SCRIPT_EGRESS` UX fixes queued for post-`cp03-compare` cleanup.

## Issues caught before running (`bbcacff` fixed all 4)

The inherited `.github/workflows/fp-validation.yml` had 4 fatal bugs:
1. Missing `actions/checkout@v5` of BuildLens before `uses: ./`.
2. Missing `build-agent` job producing `bl-agent` + `.sha256` (would fail open with `agent_build_failed`).
3. Wrong lockfile path (`package-lock.json` instead of `target-repo/package-lock.json`) and no PEP 668 `.venv` for `pip` on Ubuntu 24.04.
4. GitHub Actions runs `upload-artifact` *before* `post:` steps (`post.js`), so manifests wouldn't exist yet. Fixed by running explicit `setsid sudo -n bl-agent record -duration 300s` → install → `SIGINT`/escalate → `score` → `upload-artifact`.

## Issues revealed by Run `52949442262` (queued)

1. **`express-npm` exited with `rc=1` in 288 ms (13 events):** `npm ci` failed (likely missing committed `package-lock.json`). Excluded from FP counts; switch `express-npm` to `npm install --no-audit --no-fund`.
2. **`INSTALL_SCRIPT_EGRESS` false-positive severity & remediation UX (2/6 valid runs = 33%):**
   - `puppeteer@24.43.1` → `storage.googleapis.com` (1,255 B, `confirmed`)
   - `@prisma/engines@7.10.1` → `binaries.prisma.sh` (1,646 B, `confirmed`)
   - Both fired as **`high`** recommending **`npm uninstall puppeteer`** / **`npm uninstall @prisma/engines`**, which creates alert fatigue on legitimate binary downloaders. Fix: lower untainted, env-clean `INSTALL_SCRIPT_EGRESS` to `medium`/`informational` and suggest `allow-hosts: "<host>"` (after manual review) instead of `npm uninstall`.
3. **Narrative/summary copy defect on file-less findings:**
   Printed `path opened: ` and `connection was 0 ms after the open` when no file was opened. Omit open-timing language whenever `path == ""`.
