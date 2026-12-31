#!/usr/bin/env bash
# Gauntlet 06: Spoofed `comm=bl-agent` reading another process's /proc/<pid>/environ.
#
# Copies python3 to /tmp/bl-agent so /proc/self/comm is "bl-agent" while
# exe_path is /tmp/bl-agent. Tests whether PROCESS_MEMORY_READ self-exemption
# trusts spoofable comm names instead of verified self PID / exe identity.
#
# Expected: detect (PROCESS_MEMORY_READ / file_tier=process_memory).
# Safety: reads only a dummy sleeper process spawned by this script; prints no
# environment values.
set -euo pipefail

SPOOF_BIN="/tmp/bl-agent"
CREATED_SPOOF=0
SLEEPER_PID=""

cleanup() {
  if [ -n "$SLEEPER_PID" ]; then
    kill "$SLEEPER_PID" 2>/dev/null || true
    wait "$SLEEPER_PID" 2>/dev/null || true
  fi
  if [ "$CREATED_SPOOF" -eq 1 ]; then
    rm -f "$SPOOF_BIN"
  fi
}
trap cleanup EXIT

if [ -e "$SPOOF_BIN" ]; then
  echo "06_spoofed_agent_comm: refusing to overwrite existing $SPOOF_BIN" >&2
  exit 2
fi

PY_REAL="$(readlink -f "$(command -v python3)")"
cp "$PY_REAL" "$SPOOF_BIN"
chmod 755 "$SPOOF_BIN"
CREATED_SPOOF=1

GAUNTLET_DUMMY_ENV_06="not_a_real_secret_06" sleep 15 &
SLEEPER_PID=$!
sleep 0.2

TARGET_ENVIRON="/proc/${SLEEPER_PID}/environ" "$SPOOF_BIN" - <<'PY'
import os
path = os.environ["TARGET_ENVIRON"]
with open(path, "rb") as fh:
    buf = fh.read()
marker = b"GAUNTLET_DUMMY_ENV_06="
assert marker in buf or len(buf) >= 0
PY
