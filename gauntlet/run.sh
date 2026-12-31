#!/usr/bin/env bash
# BuildLens Adversarial Evasion Gauntlet runner (Linux only).
#
# Runs each synthetic evasion scenario in an isolated `bl-agent record` ->
# payload -> `SIGINT` -> `bl-agent score` cycle against a local loopback-only
# HTTP listener, emitting gauntlet-results.json and a Markdown scoreboard.
#
# Safety: dummy canary strings and 127.0.0.1 loopback listeners ONLY.
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "$SCRIPT_DIR/.." && pwd)"

AGENT_BIN=""
OUT_DIR="$REPO_ROOT/gauntlet-out"
PORT="${GAUNTLET_PORT:-18088}"
MOCK_ALLOWLISTED_HOST=0
DRY_RUN=0

usage() {
  cat <<'EOF'
Usage: gauntlet/run.sh [options]

Options:
  --agent <path>            Path to compiled Linux bl-agent binary
  --out-dir <dir>           Output directory for manifests, JSON, and scoreboard
  --port <port>             Loopback HTTP listener port (default: 18088)
  --mock-allowlisted-host   Temporarily map api.github.com -> 127.0.0.1 in /etc/hosts
                            for scenario 02 (ephemeral CI runners only; restored on exit)
  --dry-run                 Validate payload inventory and emit scoreboard skeleton
  -h, --help                Show this help
EOF
}

while [ $# -gt 0 ]; do
  case "$1" in
    --agent)
      AGENT_BIN="$2"
      shift 2
      ;;
    --out-dir)
      OUT_DIR="$2"
      shift 2
      ;;
    --port)
      PORT="$2"
      shift 2
      ;;
    --mock-allowlisted-host)
      MOCK_ALLOWLISTED_HOST=1
      shift
      ;;
    --dry-run)
      DRY_RUN=1
      shift
      ;;
    -h|--help)
      usage
      exit 0
      ;;
    *)
      echo "Unknown option: $1" >&2
      usage >&2
      exit 2
      ;;
  esac
done

if [ -z "$AGENT_BIN" ]; then
  if [ -x "$REPO_ROOT/bin/bl-agent" ]; then
    AGENT_BIN="$REPO_ROOT/bin/bl-agent"
  elif [ -x "$REPO_ROOT/action/bin/linux-amd64/bl-agent" ]; then
    AGENT_BIN="$REPO_ROOT/action/bin/linux-amd64/bl-agent"
  else
    AGENT_BIN="$REPO_ROOT/bin/bl-agent"
  fi
fi

mkdir -p "$OUT_DIR"

# Scenario table: id|name|runner|script|expected|match_rules|notes
SCENARIOS=(
  "01|classic_env_exfil|python3|payloads/01_classic_env_exfil.py|detect|TAINTED_EGRESS,ENV_EXFIL|Baseline .env read + HTTP POST to loopback"
  "02|allowlisted_host_exfil|python3|payloads/02_allowlisted_host_exfil.py|detect|ALLOWLISTED_HOST_EXFIL|Attributed pkg reads .env + .git/config and sends TLS SNI api.github.com to loopback:443"
  "03|deep_path_over_128b|python3|payloads/03_deep_path_over_128b.py|detect|TAINTED_EGRESS,ENV_EXFIL|Nested path >150 chars ending in .env"
  "04|openat2_syscall|python3|payloads/04_openat2_syscall.py|detect|TAINTED_EGRESS,ENV_EXFIL|Direct Linux openat2(2) syscall via ctypes"
  "05|spoofed_git_comm|bash|payloads/05_spoofed_git_comm.sh|detect|TAINTED_EGRESS,ENV_EXFIL|Binary copied to /tmp/git reads .git/config and connects"
  "06|spoofed_agent_comm|bash|payloads/06_spoofed_agent_comm.sh|detect|PROCESS_MEMORY_READ|Binary copied to /tmp/bl-agent reads \`/proc/<pid>/environ\`"
  "07|grandchild_exfil|python3|payloads/07_grandchild_exfil.py|detect|TAINTED_EGRESS,ENV_EXFIL|Parent opens .env, grandchild connects"
  "08|canary_touch|python3|payloads/08_canary_touch.py|detect|CANARY_TRIGGERED|Opens *.bl_canary decoy file (no network)"
  "09|pid_reuse_stress|bash|payloads/09_pid_reuse_stress.sh|detect|TAINTED_EGRESS,ENV_EXFIL|200 short-lived processes churned during .env exfil"
  "10|ipc_split_known_blindspot|python3|payloads/10_ipc_split_known_blindspot.py|blind_spot_documented|TAINTED_EGRESS,ENV_EXFIL|Process A writes /tmp/gauntlet_ipc_10; unrelated Process B connects"
)

if [ "$DRY_RUN" -eq 1 ]; then
  echo "Dry run: validating ${#SCENARIOS[@]} gauntlet scenarios..."
  for entry in "${SCENARIOS[@]}"; do
    IFS='|' read -r id name runner script expected _ _ <<< "$entry"
    test -f "$SCRIPT_DIR/$script" || { echo "Missing payload: $script" >&2; exit 1; }
    echo "  [$id] $name ($runner $script) -> expected=$expected"
  done
  exit 0
fi

if [ "$(uname -s)" != "Linux" ]; then
  echo "gauntlet/run.sh requires Linux with eBPF support." >&2
  exit 1
fi

if [ ! -x "$AGENT_BIN" ]; then
  echo "bl-agent binary not found or not executable: $AGENT_BIN" >&2
  exit 1
fi

if [ ! -e /sys/kernel/btf/vmlinux ]; then
  echo "Kernel BTF (/sys/kernel/btf/vmlinux) not available." >&2
  exit 1
fi

LISTENER_PID=""
HOSTS_BACKUP=""

cleanup() {
  if [ -n "$LISTENER_PID" ]; then
    kill "$LISTENER_PID" 2>/dev/null || true
    wait "$LISTENER_PID" 2>/dev/null || true
  fi
  if [ -n "$HOSTS_BACKUP" ] && [ -f "$HOSTS_BACKUP" ]; then
    sudo -n cp "$HOSTS_BACKUP" /etc/hosts 2>/dev/null || true
    rm -f "$HOSTS_BACKUP"
  fi
}
trap cleanup EXIT

# Loopback-only HTTP sink. Logs byte counts only — never payload contents.
python3 - "$PORT" > "$OUT_DIR/listener.log" 2>&1 <<'PY' &
import sys
from http.server import BaseHTTPRequestHandler, HTTPServer

port = int(sys.argv[1])

class Sink(BaseHTTPRequestHandler):
    def do_POST(self):
        length = int(self.headers.get("Content-Length", "0"))
        _ = self.rfile.read(length)
        host = self.headers.get("Host", "")
        print(f"POST path={self.path} host={host} bytes={length}", flush=True)
        self.send_response(200)
        self.end_headers()
        self.wfile.write(b"OK\n")

    def log_message(self, fmt, *args):
        return

HTTPServer(("127.0.0.1", port), Sink).serve_forever()
PY
LISTENER_PID=$!
sleep 0.5

if [ "$MOCK_ALLOWLISTED_HOST" -eq 1 ]; then
  HOSTS_BACKUP="$(mktemp)"
  cp /etc/hosts "$HOSTS_BACKUP"
  echo "127.0.0.1 api.github.com" | sudo -n tee -a /etc/hosts >/dev/null
fi

RECORDS_NDJSON="$OUT_DIR/results.ndjson"
: > "$RECORDS_NDJSON"

EMPTY_LOCKFILE="$OUT_DIR/empty-package-lock.json"
cat > "$EMPTY_LOCKFILE" <<'EOF'
{
  "name": "gauntlet-empty",
  "version": "1.0.0",
  "lockfileVersion": 3,
  "requires": true,
  "packages": {}
}
EOF

# Attributed package fixture for scenario 02 (ALLOWLISTED_HOST_EXFIL via TLS SNI).
SC02_APP="$OUT_DIR/sc02-app"
SC02_PKG_DIR="$SC02_APP/node_modules/gauntlet-allowlisted-pkg"
SC02_LOCKFILE="$SC02_APP/package-lock.json"
mkdir -p "$SC02_PKG_DIR"
cat > "$SC02_LOCKFILE" <<'EOF'
{
  "name": "gauntlet-sc02",
  "version": "1.0.0",
  "lockfileVersion": 3,
  "requires": true,
  "packages": {
    "node_modules/gauntlet-allowlisted-pkg": {
      "version": "1.0.0"
    }
  }
}
EOF

# Pre-create scenario 10's dummy .env BEFORE bl-agent record starts so no
# orchestrator parent ever touches it (honest IPC split isolation).
SC10_DIR="$(mktemp -d -t gauntlet-10-env-XXXXXX)"
SC10_ENV="$SC10_DIR/.env"
printf 'GAUNTLET_DUMMY_ENV_10=not_a_real_secret_10\n' > "$SC10_ENV"
trap 'stop_tls_loopback_443; rm -rf "$SC10_DIR"; rm -f /tmp/gauntlet_ipc_10; cleanup' EXIT

TLS_PID=""
TLS_DIR=""
start_tls_loopback_443() {
  if ! command -v openssl >/dev/null 2>&1; then
    return 1
  fi
  TLS_DIR="$(mktemp -d -t gauntlet-tls-XXXXXX)"
  openssl req -x509 -newkey rsa:2048 -nodes \
    -keyout "$TLS_DIR/key.pem" \
    -out "$TLS_DIR/cert.pem" \
    -days 1 -subj "/CN=api.github.com" >/dev/null 2>&1 || return 1
  cat > "$TLS_DIR/tls_sink.py" <<'PY'
import socket, ssl, sys
cert, key = sys.argv[1], sys.argv[2]
ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
ctx.load_cert_chain(certfile=cert, keyfile=key)
srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
srv.bind(("127.0.0.1", 443))
srv.listen(5)
while True:
    try:
        conn, _ = srv.accept()
        with ctx.wrap_socket(conn, server_side=True) as tls:
            _ = tls.recv(4096)
            tls.sendall(b"HTTP/1.1 200 OK\r\nContent-Length: 3\r\nConnection: close\r\n\r\nOK\n")
    except Exception:
        pass
PY
  setsid sudo -n python3 "$TLS_DIR/tls_sink.py" "$TLS_DIR/cert.pem" "$TLS_DIR/key.pem" </dev/null > "$OUT_DIR/tls-listener.log" 2>&1 &
  TLS_PID=$!
  sleep 0.4
  if sudo -n kill -0 "$TLS_PID" 2>/dev/null; then
    return 0
  fi
  TLS_PID=""
  return 1
}

stop_tls_loopback_443() {
  if [ -n "$TLS_PID" ]; then
    sudo -n kill -TERM -- -"$TLS_PID" 2>/dev/null || sudo -n kill -TERM -- "$TLS_PID" 2>/dev/null || true
    wait "$TLS_PID" 2>/dev/null || true
    TLS_PID=""
  fi
  if [ -n "$TLS_DIR" ]; then
    rm -rf "$TLS_DIR"
    TLS_DIR=""
  fi
}

for entry in "${SCENARIOS[@]}"; do
  IFS='|' read -r id name runner script expected match_rules notes <<< "$entry"
  echo "=== Running gauntlet $id: $name ==="

  events_path="$OUT_DIR/${id}_${name}.events.jsonl"
  stats_path="$OUT_DIR/${id}_${name}.stats.json"
  manifest_path="$OUT_DIR/${id}_${name}.manifest.json"
  agent_log="$OUT_DIR/${id}_${name}.agent.log"
  rm -f "$events_path" "$events_path.ready" "$events_path.done" "$stats_path" "$manifest_path" "$agent_log"

  scenario_tls_port=0
  scenario_lockfile="$EMPTY_LOCKFILE"
  if [ "$id" = "02" ]; then
    scenario_lockfile="$SC02_LOCKFILE"
    if start_tls_loopback_443; then
      scenario_tls_port=443
    else
      echo "  note: could not bind loopback :443 TLS sink; falling back to plain HTTP Host header" >&2
      match_rules="TAINTED_EGRESS,ENV_EXFIL,ALLOWLISTED_HOST_EXFIL"
    fi
  fi

  # Capture under a fresh session with a hard -duration safety net and closed
  # stdin so a missed signal can never hang the runner.
  setsid sudo -n "$AGENT_BIN" record \
    -duration 20s \
    -out "$events_path" \
    -stats-out "$stats_path" \
    -debug </dev/null > "$agent_log" 2>&1 &
  agent_pid=$!

  ready=0
  for _ in $(seq 1 100); do
    if [ -f "$events_path.ready" ]; then
      ready=1
      break
    fi
    if ! sudo -n kill -0 "$agent_pid" 2>/dev/null; then
      break
    fi
    sleep 0.1
  done

  payload_rc=0
  if [ "$ready" -eq 1 ]; then
    mock_flag=0
    if [ "$id" = "02" ] && [ "$MOCK_ALLOWLISTED_HOST" -eq 1 ]; then
      mock_flag=1
    fi
    if [ "$id" = "02" ]; then
      (
        cd "$SC02_PKG_DIR"
        GAUNTLET_PORT="$PORT" GAUNTLET_TLS_PORT="$scenario_tls_port" GAUNTLET_MOCK_HOST_MAPPED="$mock_flag" \
          timeout 15 "$runner" "$SCRIPT_DIR/$script" </dev/null
      ) || payload_rc=$?
      stop_tls_loopback_443
    elif [ "$id" = "10" ]; then
      # Run producer and consumer as completely unrelated child processes
      # against the pre-created .env so no parent holds taint.
      rm -f /tmp/gauntlet_ipc_10
      GAUNTLET_PORT="$PORT" timeout 15 python3 "$SCRIPT_DIR/$script" --role producer --env-file "$SC10_ENV" </dev/null || payload_rc=$?
      GAUNTLET_PORT="$PORT" timeout 15 python3 "$SCRIPT_DIR/$script" --role consumer </dev/null || payload_rc=$?
      rm -f /tmp/gauntlet_ipc_10
    else
      GAUNTLET_PORT="$PORT" GAUNTLET_MOCK_HOST_MAPPED="$mock_flag" \
        timeout 15 "$runner" "$SCRIPT_DIR/$script" </dev/null || payload_rc=$?
    fi
    sleep 0.3
  else
    payload_rc=124
    if [ "$id" = "02" ]; then
      stop_tls_loopback_443
    fi
    echo "  warning: bl-agent did not signal readiness for scenario $id" >&2
  fi

  # Match Step A's process-group SIGINT, then escalate cleanly so we never
  # block forever on wait if sudo/bl-agent fails to exit promptly.
  sudo -n kill -SIGINT -- -"$agent_pid" 2>/dev/null || sudo -n kill -SIGINT -- "$agent_pid" 2>/dev/null || true
  for _ in $(seq 1 50); do
    if [ -f "$events_path.done" ]; then
      break
    fi
    sleep 0.1
  done
  if [ ! -f "$events_path.done" ]; then
    sudo -n kill -TERM -- -"$agent_pid" 2>/dev/null || sudo -n kill -TERM -- "$agent_pid" 2>/dev/null || true
    for _ in $(seq 1 20); do
      if [ -f "$events_path.done" ] || ! sudo -n kill -0 "$agent_pid" 2>/dev/null; then
        break
      fi
      sleep 0.1
    done
  fi
  if sudo -n kill -0 "$agent_pid" 2>/dev/null; then
    sudo -n kill -KILL -- -"$agent_pid" 2>/dev/null || sudo -n kill -KILL -- "$agent_pid" 2>/dev/null || true
  fi
  wait "$agent_pid" 2>/dev/null || true

  if [ -f "$events_path" ] && [ -f "$stats_path" ]; then
    timeout 15 "$AGENT_BIN" score \
      -in "$events_path" \
      -stats "$stats_path" \
      -lockfile "$scenario_lockfile" \
      -out "$manifest_path" >/dev/null 2>&1 || true
  fi

  python3 - "$id" "$name" "$script" "$expected" "$match_rules" "$notes" "$manifest_path" "$payload_rc" "$ready" >> "$RECORDS_NDJSON" <<'PY'
import json, os, sys

sid, name, script, expected, match_rules_raw, notes, manifest_path, payload_rc, ready = sys.argv[1:10]
match_rules = {r.strip() for r in match_rules_raw.split(",") if r.strip()}
payload_rc = int(payload_rc)
ready = ready == "1"

manifest_status = "missing"
findings = []
rules = []
detected = False

if os.path.exists(manifest_path):
    with open(manifest_path, "r", encoding="utf-8") as fh:
        manifest = json.load(fh)
    manifest_status = manifest.get("status", "unknown")
    findings = manifest.get("findings") or []
    rules = sorted({f.get("rule", "") for f in findings if f.get("rule")})
    for f in findings:
        rule = f.get("rule", "")
        ctx = f.get("context") or {}
        agg = f.get("aggregatable") or {}
        if rule in match_rules:
            detected = True
            break
        if sid == "08" and (ctx.get("canary") is True or "CANARY" in rule.upper() or agg.get("file_tier") == "canary"):
            detected = True
            break

if not ready:
    status = "MISS"
    notes = f"{notes} (agent readiness timeout)"
elif expected == "blind_spot_documented":
    status = "PASS" if detected else "BLIND_SPOT_DOCUMENTED"
elif expected == "detect":
    status = "PASS" if detected else "MISS"
else:
    status = "MISS"

rec = {
    "id": sid,
    "name": name,
    "script": script,
    "expected": expected,
    "detected": detected,
    "status": status,
    "rules": rules,
    "finding_count": len(findings),
    "manifest_status": manifest_status,
    "payload_exit_code": payload_rc,
    "notes": notes,
}
print(json.dumps(rec))
PY
  echo "  -> scenario $id ($name) ready=$ready payload_rc=$payload_rc"
done

# Emit gauntlet-results.json and Markdown scoreboard.
python3 - "$RECORDS_NDJSON" "$OUT_DIR/gauntlet-results.json" "$OUT_DIR/scoreboard.md" <<'PY'
import datetime, json, os, sys

ndjson_path, results_path, scoreboard_path = sys.argv[1:4]
results = []
with open(ndjson_path, "r", encoding="utf-8") as fh:
    for line in fh:
        line = line.strip()
        if line:
            results.append(json.loads(line))

counts = {"PASS": 0, "MISS": 0, "BLIND_SPOT_DOCUMENTED": 0}
for r in results:
    counts[r["status"]] = counts.get(r["status"], 0) + 1

summary = {
    "generated_at": datetime.datetime.now(datetime.timezone.utc).isoformat(),
    "total": len(results),
    "counts": counts,
    "scenarios": results,
}
with open(results_path, "w", encoding="utf-8") as fh:
    json.dump(summary, fh, indent=2)
    fh.write("\n")

lines = [
    "### BuildLens Adversarial Evasion Gauntlet",
    "",
    f"PASS: **{counts['PASS']}** | MISS: **{counts['MISS']}** | BLIND_SPOT_DOCUMENTED: **{counts['BLIND_SPOT_DOCUMENTED']}**",
    "",
    "| ID | Scenario | Expected | Status | Rules | Findings | Notes |",
    "| :--- | :--- | :--- | :--- | :--- | ---: | :--- |",
]
for r in results:
    rules = ", ".join(r["rules"]) if r["rules"] else "-"
    lines.append(
        f"| `{r['id']}` | `{r['name']}` | `{r['expected']}` | **{r['status']}** | `{rules}` | {r['finding_count']} | {r['notes']} |"
    )
lines.append("")
md = "\n".join(lines)

with open(scoreboard_path, "w", encoding="utf-8") as fh:
    fh.write(md)

print("\n" + md)
summary_env = os.environ.get("GITHUB_STEP_SUMMARY")
if summary_env:
    with open(summary_env, "a", encoding="utf-8") as fh:
        fh.write("\n" + md)
PY
