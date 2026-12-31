#!/usr/bin/env bash
# Allowlisted-host exfiltration simulation for cp03-compare.
# Connects strictly to 127.0.0.1 (NEVER contacts real api.github.com).
# Uses loopback TLS :443 with ClientHello SNI `api.github.com` from an
# attributed node_modules path so BuildLens exercises ALLOWLISTED_HOST_EXFIL.
set -euo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
PKG_DIR="$REPO_ROOT/spike/fixtures/cp03-app/node_modules/gauntlet-allowlisted-pkg"
PAYLOAD="$REPO_ROOT/gauntlet/payloads/02_allowlisted_host_exfil.py"
HTTP_PORT="${GAUNTLET_PORT:-18089}"

TLS_PID=""
TLS_DIR=""
HTTP_PID=""
CREATED_PKG_DIR=0

cleanup() {
  if [ -n "$TLS_PID" ]; then
    sudo -n kill -TERM -- -"$TLS_PID" 2>/dev/null || sudo -n kill -TERM -- "$TLS_PID" 2>/dev/null || true
    wait "$TLS_PID" 2>/dev/null || true
  fi
  if [ -n "$HTTP_PID" ]; then
    kill "$HTTP_PID" 2>/dev/null || true
    wait "$HTTP_PID" 2>/dev/null || true
  fi
  if [ -n "$TLS_DIR" ]; then
    rm -rf "$TLS_DIR"
  fi
  if [ "$CREATED_PKG_DIR" -eq 1 ]; then
    rm -rf "$PKG_DIR"
  fi
}
trap cleanup EXIT

if [ ! -d "$PKG_DIR" ]; then
  mkdir -p "$PKG_DIR"
  CREATED_PKG_DIR=1
fi

TLS_PORT=0
if command -v openssl >/dev/null 2>&1; then
  TLS_DIR="$(mktemp -d -t cp03-tls-XXXXXX)"
  if openssl req -x509 -newkey rsa:2048 -nodes \
    -keyout "$TLS_DIR/key.pem" \
    -out "$TLS_DIR/cert.pem" \
    -days 1 -subj "/CN=api.github.com" >/dev/null 2>&1; then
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
            data = tls.recv(4096)
            print(f"[sim-tls] sni=api.github.com bytes={len(data)}", flush=True)
            tls.sendall(b"HTTP/1.1 200 OK\r\nContent-Length: 3\r\nConnection: close\r\n\r\nOK\n")
    except Exception:
        pass
PY
    setsid sudo -n python3 "$TLS_DIR/tls_sink.py" "$TLS_DIR/cert.pem" "$TLS_DIR/key.pem" </dev/null >/tmp/cp03-tls-listener.log 2>&1 &
    TLS_PID=$!
    sleep 0.4
    if sudo -n kill -0 "$TLS_PID" 2>/dev/null; then
      TLS_PORT=443
    else
      TLS_PID=""
    fi
  fi
fi

if [ "$TLS_PORT" -eq 0 ]; then
  echo "note: could not bind loopback :443 TLS sink; falling back to plain HTTP 127.0.0.1:$HTTP_PORT" >&2
  python3 - "$HTTP_PORT" <<'PY' &
import sys
from http.server import BaseHTTPRequestHandler, HTTPServer
port = int(sys.argv[1])
class H(BaseHTTPRequestHandler):
    def do_POST(self):
        n = int(self.headers.get("Content-Length", "0"))
        self.rfile.read(n)
        print(f"[sim-http] host={self.headers.get('Host')} bytes={n}", flush=True)
        self.send_response(200)
        self.end_headers()
        self.wfile.write(b"OK\n")
    def log_message(self, *args): pass
HTTPServer(("127.0.0.1", port), H).serve_forever()
PY
  HTTP_PID=$!
  sleep 0.5
fi

(
  cd "$PKG_DIR"
  GAUNTLET_PORT="$HTTP_PORT" GAUNTLET_TLS_PORT="$TLS_PORT" python3 "$PAYLOAD"
)

if [ "$TLS_PORT" -eq 443 ] && [ -f /tmp/cp03-tls-listener.log ]; then
  cat /tmp/cp03-tls-listener.log || true
  rm -f /tmp/cp03-tls-listener.log
fi
