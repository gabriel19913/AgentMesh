#!/usr/bin/env bash
# One-command local launcher for AgentMesh (Blind Relay + Local Daemon) on Linux/macOS
set -euo pipefail

DATA_DIR="${AGENTMESH_DATA_DIR:-.agentmesh-local}"
NODE_NAME="${AGENTMESH_NODE_NAME:-LocalNode}"
RELAY_BIND="${AGENTMESH_RELAY_BIND:-127.0.0.1:8443}"
DAEMON_BIND="${AGENTMESH_DAEMON_BIND:-127.0.0.1:7420}"

RELAY_BIN="target/release/agentmesh-relay"
DAEMON_BIN="target/release/agentmesh"

if [[ ! -x "$RELAY_BIN" || ! -x "$DAEMON_BIN" ]]; then
  echo "[AgentMesh] Building release binaries (first run)..."
  cargo build --release --bin agentmesh --bin agentmesh-relay
fi

mkdir -p "$DATA_DIR"
PASS_FILE="$DATA_DIR/local.pass"
if [[ ! -f "$PASS_FILE" ]]; then
  printf 'local-dev-passphrase' > "$PASS_FILE"
  chmod 600 "$PASS_FILE"
fi

if [[ ! -f "$DATA_DIR/agentmesh.db" ]]; then
  echo "[AgentMesh] Initializing local hybrid PQ identity in $DATA_DIR..."
  "$DAEMON_BIN" --headless --data-dir "$DATA_DIR" --passphrase-file "$PASS_FILE" \
    init --name "$NODE_NAME" --relay "ws://$RELAY_BIND/ws"
fi

echo "[AgentMesh] Starting Blind Relay on http://$RELAY_BIND (healthz: http://$RELAY_BIND/healthz)..."
"$RELAY_BIN" --bind "$RELAY_BIND" &
RELAY_PID=$!

cleanup() {
  echo ""
  echo "[AgentMesh] Stopping Blind Relay..."
  kill "$RELAY_PID" 2>/dev/null || true
}
trap cleanup EXIT INT TERM

sleep 1
echo "[AgentMesh] Starting Daemon on http://$DAEMON_BIND (Press Ctrl+C to stop both)..."
"$DAEMON_BIN" --headless --data-dir "$DATA_DIR" --passphrase-file "$PASS_FILE" daemon --bind "$DAEMON_BIND"
