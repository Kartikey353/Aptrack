#!/bin/bash
# One command for dev mode: starts the root helper (session mode, from this
# folder) and the Electron UI together. Quitting the app or pressing Ctrl+C
# stops the helper. Nothing is installed.

set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
cd "$ROOT"

if [ ! -d node_modules/electron ]; then
  echo "==> First run: installing dependencies"
  npm install
fi

ELECTRON="$(node scripts/electron-path.js)"
if [ ! -x "$ELECTRON" ]; then
  echo "Could not find the Electron executable." >&2
  exit 1
fi
HELPER="$ROOT/src/helper/index.js"

echo "==> The helper needs root (eslogger, tcpdump, nettop). Enter your Mac password:"
sudo -v

# Stop a helper left over from an earlier run.
sudo pkill -TERM -f "$HELPER" 2>/dev/null || true

cleanup() {
  echo
  echo "==> Stopping helper"
  sudo pkill -TERM -f "$HELPER" 2>/dev/null || true
}
trap cleanup EXIT INT TERM

echo "==> Starting helper (logs prefixed with [helper])"
sudo ELECTRON_RUN_AS_NODE=1 TRACKER_UID="$(id -u)" TRACKER_HOME="$HOME" TRACKER_MODE=session \
  "$ELECTRON" "$HELPER" 2>&1 | sed -u 's/^/[helper] /' &

# Keep the sudo timestamp fresh so cleanup can stop the helper without a prompt.
( while true; do sudo -n true 2>/dev/null; sleep 60; done ) &
KEEPALIVE=$!
trap 'kill $KEEPALIVE 2>/dev/null; cleanup' EXIT INT TERM

sleep 2
echo "==> Starting Aptrack UI"
"$ELECTRON" "$ROOT"
