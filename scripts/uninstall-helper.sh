#!/bin/bash
# Removes the Aptrack helper LaunchDaemon and its root-owned copies.
# Recorded history is kept unless you pass --purge.

set -uo pipefail

if [ "$(id -u)" != "0" ]; then
  echo "Run as root: sudo bash $0 [--purge]" >&2
  exit 1
fi

BASE="/Library/Application Support/Aptrack"
LABEL="dev.aptrack.helper"
PLIST="/Library/LaunchDaemons/$LABEL.plist"

launchctl bootout "system/$LABEL" 2>/dev/null || true
pkill -f "src/helper/index.js" 2>/dev/null || true
rm -f "$PLIST"
rm -rf "$BASE/runtime" "$BASE/app" "$BASE/run"

if [ "${1:-}" = "--purge" ]; then
  rm -rf "$BASE" /Library/Logs/Aptrack
  echo "Aptrack helper removed, history and logs deleted."
else
  echo "Aptrack helper removed. History kept in $BASE/data (run with --purge to delete it)."
fi
echo "You can also remove the runtime from System Settings → Privacy & Security → Full Disk Access."
