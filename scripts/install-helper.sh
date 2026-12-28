#!/bin/bash
# Installs the Aptrack helper as a LaunchDaemon (runs as root, starts at boot).
#
# Usage (as root): install-helper.sh <uid> [home] [runtime.app] [project-root]
#   uid          console user who may talk to the helper (socket owner)
#   home         that user's home (lets deep mode find `pip3 install --user frida`)
#   runtime.app  Electron.app (dev) or Aptrack.app (packaged) to run the helper with
#   project-root folder containing package.json and src/
#
# Everything that runs as root is COPIED to a root-owned folder, so nothing in
# your user-writable project directory is ever executed as root.

set -euo pipefail

if [ "$(id -u)" != "0" ]; then
  echo "Run as root: sudo bash $0 $(id -u)" >&2
  exit 1
fi

OWNER_UID="${1:?usage: install-helper.sh <uid> [home] [runtime.app] [project-root]}"
SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
PROJECT_ROOT="${4:-$(cd "$SCRIPT_DIR/.." && pwd)}"
OWNER_HOME="${2:-$(dscl . -list /Users UniqueID | awk -v u="$OWNER_UID" '$2==u{print $1}' | head -1 | xargs -I{} dscl . -read /Users/{} NFSHomeDirectory | awk '{print $2}')}"

RUNTIME_APP="${3:-}"
if [ -z "$RUNTIME_APP" ]; then
  RUNTIME_APP="$PROJECT_ROOT/node_modules/electron/dist/Electron.app"
fi
if [ ! -d "$RUNTIME_APP" ]; then
  echo "Runtime app not found: $RUNTIME_APP (run npm install first)" >&2
  exit 1
fi

BASE="/Library/Application Support/Aptrack"
LABEL="dev.aptrack.helper"
PLIST="/Library/LaunchDaemons/$LABEL.plist"
LOG_DIR="/Library/Logs/Aptrack"

echo "==> Stopping any running helper"
launchctl bootout "system/$LABEL" 2>/dev/null || true
pkill -f "src/helper/index.js" 2>/dev/null || true
sleep 1

echo "==> Copying runtime and helper code to $BASE"
mkdir -p "$BASE/runtime" "$BASE/app/src" "$BASE/run" "$BASE/data" "$LOG_DIR"
RUNTIME_NAME="$(basename "$RUNTIME_APP")"
rm -rf "$BASE/runtime/$RUNTIME_NAME"
ditto "$RUNTIME_APP" "$BASE/runtime/$RUNTIME_NAME"
rm -rf "$BASE/app/src/helper" "$BASE/app/src/shared"
ditto "$PROJECT_ROOT/src/helper" "$BASE/app/src/helper"
ditto "$PROJECT_ROOT/src/shared" "$BASE/app/src/shared"
cp "$PROJECT_ROOT/package.json" "$BASE/app/package.json"

chown -R root:wheel "$BASE/runtime" "$BASE/app" "$BASE/run"
chmod -R go-w "$BASE/runtime" "$BASE/app"
chmod 755 "$BASE" "$BASE/run"
chown root:wheel "$BASE/data"
chmod 700 "$BASE/data"

EXEC_NAME="$(/usr/bin/plutil -extract CFBundleExecutable raw "$BASE/runtime/$RUNTIME_NAME/Contents/Info.plist")"
EXEC="$BASE/runtime/$RUNTIME_NAME/Contents/MacOS/$EXEC_NAME"
if [ ! -x "$EXEC" ]; then
  echo "Runtime executable not found: $EXEC" >&2
  exit 1
fi

echo "==> Writing $PLIST"
rm -f "$PLIST"
plutil -create xml1 "$PLIST"
plutil -insert Label -string "$LABEL" "$PLIST"
plutil -insert ProgramArguments -array "$PLIST"
plutil -insert ProgramArguments -string "$EXEC" -append "$PLIST"
plutil -insert ProgramArguments -string "$BASE/app/src/helper/index.js" -append "$PLIST"
plutil -insert EnvironmentVariables -dictionary "$PLIST"
plutil -insert EnvironmentVariables.ELECTRON_RUN_AS_NODE -string "1" "$PLIST"
plutil -insert EnvironmentVariables.TRACKER_UID -string "$OWNER_UID" "$PLIST"
plutil -insert EnvironmentVariables.TRACKER_HOME -string "$OWNER_HOME" "$PLIST"
plutil -insert EnvironmentVariables.TRACKER_MODE -string "daemon" "$PLIST"
plutil -insert EnvironmentVariables.PATH -string "/usr/bin:/bin:/usr/sbin:/sbin:/usr/local/bin:/opt/homebrew/bin" "$PLIST"
plutil -insert RunAtLoad -bool true "$PLIST"
plutil -insert KeepAlive -bool true "$PLIST"
plutil -insert ThrottleInterval -integer 10 "$PLIST"
plutil -insert StandardOutPath -string "$LOG_DIR/helper.log" "$PLIST"
plutil -insert StandardErrorPath -string "$LOG_DIR/helper.log" "$PLIST"
chown root:wheel "$PLIST"
chmod 644 "$PLIST"

echo "==> Starting service"
launchctl bootstrap system "$PLIST"
launchctl enable "system/$LABEL"
launchctl kickstart -k "system/$LABEL" || true

cat <<EOF

Aptrack helper installed and running.

ONE MORE STEP (required for process/file monitoring):
  System Settings → Privacy & Security → Full Disk Access → "+" → add:
    $BASE/runtime/$RUNTIME_NAME
  (Press Cmd+Shift+G in the file picker and paste the path.)
  Then restart the helper:  sudo launchctl kickstart -k system/$LABEL

Logs: $LOG_DIR/helper.log
EOF
