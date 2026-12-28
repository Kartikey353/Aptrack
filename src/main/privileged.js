'use strict';
// Starting / installing the root helper. Uses the standard macOS administrator
// prompt (osascript "with administrator privileges").

const os = require('os');
const path = require('path');
const { execFile } = require('child_process');
const { app } = require('electron');

const DAEMON_LABEL = 'dev.aptrack.helper';
const DAEMON_PLIST = `/Library/LaunchDaemons/${DAEMON_LABEL}.plist`;

function shq(s) {
  return `'${String(s).replace(/'/g, `'\\''`)}'`;
}

function appleScriptString(s) {
  return `"${String(s).replace(/\\/g, '\\\\').replace(/"/g, '\\"')}"`;
}

function runAsAdmin(shellCommand, prompt) {
  const script = `do shell script ${appleScriptString(shellCommand)} with administrator privileges with prompt ${appleScriptString(prompt)}`;
  return new Promise((resolve) => {
    execFile('/usr/bin/osascript', ['-e', script], { timeout: 10 * 60 * 1000, maxBuffer: 4 << 20 }, (err, stdout, stderr) => {
      if (err) {
        const msg = String(stderr || err.message);
        if (/User canceled|-128/.test(msg)) return resolve({ ok: false, message: 'Cancelled.' });
        return resolve({ ok: false, message: msg.trim().slice(-600) });
      }
      resolve({ ok: true, message: String(stdout).trim().slice(-600) });
    });
  });
}

/** The .app bundle whose binary runs the helper (Electron.app in dev, Aptrack.app packaged). */
function runtimeBundle() {
  const exe = process.execPath;
  const idx = exe.indexOf('.app/');
  return idx === -1 ? null : exe.slice(0, idx + 4);
}

function projectRoot() {
  return app.getAppPath();
}

function helperEntry() {
  return path.join(projectRoot(), 'src', 'helper', 'index.js');
}

function startSession() {
  const uid = process.getuid();
  const home = os.homedir();
  // If the background service is installed, just restart it instead of
  // starting a second helper that would fight over the socket.
  const cmd = [
    `if [ -f ${shq(DAEMON_PLIST)} ]; then launchctl kickstart -k system/${DAEMON_LABEL};`,
    'else mkdir -p /Library/Logs/Aptrack;',
    `pkill -f ${shq(helperEntry())} >/dev/null 2>&1;`,
    `ELECTRON_RUN_AS_NODE=1 TRACKER_UID=${uid} TRACKER_HOME=${shq(home)} TRACKER_MODE=session`,
    `nohup ${shq(process.execPath)} ${shq(helperEntry())}`,
    '>> /Library/Logs/Aptrack/helper-session.log 2>&1 < /dev/null & fi',
  ].join(' ');
  return runAsAdmin(cmd, 'Aptrack needs administrator access to start its monitoring helper for this session.');
}

function install() {
  const bundle = runtimeBundle();
  if (!bundle) return Promise.resolve({ ok: false, message: 'Could not find the Electron app bundle to install as the helper runtime.' });
  const script = path.join(projectRoot(), 'scripts', 'install-helper.sh');
  const cmd = `/bin/bash ${shq(script)} ${process.getuid()} ${shq(os.homedir())} ${shq(bundle)} ${shq(projectRoot())}`;
  return runAsAdmin(cmd, 'Aptrack needs administrator access to install its background monitoring service.');
}

function uninstall() {
  const script = path.join(projectRoot(), 'scripts', 'uninstall-helper.sh');
  return runAsAdmin(`/bin/bash ${shq(script)}`, 'Aptrack needs administrator access to remove its background service.');
}

module.exports = { startSession, install, uninstall, runtimeBundle };
