'use strict';
// Attributes processes to the application that owns them.
//
// A command such as /usr/sbin/ioreg that Zoom spawns must count as Zoom, not as
// "ioreg". We track fork/exec events from Endpoint Security and let every child
// inherit its parent's app unless it execs into a different .app bundle.

const fs = require('fs');
const path = require('path');
const { execFileSync, execFile } = require('child_process');

const SELF = { appId: '__self__', appName: 'Aptrack', appPath: null, isApple: false, self: true };

const pidApp = new Map(); // pid -> app
const bundleCache = new Map(); // bundlePath -> app
const bundleIdCache = new Map(); // bundleId -> app
const exitTimers = new Map();
const pendingPidLookups = new Map();

const SELF_PATH_HINTS = [
  '/Library/Application Support/Aptrack/runtime/',
  `${path.sep}Tracker${path.sep}node_modules${path.sep}electron${path.sep}`, // project folder name
  `${path.sep}Aptrack${path.sep}node_modules${path.sep}electron${path.sep}`,
  '/Aptrack.app/',
];

pidApp.set(process.pid, SELF);

function outerBundle(execPath) {
  if (!execPath) return null;
  const idx = execPath.indexOf('.app/');
  if (idx === -1) return execPath.endsWith('.app') ? execPath : null;
  return execPath.slice(0, idx + 4);
}

function readInfoPlist(bundlePath) {
  const plist = path.join(bundlePath, 'Contents', 'Info.plist');
  try {
    if (!fs.existsSync(plist)) return {};
    const out = execFileSync('/usr/bin/plutil', ['-convert', 'json', '-o', '-', plist], { timeout: 3000 });
    return JSON.parse(String(out));
  } catch (_) {
    return {};
  }
}

function appFromBundle(bundlePath) {
  if (bundleCache.has(bundlePath)) return bundleCache.get(bundlePath);
  const info = readInfoPlist(bundlePath);
  const bundleId = info.CFBundleIdentifier || null;
  const name = info.CFBundleDisplayName || info.CFBundleName || path.basename(bundlePath, '.app');
  const isSelf = SELF_PATH_HINTS.some((h) => bundlePath.includes(h)) || bundleId === 'dev.aptrack.app';
  const app = isSelf
    ? SELF
    : {
        appId: bundleId || bundlePath,
        appName: name,
        appPath: bundlePath,
        bundleId,
        isApple: Boolean(bundleId && bundleId.startsWith('com.apple.')) || bundlePath.startsWith('/System/'),
      };
  bundleCache.set(bundlePath, app);
  if (bundleId && !isSelf) bundleIdCache.set(bundleId, app);
  return app;
}

function appFromBinary(execPath, isPlatform) {
  if (SELF_PATH_HINTS.some((h) => execPath.includes(h))) return SELF;
  return {
    appId: execPath,
    appName: path.basename(execPath),
    appPath: execPath,
    bundleId: null,
    isApple: Boolean(isPlatform) || execPath.startsWith('/System/') || execPath.startsWith('/usr/') || execPath.startsWith('/bin/') || execPath.startsWith('/sbin/'),
  };
}

/**
 * proc: { pid, ppid, path, responsiblePid, isPlatform }
 * Returns the app this process belongs to.
 */
function identify(proc) {
  if (!proc) return SELF;
  if (proc.pid && pidApp.has(proc.pid)) return pidApp.get(proc.pid);
  const bundle = outerBundle(proc.path);
  let app = null;
  if (bundle) app = appFromBundle(bundle);
  if (!app && proc.responsiblePid && proc.responsiblePid !== proc.pid && pidApp.has(proc.responsiblePid)) {
    app = pidApp.get(proc.responsiblePid);
  }
  if (!app && proc.ppid && proc.ppid > 1 && pidApp.has(proc.ppid)) app = pidApp.get(proc.ppid);
  if (!app && proc.ppid === process.pid) app = SELF;
  if (!app) app = appFromBinary(proc.path || `pid:${proc.pid}`, proc.isPlatform);
  if (proc.pid) remember(proc.pid, app);
  return app;
}

function remember(pid, app) {
  pidApp.set(pid, app);
  const t = exitTimers.get(pid);
  if (t) {
    clearTimeout(t);
    exitTimers.delete(pid);
  }
}

/** A process forked: the child belongs to the parent's app. */
function noteFork(parentProc, childPid) {
  if (!childPid) return;
  remember(childPid, identify(parentProc));
}

/**
 * A process exec'd into newPath. If the new image is a different .app bundle the
 * process now belongs to that app, otherwise it keeps the app it already had.
 * Returns { app, previousApp }.
 */
function noteExec(proc, newPath) {
  const previousApp = identify(proc);
  const bundle = outerBundle(newPath);
  let app = previousApp;
  if (bundle) {
    const bundleApp = appFromBundle(bundle);
    // launchd (pid 1) / xpcproxy start apps: the new bundle owns the process.
    if (bundleApp !== previousApp) app = bundleApp;
  } else if (previousApp.isApple && !previousApp.bundleId && proc.ppid === 1) {
    // a launchd-started standalone binary is its own "app"
    app = appFromBinary(newPath, false);
  }
  if (proc.pid) remember(proc.pid, app);
  return { app, previousApp };
}

function noteExit(pid) {
  if (!pid || pid === process.pid) return;
  // Keep the mapping briefly: network/TCC events can arrive just after exit.
  const t = setTimeout(() => {
    pidApp.delete(pid);
    exitTimers.delete(pid);
  }, 120000);
  exitTimers.set(pid, t);
}

/** Resolve a pid seen in network data. Uses the cache, else `ps`. */
function resolvePid(pid) {
  if (!pid) return Promise.resolve(null);
  if (pidApp.has(pid)) return Promise.resolve(pidApp.get(pid));
  if (pendingPidLookups.has(pid)) return pendingPidLookups.get(pid);
  const p = new Promise((resolve) => {
    execFile('/bin/ps', ['-o', 'ppid=,comm=', '-p', String(pid)], { timeout: 2000 }, (err, stdout) => {
      pendingPidLookups.delete(pid);
      const line = String(stdout || '').trim();
      if (err || !line) return resolve(null);
      const m = line.match(/^(\d+)\s+(.*)$/);
      const ppid = m ? Number(m[1]) : 0;
      const exe = m ? m[2] : line;
      resolve(identify({ pid, ppid, path: exe }));
    });
  });
  pendingPidLookups.set(pid, p);
  return p;
}

/** Resolve an app by bundle id (TCC and sensor logs give bundle ids). */
function byBundleId(bundleId, hintPath) {
  if (!bundleId) return null;
  if (bundleIdCache.has(bundleId)) return bundleIdCache.get(bundleId);
  if (hintPath) {
    const b = outerBundle(hintPath);
    if (b) {
      const app = appFromBundle(b);
      if (app.bundleId === bundleId || app === SELF) return app;
    }
  }
  let found = null;
  try {
    const out = execFileSync('/usr/bin/mdfind', [`kMDItemCFBundleIdentifier == "${bundleId.replace(/["\\]/g, '')}"`], {
      timeout: 3000,
    });
    const first = String(out).split('\n').find((l) => l.endsWith('.app'));
    if (first) found = appFromBundle(first);
  } catch (_) {}
  if (!found || (found !== SELF && found.bundleId !== bundleId)) {
    found = {
      appId: bundleId,
      appName: bundleId.split('.').pop() || bundleId,
      appPath: hintPath || null,
      bundleId,
      isApple: bundleId.startsWith('com.apple.'),
    };
  }
  bundleIdCache.set(bundleId, found);
  return found;
}

function knownPidsFor(appId) {
  const pids = [];
  for (const [pid, app] of pidApp) if (app.appId === appId && pid !== process.pid) pids.push(pid);
  return pids;
}

module.exports = { SELF, identify, noteFork, noteExec, noteExit, resolvePid, byBundleId, knownPidsFor, outerBundle };
