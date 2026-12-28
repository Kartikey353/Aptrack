'use strict';
// Aptrack privileged helper. Runs as root (LaunchDaemon or one-off session),
// collects activity, classifies it, stores it, and serves the Electron UI.
//
// Run with the Electron binary in Node mode:
//   ELECTRON_RUN_AS_NODE=1 TRACKER_UID=501 <Electron> src/helper/index.js

const path = require('path');
const fs = require('fs');
const log = require('./log');
const status = require('./status');
const apps = require('./apps');
const machineIds = require('./machine-ids');
const { Store, DAY } = require('./store');
const { startServer } = require('./server');
const es = require('./collectors/es');
const logstream = require('./collectors/logstream');
const net = require('./collectors/net');
const traffic = require('./collectors/traffic');
const deep = require('./collectors/deep');
const pkg = require('../../package.json');

if (typeof process.getuid === 'function' && process.getuid() !== 0) {
  console.error('Aptrack helper must run as root (it uses eslogger, tcpdump and nettop).');
  process.exit(1);
}

const BASE = process.env.TRACKER_BASE || '/Library/Application Support/Aptrack';
const DATA_DIR = path.join(BASE, 'data');
const SOCKET = process.env.TRACKER_SOCKET || path.join(BASE, 'run', 'aptrack.sock');
const MODE = process.env.TRACKER_MODE === 'daemon' ? 'daemon' : 'session';
const OWNER_UID = process.env.TRACKER_UID ? Number(process.env.TRACKER_UID) : null;
const RUNTIME_APP = apps.outerBundle(process.execPath) || process.execPath;

fs.mkdirSync(BASE, { recursive: true, mode: 0o755 });
fs.mkdirSync(DATA_DIR, { recursive: true, mode: 0o700 });
status.fullDiskAccessPath = RUNTIME_APP;

log.info(`Aptrack helper ${pkg.version} starting (mode=${MODE}, uid=${OWNER_UID}, runtime=${RUNTIME_APP})`);

const store = new Store(DATA_DIR, { ownerUid: OWNER_UID });

const ctx = {
  runtimeAppPath: RUNTIME_APP,
  settings: () => store.getSettings(),
  report(app, finding, opts) {
    if (!app || !finding) return null;
    return store.record(app, finding, opts);
  },
  recordTraffic(app, bytesIn, bytesOut, ts) {
    return store.recordTraffic(app, bytesIn, bytesOut, ts);
  },
  appMeta(appId) {
    const m = store.apps.get(appId);
    return m ? { appId, ...m } : null;
  },
  changed() {
    pushStatus();
  },
};

const deepMgr = deep.makeManager(ctx);

function buildStatus() {
  return {
    helperMode: MODE,
    collectors: status.collectors,
    needsFullDiskAccess: status.needsFullDiskAccess,
    fullDiskAccessPath: status.fullDiskAccessPath || RUNTIME_APP,
    eventsToday: store.eventsToday(),
    dataDir: DATA_DIR,
    version: pkg.version,
  };
}

const handlers = {
  ping: () => ({ ok: true, pid: process.pid }),
  getStatus: () => buildStatus(),
  listApps: ({ windowDays }) => store.listApps(windowDays || 7, deepMgr.activeApps()),
  getAppEvents: (p) => store.getAppEvents(p),
  getRecentEvents: ({ limit }) => store.getAppEvents({ limit: Math.min(Number(limit) || 100, 2000) }),
  getTraffic: ({ appId, sinceTs }) => store.getTraffic(appId, sinceTs || Date.now() - DAY),
  getSettings: () => store.getSettings(),
  setSettings: (patch) => store.setSettings(patch),
  setAppRetention: ({ appId, days }) => store.setAppRetention(appId, days),
  ignoreApp: ({ appId, ignored }) => store.ignoreApp(appId, ignored !== false),
  clearApp: ({ appId }) => {
    store.clearApp(appId);
    return { ok: true };
  },
  exportData: ({ appId }) => ({
    app: ctx.appMeta(appId) || { appId },
    events: store.allEventsFor(appId),
    traffic: store.getTraffic(appId, 0),
  }),
  deepStart: ({ appId }) => deepMgr.startFor(appId),
  deepStop: ({ appId }) => deepMgr.stopFor(appId),
  shutdown: () => {
    setTimeout(() => shutdown('rpc'), 100);
    return { ok: true };
  },
};

const server = startServer(SOCKET, handlers, { ownerUid: OWNER_UID });

store.on('event', (e) => server.push('event', e));
store.on('update', (u) => server.push('update', u));
store.on('settings', (s) => server.push('settings', s));

let statusTimer = null;
function pushStatus() {
  clearTimeout(statusTimer);
  statusTimer = setTimeout(() => server.push('status', buildStatus()), 300);
}
status.on('change', pushStatus);

const collectors = [];
machineIds.load().catch(() => {});
collectors.push(es.start(ctx));
// Give eslogger a moment so fork/exec attribution is warm before network data.
setTimeout(() => {
  collectors.push(logstream.start(ctx));
  collectors.push(net.start(ctx));
  collectors.push(traffic.start(ctx));
}, 1500);

let shuttingDown = false;
function shutdown(reason) {
  if (shuttingDown) return;
  shuttingDown = true;
  log.info(`shutting down (${reason})`);
  deepMgr.stopAll();
  for (const c of collectors) {
    try {
      c.stop();
    } catch (_) {}
  }
  store.close();
  server.close();
  setTimeout(() => process.exit(0), 300);
}

process.on('SIGTERM', () => shutdown('SIGTERM'));
process.on('SIGINT', () => shutdown('SIGINT'));
process.on('SIGHUP', () => shutdown('SIGHUP'));
process.on('uncaughtException', (err) => log.error(`uncaught: ${err.stack || err}`));
process.on('unhandledRejection', (err) => log.error(`unhandled rejection: ${err && err.stack ? err.stack : err}`));
