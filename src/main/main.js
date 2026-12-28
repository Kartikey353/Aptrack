'use strict';
// Electron main process: window, menu-bar item, notifications, and the bridge
// between the renderer (window.tracker) and the root helper's socket.

const fs = require('fs');
const path = require('path');
const { app, BrowserWindow, ipcMain, Notification, Tray, Menu, nativeImage, shell } = require('electron');
const { HelperClient } = require('./helper-client');
const privileged = require('./privileged');
const { SEVERITY_RANK, DEFAULT_SETTINGS, CATEGORIES } = require('../shared/constants');
const pkg = require('../../package.json');

let win = null;
let tray = null;
let settings = { ...DEFAULT_SETTINGS };
let lastHelperStatus = null;
let alertCount = 0;

const client = new HelperClient();

if (!app.requestSingleInstanceLock()) {
  app.quit();
}

// ---------------------------------------------------------------- status
function disconnectedStatus() {
  const off = { state: 'unavailable', message: 'Helper not running' };
  return {
    helperConnected: false,
    helperMode: 'none',
    collectors: { es: off, tcc: off, sensor: off, net: off, traffic: off, deep: off },
    needsFullDiskAccess: false,
    fullDiskAccessPath: null,
    eventsToday: 0,
    dataDir: null,
    version: pkg.version,
  };
}

function currentStatus() {
  if (!client.connected || !lastHelperStatus) return disconnectedStatus();
  return { ...lastHelperStatus, helperConnected: true };
}

function send(channel, payload) {
  if (win && !win.isDestroyed()) win.webContents.send(channel, payload);
}

client.on('connected', async () => {
  try {
    lastHelperStatus = await client.request('getStatus');
    settings = { ...DEFAULT_SETTINGS, ...(await client.request('getSettings')) };
  } catch (_) {}
  send('tracker:status', currentStatus());
  updateTray();
});

client.on('disconnected', () => {
  lastHelperStatus = null;
  send('tracker:status', currentStatus());
  updateTray();
});

client.on('push', (kind, data) => {
  if (kind === 'event') {
    send('tracker:event', data);
    maybeNotify(data);
  } else if (kind === 'update') {
    send('tracker:update', data);
  } else if (kind === 'status') {
    lastHelperStatus = data;
    send('tracker:status', currentStatus());
  } else if (kind === 'settings') {
    settings = { ...DEFAULT_SETTINGS, ...data };
  }
});

// --------------------------------------------------------- notifications
const recentNotified = new Map();

function maybeNotify(e) {
  if (!e || !Notification.isSupported()) return;
  const rank = SEVERITY_RANK[e.severity] || 0;
  const loud = rank >= SEVERITY_RANK[settings.notifyMinSeverity];
  const novel = e.novel && rank >= SEVERITY_RANK[settings.notifyNovelMinSeverity];
  if (!loud && !novel) return;
  // At most one notification per app + title every 10 minutes.
  const key = `${e.appId}|${e.title}`;
  const now = Date.now();
  if (recentNotified.has(key) && now - recentNotified.get(key) < 10 * 60 * 1000) return;
  recentNotified.set(key, now);
  if (recentNotified.size > 500) recentNotified.clear();

  alertCount += 1;
  updateTray();
  const cat = CATEGORIES[e.category];
  const n = new Notification({
    title: `${e.appName}${novel && !loud ? ' — unusual' : ''}`,
    subtitle: cat ? cat.label : undefined,
    body: e.title,
    silent: rank < SEVERITY_RANK.critical,
  });
  n.on('click', showWindow);
  n.show();
}

// ------------------------------------------------------------------ tray
function updateTray() {
  if (!tray) return;
  const connected = client.connected;
  tray.setTitle(connected ? (alertCount ? `◉ ${alertCount}` : '◉') : '◉ !');
  tray.setToolTip(connected ? `Aptrack — ${alertCount} alerts` : 'Aptrack — helper not running');
}

function createTray() {
  // Text-only menu-bar item (no image asset needed).
  tray = new Tray(nativeImage.createEmpty());
  tray.setContextMenu(
    Menu.buildFromTemplate([
      { label: 'Show Aptrack', click: showWindow },
      {
        label: 'Clear alert count',
        click: () => {
          alertCount = 0;
          updateTray();
        },
      },
      { type: 'separator' },
      { label: 'Quit Aptrack (helper keeps running)', click: () => app.exit(0) },
    ]),
  );
  tray.on('click', showWindow);
  updateTray();
}

// ---------------------------------------------------------------- window
function createWindow() {
  win = new BrowserWindow({
    width: 1180,
    height: 760,
    minWidth: 880,
    minHeight: 560,
    title: 'Aptrack',
    show: false,
    webPreferences: {
      preload: path.join(__dirname, '..', 'preload', 'preload.js'),
      contextIsolation: true,
      nodeIntegration: false,
      sandbox: true,
      spellcheck: false,
    },
  });
  win.loadFile(path.join(__dirname, '..', 'renderer', 'index.html'));
  win.once('ready-to-show', () => win.show());
  win.on('focus', () => {
    alertCount = 0;
    updateTray();
  });
  win.on('closed', () => {
    win = null;
  });
  // The UI never navigates or opens windows.
  win.webContents.on('will-navigate', (e) => e.preventDefault());
  win.webContents.setWindowOpenHandler(() => ({ action: 'deny' }));
}

function showWindow() {
  if (!win) createWindow();
  else {
    if (win.isMinimized()) win.restore();
    win.show();
    win.focus();
  }
}

// ---------------------------------------------------------------- export
function csvCell(v) {
  const s = v === null || v === undefined ? '' : String(v);
  return /[",\n\r]/.test(s) ? `"${s.replace(/"/g, '""')}"` : s;
}

async function exportApp({ appId, format }) {
  const data = await client.request('exportData', { appId }, 60000);
  const safeName = String((data.app && data.app.appName) || appId).replace(/[^\w.-]+/g, '_').slice(0, 60);
  const stamp = new Date().toISOString().slice(0, 19).replace(/[:T]/g, '-');
  const file = path.join(app.getPath('downloads'), `aptrack-${safeName}-${stamp}.${format === 'csv' ? 'csv' : 'json'}`);
  if (format === 'csv') {
    const cols = ['time', 'lastTime', 'count', 'severity', 'category', 'title', 'detail', 'unusual', 'pid', 'source'];
    const rows = [cols.join(',')];
    for (const e of data.events) {
      rows.push(
        [new Date(e.ts).toISOString(), new Date(e.lastTs).toISOString(), e.count, e.severity, e.category, e.title, e.detail, e.novel ? 'yes' : '', e.pid ?? '', e.source]
          .map(csvCell)
          .join(','),
      );
    }
    fs.writeFileSync(file, rows.join('\n') + '\n');
  } else {
    fs.writeFileSync(file, JSON.stringify({ exportedAt: new Date().toISOString(), ...data }, null, 2));
  }
  shell.showItemInFolder(file);
  return { path: file };
}

// ------------------------------------------------------------------- IPC
async function afterHelperAction(result) {
  if (result.ok) {
    client.reconnectSoon();
    setTimeout(() => client.reconnectSoon(), 2500);
  }
  return result;
}

const local = {
  getStatus: async () => {
    if (client.connected) {
      try {
        lastHelperStatus = await client.request('getStatus');
      } catch (_) {}
    }
    return currentStatus();
  },
  exportApp,
  startHelperSession: async () => afterHelperAction(await privileged.startSession()),
  installHelper: async () => {
    const r = await afterHelperAction(await privileged.install());
    if (r.ok) shell.openExternal('x-apple.systempreferences:com.apple.preference.security?Privacy_AllFiles');
    return r;
  },
  uninstallHelper: async () => {
    if (client.connected) {
      try {
        await client.request('shutdown', {}, 3000);
      } catch (_) {}
    }
    return privileged.uninstall();
  },
  openFullDiskAccessSettings: () => {
    shell.openExternal('x-apple.systempreferences:com.apple.preference.security?Privacy_AllFiles');
  },
  revealInFinder: (p) => {
    if (typeof p === 'string' && p.startsWith('/') && fs.existsSync(p)) shell.showItemInFolder(p);
  },
};

const REMOTE = new Set([
  'listApps',
  'getAppEvents',
  'getRecentEvents',
  'getTraffic',
  'getSettings',
  'setSettings',
  'setAppRetention',
  'ignoreApp',
  'clearApp',
  'deepStart',
  'deepStop',
]);

ipcMain.handle('tracker:invoke', async (event, method, params) => {
  if (!win || event.sender !== win.webContents) throw new Error('unauthorized');
  if (Object.prototype.hasOwnProperty.call(local, method)) return local[method](params);
  if (!REMOTE.has(method)) throw new Error(`Unknown method ${method}`);
  const result = await client.request(method, params || {}, method === 'deepStart' ? 30000 : 20000);
  if (method === 'setSettings' || method === 'setAppRetention' || method === 'ignoreApp') settings = { ...DEFAULT_SETTINGS, ...result };
  return result;
});

// ------------------------------------------------------------- lifecycle
app.on('second-instance', showWindow);

app.whenReady().then(() => {
  app.setName('Aptrack');
  client.start();
  createTray();
  createWindow();
});

app.on('activate', showWindow);

// Keep running in the menu bar when the window is closed.
app.on('window-all-closed', (e) => {
  if (e && e.preventDefault) e.preventDefault();
});

app.on('before-quit', () => client.stop());
