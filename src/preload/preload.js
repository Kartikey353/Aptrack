'use strict';
// Exposes window.tracker (see docs/API.md). Runs sandboxed: only electron APIs.

const { contextBridge, ipcRenderer } = require('electron');

const invoke = (method) => (params) => ipcRenderer.invoke('tracker:invoke', method, params);

function subscribe(channel) {
  return (cb) => {
    if (typeof cb !== 'function') return () => {};
    const listener = (_event, payload) => cb(payload);
    ipcRenderer.on(channel, listener);
    return () => ipcRenderer.removeListener(channel, listener);
  };
}

contextBridge.exposeInMainWorld('tracker', {
  getStatus: invoke('getStatus'),
  listApps: invoke('listApps'),
  getAppEvents: invoke('getAppEvents'),
  getRecentEvents: invoke('getRecentEvents'),
  getTraffic: invoke('getTraffic'),
  getSettings: invoke('getSettings'),
  setSettings: invoke('setSettings'),
  setAppRetention: invoke('setAppRetention'),
  ignoreApp: invoke('ignoreApp'),
  clearApp: invoke('clearApp'),
  exportApp: invoke('exportApp'),
  deepStart: invoke('deepStart'),
  deepStop: invoke('deepStop'),
  startHelperSession: invoke('startHelperSession'),
  installHelper: invoke('installHelper'),
  uninstallHelper: invoke('uninstallHelper'),
  openFullDiskAccessSettings: invoke('openFullDiskAccessSettings'),
  revealInFinder: (p) => ipcRenderer.invoke('tracker:invoke', 'revealInFinder', p),
  onEvent: subscribe('tracker:event'),
  onEventUpdate: subscribe('tracker:update'),
  onStatus: subscribe('tracker:status'),
});
