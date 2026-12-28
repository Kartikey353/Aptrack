'use strict';
// Collector status shared with the UI.

const { EventEmitter } = require('events');

const status = new EventEmitter();
status.collectors = {
  es: { state: 'stopped' },
  tcc: { state: 'stopped' },
  sensor: { state: 'stopped' },
  net: { state: 'stopped' },
  traffic: { state: 'stopped' },
  deep: { state: 'stopped', message: 'Off. Enable per app.' },
};
status.needsFullDiskAccess = false;
status.fullDiskAccessPath = null;

status.set = function set(name, state, message) {
  const prev = status.collectors[name] || {};
  if (prev.state === state && prev.message === message) return;
  status.collectors[name] = message ? { state, message } : { state };
  status.emit('change');
};

status.setFda = function setFda(needed, appPath) {
  if (status.needsFullDiskAccess === needed && status.fullDiskAccessPath === appPath) return;
  status.needsFullDiskAccess = needed;
  status.fullDiskAccessPath = appPath;
  status.emit('change');
};

module.exports = status;
