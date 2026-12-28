'use strict';
// Unified log collector (one `log stream` process) for:
//   - TCC (privacy permission) checks and requests: camera, mic, screen
//     recording, accessibility, input monitoring, contacts, photos, files…
//   - Control Center sensor indicators: camera / microphone / location in use.
//
// Log message formats are not a stable Apple API; parsing is tolerant and the
// collector reports when it has not seen any messages it understands.

const { superviseLines } = require('../proc');
const apps = require('../apps');
const rules = require('../rules');
const status = require('../status');
const log = require('../log');

const PREDICATE = [
  '(subsystem == "com.apple.TCC" AND (eventMessage BEGINSWITH "AUTHREQ_CTX" OR eventMessage BEGINSWITH "AUTHREQ_ATTRIBUTION" OR eventMessage BEGINSWITH "AUTHREQ_RESULT"))',
  '(subsystem == "com.apple.controlcenter" AND category == "sensor-indicators")',
].join(' OR ');

const SENSOR_LABEL = { cam: 'Camera', mic: 'Microphone', loc: 'Location', scr: 'Screen recording' };
const SENSOR_SEVERITY = { cam: 'high', mic: 'high', loc: 'medium', scr: 'high' };

function start(ctx) {
  const pending = new Map(); // msgID -> { service, preflight, fn, app, ts }
  let activeSensors = new Set(); // "cam:bundle.id"
  let sawTcc = false;
  let sawSensor = false;

  const ctl = superviseLines('logstream', '/usr/bin/log', ['stream', '--style', 'ndjson', '--info', '--predicate', PREDICATE], {
    onLine: (line) => {
      if (line[0] !== '{') return;
      let o;
      try {
        o = JSON.parse(line);
      } catch (_) {
        return;
      }
      const msg = o.eventMessage || '';
      if (o.subsystem === 'com.apple.TCC') handleTcc(msg);
      else if (o.subsystem === 'com.apple.controlcenter') handleSensor(msg);
    },
    onExit: ({ stderr }) => {
      status.set('tcc', 'error', (stderr || 'log stream stopped').slice(-200));
      status.set('sensor', 'error', 'log stream stopped, restarting…');
    },
  });
  status.set('tcc', 'running', 'Waiting for permission activity');
  status.set('sensor', 'running', 'Waiting for camera / mic activity');

  // Drop correlation entries that never got a result.
  const gc = setInterval(() => {
    const cutoff = Date.now() - 60000;
    for (const [k, v] of pending) if (v.ts < cutoff) pending.delete(k);
  }, 30000);

  function entry(id) {
    let e = pending.get(id);
    if (!e) pending.set(id, (e = { ts: Date.now() }));
    return e;
  }

  function handleTcc(msg) {
    const idm = msg.match(/msgID=([\w.:-]+)/);
    if (!idm) return;
    const id = idm[1];
    if (!sawTcc) {
      sawTcc = true;
      status.set('tcc', 'running');
    }
    if (msg.startsWith('AUTHREQ_CTX')) {
      const e = entry(id);
      const s = msg.match(/service=(kTCCService\w+)/);
      e.service = s ? s[1] : e.service;
      e.preflight = /preflight=yes/.test(msg);
      const f = msg.match(/function=(\w+)/);
      e.fn = f ? f[1] : null;
    } else if (msg.startsWith('AUTHREQ_ATTRIBUTION')) {
      const e = entry(id);
      e.app = attributionApp(msg);
    } else if (msg.startsWith('AUTHREQ_RESULT')) {
      const e = pending.get(id);
      pending.delete(id);
      if (!e || !e.service || !e.app || e.app.self) return;
      if (e.app.isApple) return; // Apple's own services check permissions constantly
      const av = msg.match(/authValue=(\d+)/);
      const finding = rules.classifyTcc({ service: e.service, authValue: av ? Number(av[1]) : null, preflight: e.preflight, functionName: e.fn });
      ctx.report(e.app, finding, { source: 'tcc', pid: e.app.pid || null });
    }
  }

  function attributionApp(msg) {
    // Prefer the "responsible" process (the app), then "accessing".
    for (const role of ['responsible', 'accessing', 'requesting']) {
      const block = msg.match(new RegExp(`${role}=\\{TCCDProcess: ([^}]*)\\}`));
      if (!block) continue;
      const field = (name) => {
        const f = block[1].match(new RegExp(`(?:^|, )${name}=([^,]+)`));
        return f ? f[1].trim() : null;
      };
      const identifier = field('identifier') || '';
      const pid = field('pid') ? Number(field('pid')) : null;
      const binPath = field('binary_path');
      if (!identifier && !binPath) continue;
      let app = null;
      if (binPath) app = apps.identify({ pid, path: binPath });
      if ((!app || !app.bundleId) && identifier && identifier.includes('.') && !identifier.startsWith('/')) app = apps.byBundleId(identifier, binPath) || app;
      if (!app && identifier.startsWith('/')) app = apps.identify({ pid, path: identifier });
      if (app) return app;
    }
    return null;
  }

  function handleSensor(msg) {
    const tokens = msg.match(/\b(cam|mic|loc|scr):[A-Za-z0-9._-]+/g);
    if (!tokens && !/attribution|indicator|sensor/i.test(msg)) return;
    if (!sawSensor) {
      sawSensor = true;
      status.set('sensor', 'running');
    }
    const next = new Set(tokens || []);
    for (const t of next) if (!activeSensors.has(t)) emitSensor(t, true);
    for (const t of activeSensors) if (!next.has(t)) emitSensor(t, false);
    activeSensors = next;
  }

  function emitSensor(token, on) {
    const idx = token.indexOf(':');
    const kind = token.slice(0, idx);
    const bundleId = token.slice(idx + 1);
    const app = apps.byBundleId(bundleId);
    if (!app || app.self) return;
    const label = SENSOR_LABEL[kind] || kind;
    ctx.report(
      app,
      {
        category: 'camera_mic',
        severity: on ? SENSOR_SEVERITY[kind] || 'medium' : 'info',
        title: `${label} turned ${on ? 'on' : 'off'}`,
        detail: `Control Center indicator: ${token}`,
        dedupKey: `sensor:${kind}:${on ? 'on' : 'off'}`,
        data: { sensor: kind, on },
      },
      { source: 'sensor' },
    );
  }

  log.info('[logstream] started');
  return {
    stop() {
      clearInterval(gc);
      ctl.stop();
      status.set('tcc', 'stopped');
      status.set('sensor', 'stopped');
    },
  };
}

module.exports = { start };
