'use strict';
// Per-app traffic volume from `nettop` (bytes in/out per process, delta mode).
// Also raises "Large upload" when an app sends more than largeUploadMB in a minute.

const { superviseLines } = require('../proc');
const apps = require('../apps');
const status = require('../status');
const log = require('../log');

const NETTOP = '/usr/bin/nettop';
const SAMPLE_SECONDS = 5;

function fmtMB(bytes) {
  return (bytes / (1024 * 1024)).toFixed(1);
}

function start(ctx) {
  const minuteOut = new Map(); // appId -> { minute, out, reported }
  let sawData = false;

  const ctl = superviseLines(
    'traffic',
    NETTOP,
    ['-P', '-L', '0', '-d', '-s', String(SAMPLE_SECONDS), '-x', '-n', '-J', 'bytes_in,bytes_out'],
    {
      onLine: handleLine,
      onExit: () => status.set('traffic', 'error', 'nettop stopped, restarting…'),
    },
  );
  status.set('traffic', 'running', 'Measuring bytes per app');

  async function handleLine(line) {
    // Rows look like: "Google Chrome H.1234,5120,880,"  Header rows start with ",".
    if (line.startsWith(',') || line.startsWith('time')) return;
    const cols = line.split(',');
    if (cols.length < 3) return;
    const nameCol = cols[0];
    const dot = nameCol.lastIndexOf('.');
    if (dot === -1) return;
    const pid = Number(nameCol.slice(dot + 1));
    const bytesIn = Number(cols[1]) || 0;
    const bytesOut = Number(cols[2]) || 0;
    if (!pid || (!bytesIn && !bytesOut)) return;
    if (!sawData) {
      sawData = true;
      status.set('traffic', 'running');
    }
    const app = await apps.resolvePid(pid);
    if (!app || app.self) return;
    const now = Date.now();
    ctx.recordTraffic(app, bytesIn, bytesOut, now);

    // Large upload detection (per app, per calendar minute).
    const minute = Math.floor(now / 60000);
    let m = minuteOut.get(app.appId);
    if (!m || m.minute !== minute) minuteOut.set(app.appId, (m = { minute, out: 0, reported: false }));
    m.out += bytesOut;
    const limit = ctx.settings().largeUploadMB * 1024 * 1024;
    if (!m.reported && m.out >= limit) {
      m.reported = true;
      ctx.report(
        app,
        {
          category: 'network',
          severity: 'high',
          title: `Large upload: ${fmtMB(m.out)} MB sent in under a minute`,
          detail: `threshold ${ctx.settings().largeUploadMB} MB/min`,
          dedupKey: 'traffic:large-upload',
          data: { bytesOut: m.out },
        },
        { pid, source: 'traffic', ts: now },
      );
    }
  }

  const gc = setInterval(() => {
    const minute = Math.floor(Date.now() / 60000);
    for (const [k, v] of minuteOut) if (v.minute < minute - 1) minuteOut.delete(k);
  }, 60000);

  log.info('[traffic] started');
  return {
    stop() {
      clearInterval(gc);
      ctl.stop();
      status.set('traffic', 'stopped');
    },
  };
}

module.exports = { start };
