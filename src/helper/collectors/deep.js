'use strict';
// Deep mode: per-app Frida instrumentation, started on request from the UI.
//
// Catches checks that produce no system event (reading the serial number via
// the IOKit API, counting keyboards/mice, sysctl, Keychain queries, listing
// other apps' windows) and shows outgoing TLS plaintext before encryption.
//
// Limits: needs `pip3 install frida`; hardened-runtime and Apple apps refuse
// attachment unless SIP is disabled. Failures are reported, never hidden.

const fs = require('fs');
const path = require('path');
const { spawn } = require('child_process');
const { run } = require('../proc');
const apps = require('../apps');
const status = require('../status');
const machineIds = require('../machine-ids');
const log = require('../log');

const HOOKS = path.join(__dirname, '..', 'deep', 'hooks.js');
const RUNNER = path.join(__dirname, '..', 'deep', 'runner.py');
const PY_CANDIDATES = ['/opt/homebrew/bin/python3', '/usr/local/bin/python3', '/usr/bin/python3'];

const SERIAL_KEYS = /IOPlatformSerialNumber|SerialNumber|IOPlatformUUID|UUID|board-id|IOMACAddress|MACAddress|mlb-serial|BSD Name/i;

function makeManager(ctx) {
  const sessions = new Map(); // appId -> { child, pids, app }

  function pyEnv() {
    const env = { ...process.env, PYTHONUNBUFFERED: '1' };
    if (process.env.TRACKER_HOME) env.HOME = process.env.TRACKER_HOME; // finds `pip3 install --user frida`
    return env;
  }

  async function findPython() {
    const configured = ctx.settings().fridaPython;
    const list = configured ? [configured, ...PY_CANDIDATES] : PY_CANDIDATES;
    for (const py of list) {
      if (!fs.existsSync(py)) continue;
      const ok = await new Promise((resolve) => {
        const c = spawn(py, ['-c', 'import frida; print(frida.__version__)'], { env: pyEnv() });
        let o = '';
        c.stdout.on('data', (d) => (o += d));
        c.on('exit', (code) => resolve(code === 0 ? o.trim() : null));
        c.on('error', () => resolve(null));
      });
      if (ok) return { py, version: ok };
    }
    return null;
  }

  async function pidsFor(appId) {
    const pids = new Set(apps.knownPidsFor(appId));
    const meta = ctx.appMeta(appId);
    if (meta && meta.appPath) {
      const out = await run('/bin/ps', ['-axo', 'pid=,comm=']);
      for (const line of out.split('\n')) {
        const m = line.trim().match(/^(\d+)\s+(.*)$/);
        if (m && m[2].startsWith(meta.appPath)) pids.add(Number(m[1]));
      }
    }
    pids.delete(process.pid);
    return [...pids];
  }

  async function startFor(appId) {
    if (sessions.has(appId)) return { ok: true, message: 'Deep mode already running' };
    const py = await findPython();
    if (!py) {
      status.set('deep', 'unavailable', 'Install Frida: pip3 install frida (or set the Python path in Settings)');
      return { ok: false, message: 'Frida not found. Run: pip3 install frida  — or set the Python path in Settings.' };
    }
    const pids = await pidsFor(appId);
    if (!pids.length) return { ok: false, message: 'The app is not running. Open it first, then enable deep mode.' };

    const child = spawn(py.py, [RUNNER, HOOKS, ...pids.map(String)], { env: pyEnv(), stdio: ['pipe', 'pipe', 'pipe'] });
    const session = { child, pids, attached: 0, errors: [] };
    sessions.set(appId, session);
    const app = ctx.appMeta(appId) || { appId, appName: appId };
    const appObj = { appId, appName: app.appName, appPath: app.appPath || null, isApple: Boolean(app.isApple) };

    let buf = '';
    child.stdout.setEncoding('utf8');
    child.stdout.on('data', (chunk) => {
      buf += chunk;
      let nl;
      while ((nl = buf.indexOf('\n')) !== -1) {
        const line = buf.slice(0, nl);
        buf = buf.slice(nl + 1);
        try {
          handle(appObj, session, JSON.parse(line));
        } catch (_) {}
      }
    });
    let stderr = '';
    child.stderr.on('data', (d) => (stderr = (stderr + d).slice(-2000)));
    child.on('exit', () => {
      sessions.delete(appId);
      if (stderr) log.warn(`[deep] runner stderr: ${stderr}`);
      refreshStatus();
      ctx.changed();
    });

    // Wait briefly for attach results so the UI gets a real answer.
    await new Promise((r) => setTimeout(r, 2500));
    refreshStatus();
    ctx.changed();
    if (!sessions.has(appId) || session.attached === 0) {
      const why = session.errors[0] || stderr.split('\n').filter(Boolean).pop() || 'unknown error';
      stopFor(appId);
      return {
        ok: false,
        message: `Could not attach: ${why}. Protected (hardened runtime) or Apple apps need SIP disabled.`,
      };
    }
    return { ok: true, message: `Attached to ${session.attached} of ${pids.length} processes (Frida ${py.version}).` };
  }

  function handle(app, session, msg) {
    if (msg.kind === 'attached') {
      session.attached += 1;
      return;
    }
    if (msg.kind === 'error') {
      session.errors.push(msg.message);
      log.warn(`[deep] ${app.appName} pid ${msg.pid}: ${msg.message}`);
      return;
    }
    if (msg.kind !== 'message' || !msg.payload) return;
    const p = msg.payload;
    const finding = classify(p);
    if (finding) ctx.report(app, finding, { pid: msg.pid || null, source: 'deep' });
  }

  function classify(p) {
    switch (p.t) {
      case 'ready':
        return null;
      case 'ioreg_prop': {
        const key = String(p.key);
        const sensitive = SERIAL_KEYS.test(key);
        return {
          category: 'hardware_id',
          severity: /Serial|UUID|MAC/i.test(key) ? 'high' : sensitive ? 'medium' : 'low',
          title: `Read hardware property "${key}" (IOKit API)`,
          detail: `IORegistryEntryCreateCFProperty(${key})`,
          dedupKey: `deep:ioreg:${key}`,
          data: { key },
        };
      }
      case 'io_match': {
        const name = String(p.name);
        let category = 'hardware_id';
        let severity = 'low';
        let title = `Looked up hardware class ${name}`;
        if (/IOPlatformExpertDevice/.test(name)) {
          severity = 'high';
          title = 'Looked up the platform device (serial / UUID)';
        } else if (/IOHID|Keyboard|Pointing|Mouse/i.test(name)) {
          category = 'peripherals';
          severity = 'medium';
          title = `Enumerated input devices (${name})`;
        } else if (/IOUSB/i.test(name)) {
          category = 'peripherals';
          severity = 'medium';
          title = `Enumerated USB devices (${name})`;
        } else if (/IOEthernet|IONetwork|IO80211/i.test(name)) {
          severity = 'medium';
          title = `Enumerated network hardware (${name})`;
        } else if (/IOMedia|IOBlockStorage|NVMe/i.test(name)) {
          severity = 'medium';
          title = `Enumerated disks (${name})`;
        } else if (/IODisplay|AppleDisplay/i.test(name)) {
          title = `Enumerated displays (${name})`;
        }
        return { category, severity, title, detail: `IOServiceMatching("${name}")`, dedupKey: `deep:match:${name}`, data: { name } };
      }
      case 'hid_copy':
        return { category: 'peripherals', severity: 'medium', title: 'Counted connected keyboards / mice (IOHIDManager)', detail: 'IOHIDManagerCopyDevices', dedupKey: 'deep:hid_copy' };
      case 'hid_open':
        return { category: 'peripherals', severity: 'medium', title: 'Opened the input device manager', detail: 'IOHIDManagerOpen', dedupKey: 'deep:hid_open' };
      case 'sysctl': {
        const n = String(p.name);
        const snoop = /^kern\.proc/.test(n);
        return {
          category: snoop ? 'process_snooping' : 'hardware_id',
          severity: /uuid/i.test(n) ? 'high' : snoop ? 'medium' : 'low',
          title: snoop ? 'Read the process table (sysctl)' : `Read system value ${n}`,
          detail: `sysctlbyname("${n}")`,
          dedupKey: `deep:sysctl:${n}`,
          data: { name: n },
        };
      }
      case 'hostuuid':
        return { category: 'hardware_id', severity: 'high', title: 'Read the hardware UUID (gethostuuid)', detail: 'gethostuuid()', dedupKey: 'deep:hostuuid' };
      case 'ifaddrs':
        return { category: 'hardware_id', severity: 'medium', title: 'Listed network interfaces (can reveal MAC)', detail: 'getifaddrs()', dedupKey: 'deep:ifaddrs' };
      case 'listpids':
        return { category: 'process_snooping', severity: 'medium', title: 'Listed all running processes', detail: 'proc_listpids()', dedupKey: 'deep:listpids' };
      case 'keychain':
        return { category: 'sensitive_files', severity: 'medium', title: 'Queried Keychain items', detail: 'SecItemCopyMatching()', dedupKey: 'deep:keychain' };
      case 'windows':
        return { category: 'process_snooping', severity: 'high', title: "Listed other apps' windows", detail: 'CGWindowListCopyWindowInfo()', dedupKey: 'deep:windows' };
      case 'screenshot':
        return { category: 'camera_mic', severity: 'high', title: 'Captured screen / window contents', detail: 'CGWindowListCreateImage()', dedupKey: 'deep:screenshot' };
      case 'screen_preflight':
        return { category: 'permission', severity: 'low', title: 'Checked screen recording permission', detail: 'CGPreflightScreenCaptureAccess()', dedupKey: 'deep:screen_preflight' };
      case 'plaintext': {
        const preview = String(p.preview || '');
        const hostLine = preview.match(/\r?\nHost:\s*([^\r\n]+)/i);
        const reqLine = preview.split(/\r?\n/)[0].slice(0, 160);
        const host = hostLine ? hostLine[1].trim() : null;
        const leaks = machineIds.findIn(preview);
        if (leaks.length) {
          return {
            category: 'plaintext',
            severity: 'critical',
            title: `Sent your ${leaks.join(' + ')}${host ? ` to ${host}` : ''}`,
            detail: preview.slice(0, 1500),
            dedupKey: `deep:leak:${leaks.join(',')}:${host || ''}`,
            data: { host, bytes: p.len, leaks, fn: p.fn },
          };
        }
        return {
          category: 'plaintext',
          severity: 'info',
          title: `Outgoing data${host ? ` to ${host}` : ''}: ${reqLine || `${p.len} bytes`}`,
          detail: preview.slice(0, 1500),
          dedupKey: `deep:pt:${host || ''}:${reqLine.slice(0, 60)}`,
          data: { host, bytes: p.len, fn: p.fn },
        };
      }
      default:
        return null;
    }
  }

  function stopFor(appId) {
    const s = sessions.get(appId);
    if (!s) return { ok: true };
    sessions.delete(appId);
    try {
      s.child.stdin.end();
    } catch (_) {}
    setTimeout(() => {
      try {
        s.child.kill('SIGTERM');
      } catch (_) {}
    }, 1500);
    refreshStatus();
    ctx.changed();
    return { ok: true };
  }

  function refreshStatus() {
    if (sessions.size) status.set('deep', 'running', `Attached to ${sessions.size} app(s)`);
    else status.set('deep', 'stopped', 'Off. Enable per app.');
  }

  function activeApps() {
    return new Set(sessions.keys());
  }

  function stopAll() {
    for (const id of [...sessions.keys()]) stopFor(id);
  }

  return { startFor, stopFor, activeApps, stopAll };
}

module.exports = { makeManager };
