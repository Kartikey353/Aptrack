'use strict';
// Endpoint Security collector, via Apple's built-in `eslogger` (macOS 13+).
//
// eslogger is Apple-signed, so it can use Endpoint Security without us needing
// Apple's ES entitlement. It needs root and Full Disk Access for the process
// that launched it (the helper's runtime).

const path = require('path');
const fs = require('fs');
const { superviseLines, run } = require('../proc');
const apps = require('../apps');
const rules = require('../rules');
const status = require('../status');
const log = require('../log');

const ESLOGGER = '/usr/bin/eslogger';

// Events we want, if this macOS version supports them.
const WANTED = [
  'exec', 'fork', 'exit',
  'open', 'create', 'write', 'rename', 'unlink',
  'iokit_open',
  'btm_launch_item_add',
  'tcc_modify',
  'xpc_connect',
  'proc_check',
  'get_task', 'get_task_read',
  'remote_thread_create', 'trace',
  'screensharing_attach',
  'authorization_petition',
  'profile_add',
  'xp_malware_detected',
  'gatekeeper_user_override',
  'kextload',
  'cs_invalidated',
];

const FILE_EVENTS = new Set(['open', 'create', 'write', 'rename', 'unlink']);
const WRITE_ONLY_HINTS = ['/Application Support/', '/Caches/'];
const OPEN_HINTS = rules.FILE_PREFILTER.filter((h) => !WRITE_ONLY_HINTS.includes(h));

// Event types where Apple's own processes are still worth reporting.
const REPORT_APPLE = new Set(['btm_launch_item_add', 'tcc_modify', 'screensharing_attach', 'xp_malware_detected', 'profile_add', 'gatekeeper_user_override', 'kextload']);

function procOf(p) {
  if (!p) return null;
  return {
    pid: p.audit_token && p.audit_token.pid,
    ppid: p.ppid,
    responsiblePid: p.responsible_audit_token && p.responsible_audit_token.pid,
    path: p.executable && p.executable.path,
    isPlatform: Boolean(p.is_platform_binary),
    signingId: p.signing_id || null,
    teamId: p.team_id || null,
  };
}

/** Find the first file path inside an ES file/destination object. */
function pathIn(obj) {
  if (!obj || typeof obj !== 'object') return null;
  if (typeof obj.path === 'string') return obj.path;
  if (obj.existing_file) return pathIn(obj.existing_file);
  if (obj.new_path) {
    const dir = pathIn(obj.new_path.dir);
    return dir ? path.join(dir, obj.new_path.filename || '') : null;
  }
  if (obj.file) return pathIn(obj.file);
  if (obj.target) return pathIn(obj.target);
  return null;
}

function makeHandler(ctx) {
  let firstLine = true;
  function handleLine(line) {
    if (firstLine) {
      firstLine = false;
      status.setFda(false, ctx.runtimeAppPath);
      status.set('es', 'running');
    }
    const at = line.indexOf('"event":{"');
    if (at === -1) return;
    const nameStart = at + 10;
    const name = line.slice(nameStart, line.indexOf('"', nameStart));

    // Cheap prefilters before JSON.parse: file events are by far the noisiest.
    if (FILE_EVENTS.has(name)) {
      const tail = line.slice(at);
      const hints = name === 'open' ? OPEN_HINTS : rules.FILE_PREFILTER;
      if (!hints.some((h) => tail.includes(h))) return;
    }

    let msg;
    try {
      msg = JSON.parse(line);
    } catch (_) {
      return;
    }
    const proc = procOf(msg.process);
    const ev = msg.event && msg.event[name];
    if (!ev || !proc) return;
    const ts = msg.time ? Date.parse(msg.time) || Date.now() : Date.now();

    switch (name) {
      case 'fork':
        apps.noteFork(proc, ev.child && ev.child.audit_token && ev.child.audit_token.pid);
        return;
      case 'exit':
        apps.noteExit(proc.pid);
        return;
      case 'exec': {
        const target = procOf(ev.target) || {};
        const { previousApp } = apps.noteExec(proc, target.path);
        if (previousApp.isApple || previousApp.self) return;
        const finding = rules.classifyExec(target.path, ev.args);
        if (finding) ctx.report(previousApp, finding, { pid: proc.pid, source: 'es', ts });
        return;
      }
      default:
        break;
    }

    const app = apps.identify(proc);
    if (app.self) return;
    if (app.isApple && !REPORT_APPLE.has(name)) return;

    let finding = null;
    let target = app;
    switch (name) {
      case 'open':
      case 'create':
      case 'write':
      case 'unlink': {
        const p = name === 'open' ? pathIn(ev.file) : name === 'create' ? pathIn(ev.destination) : pathIn(ev.target);
        finding = rules.classifyFile(p, name === 'open' ? 'open' : name, app);
        break;
      }
      case 'rename': {
        const p = pathIn(ev.destination) || pathIn(ev.source);
        finding = rules.classifyFile(p, 'rename', app);
        break;
      }
      case 'iokit_open':
        finding = rules.classifyIOKit(ev.user_client_class, ev.user_client_type);
        break;
      case 'xpc_connect':
        finding = rules.classifyXpc(ev.service_name);
        break;
      case 'proc_check':
        // type 1 = proc_listpids(): enumerating every running process.
        if (ev.type === 1 || ev.type === 'ES_PROC_CHECK_TYPE_LISTPIDS') {
          finding = { category: 'process_snooping', severity: 'medium', title: 'Listed all running processes (proc_listpids)', detail: `flavor ${ev.flavor}`, dedupKey: 'proc:listpids' };
        }
        break;
      case 'get_task':
      case 'get_task_read': {
        const t = procOf(ev.target);
        if (!t || t.pid === proc.pid) break;
        const tApp = apps.identify(t);
        if (tApp.appId === app.appId) break;
        finding = {
          category: 'injection',
          severity: name === 'get_task' ? 'high' : 'medium',
          title: name === 'get_task' ? `Took control of another app's process (${tApp.appName})` : `Read another app's memory (${tApp.appName})`,
          detail: `${name} → ${t.path}`,
          dedupKey: `${name}:${tApp.appId}`,
          data: { target: t.path },
        };
        break;
      }
      case 'remote_thread_create': {
        const t = procOf(ev.target) || {};
        finding = { category: 'injection', severity: 'critical', title: 'Injected code into another process', detail: `remote thread → ${t.path}`, dedupKey: `rtc:${t.path}`, data: { target: t.path } };
        break;
      }
      case 'trace': {
        const t = procOf(ev.target) || {};
        finding = { category: 'injection', severity: 'high', title: 'Attached a debugger to another process', detail: `ptrace → ${t.path}`, dedupKey: `trace:${t.path}`, data: { target: t.path } };
        break;
      }
      case 'btm_launch_item_add': {
        const item = ev.item || {};
        const inst = procOf(ev.instigator) || proc;
        target = apps.identify(inst);
        if (target.self) return;
        const url = item.item_url || item.app_url || ev.executable_path || '';
        finding = { category: 'persistence', severity: 'high', title: 'Added a login / background item', detail: String(url), dedupKey: `btm:${url}`, data: { url, type: item.item_type } };
        break;
      }
      case 'tcc_modify': {
        // Attribute to the app whose permission changed (identity = bundle id or path).
        const who = ev.identity ? apps.byBundleId(ev.identity) : null;
        if (who) target = who;
        if (target.self) return;
        finding = rules.classifyTccModify({ service: ev.service || 'unknown', right: String(ev.right ?? ev.update_type ?? 'changed'), reason: ev.reason });
        break;
      }
      case 'screensharing_attach':
        finding = { category: 'camera_mic', severity: 'critical', title: 'Screen sharing session started', detail: `${ev.source_address || ''} ${ev.viewer_appleid || ''}`.trim(), dedupKey: 'screensharing' };
        break;
      case 'authorization_petition': {
        const rights = (ev.rights || []).join(', ');
        finding = { category: 'system', severity: 'medium', title: 'Asked for administrator rights', detail: rights, dedupKey: `authpet:${rights}` };
        break;
      }
      case 'profile_add': {
        const pr = ev.profile || {};
        finding = { category: 'security_posture', severity: 'high', title: 'Installed a configuration profile', detail: `${pr.display_name || ''} ${pr.identifier || ''}`.trim(), dedupKey: `profile:${pr.identifier}` };
        break;
      }
      case 'xp_malware_detected':
        finding = { category: 'security_posture', severity: 'critical', title: 'macOS XProtect detected malware', detail: `${ev.malware_identifier || ''} ${ev.detected_path || ''}`.trim(), dedupKey: `xp:${ev.malware_identifier}` };
        break;
      case 'gatekeeper_user_override':
        finding = { category: 'security_posture', severity: 'high', title: 'Gatekeeper warning was overridden', detail: pathIn(ev.file) || '', dedupKey: `gk:${pathIn(ev.file)}` };
        break;
      case 'kextload':
        finding = { category: 'persistence', severity: 'critical', title: 'Loaded a kernel extension', detail: ev.identifier || '', dedupKey: `kext:${ev.identifier}` };
        break;
      case 'cs_invalidated':
        finding = { category: 'security_posture', severity: 'medium', title: 'Code signature became invalid while running', detail: proc.path || '', dedupKey: 'cs_invalidated' };
        break;
      default:
        break;
    }
    if (finding) ctx.report(target, finding, { pid: proc.pid, source: 'es', ts });
  }
  return handleLine;
}

function start(ctx) {
  const handleLine = makeHandler(ctx);
  let ctl = null;
  let stopped = false;
  let lastStderr = '';

  async function boot() {
    if (!fs.existsSync(ESLOGGER)) {
      status.set('es', 'unavailable', 'eslogger not found (needs macOS 13 Ventura or later).');
      return;
    }
    const listed = await run(ESLOGGER, ['--list-events']);
    const supported = new Set(listed.split(/\s+/).filter(Boolean));
    const events = supported.size ? WANTED.filter((e) => supported.has(e)) : ['exec', 'fork', 'exit', 'open', 'create', 'write', 'rename', 'unlink', 'iokit_open'];
    log.info(`[es] subscribing to: ${events.join(', ')}`);
    if (stopped) return;

    ctl = superviseLines('es', ESLOGGER, [...events, '--format', 'json'], {
      onLine: handleLine,
      onStderr: (chunk) => {
        lastStderr = (lastStderr + chunk).slice(-2000);
        if (/NOT_PERMITTED|not permitted|Full Disk Access|TCC/i.test(chunk)) {
          status.setFda(true, ctx.runtimeAppPath);
          status.set('es', 'error', 'Needs Full Disk Access for the Tracker helper runtime.');
        } else if (/NOT_PRIVILEGED|root/i.test(chunk)) {
          status.set('es', 'error', 'eslogger must run as root.');
        }
      },
      onExit: () => {
        if (!/NOT_PERMITTED|NOT_PRIVILEGED/i.test(lastStderr)) status.set('es', 'error', 'eslogger stopped, restarting…');
      },
    });
    status.set('es', 'running', `Watching ${events.length} event types`);
  }

  boot().catch((err) => {
    log.error(`[es] boot failed: ${err.stack || err}`);
    status.set('es', 'error', err.message);
  });

  return {
    stop() {
      stopped = true;
      if (ctl) ctl.stop();
      status.set('es', 'stopped');
    },
  };
}

module.exports = { start, makeHandler };
