'use strict';
// Event storage.
//
// Layout under dataDir:
//   events/YYYY-MM-DD.jsonl   one JSON object per line: a full event, or an
//                             update line { u: id, count, lastTs }
//   traffic/YYYY-MM-DD.jsonl  { appId, ts, in, out } one line per app-minute
//   baseline.json             per-app learned behaviour (drives "unusual")
//   settings.json
//
// Everything inside the retention window is also held in memory, so queries
// are fast and need no database engine (no native modules to build).

const fs = require('fs');
const path = require('path');
const crypto = require('crypto');
const { EventEmitter } = require('events');
const { DEFAULT_SETTINGS, SEVERITY_RANK, SEVERITIES } = require('../shared/constants');
const log = require('./log');

const DAY = 24 * 60 * 60 * 1000;
const MERGE_WINDOW = 10 * 60 * 1000; // repeats within 10 min merge into one event
const MAX_EVENTS = 400000; // memory safety cap
const MAX_RETENTION_DAYS = 31;

function dayKey(ts) {
  const d = new Date(ts);
  const p = (n) => String(n).padStart(2, '0');
  return `${d.getFullYear()}-${p(d.getMonth() + 1)}-${p(d.getDate())}`;
}

function dayStart(key) {
  const [y, m, d] = key.split('-').map(Number);
  return new Date(y, m - 1, d).getTime();
}

class Store extends EventEmitter {
  constructor(dataDir, { ownerUid } = {}) {
    super();
    this.dataDir = dataDir;
    this.ownerUid = ownerUid;
    this.eventsDir = path.join(dataDir, 'events');
    this.trafficDir = path.join(dataDir, 'traffic');
    fs.mkdirSync(this.eventsDir, { recursive: true, mode: 0o700 });
    fs.mkdirSync(this.trafficDir, { recursive: true, mode: 0o700 });

    this.events = []; // ordered by ts (append order)
    this.byId = new Map();
    this.open = new Map(); // `${appId}\u0000${dedupKey}` -> event still accepting repeats
    this.dirty = new Set(); // ids whose count changed since last flush
    this.traffic = new Map(); // appId -> Map(minuteTs -> { in, out })
    this.trafficPending = []; // lines to append
    this.apps = new Map(); // appId -> { appName, appPath, isApple }

    this.settings = this._loadJson('settings.json', {});
    this.settings = { ...DEFAULT_SETTINGS, ...this.settings };
    this.baseline = this._loadJson('baseline.json', { apps: {} });
    this.baselineDirty = false;

    this._loadEvents();
    this._loadTraffic();

    this._flushTimer = setInterval(() => this.flush(), 30000);
    this._pruneTimer = setInterval(() => this.prune(), 60 * 60 * 1000);
    setTimeout(() => this.prune(), 5000);
  }

  // ---------------------------------------------------------------- settings
  getSettings() {
    return { ...this.settings };
  }

  setSettings(patch) {
    const next = { ...this.settings };
    for (const [k, v] of Object.entries(patch || {})) {
      if (!(k in DEFAULT_SETTINGS)) continue;
      next[k] = v;
    }
    next.retentionDays = clampDays(next.retentionDays, DEFAULT_SETTINGS.retentionDays);
    next.learningDays = Math.max(0, Math.min(30, Number(next.learningDays) || 0));
    if (!SEVERITIES.includes(next.notifyMinSeverity)) next.notifyMinSeverity = DEFAULT_SETTINGS.notifyMinSeverity;
    if (!SEVERITIES.includes(next.notifyNovelMinSeverity)) next.notifyNovelMinSeverity = DEFAULT_SETTINGS.notifyNovelMinSeverity;
    next.largeUploadMB = Math.max(1, Number(next.largeUploadMB) || DEFAULT_SETTINGS.largeUploadMB);
    if (!Array.isArray(next.ignoredApps)) next.ignoredApps = [];
    if (!next.perAppRetention || typeof next.perAppRetention !== 'object') next.perAppRetention = {};
    next.hideAppleApps = Boolean(next.hideAppleApps);
    next.fridaPython = typeof next.fridaPython === 'string' ? next.fridaPython : '';
    this.settings = next;
    this._saveJson('settings.json', next);
    this.emit('settings', next);
    return this.getSettings();
  }

  setAppRetention(appId, days) {
    const per = { ...this.settings.perAppRetention };
    if (days === null || days === undefined || days === '') delete per[appId];
    else per[appId] = clampDays(days, this.settings.retentionDays);
    const s = this.setSettings({ perAppRetention: per });
    this.prune();
    return s;
  }

  ignoreApp(appId, ignored) {
    const set = new Set(this.settings.ignoredApps);
    if (ignored) set.add(appId);
    else set.delete(appId);
    return this.setSettings({ ignoredApps: [...set] });
  }

  retentionFor(appId) {
    return this.settings.perAppRetention[appId] || this.settings.retentionDays;
  }

  // ------------------------------------------------------------------ record
  /**
   * finding: { category, severity, title, detail, dedupKey, data }
   * app: { appId, appName, appPath, isApple }
   * Returns { event, isNew } or null when dropped.
   */
  record(app, finding, { pid = null, source = 'es', ts = Date.now() } = {}) {
    if (!app || app.self) return null;
    if (this.settings.ignoredApps.includes(app.appId)) return null;
    this._rememberApp(app, ts);

    const openKey = `${app.appId}\u0000${finding.dedupKey}`;
    const existing = this.open.get(openKey);
    if (existing && ts - existing.lastTs < MERGE_WINDOW && existing.severity === finding.severity) {
      existing.count += 1;
      existing.lastTs = Math.max(existing.lastTs, ts);
      this.dirty.add(existing.id);
      this.emit('update', { id: existing.id, count: existing.count, lastTs: existing.lastTs, appId: app.appId });
      return { event: existing, isNew: false };
    }

    const novel = this._checkNovel(app, finding.dedupKey, ts);
    const event = {
      id: crypto.randomBytes(8).toString('hex'),
      ts,
      lastTs: ts,
      count: 1,
      appId: app.appId,
      appName: app.appName,
      appPath: app.appPath || null,
      pid,
      category: finding.category,
      severity: finding.severity,
      title: finding.title,
      detail: String(finding.detail || '').slice(0, 2000),
      novel,
      source,
      data: finding.data || undefined,
    };
    this._insert(event);
    this.open.set(openKey, event);
    this._append(this.eventsDir, dayKey(ts), event);
    this.emit('event', event);
    return { event, isNew: true };
  }

  _checkNovel(app, dedupKey, ts) {
    const apps = this.baseline.apps;
    let b = apps[app.appId];
    if (!b) {
      b = apps[app.appId] = { firstSeen: ts, keys: {} };
      this.baselineDirty = true;
    }
    const seen = b.keys[dedupKey];
    if (seen) return false;
    b.keys[dedupKey] = ts;
    this.baselineDirty = true;
    const learningMs = this.settings.learningDays * DAY;
    return ts - b.firstSeen >= learningMs;
  }

  _rememberApp(app, ts) {
    const prev = this.apps.get(app.appId);
    if (!prev || prev.appName !== app.appName || (!prev.appPath && app.appPath)) {
      this.apps.set(app.appId, { appName: app.appName, appPath: app.appPath || null, isApple: Boolean(app.isApple) });
    }
    const b = this.baseline.apps[app.appId];
    if (!b) {
      this.baseline.apps[app.appId] = { firstSeen: ts, keys: {}, appName: app.appName, appPath: app.appPath || null, isApple: Boolean(app.isApple) };
      this.baselineDirty = true;
    } else if (!b.appName) {
      Object.assign(b, { appName: app.appName, appPath: app.appPath || null, isApple: Boolean(app.isApple) });
      this.baselineDirty = true;
    }
  }

  _insert(event) {
    this.events.push(event);
    this.byId.set(event.id, event);
    if (this.events.length > MAX_EVENTS) {
      const drop = this.events.splice(0, this.events.length - MAX_EVENTS);
      for (const e of drop) this.byId.delete(e.id);
    }
  }

  // ----------------------------------------------------------------- traffic
  recordTraffic(app, bytesIn, bytesOut, ts = Date.now()) {
    if (!app || app.self || this.settings.ignoredApps.includes(app.appId)) return null;
    if (!bytesIn && !bytesOut) return null;
    this._rememberApp(app, ts);
    const minute = Math.floor(ts / 60000) * 60000;
    let m = this.traffic.get(app.appId);
    if (!m) this.traffic.set(app.appId, (m = new Map()));
    const cur = m.get(minute) || { in: 0, out: 0 };
    cur.in += bytesIn;
    cur.out += bytesOut;
    m.set(minute, cur);
    this.trafficPending.push({ appId: app.appId, ts: minute, in: bytesIn, out: bytesOut });
    return cur;
  }

  getTraffic(appId, sinceTs = 0) {
    const m = this.traffic.get(appId);
    if (!m) return [];
    const out = [];
    for (const [ts, v] of m) if (ts >= sinceTs) out.push({ ts, bytesIn: v.in, bytesOut: v.out });
    return out.sort((a, b) => a.ts - b.ts);
  }

  // ----------------------------------------------------------------- queries
  listApps(windowDays = 7, deepApps = new Set()) {
    const since = Date.now() - clampDays(windowDays, 7) * DAY;
    const map = new Map();
    const get = (appId) => {
      let s = map.get(appId);
      if (!s) {
        const meta = this.apps.get(appId) || this.baseline.apps[appId] || {};
        const b = this.baseline.apps[appId] || {};
        const firstSeen = b.firstSeen || Date.now();
        s = {
          appId,
          appName: meta.appName || appId,
          appPath: meta.appPath || null,
          isApple: Boolean(meta.isApple),
          firstSeen,
          lastSeen: 0,
          learning: Date.now() - firstSeen < this.settings.learningDays * DAY,
          counts: { info: 0, low: 0, medium: 0, high: 0, critical: 0 },
          categories: {},
          topSeverity: null,
          novelCount: 0,
          lastEvent: null,
          bytesOut: 0,
          bytesIn: 0,
          retentionDays: this.retentionFor(appId),
          deepMode: deepApps.has(appId),
        };
        map.set(appId, s);
      }
      return s;
    };
    for (const e of this.events) {
      if (e.lastTs < since) continue;
      const s = get(e.appId);
      s.counts[e.severity] += 1;
      s.categories[e.category] = (s.categories[e.category] || 0) + 1;
      if (!s.topSeverity || SEVERITY_RANK[e.severity] > SEVERITY_RANK[s.topSeverity]) s.topSeverity = e.severity;
      if (e.novel) s.novelCount += 1;
      if (e.lastTs >= s.lastSeen) {
        s.lastSeen = e.lastTs;
        s.lastEvent = e;
      }
    }
    for (const [appId, m] of this.traffic) {
      let any = false;
      let bin = 0;
      let bout = 0;
      let last = 0;
      for (const [ts, v] of m) {
        if (ts < since) continue;
        any = true;
        bin += v.in;
        bout += v.out;
        last = Math.max(last, ts);
      }
      if (!any) continue;
      const s = get(appId);
      s.bytesIn += bin;
      s.bytesOut += bout;
      s.lastSeen = Math.max(s.lastSeen, last);
    }
    let list = [...map.values()].filter((s) => !this.settings.ignoredApps.includes(s.appId));
    if (this.settings.hideAppleApps) {
      // Apple's own apps are hidden unless they did something high or critical.
      list = list.filter((s) => !s.isApple || (s.topSeverity && SEVERITY_RANK[s.topSeverity] >= SEVERITY_RANK.high));
    }
    list.sort((a, b) => {
      const ra = a.topSeverity ? SEVERITY_RANK[a.topSeverity] : -1;
      const rb = b.topSeverity ? SEVERITY_RANK[b.topSeverity] : -1;
      return rb - ra || b.lastSeen - a.lastSeen;
    });
    return list;
  }

  getAppEvents({ appId, sinceTs = 0, untilTs = Infinity, categories, minSeverity, limit = 500 } = {}) {
    const cats = Array.isArray(categories) && categories.length ? new Set(categories) : null;
    const minRank = minSeverity ? SEVERITY_RANK[minSeverity] || 0 : 0;
    const out = [];
    for (let i = this.events.length - 1; i >= 0 && out.length < limit; i--) {
      const e = this.events[i];
      if (appId && e.appId !== appId) continue;
      if (e.lastTs < sinceTs || e.ts > untilTs) continue;
      if (cats && !cats.has(e.category)) continue;
      if (SEVERITY_RANK[e.severity] < minRank) continue;
      out.push(e);
    }
    return out;
  }

  eventsToday() {
    const start = dayStart(dayKey(Date.now()));
    let n = 0;
    for (let i = this.events.length - 1; i >= 0; i--) {
      if (this.events[i].ts < start) break;
      n++;
    }
    return n;
  }

  allEventsFor(appId) {
    return this.events.filter((e) => e.appId === appId);
  }

  // ------------------------------------------------------------- maintenance
  clearApp(appId) {
    this.events = this.events.filter((e) => e.appId !== appId);
    this.byId = new Map(this.events.map((e) => [e.id, e]));
    for (const [k, e] of this.open) if (e.appId === appId) this.open.delete(k);
    this.traffic.delete(appId);
    this.trafficPending = this.trafficPending.filter((t) => t.appId !== appId);
    delete this.baseline.apps[appId];
    this.baselineDirty = true;
    this._rewriteAll();
    this.flush();
  }

  /** Delete events older than each app's retention. */
  prune() {
    const now = Date.now();
    const before = this.events.length;
    this.events = this.events.filter((e) => e.lastTs >= now - this.retentionFor(e.appId) * DAY);
    const removed = before - this.events.length;
    if (removed) this.byId = new Map(this.events.map((e) => [e.id, e]));
    for (const [k, e] of this.open) if (now - e.lastTs > MERGE_WINDOW) this.open.delete(k);

    let trafficRemoved = 0;
    for (const [appId, m] of this.traffic) {
      const cutoff = now - this.retentionFor(appId) * DAY;
      for (const ts of m.keys()) if (ts < cutoff) {
        m.delete(ts);
        trafficRemoved++;
      }
      if (!m.size) this.traffic.delete(appId);
    }
    if (removed || trafficRemoved) {
      log.info(`prune: removed ${removed} events, ${trafficRemoved} traffic buckets`);
      this._rewriteAll();
    }
    // Delete day files older than the longest retention in use.
    const maxDays = Math.max(this.settings.retentionDays, ...Object.values(this.settings.perAppRetention), 1);
    const cutoffKey = dayKey(now - maxDays * DAY);
    for (const dir of [this.eventsDir, this.trafficDir]) {
      for (const f of safeReaddir(dir)) {
        if (f.endsWith('.jsonl') && f.slice(0, 10) < cutoffKey) safeUnlink(path.join(dir, f));
      }
    }
  }

  flush() {
    if (this.dirty.size) {
      const byDay = new Map();
      for (const id of this.dirty) {
        const e = this.byId.get(id);
        if (!e) continue;
        const k = dayKey(e.ts);
        if (!byDay.has(k)) byDay.set(k, []);
        byDay.get(k).push(JSON.stringify({ u: e.id, count: e.count, lastTs: e.lastTs }));
      }
      this.dirty.clear();
      for (const [k, lines] of byDay) this._appendRaw(this.eventsDir, k, lines.join('\n') + '\n');
    }
    if (this.trafficPending.length) {
      const byDay = new Map();
      for (const t of this.trafficPending) {
        const k = dayKey(t.ts);
        if (!byDay.has(k)) byDay.set(k, []);
        byDay.get(k).push(JSON.stringify(t));
      }
      this.trafficPending = [];
      for (const [k, lines] of byDay) this._appendRaw(this.trafficDir, k, lines.join('\n') + '\n');
    }
    if (this.baselineDirty) {
      this._saveJson('baseline.json', this.baseline);
      this.baselineDirty = false;
    }
  }

  close() {
    clearInterval(this._flushTimer);
    clearInterval(this._pruneTimer);
    this.flush();
  }

  // ------------------------------------------------------------------- files
  _loadEvents() {
    const cutoffKey = dayKey(Date.now() - MAX_RETENTION_DAYS * DAY);
    const files = safeReaddir(this.eventsDir).filter((f) => f.endsWith('.jsonl') && f.slice(0, 10) >= cutoffKey).sort();
    let n = 0;
    for (const f of files) {
      for (const line of readLines(path.join(this.eventsDir, f))) {
        let o;
        try {
          o = JSON.parse(line);
        } catch (_) {
          continue;
        }
        if (o.u) {
          const e = this.byId.get(o.u);
          if (e) {
            e.count = o.count;
            e.lastTs = o.lastTs;
          }
        } else if (o.id && o.appId) {
          if (this.byId.has(o.id)) continue;
          this._insert(o);
          if (!this.apps.has(o.appId)) this.apps.set(o.appId, { appName: o.appName, appPath: o.appPath, isApple: false });
          n++;
        }
      }
    }
    this.events.sort((a, b) => a.ts - b.ts);
    for (const [appId, b] of Object.entries(this.baseline.apps)) {
      if (b.appName) this.apps.set(appId, { appName: b.appName, appPath: b.appPath || null, isApple: Boolean(b.isApple) });
    }
    log.info(`store: loaded ${n} events from ${files.length} day files`);
  }

  _loadTraffic() {
    const cutoffKey = dayKey(Date.now() - MAX_RETENTION_DAYS * DAY);
    for (const f of safeReaddir(this.trafficDir).filter((x) => x.endsWith('.jsonl') && x.slice(0, 10) >= cutoffKey)) {
      for (const line of readLines(path.join(this.trafficDir, f))) {
        try {
          const t = JSON.parse(line);
          let m = this.traffic.get(t.appId);
          if (!m) this.traffic.set(t.appId, (m = new Map()));
          const cur = m.get(t.ts) || { in: 0, out: 0 };
          cur.in += t.in || 0;
          cur.out += t.out || 0;
          m.set(t.ts, cur);
        } catch (_) {}
      }
    }
  }

  _rewriteAll() {
    this.flush();
    const byDay = new Map();
    for (const e of this.events) {
      const k = dayKey(e.ts);
      if (!byDay.has(k)) byDay.set(k, []);
      byDay.get(k).push(JSON.stringify(e));
    }
    for (const f of safeReaddir(this.eventsDir)) if (f.endsWith('.jsonl') && !byDay.has(f.slice(0, 10))) safeUnlink(path.join(this.eventsDir, f));
    for (const [k, lines] of byDay) writeAtomic(path.join(this.eventsDir, `${k}.jsonl`), lines.join('\n') + '\n');

    const tByDay = new Map();
    for (const [appId, m] of this.traffic) {
      for (const [ts, v] of m) {
        const k = dayKey(ts);
        if (!tByDay.has(k)) tByDay.set(k, []);
        tByDay.get(k).push(JSON.stringify({ appId, ts, in: v.in, out: v.out }));
      }
    }
    for (const f of safeReaddir(this.trafficDir)) if (f.endsWith('.jsonl') && !tByDay.has(f.slice(0, 10))) safeUnlink(path.join(this.trafficDir, f));
    for (const [k, lines] of tByDay) writeAtomic(path.join(this.trafficDir, `${k}.jsonl`), lines.join('\n') + '\n');
  }

  _append(dir, key, obj) {
    this._appendRaw(dir, key, JSON.stringify(obj) + '\n');
  }

  _appendRaw(dir, key, text) {
    try {
      fs.appendFileSync(path.join(dir, `${key}.jsonl`), text, { mode: 0o600 });
    } catch (err) {
      log.error(`store append failed: ${err.message}`);
    }
  }

  _loadJson(name, fallback) {
    try {
      return JSON.parse(fs.readFileSync(path.join(this.dataDir, name), 'utf8'));
    } catch (_) {
      return fallback;
    }
  }

  _saveJson(name, obj) {
    writeAtomic(path.join(this.dataDir, name), JSON.stringify(obj));
  }
}

function clampDays(v, fallback) {
  const n = Number(v);
  if (!Number.isFinite(n) || n <= 0) return fallback;
  return Math.min(MAX_RETENTION_DAYS, Math.max(1, Math.round(n)));
}

function safeReaddir(dir) {
  try {
    return fs.readdirSync(dir);
  } catch (_) {
    return [];
  }
}

function safeUnlink(p) {
  try {
    fs.unlinkSync(p);
  } catch (_) {}
}

function readLines(file) {
  try {
    return fs.readFileSync(file, 'utf8').split('\n').filter(Boolean);
  } catch (_) {
    return [];
  }
}

function writeAtomic(file, text) {
  const tmp = `${file}.tmp-${process.pid}`;
  try {
    fs.writeFileSync(tmp, text, { mode: 0o600 });
    fs.renameSync(tmp, file);
  } catch (err) {
    log.error(`write ${file} failed: ${err.message}`);
    safeUnlink(tmp);
  }
}

module.exports = { Store, DAY, dayKey };
