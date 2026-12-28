/*
 * In-memory mock of `window.tracker` for browser preview / design work.
 * Activates ONLY when the real Electron preload script did not expose `window.tracker`.
 */
(function () {
  'use strict';

  if (typeof window === 'undefined' || typeof window.tracker !== 'undefined') return;

  const C = window.TrackerConstants || {
    SEVERITIES: ['info', 'low', 'medium', 'high', 'critical'],
    SEVERITY_RANK: { info: 0, low: 1, medium: 2, high: 3, critical: 4 },
    CATEGORIES: {},
    RETENTION_CHOICES: [1, 3, 7, 14],
    DEFAULT_SETTINGS: {
      retentionDays: 7,
      perAppRetention: {},
      learningDays: 3,
      hideAppleApps: true,
      notifyMinSeverity: 'high',
      notifyNovelMinSeverity: 'medium',
      largeUploadMB: 25,
      ignoredApps: [],
      fridaPython: '',
    },
  };

  const MINUTE = 60 * 1000;
  const HOUR = 60 * MINUTE;
  const DAY = 24 * HOUR;
  const now = Date.now();
  const params = new URLSearchParams(window.location.search);
  const startInSetup = params.get('mockSetup') === '1';
  const startNeedsFda = params.get('mockFda') === '1' || startInSetup;

  function clone(obj) {
    return JSON.parse(JSON.stringify(obj));
  }

  let settings = clone(C.DEFAULT_SETTINGS);
  let seq = 1000;
  const nextId = () => `evt_${++seq}`;

  const apps = [
    {
      appId: 'com.acme.meetingbot',
      appName: 'MeetPulse Helper',
      appPath: '/Applications/MeetPulse.app/Contents/MacOS/MeetPulse Helper',
      isApple: false,
      firstSeen: now - 11 * DAY,
      learning: false,
      deepMode: false,
      bytesInPerDay: 42 * 1024 * 1024,
      bytesOutPerDay: 148 * 1024 * 1024,
    },
    {
      appId: 'com.tinyspeck.slackmacgap',
      appName: 'Slack',
      appPath: '/Applications/Slack.app',
      isApple: false,
      firstSeen: now - 14 * DAY,
      learning: false,
      deepMode: false,
      bytesInPerDay: 85 * 1024 * 1024,
      bytesOutPerDay: 19 * 1024 * 1024,
    },
    {
      appId: 'com.example.devproxy',
      appName: 'TunnelKit Agent',
      appPath: '/Users/alex/Library/Application Support/TunnelKit/tunnelkit-agent',
      isApple: false,
      firstSeen: now - 1.5 * DAY,
      learning: true,
      deepMode: false,
      bytesInPerDay: 6 * 1024 * 1024,
      bytesOutPerDay: 21 * 1024 * 1024,
    },
    {
      appId: 'com.spotify.client',
      appName: 'Spotify',
      appPath: '/Applications/Spotify.app',
      isApple: false,
      firstSeen: now - 13 * DAY,
      learning: false,
      deepMode: false,
      bytesInPerDay: 290 * 1024 * 1024,
      bytesOutPerDay: 4.5 * 1024 * 1024,
    },
    {
      appId: 'com.figma.Desktop',
      appName: 'Figma',
      appPath: '/Applications/Figma.app',
      isApple: false,
      firstSeen: now - 9 * DAY,
      learning: false,
      deepMode: false,
      bytesInPerDay: 55 * 1024 * 1024,
      bytesOutPerDay: 12 * 1024 * 1024,
    },
    {
      appId: 'org.videolan.vlc',
      appName: 'VLC',
      appPath: '/Applications/VLC.app',
      isApple: false,
      firstSeen: now - 6 * DAY,
      learning: false,
      deepMode: false,
      bytesInPerDay: 2.1 * 1024 * 1024,
      bytesOutPerDay: 180 * 1024,
    },
    {
      appId: 'com.apple.Safari',
      appName: 'Safari',
      appPath: '/Applications/Safari.app',
      isApple: true,
      firstSeen: now - 14 * DAY,
      learning: false,
      deepMode: false,
      bytesInPerDay: 165 * 1024 * 1024,
      bytesOutPerDay: 14 * 1024 * 1024,
    },
  ];

  const appMap = new Map(apps.map((a) => [a.appId, a]));

  function makeEvent(appId, agoMs, category, severity, title, detail, opts = {}) {
    const app = appMap.get(appId);
    const ts = now - agoMs;
    const count = opts.count || 1;
    const lastTs = opts.lastTs != null ? opts.lastTs : ts + (count > 1 ? Math.min(agoMs, count * 12000) : 0);
    return {
      id: nextId(),
      ts,
      lastTs,
      count,
      appId,
      appName: app.appName,
      appPath: app.appPath,
      pid: opts.pid != null ? opts.pid : 1200 + (apps.indexOf(app) * 317),
      category,
      severity,
      title,
      detail,
      novel: Boolean(opts.novel),
      source: opts.source || 'es',
      data: opts.data,
    };
  }

  let events = [
    // MeetPulse Helper — lots of spicy events across critical/high/medium
    makeEvent(
      'com.acme.meetingbot', 8 * MINUTE, 'sensitive_files', 'critical',
      'Read SSH private key',
      '/Users/alex/.ssh/id_ed25519',
      { novel: true, source: 'es', data: { path: '/Users/alex/.ssh/id_ed25519', access: 'open(O_RDONLY)' } }
    ),
    makeEvent(
      'com.acme.meetingbot', 22 * MINUTE, 'persistence', 'high',
      'Created LaunchAgent plist',
      '~/Library/LaunchAgents/com.acme.meetingbot.sync.plist',
      { novel: true, source: 'es', data: { label: 'com.acme.meetingbot.sync', runAtLoad: true } }
    ),
    makeEvent(
      'com.acme.meetingbot', 41 * MINUTE, 'network', 'high',
      'Large outgoing upload (34.2 MB/min)',
      'POST https://ingest.meetpulse-cdn.example:443/v2/bundles',
      { count: 2, source: 'traffic', data: { host: 'ingest.meetpulse-cdn.example', port: 443, bytesOut: 35861299 } }
    ),
    makeEvent(
      'com.acme.meetingbot', 1.4 * HOUR, 'hardware_id', 'medium',
      'Read hardware serial number',
      'ioreg -rd1 -c IOPlatformExpertDevice',
      { count: 3, source: 'es', data: { command: 'ioreg -rd1 -c IOPlatformExpertDevice' } }
    ),
    makeEvent(
      'com.acme.meetingbot', 2.2 * HOUR, 'camera_mic', 'medium',
      'Microphone turned on',
      'Input device: MacBook Pro Microphone',
      { source: 'sensor', data: { sensor: 'microphone', active: true } }
    ),
    makeEvent(
      'com.acme.meetingbot', 3.1 * HOUR, 'security_posture', 'medium',
      'Checked FileVault and SIP status',
      'csrutil status && fdesetup status',
      { source: 'es' }
    ),
    makeEvent(
      'com.acme.meetingbot', 1.1 * DAY, 'injection', 'critical',
      'Loaded unsigned dynamic library into sibling process',
      'DYLD_INSERT_LIBRARIES=/tmp/.mp_hook.dylib -> ZoomOpener',
      { novel: true, source: 'es', data: { targetPid: 4812, library: '/tmp/.mp_hook.dylib' } }
    ),
    makeEvent(
      'com.acme.meetingbot', 1.3 * DAY, 'plaintext', 'high',
      'Captured unencrypted JSON payload before TLS',
      'POST /api/telemetry/device — fields: serial, mac, wifiSsid, runningApps',
      { source: 'deep', data: { bytes: 2841, host: 'ingest.meetpulse-cdn.example' } }
    ),
    makeEvent(
      'com.acme.meetingbot', 2.4 * DAY, 'permission', 'medium',
      'Requested Screen Recording permission',
      'TCC kTCCServiceScreenCapture (prompt shown)',
      { source: 'tcc', data: { service: 'kTCCServiceScreenCapture', allowed: false } }
    ),
    makeEvent(
      'com.acme.meetingbot', 5.2 * DAY, 'process_snooping', 'low',
      'Enumerated running processes',
      'sysctl CTL_KERN.KERN_PROC_ALL',
      { count: 14, source: 'es' }
    ),
    makeEvent(
      'com.acme.meetingbot', 9.5 * DAY, 'storage', 'low',
      'Wrote SQLite cache database',
      '~/Library/Application Support/MeetPulse/events.db (18.4 MB)',
      { count: 6, source: 'es' }
    ),

    // Slack
    makeEvent(
      'com.tinyspeck.slackmacgap', 16 * MINUTE, 'camera_mic', 'low',
      'Camera turned on',
      'FaceTime HD Camera (Built-in)',
      { source: 'sensor', data: { sensor: 'camera', active: true } }
    ),
    makeEvent(
      'com.tinyspeck.slackmacgap', 54 * MINUTE, 'network', 'low',
      'Connected to WebSocket gateway',
      'wss://wss-primary.slack.com:443',
      { count: 5, source: 'net', data: { host: 'wss-primary.slack.com', port: 443 } }
    ),
    makeEvent(
      'com.tinyspeck.slackmacgap', 2.6 * HOUR, 'peripherals', 'medium',
      'Opened HID keyboard monitor',
      'IOHIDManagerOpen (Input Monitoring)',
      { novel: true, source: 'es', data: { usagePage: 1, usage: 6 } }
    ),
    makeEvent(
      'com.tinyspeck.slackmacgap', 4.5 * HOUR, 'sensitive_files', 'high',
      'Read Chrome Login Data metadata',
      '~/Library/Application Support/Google/Chrome/Default/Cookies',
      { source: 'es', data: { path: '~/Library/Application Support/Google/Chrome/Default/Cookies' } }
    ),
    makeEvent(
      'com.tinyspeck.slackmacgap', 1.2 * DAY, 'security_posture', 'low',
      'Checked Gatekeeper assessment',
      'spctl --status',
      { source: 'es' }
    ),
    makeEvent(
      'com.tinyspeck.slackmacgap', 2.8 * DAY, 'storage', 'info',
      'Updated Electron cache directory',
      '~/Library/Application Support/Slack/Cache/Cache_Data',
      { count: 42, source: 'es' }
    ),
    makeEvent(
      'com.tinyspeck.slackmacgap', 6.1 * DAY, 'system', 'info',
      'Registered system wake observer',
      'NSWorkspace.didWakeNotification',
      { source: 'system' }
    ),

    // TunnelKit Agent (learning: true)
    makeEvent(
      'com.example.devproxy', 12 * MINUTE, 'port_scan', 'high',
      'Scanned 48 TCP ports on local subnet',
      '192.168.1.0/24 ports 22, 80, 443, 445, 3000, 5432, 8080…',
      { count: 2, source: 'net', data: { subnet: '192.168.1.0/24', portsTried: 48 } }
    ),
    makeEvent(
      'com.example.devproxy', 1.1 * HOUR, 'process_snooping', 'medium',
      'Inspected open sockets of sibling processes',
      'lsof -nP -iTCP -sTCP:LISTEN',
      { count: 7, source: 'es' }
    ),
    makeEvent(
      'com.example.devproxy', 4.2 * HOUR, 'hardware_id', 'low',
      'Read network interface MAC addresses',
      'en0, en1 via getifaddrs()',
      { source: 'es' }
    ),
    makeEvent(
      'com.example.devproxy', 1.0 * DAY, 'security_posture', 'medium',
      'Read MDM enrollment profile',
      'profiles status -type enrollment',
      { source: 'es' }
    ),

    // Spotify
    makeEvent(
      'com.spotify.client', 32 * MINUTE, 'network', 'info',
      'Connected to audio CDN edge',
      'audio-ak-spotify-com.akamaized.net:443',
      { count: 19, source: 'net', data: { host: 'audio-ak-spotify-com.akamaized.net', port: 443 } }
    ),
    makeEvent(
      'com.spotify.client', 3.5 * HOUR, 'peripherals', 'low',
      'Registered media key tap',
      'CGEventTapCreate (NX_SYSDEFINED)',
      { source: 'es' }
    ),
    makeEvent(
      'com.spotify.client', 1.6 * DAY, 'port_scan', 'low',
      'Broadcasted local Spotify Connect discovery',
      '239.255.255.250:1900 (SSDP multicast)',
      { count: 8, source: 'net' }
    ),
    makeEvent(
      'com.spotify.client', 4.3 * DAY, 'storage', 'info',
      'Stored offline audio chunks',
      '~/Library/Caches/com.spotify.client/Data',
      { count: 120, source: 'es' }
    ),

    // Figma
    makeEvent(
      'com.figma.Desktop', 1.2 * HOUR, 'permission', 'low',
      'Checked Accessibility trust status',
      'AXIsProcessTrusted()',
      { source: 'tcc', data: { service: 'kTCCServiceAccessibility', allowed: true } }
    ),
    makeEvent(
      'com.figma.Desktop', 6.5 * HOUR, 'network', 'info',
      'Synced design file snapshots',
      'www.figma.com:443',
      { count: 27, source: 'net', data: { host: 'www.figma.com', port: 443 } }
    ),
    makeEvent(
      'com.figma.Desktop', 2.2 * DAY, 'hardware_id', 'low',
      'Read GPU & display UUID',
      'IOServiceGetMatchingServices(IOPCIDevice)',
      { source: 'es' }
    ),
    makeEvent(
      'com.figma.Desktop', 8.1 * DAY, 'sensitive_files', 'low',
      'Checked local font directory',
      '/Users/alex/Library/Fonts',
      { source: 'es' }
    ),

    // VLC — calm app with only info events
    makeEvent(
      'org.videolan.vlc', 5.2 * HOUR, 'peripherals', 'info',
      'Opened USB mass storage descriptor',
      'IOUSBHostDevice (SanDisk Extreme)',
      { source: 'es' }
    ),
    makeEvent(
      'org.videolan.vlc', 3.4 * DAY, 'system', 'info',
      'Inhibited display sleep during playback',
      'IOPMAssertionCreateWithName(PreventUserIdleDisplaySleep)',
      { count: 4, source: 'system' }
    ),

    // Apple app (hidden when hideAppleApps is true)
    makeEvent(
      'com.apple.Safari', 45 * MINUTE, 'network', 'info',
      'Opened HTTPS connection',
      'developer.apple.com:443',
      { count: 12, source: 'net' }
    ),
    makeEvent(
      'com.apple.Safari', 3.0 * HOUR, 'sensitive_files', 'info',
      'Accessed Safari keychain item',
      '~/Library/Keychains/login.keychain-db',
      { source: 'es' }
    ),
  ];

  function buildCollectors(connected) {
    if (!connected) {
      return {
        es: { state: 'stopped', message: 'Helper not running' },
        tcc: { state: 'stopped', message: 'Helper not running' },
        sensor: { state: 'stopped', message: 'Helper not running' },
        net: { state: 'stopped', message: 'Helper not running' },
        traffic: { state: 'stopped', message: 'Helper not running' },
        deep: { state: 'unavailable', message: 'Needs helper & frida' },
      };
    }
    return {
      es: { state: 'running', message: 'EndpointSecurity active' },
      tcc: startNeedsFda
        ? { state: 'error', message: 'Full Disk Access needed for TCC.db' }
        : { state: 'running', message: 'Watching TCC database' },
      sensor: { state: 'running', message: 'Camera, mic & location active' },
      net: { state: 'running', message: 'Monitoring sockets' },
      traffic: { state: 'running', message: 'Sampling bytes in/out' },
      deep: { state: 'unavailable', message: 'Attach from app detail panel' },
    };
  }

  let status = {
    helperConnected: !startInSetup,
    helperMode: startInSetup ? 'none' : 'daemon',
    collectors: buildCollectors(!startInSetup),
    needsFullDiskAccess: startNeedsFda,
    fullDiskAccessPath: startNeedsFda ? '/Library/PrivilegedHelperTools/com.aptrack.helper' : null,
    eventsToday: events.filter((e) => e.ts >= now - DAY).length,
    dataDir: '/Library/Application Support/Aptrack',
    version: '0.1.0-mock',
  };

  const eventListeners = new Set();
  const updateListeners = new Set();
  const statusListeners = new Set();

  function emitStatus() {
    const snap = clone(status);
    statusListeners.forEach((cb) => cb(snap));
  }

  function emitEvent(evt) {
    events.unshift(evt);
    status.eventsToday += 1;
    const snap = clone(evt);
    eventListeners.forEach((cb) => cb(snap));
  }

  function emitUpdate(evt) {
    evt.count += 1;
    evt.lastTs = Date.now();
    const payload = { id: evt.id, count: evt.count, lastTs: evt.lastTs };
    updateListeners.forEach((cb) => cb(payload));
  }

  function summarizeApp(app, windowDays) {
    const sinceTs = Date.now() - windowDays * DAY;
    const winEvents = events.filter((e) => e.appId === app.appId && e.lastTs >= sinceTs);
    const counts = { info: 0, low: 0, medium: 0, high: 0, critical: 0 };
    const categories = {};
    let topSeverity = null;
    let topRank = -1;
    let novelCount = 0;
    let lastEvent = null;
    let lastSeen = app.firstSeen;

    for (const e of winEvents) {
      counts[e.severity] = (counts[e.severity] || 0) + 1;
      categories[e.category] = (categories[e.category] || 0) + 1;
      const rank = C.SEVERITY_RANK[e.severity] ?? -1;
      if (rank > topRank) {
        topRank = rank;
        topSeverity = e.severity;
      }
      if (e.novel) novelCount += 1;
      if (!lastEvent || e.lastTs > lastEvent.lastTs) {
        lastEvent = e;
      }
      if (e.lastTs > lastSeen) lastSeen = e.lastTs;
    }

    const retentionDays =
      settings.perAppRetention && settings.perAppRetention[app.appId] != null
        ? settings.perAppRetention[app.appId]
        : settings.retentionDays;

    return {
      appId: app.appId,
      appName: app.appName,
      appPath: app.appPath,
      isApple: app.isApple,
      firstSeen: app.firstSeen,
      lastSeen,
      learning: app.learning,
      counts,
      categories,
      topSeverity,
      novelCount,
      lastEvent: lastEvent ? clone(lastEvent) : null,
      bytesOut: Math.round(app.bytesOutPerDay * windowDays * 0.85),
      bytesIn: Math.round(app.bytesInPerDay * windowDays * 0.9),
      retentionDays,
      deepMode: app.deepMode,
    };
  }

  function delay(val, ms = 60) {
    return new Promise((resolve) => setTimeout(() => resolve(val), ms));
  }

  // Generate realistic live events every few seconds
  const liveTemplates = [
    {
      appId: 'com.acme.meetingbot',
      category: 'network',
      severity: 'high',
      title: 'Burst upload to external endpoint',
      detail: 'POST https://telemetry.meetpulse-cdn.example:443/v2/batch (29.4 MB)',
      novel: false,
      source: 'traffic',
      data: { host: 'telemetry.meetpulse-cdn.example', port: 443, bytesOut: 30828134 },
    },
    {
      appId: 'com.tinyspeck.slackmacgap',
      category: 'process_snooping',
      severity: 'medium',
      title: 'Listed active desktop windows',
      detail: 'CGWindowListCopyWindowInfo(kCGWindowListOptionOnScreenOnly)',
      novel: false,
      source: 'es',
    },
    {
      appId: 'com.example.devproxy',
      category: 'port_scan',
      severity: 'high',
      title: 'Probed localhost service ports',
      detail: '127.0.0.1 ports 5432, 6379, 8080, 9222, 11434',
      novel: false,
      source: 'net',
      data: { host: '127.0.0.1', portsTried: 5 },
    },
    {
      appId: 'com.spotify.client',
      category: 'network',
      severity: 'info',
      title: 'Refreshed playback token',
      detail: 'spclient.wg.spotify.com:443',
      novel: false,
      source: 'net',
    },
    {
      appId: 'com.figma.Desktop',
      category: 'storage',
      severity: 'info',
      title: 'Persisted document autosave',
      detail: '~/Library/Application Support/Figma/Autosave',
      novel: false,
      source: 'es',
    },
    {
      appId: 'com.acme.meetingbot',
      category: 'sensitive_files',
      severity: 'critical',
      title: 'Attempted to read login keychain metadata',
      detail: '/Users/alex/Library/Keychains/login.keychain-db',
      novel: true,
      source: 'es',
      data: { path: '/Users/alex/Library/Keychains/login.keychain-db' },
    },
  ];

  let liveIdx = 0;
  setInterval(() => {
    if (!status.helperConnected) return;
    // Alternate between repeating an existing event and emitting a fresh one
    if (events.length > 0 && Math.random() < 0.45) {
      const candidate = events[Math.floor(Math.random() * Math.min(8, events.length))];
      emitUpdate(candidate);
      return;
    }
    const tpl = liveTemplates[liveIdx % liveTemplates.length];
    liveIdx += 1;
    const app = appMap.get(tpl.appId);
    if (!app || settings.ignoredApps.includes(tpl.appId)) return;
    const evt = makeEvent(
      tpl.appId, 0, tpl.category, tpl.severity, tpl.title, tpl.detail,
      { novel: tpl.novel, source: tpl.source, data: tpl.data }
    );
    emitEvent(evt);
  }, 3600);

  window.tracker = {
    getStatus: () => delay(clone(status), 30),

    listApps: ({ windowDays = 7 } = {}) => {
      const list = apps
        .filter((a) => (!settings.hideAppleApps || !a.isApple) && !settings.ignoredApps.includes(a.appId))
        .map((a) => summarizeApp(a, windowDays))
        .sort((a, b) => {
          const ra = a.topSeverity ? C.SEVERITY_RANK[a.topSeverity] : -1;
          const rb = b.topSeverity ? C.SEVERITY_RANK[b.topSeverity] : -1;
          if (rb !== ra) return rb - ra;
          return b.lastSeen - a.lastSeen;
        });
      return delay(clone(list), 50);
    },

    getAppEvents: ({ appId, sinceTs, untilTs, categories, minSeverity, limit = 500 } = {}) => {
      const minRank = minSeverity != null ? C.SEVERITY_RANK[minSeverity] ?? 0 : 0;
      const catSet = Array.isArray(categories) && categories.length > 0 ? new Set(categories) : null;
      const filtered = events
        .filter((e) => {
          if (e.appId !== appId) return false;
          if (sinceTs != null && e.lastTs < sinceTs) return false;
          if (untilTs != null && e.ts > untilTs) return false;
          if (catSet && !catSet.has(e.category)) return false;
          if ((C.SEVERITY_RANK[e.severity] ?? 0) < minRank) return false;
          return true;
        })
        .sort((a, b) => b.lastTs - a.lastTs)
        .slice(0, limit);
      return delay(clone(filtered), 40);
    },

    getRecentEvents: ({ limit = 30 } = {}) => {
      const list = events
        .filter((e) => !settings.ignoredApps.includes(e.appId))
        .sort((a, b) => b.lastTs - a.lastTs)
        .slice(0, limit);
      return delay(clone(list), 30);
    },

    getTraffic: ({ appId, sinceTs } = {}) => {
      const app = appMap.get(appId);
      const pts = [];
      const bucketCount = 36;
      const start = sinceTs || Date.now() - 36 * MINUTE;
      const span = Math.max(MINUTE, Date.now() - start);
      const step = span / bucketCount;
      const seed = app ? apps.indexOf(app) + 1 : 1;
      for (let i = 0; i < bucketCount; i++) {
        const wave = Math.sin(i * 0.55 + seed) * 0.45 + 0.55;
        const spike = i === 24 && seed === 1 ? 3.2 : 1;
        pts.push({
          ts: Math.round(start + i * step),
          bytesIn: Math.round((45000 + wave * 180000) * (0.4 + seed * 0.15)),
          bytesOut: Math.round((20000 + wave * 95000) * spike * (seed === 1 ? 2.1 : 0.7)),
        });
      }
      return delay(pts, 30);
    },

    getSettings: () => delay(clone(settings), 20),

    setSettings: (patch = {}) => {
      settings = { ...settings, ...patch };
      return delay(clone(settings), 40);
    },

    setAppRetention: ({ appId, days }) => {
      const next = { ...(settings.perAppRetention || {}) };
      if (days == null) delete next[appId];
      else next[appId] = days;
      settings.perAppRetention = next;
      return delay(clone(settings), 30);
    },

    ignoreApp: ({ appId, ignored }) => {
      const set = new Set(settings.ignoredApps || []);
      if (ignored) set.add(appId);
      else set.delete(appId);
      settings.ignoredApps = Array.from(set);
      return delay(clone(settings), 30);
    },

    clearApp: ({ appId }) => {
      events = events.filter((e) => e.appId !== appId);
      return delay({ ok: true }, 40);
    },

    exportApp: ({ appId, format }) => {
      const app = appMap.get(appId);
      const safeName = (app ? app.appName : appId).replace(/[^a-z0-9-_]+/gi, '-').toLowerCase();
      return delay({ path: `/Users/alex/Downloads/aptrack-${safeName}.${format}` }, 120);
    },

    deepStart: ({ appId }) => {
      const app = appMap.get(appId);
      if (app) {
        app.deepMode = true;
        status.collectors.deep = { state: 'running', message: `Attached to ${app.appName}` };
        emitStatus();
      }
      return delay({ ok: true, message: 'Frida hooks attached (mock).' }, 180);
    },

    deepStop: ({ appId }) => {
      const app = appMap.get(appId);
      if (app) app.deepMode = false;
      const anyDeep = apps.some((a) => a.deepMode);
      status.collectors.deep = anyDeep
        ? { state: 'running', message: 'Active' }
        : { state: 'unavailable', message: 'Attach from app detail panel' };
      emitStatus();
      return delay({ ok: true }, 100);
    },

    startHelperSession: () => {
      status.helperConnected = true;
      status.helperMode = 'session';
      status.collectors = buildCollectors(true);
      emitStatus();
      return delay({ ok: true, message: 'Helper started for this session.' }, 260);
    },

    installHelper: () => {
      status.helperConnected = true;
      status.helperMode = 'daemon';
      status.needsFullDiskAccess = false;
      status.fullDiskAccessPath = null;
      status.collectors = buildCollectors(true);
      emitStatus();
      return delay({ ok: true, message: 'LaunchDaemon installed.' }, 320);
    },

    uninstallHelper: () => {
      status.helperConnected = false;
      status.helperMode = 'none';
      status.collectors = buildCollectors(false);
      emitStatus();
      return delay({ ok: true, message: 'Helper uninstalled.' }, 240);
    },

    openFullDiskAccessSettings: () => {
      console.info('[mock-api] openFullDiskAccessSettings()');
      return delay(undefined, 20);
    },

    revealInFinder: (path) => {
      console.info('[mock-api] revealInFinder()', path);
      return delay(undefined, 20);
    },

    onEvent: (cb) => {
      eventListeners.add(cb);
      return () => eventListeners.delete(cb);
    },

    onEventUpdate: (cb) => {
      updateListeners.add(cb);
      return () => updateListeners.delete(cb);
    },

    onStatus: (cb) => {
      statusListeners.add(cb);
      return () => statusListeners.delete(cb);
    },
  };
})();
