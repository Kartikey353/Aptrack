(function () {
  'use strict';

  const C = window.TrackerConstants;
  const api = window.tracker;

  const COLLECTOR_KEYS = ['es', 'tcc', 'sensor', 'net', 'traffic', 'deep'];
  const COLLECTOR_LABELS = {
    es: 'EndpointSecurity',
    tcc: 'Permissions (TCC)',
    sensor: 'Camera & mic',
    net: 'Network',
    traffic: 'Traffic',
    deep: 'Deep (Frida)',
  };

  const DAY_MS = 24 * 60 * 60 * 1000;
  const POLL_INTERVAL_MS = 10000;
  const REFRESH_DEBOUNCE_MS = 550;
  const MAX_LIVE_ITEMS = 40;
  const DEFAULT_EVENT_LIMIT = 500;

  const state = {
    status: null,
    settings: C ? { ...C.DEFAULT_SETTINGS } : {},
    apps: [],
    selectedAppId: null,
    events: [],
    liveEvents: [],
    traffic: [],
    windowDays: 7,
    search: '',
    flaggedOnly: false,
    filterCategory: null,
    filterMinSeverity: 'info',
    expandedEventIds: new Set(),
    flashingApps: new Map(), // appId -> severity ('high' | 'critical')
    highlightedEventId: null,
    liveCollapsed: false,
    statusPopoverOpen: false,
    settingsOpen: false,
    loadingEvents: false,
  };

  // Indexes for fast in-place updates via onEventUpdate
  const eventDomMap = new Map(); // eventId -> { event, badgeEl, lastTsEl, liveBadgeEl }
  let refreshTimer = null;
  let pollTimer = null;
  let detailNoticeTimer = null;
  let unsubs = [];
  let confirmResolver = null;

  // DOM helper — never uses innerHTML
  function el(tag, attrs, children) {
    const node = document.createElement(tag);
    if (attrs) {
      for (const [k, v] of Object.entries(attrs)) {
        if (v == null || v === false) continue;
        if (k === 'className') node.className = v;
        else if (k === 'text') node.textContent = String(v);
        else if (k === 'dataset' && typeof v === 'object') {
          for (const [dk, dv] of Object.entries(v)) {
            if (dv != null) node.dataset[dk] = String(dv);
          }
        } else if (k.startsWith('on') && typeof v === 'function') {
          node.addEventListener(k.slice(2).toLowerCase(), v);
        } else if (v === true) {
          node.setAttribute(k, '');
        } else {
          node.setAttribute(k, String(v));
        }
      }
    }
    if (children != null) {
      const list = Array.isArray(children) ? children : [children];
      for (const child of list) {
        if (child == null || child === false) continue;
        node.appendChild(typeof child === 'string' ? document.createTextNode(child) : child);
      }
    }
    return node;
  }

  function clearNode(node) {
    while (node.firstChild) node.removeChild(node.firstChild);
  }

  function $(id) {
    return document.getElementById(id);
  }

  // Formatters
  function formatBytes(bytes) {
    if (!bytes || bytes <= 0) return '0 B';
    const units = ['B', 'KB', 'MB', 'GB', 'TB'];
    const i = Math.min(units.length - 1, Math.floor(Math.log(bytes) / Math.log(1024)));
    const val = bytes / Math.pow(1024, i);
    return `${val >= 100 || i === 0 ? val.toFixed(0) : val.toFixed(1)} ${units[i]}`;
  }

  function formatTime(ts) {
    const d = new Date(ts);
    return d.toLocaleTimeString([], { hour: '2-digit', minute: '2-digit', second: '2-digit', hour12: false });
  }

  function formatRelativeTime(ts) {
    const diff = Date.now() - ts;
    if (diff < 60 * 1000) return 'just now';
    if (diff < 60 * 60 * 1000) return `${Math.floor(diff / 60000)}m ago`;
    if (diff < DAY_MS) return `${Math.floor(diff / 3600000)}h ago`;
    const days = Math.floor(diff / DAY_MS);
    if (days === 1) return '1d ago';
    if (days < 30) return `${days}d ago`;
    return new Date(ts).toLocaleDateString([], { month: 'short', day: 'numeric' });
  }

  function formatDateTime(ts) {
    return new Date(ts).toLocaleString([], {
      month: 'short',
      day: 'numeric',
      hour: '2-digit',
      minute: '2-digit',
      hour12: false,
    });
  }

  function formatDayHeading(ts) {
    const d = new Date(ts);
    const today = new Date();
    const startOfToday = new Date(today.getFullYear(), today.getMonth(), today.getDate()).getTime();
    const startOfDay = new Date(d.getFullYear(), d.getMonth(), d.getDate()).getTime();
    const diffDays = Math.round((startOfToday - startOfDay) / DAY_MS);
    if (diffDays === 0) return 'Today';
    if (diffDays === 1) return 'Yesterday';
    return d.toLocaleDateString([], { weekday: 'short', month: 'short', day: 'numeric' });
  }

  function dayKey(ts) {
    const d = new Date(ts);
    return `${d.getFullYear()}-${d.getMonth() + 1}-${d.getDate()}`;
  }

  function looksMonospaceDetail(str) {
    if (!str) return false;
    return /(^[/~]|[A-Za-z0-9._-]+:[0-9]{2,5}|--| -|\|\||&&|\/[A-Za-z0-9._-]+\/|\.(plist|dylib|db|keychain|json|csv)\b|\b(ioreg|csrutil|fdesetup|spctl|lsof|sysctl|profiles|ssh|curl|python3|osascript|launchctl)\b)/i.test(str);
  }

  function severityClass(sev) {
    if (!sev) return 'sev-none';
    return `sev-${sev}`;
  }

  function severityLabel(sev) {
    if (!sev) return 'None';
    return sev.charAt(0).toUpperCase() + sev.slice(1);
  }

  function catMeta(cat) {
    return (C && C.CATEGORIES && C.CATEGORIES[cat]) || { label: cat, icon: '•' };
  }

  // Error & notice helpers
  function showError(err, context) {
    const msg = err && err.message ? err.message : String(err);
    $('error-text').textContent = context ? `${context}: ${msg}` : msg;
    $('error-banner').hidden = false;
  }

  function clearError() {
    $('error-banner').hidden = true;
    $('error-text').textContent = '';
  }

  function showDetailNotice(text, actionLabel, onAction, autoHideMs = 7000) {
    const box = $('detail-notice');
    $('detail-notice-text').textContent = text;
    const actionBtn = $('detail-notice-action');
    if (actionLabel && typeof onAction === 'function') {
      actionBtn.textContent = actionLabel;
      actionBtn.hidden = false;
      actionBtn.onclick = onAction;
    } else {
      actionBtn.hidden = true;
      actionBtn.onclick = null;
    }
    box.hidden = false;
    if (detailNoticeTimer) clearTimeout(detailNoticeTimer);
    if (autoHideMs > 0) {
      detailNoticeTimer = setTimeout(() => {
        box.hidden = true;
      }, autoHideMs);
    }
  }

  function hideDetailNotice() {
    if (detailNoticeTimer) clearTimeout(detailNoticeTimer);
    $('detail-notice').hidden = true;
  }

  // Custom confirm modal
  function openConfirm({ title, message, confirmLabel = 'Confirm', danger = true }) {
    return new Promise((resolve) => {
      confirmResolver = resolve;
      $('confirm-title').textContent = title;
      $('confirm-message').textContent = message;
      const okBtn = $('confirm-ok');
      okBtn.textContent = confirmLabel;
      okBtn.className = danger ? 'btn btn-danger' : 'btn btn-primary';
      $('confirm-backdrop').hidden = false;
      okBtn.focus();
    });
  }

  function closeConfirm(result) {
    $('confirm-backdrop').hidden = true;
    if (confirmResolver) {
      const r = confirmResolver;
      confirmResolver = null;
      r(result);
    }
  }

  // Status rendering (top bar pill, popover, setup banner, FDA banner)
  function renderStatus() {
    const st = state.status;
    if (!st) return;

    const dot = $('status-dot');
    const label = $('status-label');
    const liveDot = $('live-dot');
    const eventsToday = $('events-today-badge');

    eventsToday.textContent = `${st.eventsToday || 0} today`;

    const collectors = st.collectors || {};
    const hasError = COLLECTOR_KEYS.some((k) => collectors[k] && collectors[k].state === 'error');
    const runningCount = COLLECTOR_KEYS.filter((k) => collectors[k] && collectors[k].state === 'running').length;

    dot.className = 'status-dot';
    if (!st.helperConnected) {
      dot.classList.add('is-error');
      label.textContent = 'Helper offline';
      liveDot.classList.remove('is-live');
    } else if (hasError || st.needsFullDiskAccess) {
      dot.classList.add('is-warning');
      label.textContent = `${runningCount} active · attention`;
      liveDot.classList.add('is-live');
    } else {
      dot.classList.add('is-running');
      label.textContent = st.helperMode === 'session' ? 'Session active' : 'Monitoring';
      liveDot.classList.add('is-live');
    }

    // Popover content
    $('popover-version').textContent = st.version ? `v${st.version}` : '';
    const modeText =
      st.helperMode === 'daemon' ? 'LaunchDaemon (persistent)' :
      st.helperMode === 'session' ? 'Session helper (until reboot)' :
      'Not connected';
    $('popover-summary').textContent = `Mode: ${modeText}`;

    const popList = $('popover-collectors');
    clearNode(popList);
    for (const key of COLLECTOR_KEYS) {
      const info = collectors[key] || { state: 'unavailable' };
      const dotCls =
        info.state === 'running' ? 'is-running' :
        info.state === 'error' ? 'is-error' : '';
      popList.appendChild(
        el('div', { className: 'collector-item' }, [
          el('div', { className: 'collector-item-left' }, [
            el('span', { className: `status-dot ${dotCls}` }),
            el('span', { className: 'collector-item-name', text: COLLECTOR_LABELS[key] || key }),
          ]),
          el('span', {
            className: 'collector-item-msg',
            text: info.message || info.state,
          }),
        ])
      );
    }

    const dirEl = $('popover-datadir');
    if (st.dataDir) {
      dirEl.textContent = `Data: ${st.dataDir}`;
      dirEl.hidden = false;
    } else {
      dirEl.hidden = true;
    }

    // Setup banner when helperConnected is false
    const setupBanner = $('setup-banner');
    setupBanner.hidden = Boolean(st.helperConnected);
    if (!st.helperConnected) {
      const grid = $('setup-collectors');
      clearNode(grid);
      for (const key of COLLECTOR_KEYS) {
        const info = collectors[key] || { state: 'unavailable' };
        const dotCls =
          info.state === 'running' ? 'is-running' :
          info.state === 'error' ? 'is-error' : '';
        grid.appendChild(
          el('div', { className: 'collector-chip', title: info.message || info.state }, [
            el('div', { className: 'collector-chip-head' }, [
              el('span', { className: `status-dot ${dotCls}` }),
              el('span', { text: COLLECTOR_LABELS[key] || key }),
              el('span', { className: 'collector-chip-state', text: info.state }),
            ]),
            info.message ? el('div', { className: 'collector-chip-msg', text: info.message }) : null,
          ])
        );
      }
    }

    // FDA banner
    const fdaBanner = $('fda-banner');
    fdaBanner.hidden = !st.needsFullDiskAccess;
    if (st.needsFullDiskAccess) {
      $('fda-path').textContent = st.fullDiskAccessPath || 'Tracker Helper';
      $('btn-fda-reveal').hidden = !st.fullDiskAccessPath;
    }

    // Helper info inside settings drawer
    const helperInfo = $('settings-helper-info');
    if (helperInfo) {
      helperInfo.textContent = st.helperConnected
        ? `Running in ${st.helperMode} mode${st.version ? ` (v${st.version})` : ''}.`
        : 'Helper is currently stopped or not installed.';
    }
    $('btn-settings-install').hidden = Boolean(st.helperConnected && st.helperMode === 'daemon');
    $('btn-settings-session').hidden = Boolean(st.helperConnected);
    $('btn-uninstall-helper').disabled = !st.helperConnected && st.helperMode === 'none';
  }

  // Window selector (1 / 3 / 7 / 14 days)
  function renderWindowSelector() {
    const container = $('window-selector');
    clearNode(container);
    const choices = (C && C.RETENTION_CHOICES) || [1, 3, 7, 14];
    for (const days of choices) {
      const btn = el('button', {
        type: 'button',
        className: `seg-btn${state.windowDays === days ? ' is-active' : ''}`,
        text: `${days}d`,
        'aria-pressed': state.windowDays === days ? 'true' : 'false',
        title: `Show last ${days} day${days === 1 ? '' : 's'}`,
        onClick: async () => {
          if (state.windowDays === days) return;
          state.windowDays = days;
          renderWindowSelector();
          await loadApps();
          if (state.selectedAppId) {
            await Promise.all([loadSelectedAppEvents(), loadSelectedAppTraffic()]);
          }
        },
      });
      container.appendChild(btn);
    }
  }

  // App list filtering & rendering
  function isFlagged(app) {
    const highCrit = ((app.counts && app.counts.high) || 0) + ((app.counts && app.counts.critical) || 0);
    return highCrit > 0 || (app.novelCount || 0) > 0;
  }

  function getFilteredApps() {
    const q = state.search.trim().toLowerCase();
    return state.apps.filter((app) => {
      if (state.flaggedOnly && !isFlagged(app)) return false;
      if (q) {
        const nameMatch = (app.appName || '').toLowerCase().includes(q);
        const idMatch = (app.appId || '').toLowerCase().includes(q);
        if (!nameMatch && !idMatch) return false;
      }
      return true;
    });
  }

  function renderAppList() {
    const listEl = $('app-list');
    clearNode(listEl);
    const filtered = getFilteredApps();
    $('app-count').textContent = `${filtered.length} app${filtered.length === 1 ? '' : 's'}`;

    if (filtered.length === 0) {
      const msg = state.apps.length === 0
        ? (state.status && !state.status.helperConnected
          ? 'Start the helper to begin recording app activity.'
          : 'No app activity recorded in this window yet.')
        : 'No apps match your current filter.';
      listEl.appendChild(el('div', { className: 'sidebar-empty', text: msg }));
      return;
    }

    for (const app of filtered) {
      const highCrit = ((app.counts && app.counts.high) || 0) + ((app.counts && app.counts.critical) || 0);
      const hasCrit = ((app.counts && app.counts.critical) || 0) > 0;
      const isSelected = app.appId === state.selectedAppId;
      const flashSev = state.flashingApps.get(app.appId);

      const rowClasses = ['app-row'];
      if (isSelected) rowClasses.push('is-selected');
      if (flashSev === 'critical') rowClasses.push('flash-critical');
      else if (flashSev === 'high') rowClasses.push('flash-high');

      // Badges on top right
      const badges = [];
      if (app.deepMode) {
        badges.push(el('span', { className: 'deep-dot', title: 'Deep mode active' }));
      }
      if (app.learning) {
        badges.push(el('span', { className: 'pill pill-subtle', text: 'learning' }));
      }
      if (app.novelCount > 0) {
        badges.push(el('span', { className: 'pill pill-novel', text: 'NEW', title: `${app.novelCount} unusual behavior${app.novelCount === 1 ? '' : 's'}` }));
      }
      if (highCrit > 0) {
        badges.push(el('span', {
          className: `pill ${hasCrit ? 'pill-critical-count' : 'pill-high-count'}`,
          text: String(highCrit),
          title: `${highCrit} high or critical event${highCrit === 1 ? '' : 's'}`,
        }));
      }

      // Small category icons
      const catEntries = Object.entries(app.categories || {})
        .filter(([, n]) => n > 0)
        .sort((a, b) => b[1] - a[1]);
      const catIcons = [];
      const maxIcons = 6;
      for (const [cat, n] of catEntries.slice(0, maxIcons)) {
        const meta = catMeta(cat);
        catIcons.push(el('span', {
          className: 'cat-mini-icon',
          text: meta.icon,
          title: `${meta.label} (${n})`,
        }));
      }
      if (catEntries.length > maxIcons) {
        catIcons.push(el('span', { className: 'cat-overflow', text: `+${catEntries.length - maxIcons}` }));
      }

      const row = el('button', {
        type: 'button',
        role: 'option',
        'aria-selected': isSelected ? 'true' : 'false',
        className: rowClasses.join(' '),
        dataset: { appId: app.appId },
        onClick: () => selectApp(app.appId),
      }, [
        el('div', { className: 'app-row-top' }, [
          el('span', {
            className: `severity-dot ${severityClass(app.topSeverity)}`,
            title: `Top severity: ${severityLabel(app.topSeverity)}`,
          }),
          el('span', { className: 'app-row-name', text: app.appName || app.appId }),
          el('div', { className: 'app-row-badges' }, badges),
        ]),
        el('div', { className: 'app-row-bottom' }, [
          el('div', { className: 'app-row-cats' }, catIcons.length ? catIcons : [el('span', { className: 'muted-text', text: '—' })]),
          el('span', { className: 'app-row-time tabular', text: app.lastSeen ? formatRelativeTime(app.lastSeen) : '' }),
        ]),
      ]);

      listEl.appendChild(row);
    }
  }

  // Live feed rendering
  function renderLiveFeed() {
    const listEl = $('live-list');
    clearNode(listEl);
    $('live-count').textContent = state.liveEvents.length ? String(state.liveEvents.length) : '';

    if (state.liveEvents.length === 0) {
      listEl.appendChild(el('div', { className: 'live-empty', text: 'Waiting for live events…' }));
      return;
    }

    for (const evt of state.liveEvents) {
      const countEl = evt.count > 1 ? el('span', { text: `×${evt.count}` }) : null;
      const item = el('button', {
        type: 'button',
        className: 'live-item',
        onClick: () => {
          state.highlightedEventId = evt.id;
          selectApp(evt.appId);
        },
      }, [
        el('span', { className: `severity-dot ${severityClass(evt.severity)}` }),
        el('span', { className: 'live-item-main' }, [
          el('span', { className: 'live-item-app', text: evt.appName || evt.appId }),
          el('span', { className: 'live-item-title', text: evt.title }),
        ]),
        el('span', { className: 'live-item-meta' }, [
          countEl,
          el('span', { text: formatTime(evt.lastTs || evt.ts) }),
        ]),
      ]);
      listEl.appendChild(item);

      const entry = eventDomMap.get(evt.id) || { event: evt };
      entry.liveBadgeEl = countEl;
      entry.liveRowEl = item;
      eventDomMap.set(evt.id, entry);
    }
  }

  // Selected app detail header & sparkline
  function renderTrafficSparkline() {
    const box = $('traffic-sparkline');
    clearNode(box);
    const pts = state.traffic;
    if (!pts || pts.length < 2) return;

    const w = 140;
    const h = 24;
    let maxVal = 1;
    for (const p of pts) {
      if (p.bytesOut > maxVal) maxVal = p.bytesOut;
      if (p.bytesIn > maxVal) maxVal = p.bytesIn;
    }

    const ns = 'http://www.w3.org/2000/svg';
    const svg = document.createElementNS(ns, 'svg');
    svg.setAttribute('viewBox', `0 0 ${w} ${h}`);
    svg.setAttribute('width', String(w));
    svg.setAttribute('height', String(h));
    svg.setAttribute('aria-hidden', 'true');

    const buildPath = (key) =>
      pts
        .map((p, i) => {
          const x = (i / (pts.length - 1)) * w;
          const y = h - 2 - (p[key] / maxVal) * (h - 4);
          return `${i === 0 ? 'M' : 'L'}${x.toFixed(1)},${y.toFixed(1)}`;
        })
        .join(' ');

    const inLine = document.createElementNS(ns, 'path');
    inLine.setAttribute('d', buildPath('bytesIn'));
    inLine.setAttribute('fill', 'none');
    inLine.setAttribute('stroke', 'var(--sev-none)');
    inLine.setAttribute('stroke-width', '1.25');
    inLine.setAttribute('opacity', '0.7');
    svg.appendChild(inLine);

    const outLine = document.createElementNS(ns, 'path');
    outLine.setAttribute('d', buildPath('bytesOut'));
    outLine.setAttribute('fill', 'none');
    outLine.setAttribute('stroke', 'var(--accent)');
    outLine.setAttribute('stroke-width', '1.5');
    svg.appendChild(outLine);

    box.appendChild(svg);
  }

  function renderDetailHeader() {
    const app = state.apps.find((a) => a.appId === state.selectedAppId);
    if (!app) {
      $('detail-empty').hidden = false;
      $('detail-content').hidden = true;
      return;
    }

    $('detail-empty').hidden = true;
    $('detail-content').hidden = false;

    const dot = $('detail-severity-dot');
    dot.className = `severity-dot severity-dot-lg ${severityClass(app.topSeverity)}`;
    $('detail-name').textContent = app.appName || app.appId;
    $('detail-learning-tag').hidden = !app.learning;
    $('detail-deep-tag').hidden = !app.deepMode;
    $('detail-apple-tag').hidden = !app.isApple;

    const pathEl = $('detail-path');
    pathEl.textContent = app.appPath || app.appId;
    pathEl.title = app.appPath || app.appId;
    $('btn-reveal-app').hidden = !app.appPath;

    $('detail-bytes-out').textContent = formatBytes(app.bytesOut);
    $('detail-bytes-in').textContent = formatBytes(app.bytesIn);
    $('detail-first-seen').textContent = app.firstSeen ? formatDateTime(app.firstSeen) : '—';
    $('detail-last-seen').textContent = app.lastSeen ? formatRelativeTime(app.lastSeen) : '—';

    const perApp = state.settings.perAppRetention || {};
    const hasOverride = perApp[app.appId] != null;
    $('detail-retention').textContent = hasOverride
      ? `${app.retentionDays}d (custom)`
      : `${app.retentionDays}d (default)`;

    if (app.novelCount > 0) {
      $('detail-novel-wrap').hidden = false;
      $('detail-novel-count').textContent = `${app.novelCount} NEW`;
    } else {
      $('detail-novel-wrap').hidden = true;
    }

    // Per-app retention selector
    const retSel = $('app-retention-select');
    clearNode(retSel);
    const globalDays = state.settings.retentionDays || 7;
    retSel.appendChild(el('option', { value: '', text: `Default (${globalDays}d)` }));
    for (const d of (C && C.RETENTION_CHOICES) || [1, 3, 7, 14]) {
      retSel.appendChild(el('option', { value: String(d), text: `${d} day${d === 1 ? '' : 's'}` }));
    }
    retSel.value = hasOverride ? String(perApp[app.appId]) : '';

    // Deep mode toggle
    $('deep-mode-toggle').checked = Boolean(app.deepMode);

    renderTrafficSparkline();
    renderCategoryChips(app);
  }

  function renderCategoryChips(app) {
    const strip = $('category-chips');
    clearNode(strip);
    const catCounts = (app && app.categories) || {};
    const entries = Object.entries(catCounts)
      .filter(([, n]) => n > 0)
      .sort((a, b) => b[1] - a[1]);

    const total = entries.reduce((sum, [, n]) => sum + n, 0);
    strip.appendChild(
      el('button', {
        type: 'button',
        className: `chip${state.filterCategory == null ? ' is-active' : ''}`,
        onClick: () => {
          state.filterCategory = null;
          renderCategoryChips(app);
          loadSelectedAppEvents();
        },
      }, [
        el('span', { text: 'All' }),
        total ? el('span', { className: 'chip-count', text: String(total) }) : null,
      ])
    );

    for (const [cat, count] of entries) {
      const meta = catMeta(cat);
      strip.appendChild(
        el('button', {
          type: 'button',
          className: `chip${state.filterCategory === cat ? ' is-active' : ''}`,
          title: meta.label,
          onClick: () => {
            state.filterCategory = state.filterCategory === cat ? null : cat;
            renderCategoryChips(app);
            loadSelectedAppEvents();
          },
        }, [
          el('span', { text: meta.icon }),
          el('span', { text: meta.label }),
          el('span', { className: 'chip-count', text: String(count) }),
        ])
      );
    }
  }

  function populateSeveritySelect(selectEl, includeAllLabel) {
    clearNode(selectEl);
    const sevs = (C && C.SEVERITIES) || ['info', 'low', 'medium', 'high', 'critical'];
    for (const s of sevs) {
      let label = severityLabel(s);
      if (includeAllLabel) {
        label = s === 'info' ? 'All severities' : s === 'critical' ? 'Critical only' : `${label}+`;
      }
      selectEl.appendChild(el('option', { value: s, text: label }));
    }
  }

  // Timeline rendering (grouped by day, newest first)
  function renderTimeline() {
    const container = $('timeline');
    clearNode(container);

    // Reset timeline DOM refs while keeping live refs
    for (const entry of eventDomMap.values()) {
      entry.badgeEl = null;
      entry.lastTsEl = null;
    }

    if (state.loadingEvents && state.events.length === 0) {
      container.appendChild(el('div', { className: 'timeline-empty', text: 'Loading events…' }));
      return;
    }

    if (state.events.length === 0) {
      const hasFilter = state.filterCategory != null || state.filterMinSeverity !== 'info';
      container.appendChild(
        el('div', {
          className: 'timeline-empty',
          text: hasFilter
            ? 'No events match these filters in the selected time window.'
            : 'No events recorded for this app in the selected time window.',
        })
      );
      return;
    }

    // Group by day
    const groups = [];
    const groupMap = new Map();
    for (const evt of state.events) {
      const ts = evt.lastTs || evt.ts;
      const key = dayKey(ts);
      let group = groupMap.get(key);
      if (!group) {
        group = { key, heading: formatDayHeading(ts), events: [] };
        groupMap.set(key, group);
        groups.push(group);
      }
      group.events.push(evt);
    }

    for (const group of groups) {
      const groupEl = el('div', { className: 'day-group' }, [
        el('div', { className: 'day-header' }, [
          el('span', { text: group.heading }),
          el('span', { className: 'day-count', text: `${group.events.length}` }),
        ]),
      ]);

      for (const evt of group.events) {
        const meta = catMeta(evt.category);
        const isExpanded = state.expandedEventIds.has(evt.id);
        const isHighlighted = state.highlightedEventId === evt.id;

        const badgeEl = el('span', {
          className: 'repeat-badge',
          text: evt.count > 1 ? `×${evt.count}` : '',
          hidden: !(evt.count > 1),
          title: `Repeated ${evt.count} times`,
        });

        const novelEl = evt.novel
          ? el('span', { className: 'pill pill-novel', text: 'NEW', title: 'Unusual first-time behavior' })
          : null;

        const row = el('button', {
          type: 'button',
          className: 'event-row',
          'aria-expanded': isExpanded ? 'true' : 'false',
          onClick: () => {
            if (state.expandedEventIds.has(evt.id)) state.expandedEventIds.delete(evt.id);
            else state.expandedEventIds.add(evt.id);
            renderTimeline();
          },
        }, [
          el('span', {
            className: `severity-dot ${severityClass(evt.severity)}`,
            title: severityLabel(evt.severity),
          }),
          el('span', { className: 'event-time', text: formatTime(evt.lastTs || evt.ts) }),
          el('span', { className: 'event-cat-icon', text: meta.icon, title: meta.label }),
          el('div', { className: 'event-body' }, [
            el('div', { className: 'event-title-line' }, [
              el('span', { className: 'event-title', text: evt.title || '' }),
            ]),
            evt.detail
              ? el('div', {
                className: `event-detail${looksMonospaceDetail(evt.detail) ? ' is-mono' : ''}`,
                text: evt.detail,
              })
              : null,
          ]),
          el('div', { className: 'event-trailing' }, [novelEl, badgeEl]),
        ]);

        const item = el('div', {
          className: `event-item${isHighlighted ? ' is-highlighted' : ''}`,
          dataset: { eventId: evt.id },
        }, [row]);

        let lastTsEl = null;
        if (isExpanded) {
          const kv = el('div', { className: 'kv-grid' });
          const addKV = (k, v, mono) => {
            kv.appendChild(el('span', { className: 'kv-key', text: k }));
            kv.appendChild(el('span', { className: `kv-val${mono ? ' mono' : ''}`, text: String(v) }));
          };
          addKV('Category', meta.label);
          addKV('Severity', severityLabel(evt.severity));
          addKV('Source', evt.source || '—');
          if (evt.pid != null) addKV('PID', evt.pid, true);
          addKV('First seen', formatDateTime(evt.ts), true);
          lastTsEl = el('span', { className: 'kv-val mono', text: formatDateTime(evt.lastTs || evt.ts) });
          kv.appendChild(el('span', { className: 'kv-key', text: 'Latest' }));
          kv.appendChild(lastTsEl);
          if (evt.data && typeof evt.data === 'object') {
            for (const [dk, dv] of Object.entries(evt.data)) {
              const formatted = typeof dv === 'object' ? JSON.stringify(dv) : String(dv);
              addKV(dk, formatted, true);
            }
          }
          item.appendChild(el('div', { className: 'event-expanded' }, [kv]));
        }

        const entry = eventDomMap.get(evt.id) || { event: evt };
        entry.event = evt;
        entry.badgeEl = badgeEl;
        entry.lastTsEl = lastTsEl;
        eventDomMap.set(evt.id, entry);

        groupEl.appendChild(item);
      }

      container.appendChild(groupEl);
    }

    if (state.highlightedEventId) {
      const targetId = state.highlightedEventId;
      state.highlightedEventId = null;
      const target = container.querySelector(`[data-event-id="${CSS.escape(targetId)}"]`);
      if (target) target.scrollIntoView({ block: 'nearest', behavior: 'smooth' });
    }
  }

  // Settings drawer
  function renderIgnoredAppsList() {
    const listEl = $('ignored-apps-list');
    clearNode(listEl);
    const ignored = state.settings.ignoredApps || [];
    if (ignored.length === 0) {
      listEl.appendChild(el('div', { className: 'setting-hint', text: 'No ignored apps.' }));
      return;
    }
    for (const appId of ignored) {
      listEl.appendChild(
        el('div', { className: 'ignored-item' }, [
          el('span', { className: 'ignored-id mono', text: appId, title: appId }),
          el('button', {
            type: 'button',
            className: 'inline-link',
            text: 'Stop ignoring',
            onClick: async () => {
              try {
                state.settings = await api.ignoreApp({ appId, ignored: false });
                renderIgnoredAppsList();
                await loadApps();
              } catch (err) {
                showError(err, 'Could not unignore app');
              }
            },
          }),
        ])
      );
    }
  }

  function openSettings() {
    state.settingsOpen = true;
    const s = state.settings || {};
    const retSel = $('set-retention');
    clearNode(retSel);
    for (const d of (C && C.RETENTION_CHOICES) || [1, 3, 7, 14]) {
      retSel.appendChild(el('option', { value: String(d), text: `${d} day${d === 1 ? '' : 's'}` }));
    }
    retSel.value = String(s.retentionDays || 7);

    $('set-learning-days').value = String(s.learningDays != null ? s.learningDays : 3);
    $('set-large-upload').value = String(s.largeUploadMB != null ? s.largeUploadMB : 25);
    $('set-hide-apple').checked = Boolean(s.hideAppleApps);

    populateSeveritySelect($('set-notify-min'), false);
    populateSeveritySelect($('set-notify-novel'), false);
    $('set-notify-min').value = s.notifyMinSeverity || 'high';
    $('set-notify-novel').value = s.notifyNovelMinSeverity || 'medium';
    $('set-frida-python').value = s.fridaPython || '';
    $('settings-feedback').textContent = '';

    renderIgnoredAppsList();
    renderStatus();

    $('settings-backdrop').hidden = false;
    $('settings-drawer').hidden = false;
    $('settings-toggle').setAttribute('aria-expanded', 'true');
  }

  function closeSettings() {
    state.settingsOpen = false;
    $('settings-backdrop').hidden = true;
    $('settings-drawer').hidden = true;
    $('settings-toggle').setAttribute('aria-expanded', 'false');
  }

  // Data loading
  async function loadStatus() {
    try {
      state.status = await api.getStatus();
      renderStatus();
    } catch (err) {
      showError(err, 'Failed to read helper status');
    }
  }

  async function loadSettings() {
    try {
      state.settings = await api.getSettings();
    } catch (err) {
      showError(err, 'Failed to load settings');
    }
  }

  async function loadApps() {
    try {
      const list = await api.listApps({ windowDays: state.windowDays });
      state.apps = Array.isArray(list) ? list : [];

      if (state.selectedAppId && !state.apps.some((a) => a.appId === state.selectedAppId)) {
        state.selectedAppId = null;
        state.events = [];
        state.traffic = [];
      }
      if (!state.selectedAppId && state.apps.length > 0) {
        state.selectedAppId = state.apps[0].appId;
        await Promise.all([loadSelectedAppEvents(), loadSelectedAppTraffic()]);
      }

      renderAppList();
      renderDetailHeader();
    } catch (err) {
      showError(err, 'Failed to load applications');
    }
  }

  async function loadSelectedAppEvents() {
    if (!state.selectedAppId) {
      state.events = [];
      renderTimeline();
      return;
    }
    const reqAppId = state.selectedAppId;
    state.loadingEvents = true;
    renderTimeline();
    try {
      const query = {
        appId: reqAppId,
        sinceTs: Date.now() - state.windowDays * DAY_MS,
        limit: DEFAULT_EVENT_LIMIT,
      };
      if (state.filterCategory) query.categories = [state.filterCategory];
      if (state.filterMinSeverity && state.filterMinSeverity !== 'info') {
        query.minSeverity = state.filterMinSeverity;
      }
      const list = await api.getAppEvents(query);
      if (reqAppId !== state.selectedAppId) return;
      state.events = Array.isArray(list) ? list : [];
    } catch (err) {
      showError(err, 'Failed to load app events');
    } finally {
      state.loadingEvents = false;
      renderTimeline();
    }
  }

  async function loadSelectedAppTraffic() {
    if (!state.selectedAppId) {
      state.traffic = [];
      renderTrafficSparkline();
      return;
    }
    const reqAppId = state.selectedAppId;
    try {
      const pts = await api.getTraffic({
        appId: reqAppId,
        sinceTs: Date.now() - state.windowDays * DAY_MS,
      });
      if (reqAppId !== state.selectedAppId) return;
      state.traffic = Array.isArray(pts) ? pts : [];
      renderTrafficSparkline();
    } catch (err) {
      // Traffic sparkline is non-critical; keep it subtle
      state.traffic = [];
      renderTrafficSparkline();
    }
  }

  async function loadRecentEvents() {
    try {
      const list = await api.getRecentEvents({ limit: MAX_LIVE_ITEMS });
      state.liveEvents = Array.isArray(list) ? list : [];
      renderLiveFeed();
    } catch (err) {
      showError(err, 'Failed to load live feed');
    }
  }

  async function selectApp(appId) {
    if (state.selectedAppId === appId) {
      if (state.highlightedEventId) renderTimeline();
      return;
    }
    state.selectedAppId = appId;
    state.filterCategory = null;
    state.expandedEventIds.clear();
    hideDetailNotice();
    renderAppList();
    renderDetailHeader();
    await Promise.all([loadSelectedAppEvents(), loadSelectedAppTraffic()]);
  }

  function scheduleAppsRefresh() {
    if (refreshTimer) clearTimeout(refreshTimer);
    refreshTimer = setTimeout(() => {
      refreshTimer = null;
      loadApps();
    }, REFRESH_DEBOUNCE_MS);
  }

  // Real-time push handlers
  function handleIncomingEvent(evt) {
    if (!evt || !evt.id) return;

    // Increment eventsToday locally for responsiveness
    if (state.status) {
      state.status.eventsToday = (state.status.eventsToday || 0) + 1;
      $('events-today-badge').textContent = `${state.status.eventsToday} today`;
    }

    // Ignore if app is in ignoredApps
    if ((state.settings.ignoredApps || []).includes(evt.appId)) return;

    // Update live feed
    state.liveEvents = [evt, ...state.liveEvents.filter((e) => e.id !== evt.id)].slice(0, MAX_LIVE_ITEMS);
    renderLiveFeed();

    // Flash app row on high/critical
    if (evt.severity === 'high' || evt.severity === 'critical') {
      state.flashingApps.set(evt.appId, evt.severity);
      renderAppList();
      setTimeout(() => {
        if (state.flashingApps.get(evt.appId) === evt.severity) {
          state.flashingApps.delete(evt.appId);
        }
      }, 2100);
    }

    // Prepend to selected app timeline if matching current filters
    if (evt.appId === state.selectedAppId) {
      const catOk = !state.filterCategory || evt.category === state.filterCategory;
      const minRank = (C && C.SEVERITY_RANK && C.SEVERITY_RANK[state.filterMinSeverity]) || 0;
      const sevRank = (C && C.SEVERITY_RANK && C.SEVERITY_RANK[evt.severity]) || 0;
      if (catOk && sevRank >= minRank && !state.events.some((e) => e.id === evt.id)) {
        state.events.unshift(evt);
        renderTimeline();
      }
    }

    scheduleAppsRefresh();
  }

  function handleEventUpdate(payload) {
    if (!payload || !payload.id) return;
    const { id, count, lastTs } = payload;

    // Update in-memory arrays
    const tlEvt = state.events.find((e) => e.id === id);
    if (tlEvt) {
      tlEvt.count = count;
      tlEvt.lastTs = lastTs;
    }
    const liveEvt = state.liveEvents.find((e) => e.id === id);
    if (liveEvt) {
      liveEvt.count = count;
      liveEvt.lastTs = lastTs;
    }

    // Update DOM in place for ×N badge
    const entry = eventDomMap.get(id);
    if (entry) {
      if (entry.event) {
        entry.event.count = count;
        entry.event.lastTs = lastTs;
      }
      if (entry.badgeEl) {
        entry.badgeEl.textContent = count > 1 ? `×${count}` : '';
        entry.badgeEl.hidden = !(count > 1);
        entry.badgeEl.title = `Repeated ${count} times`;
        entry.badgeEl.classList.remove('is-updated');
        void entry.badgeEl.offsetWidth; // trigger pulse restart
        entry.badgeEl.classList.add('is-updated');
      }
      if (entry.lastTsEl) {
        entry.lastTsEl.textContent = formatDateTime(lastTs);
      }
      if (entry.liveBadgeEl) {
        entry.liveBadgeEl.textContent = count > 1 ? `×${count}` : '';
      } else if (entry.liveRowEl && count > 1) {
        const meta = entry.liveRowEl.querySelector('.live-item-meta');
        if (meta) {
          const span = el('span', { text: `×${count}` });
          meta.insertBefore(span, meta.firstChild);
          entry.liveBadgeEl = span;
        }
      }
    }
  }

  function handleStatusUpdate(st) {
    state.status = st;
    renderStatus();
    scheduleAppsRefresh();
  }

  // Helper action wrappers
  async function runHelperAction(btn, fn, label) {
    btn.disabled = true;
    try {
      const res = await fn();
      if (res && res.ok === false) {
        showError(res.message || `${label} failed`);
      }
      await loadStatus();
      await loadApps();
    } catch (err) {
      showError(err, label);
    } finally {
      btn.disabled = false;
    }
  }

  // Wire up events
  function bindEvents() {
    $('error-dismiss').addEventListener('click', clearError);
    $('detail-notice-dismiss').addEventListener('click', hideDetailNotice);

    // Status popover
    $('status-toggle').addEventListener('click', (e) => {
      e.stopPropagation();
      state.statusPopoverOpen = !state.statusPopoverOpen;
      $('status-popover').hidden = !state.statusPopoverOpen;
      $('status-toggle').setAttribute('aria-expanded', state.statusPopoverOpen ? 'true' : 'false');
    });

    document.addEventListener('click', (e) => {
      if (state.statusPopoverOpen && !$('status-popover').contains(e.target) && e.target !== $('status-toggle')) {
        state.statusPopoverOpen = false;
        $('status-popover').hidden = true;
        $('status-toggle').setAttribute('aria-expanded', 'false');
      }
    });

    // Setup buttons
    $('btn-install-helper').addEventListener('click', (e) =>
      runHelperAction(e.currentTarget, () => api.installHelper(), 'Install background service')
    );
    $('btn-start-session').addEventListener('click', (e) =>
      runHelperAction(e.currentTarget, () => api.startHelperSession(), 'Start session helper')
    );
    $('btn-settings-install').addEventListener('click', (e) =>
      runHelperAction(e.currentTarget, () => api.installHelper(), 'Install background service')
    );
    $('btn-settings-session').addEventListener('click', (e) =>
      runHelperAction(e.currentTarget, () => api.startHelperSession(), 'Start session helper')
    );

    // FDA buttons
    $('btn-fda-open').addEventListener('click', async () => {
      try {
        await api.openFullDiskAccessSettings();
      } catch (err) {
        showError(err, 'Could not open System Settings');
      }
    });
    $('btn-fda-reveal').addEventListener('click', async () => {
      const p = state.status && state.status.fullDiskAccessPath;
      if (!p) return;
      try {
        await api.revealInFinder(p);
      } catch (err) {
        showError(err, 'Could not reveal in Finder');
      }
    });

    // Search & flagged filter
    const searchInput = $('search-input');
    const searchClear = $('search-clear');
    searchInput.addEventListener('input', () => {
      state.search = searchInput.value;
      searchClear.hidden = !state.search;
      renderAppList();
    });
    searchClear.addEventListener('click', () => {
      searchInput.value = '';
      state.search = '';
      searchClear.hidden = true;
      renderAppList();
      searchInput.focus();
    });
    $('flagged-only').addEventListener('change', (e) => {
      state.flaggedOnly = e.target.checked;
      renderAppList();
    });

    // Live feed collapse
    $('live-toggle').addEventListener('click', () => {
      state.liveCollapsed = !state.liveCollapsed;
      const section = $('live-toggle').closest('.live-feed');
      section.classList.toggle('is-collapsed', state.liveCollapsed);
      $('live-toggle').setAttribute('aria-expanded', state.liveCollapsed ? 'false' : 'true');
    });

    // Detail pane actions
    $('btn-reveal-app').addEventListener('click', async () => {
      const app = state.apps.find((a) => a.appId === state.selectedAppId);
      if (!app || !app.appPath) return;
      try {
        await api.revealInFinder(app.appPath);
      } catch (err) {
        showError(err, 'Could not reveal app');
      }
    });

    $('app-retention-select').addEventListener('change', async (e) => {
      if (!state.selectedAppId) return;
      const val = e.target.value;
      const days = val === '' ? null : Number(val);
      try {
        state.settings = await api.setAppRetention({ appId: state.selectedAppId, days });
        await loadApps();
        showDetailNotice(days == null ? 'Using global default retention.' : `Retention set to ${days} day${days === 1 ? '' : 's'}.`);
      } catch (err) {
        showError(err, 'Could not update retention');
      }
    });

    async function doExport(format) {
      if (!state.selectedAppId) return;
      try {
        const res = await api.exportApp({ appId: state.selectedAppId, format });
        if (res && res.path) {
          showDetailNotice(`Exported to ${res.path}`, 'Reveal in Finder', () => {
            api.revealInFinder(res.path).catch((err) => showError(err, 'Could not reveal file'));
          }, 12000);
        }
      } catch (err) {
        showError(err, `Export ${format.toUpperCase()} failed`);
      }
    }
    $('btn-export-json').addEventListener('click', () => doExport('json'));
    $('btn-export-csv').addEventListener('click', () => doExport('csv'));

    $('btn-ignore-app').addEventListener('click', async () => {
      const app = state.apps.find((a) => a.appId === state.selectedAppId);
      if (!app) return;
      const ok = await openConfirm({
        title: `Ignore ${app.appName}?`,
        message: 'Future events from this app will be dropped and hidden from the list. You can restore it anytime in Settings.',
        confirmLabel: 'Ignore app',
        danger: false,
      });
      if (!ok) return;
      try {
        state.settings = await api.ignoreApp({ appId: app.appId, ignored: true });
        state.selectedAppId = null;
        await loadApps();
        await loadRecentEvents();
      } catch (err) {
        showError(err, 'Could not ignore app');
      }
    });

    $('btn-clear-app').addEventListener('click', async () => {
      const app = state.apps.find((a) => a.appId === state.selectedAppId);
      if (!app) return;
      const ok = await openConfirm({
        title: `Clear history for ${app.appName}?`,
        message: 'This permanently deletes stored events for this app. This cannot be undone.',
        confirmLabel: 'Clear history',
        danger: true,
      });
      if (!ok) return;
      try {
        await api.clearApp({ appId: app.appId });
        state.events = [];
        await Promise.all([loadApps(), loadRecentEvents()]);
        renderTimeline();
        showDetailNotice('App history cleared.');
      } catch (err) {
        showError(err, 'Could not clear history');
      }
    });

    $('deep-mode-toggle').addEventListener('change', async (e) => {
      const app = state.apps.find((a) => a.appId === state.selectedAppId);
      if (!app) return;
      const enable = e.target.checked;
      e.target.disabled = true;
      try {
        if (enable) {
          const res = await api.deepStart({ appId: app.appId });
          if (res && res.ok === false) {
            e.target.checked = false;
            showError(res.message || 'Could not attach deep mode');
          } else {
            showDetailNotice((res && res.message) || 'Deep mode attached.');
          }
        } else {
          await api.deepStop({ appId: app.appId });
          showDetailNotice('Deep mode stopped.');
        }
        await loadApps();
      } catch (err) {
        e.target.checked = !enable;
        showError(err, enable ? 'Failed to start deep mode' : 'Failed to stop deep mode');
      } finally {
        e.target.disabled = false;
      }
    });

    // Min severity filter
    $('min-severity-select').addEventListener('change', (e) => {
      state.filterMinSeverity = e.target.value;
      loadSelectedAppEvents();
    });

    // Settings drawer
    $('settings-toggle').addEventListener('click', () => {
      if (state.settingsOpen) closeSettings();
      else openSettings();
    });
    $('settings-close').addEventListener('click', closeSettings);
    $('settings-cancel').addEventListener('click', closeSettings);
    $('settings-backdrop').addEventListener('click', closeSettings);

    $('settings-form').addEventListener('submit', async (e) => {
      e.preventDefault();
      const patch = {
        retentionDays: Number($('set-retention').value),
        learningDays: Math.max(0, Math.min(30, Number($('set-learning-days').value) || 0)),
        largeUploadMB: Math.max(1, Number($('set-large-upload').value) || 25),
        hideAppleApps: $('set-hide-apple').checked,
        notifyMinSeverity: $('set-notify-min').value,
        notifyNovelMinSeverity: $('set-notify-novel').value,
        fridaPython: $('set-frida-python').value.trim(),
      };
      try {
        state.settings = await api.setSettings(patch);
        $('settings-feedback').textContent = 'Saved';
        await loadApps();
        setTimeout(() => {
          if (state.settingsOpen) $('settings-feedback').textContent = '';
        }, 2500);
      } catch (err) {
        showError(err, 'Could not save settings');
      }
    });

    $('btn-uninstall-helper').addEventListener('click', async (e) => {
      const btn = e.currentTarget;
      const ok = await openConfirm({
        title: 'Uninstall background helper?',
        message: 'Tracker will stop monitoring system activity until you start or reinstall the helper again.',
        confirmLabel: 'Uninstall',
        danger: true,
      });
      if (!ok) return;
      await runHelperAction(btn, () => api.uninstallHelper(), 'Uninstall helper');
    });

    // Confirm modal
    $('confirm-cancel').addEventListener('click', () => closeConfirm(false));
    $('confirm-ok').addEventListener('click', () => closeConfirm(true));
    $('confirm-backdrop').addEventListener('click', (e) => {
      if (e.target === $('confirm-backdrop')) closeConfirm(false);
    });

    // Keyboard shortcuts
    document.addEventListener('keydown', (e) => {
      if (e.key === 'Escape') {
        if (!$('confirm-backdrop').hidden) closeConfirm(false);
        else if (state.settingsOpen) closeSettings();
        else if (state.statusPopoverOpen) {
          state.statusPopoverOpen = false;
          $('status-popover').hidden = true;
          $('status-toggle').setAttribute('aria-expanded', 'false');
        }
      } else if ((e.metaKey || e.ctrlKey) && e.key.toLowerCase() === 'k') {
        e.preventDefault();
        $('search-input').focus();
      }
    });
  }

  async function init() {
    if (!api) {
      showError('window.tracker API is unavailable. Check that preload.js or mock-api.js is loaded.');
      return;
    }

    populateSeveritySelect($('min-severity-select'), true);
    renderWindowSelector();
    bindEvents();

    // Subscribe to push updates
    unsubs.push(api.onEvent(handleIncomingEvent));
    unsubs.push(api.onEventUpdate(handleEventUpdate));
    unsubs.push(api.onStatus(handleStatusUpdate));

    await Promise.all([loadStatus(), loadSettings()]);
    await Promise.all([loadApps(), loadRecentEvents()]);

    // Refresh app list every 10s
    pollTimer = setInterval(() => {
      loadApps();
    }, POLL_INTERVAL_MS);

    window.addEventListener('beforeunload', () => {
      if (pollTimer) clearInterval(pollTimer);
      if (refreshTimer) clearTimeout(refreshTimer);
      unsubs.forEach((fn) => {
        if (typeof fn === 'function') fn();
      });
    });
  }

  if (document.readyState === 'loading') {
    document.addEventListener('DOMContentLoaded', init);
  } else {
    init();
  }
})();
