'use strict';
// Network collector.
//
// macOS's tcpdump can capture on the `pktap` pseudo-interface with `-k`, which
// tags every packet with the process (name:pid) that sent it. We capture only
// TCP SYNs (new outgoing connections) plus DNS answers (to name IPs), which keeps
// volume tiny while still showing:
//   - which hosts each app connects to
//   - connections to devices on your local network
//   - port scans (many ports on one host, or one port on many hosts)

const { superviseLines } = require('../proc');
const apps = require('../apps');
const rules = require('../rules');
const status = require('../status');
const log = require('../log');

const TCPDUMP = '/usr/sbin/tcpdump';
const SCAN_WINDOW = 15000;
const SCAN_PORTS_HIGH = 15;
const SCAN_PORTS_CRITICAL = 100;
const SWEEP_HOSTS = 15;
const SCAN_REPORT_COOLDOWN = 5 * 60 * 1000;

const ipNames = new Map(); // ip -> hostname (most recent DNS answer)

function registrable(host) {
  if (!host) return host;
  const parts = host.replace(/\.$/, '').split('.');
  if (parts.length <= 2) return parts.join('.');
  const twoLevel = /^(co|com|net|org|gov|ac|edu)$/.test(parts[parts.length - 2]) && parts[parts.length - 1].length === 2;
  return parts.slice(twoLevel ? -3 : -2).join('.');
}

function start(ctx) {
  const scans = new Map(); // appId -> { hits: [{ts, ip, port}], lastReport }
  const recentSyn = new Map(); // tuple -> ts (dedupe lo0 double capture)

  const synCtl = superviseLines(
    'net-syn',
    TCPDUMP,
    ['-i', 'pktap', '-k', '-n', '-l', '-q', '-tt', 'tcp[tcpflags] & (tcp-syn|tcp-ack) == tcp-syn'],
    {
      onLine: handleSyn,
      onStderr: (chunk) => {
        if (/listening on/i.test(chunk)) status.set('net', 'running', 'Watching new connections');
        else if (/permission|Operation not permitted|BIOC/i.test(chunk)) status.set('net', 'error', chunk.trim().slice(0, 200));
      },
      onExit: () => status.set('net', 'error', 'tcpdump stopped, restarting…'),
    },
  );

  const dnsCtl = superviseLines('net-dns', TCPDUMP, ['-i', 'pktap', '-n', '-l', '-v', 'udp src port 53'], {
    onLine: handleDns,
  });

  status.set('net', 'running', 'Starting packet capture');

  const gc = setInterval(() => {
    const now = Date.now();
    for (const [k, ts] of recentSyn) if (now - ts > 3000) recentSyn.delete(k);
    for (const [k, s] of scans) {
      s.hits = s.hits.filter((h) => now - h.ts < SCAN_WINDOW);
      if (!s.hits.length && now - s.lastReport > SCAN_REPORT_COOLDOWN) scans.delete(k);
    }
    if (ipNames.size > 50000) ipNames.clear();
  }, 5000);

  function handleDns(line) {
    // "... q: A? example.com. 2/0/0 example.com. A 93.184.216.34, example.com. A 1.2.3.4 (64)"
    const re = /(\S+)\.\s+(?:A|AAAA)\s+([0-9a-fA-F:.]+)/g;
    let m;
    while ((m = re.exec(line))) {
      const ip = m[2].replace(/,$/, '');
      ipNames.set(ip, m[1]);
    }
    const q = line.match(/q: (?:A|AAAA)\? (\S+?)\.? /);
    if (q) {
      const ipRe = /\b(?:A|AAAA) ([0-9a-fA-F:.]+[0-9a-fA-F])/g;
      let a;
      while ((a = ipRe.exec(line))) if (!ipNames.has(a[1])) ipNames.set(a[1], q[1]);
    }
  }

  async function handleSyn(line) {
    const meta = line.match(/\((.*?)\)\s+IP6?\s/);
    const pkt = line.match(/\bIP6?\s+(\S+)\.(\d+)\s+>\s+(\S+)\.(\d+):/);
    if (!pkt) return;
    const metaStr = meta ? meta[1] : '';
    if (/\bin\b/.test(metaStr) && !/\blo0\b/.test(metaStr)) return; // inbound SYN from outside: not an app action
    const pm = metaStr.match(/\beproc ([^,()]+?):(\d+)/) || metaStr.match(/\bproc ([^,()]+?):(\d+)/);
    if (!pm) return;
    const pid = Number(pm[2]);
    const src = pkt[1];
    const dstIp = pkt[3];
    const dstPort = Number(pkt[4]);
    const tuple = `${pid}|${src}|${pkt[2]}|${dstIp}|${dstPort}`;
    const now = Date.now();
    if (recentSyn.has(tuple)) return;
    recentSyn.set(tuple, now);

    const app = (await apps.resolvePid(pid)) || null;
    if (!app || app.self) return;

    trackScan(app, pid, dstIp, dstPort, now);
    if (app.isApple) return;

    const host = ipNames.get(dstIp);
    if (rules.isLoopback(dstIp)) {
      ctx.report(
        app,
        {
          category: 'network',
          severity: 'low',
          title: `Connected to a local service on port ${dstPort}`,
          detail: `${dstIp}:${dstPort}`,
          dedupKey: `net:loopback:${dstPort}`,
          data: { ip: dstIp, port: dstPort },
        },
        { pid, source: 'net', ts: now },
      );
    } else if (rules.isPrivateIp(dstIp)) {
      ctx.report(
        app,
        {
          category: 'network',
          severity: 'medium',
          title: `Contacted a device on your local network (${dstIp})`,
          detail: `${dstIp}:${dstPort}${host ? ` (${host})` : ''}`,
          dedupKey: `net:lan:${dstIp}`,
          data: { ip: dstIp, port: dstPort, host },
        },
        { pid, source: 'net', ts: now },
      );
    } else {
      const domain = host ? registrable(host) : dstIp;
      ctx.report(
        app,
        {
          category: 'network',
          severity: 'info',
          title: `Connected to ${domain}`,
          detail: `${host || dstIp} → ${dstIp}:${dstPort}`,
          dedupKey: `net:host:${domain}`,
          data: { ip: dstIp, port: dstPort, host: host || null, domain },
        },
        { pid, source: 'net', ts: now },
      );
    }
  }

  function trackScan(app, pid, ip, port, now) {
    let s = scans.get(app.appId);
    if (!s) scans.set(app.appId, (s = { hits: [], lastReport: 0 }));
    s.hits.push({ ts: now, ip, port });
    s.hits = s.hits.filter((h) => now - h.ts < SCAN_WINDOW);
    if (now - s.lastReport < SCAN_REPORT_COOLDOWN) return;

    // Many ports on one host?
    const portsByHost = new Map();
    const hostsByPort = new Map();
    for (const h of s.hits) {
      if (!portsByHost.has(h.ip)) portsByHost.set(h.ip, new Set());
      portsByHost.get(h.ip).add(h.port);
      if (!hostsByPort.has(h.port)) hostsByPort.set(h.port, new Set());
      hostsByPort.get(h.port).add(h.ip);
    }
    for (const [host, ports] of portsByHost) {
      if (ports.size >= SCAN_PORTS_HIGH) {
        s.lastReport = now;
        const sample = [...ports].sort((a, b) => a - b).slice(0, 12).join(', ');
        const where = rules.isLoopback(host) ? 'on your Mac (localhost)' : rules.isPrivateIp(host) ? `on local device ${host}` : `on ${host}`;
        ctx.report(
          app,
          {
            category: 'port_scan',
            severity: ports.size >= SCAN_PORTS_CRITICAL ? 'critical' : 'high',
            title: `Port scan: ${ports.size} ports ${where} in ${SCAN_WINDOW / 1000}s`,
            detail: `ports ${sample}${ports.size > 12 ? ', …' : ''}`,
            dedupKey: `scan:ports:${rules.isLoopback(host) ? 'localhost' : rules.isPrivateIp(host) ? 'lan' : 'internet'}`,
            data: { host, ports: ports.size },
          },
          { pid, source: 'net', ts: now },
        );
        return;
      }
    }
    for (const [port, hosts] of hostsByPort) {
      const lan = [...hosts].filter((h) => rules.isPrivateIp(h));
      if (lan.length >= SWEEP_HOSTS) {
        s.lastReport = now;
        ctx.report(
          app,
          {
            category: 'port_scan',
            severity: 'high',
            title: `Network sweep: probed ${lan.length} local devices on port ${port}`,
            detail: lan.slice(0, 10).join(', '),
            dedupKey: 'scan:sweep',
            data: { port, hosts: lan.length },
          },
          { pid, source: 'net', ts: now },
        );
        return;
      }
    }
  }

  log.info('[net] started');
  return {
    stop() {
      clearInterval(gc);
      synCtl.stop();
      dnsCtl.stop();
      status.set('net', 'stopped');
    },
  };
}

module.exports = { start, ipNames };
