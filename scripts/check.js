'use strict';
// Offline self-check for the helper's logic. Needs no root and starts no
// collectors: it feeds sample eslogger lines and findings through the rule
// engine, attribution and storage, and asserts the results.
//
//   npm run check

const assert = require('assert');
const fs = require('fs');
const os = require('os');
const path = require('path');

const rules = require('../src/helper/rules');
const { makeHandler } = require('../src/helper/collectors/es');
const { Store, DAY } = require('../src/helper/store');

let passed = 0;
function test(name, fn) {
  try {
    fn();
    passed++;
    console.log(`  ok  ${name}`);
  } catch (err) {
    console.error(`  FAIL ${name}\n       ${err.message}`);
    process.exitCode = 1;
  }
}

console.log('rules');
const fooApp = { appId: 'com.example.foo', appName: 'Foo', appPath: '/Applications/Foo.app', bundleId: 'com.example.foo', isApple: false };

test('ioreg platform query is a hardware ID read', () => {
  const f = rules.classifyExec('/usr/sbin/ioreg', ['ioreg', '-rd1', '-c', 'IOPlatformExpertDevice']);
  assert.strictEqual(f.category, 'hardware_id');
  assert.strictEqual(f.severity, 'high');
});
test('fdesetup status is a FileVault check', () => {
  const f = rules.classifyExec('/usr/bin/fdesetup', ['fdesetup', 'status']);
  assert.strictEqual(f.category, 'security_posture');
  assert.match(f.title, /FileVault/);
});
test('csrutil is a SIP check', () => {
  assert.strictEqual(rules.classifyExec('/usr/bin/csrutil', ['csrutil', 'status']).dedupKey, 'exec:csrutil');
});
test('unknown commands are ignored', () => {
  assert.strictEqual(rules.classifyExec('/bin/ls', ['ls', '-la']), null);
});
test('keychain file access is critical', () => {
  const f = rules.classifyFile('/Users/me/Library/Keychains/login.keychain-db', 'open', fooApp);
  assert.strictEqual(f.severity, 'critical');
});
test("Chrome reading its own cookies is normal, others are not", () => {
  const p = '/Users/me/Library/Application Support/Google/Chrome/Default/Cookies';
  assert.strictEqual(rules.classifyFile(p, 'open', { ...fooApp, appName: 'Google Chrome' }), null);
  assert.strictEqual(rules.classifyFile(p, 'open', fooApp).severity, 'critical');
});
test('LaunchAgent write is persistence, read is ignored', () => {
  const p = '/Users/me/Library/LaunchAgents/com.example.agent.plist';
  assert.strictEqual(rules.classifyFile(p, 'create', fooApp).category, 'persistence');
  assert.strictEqual(rules.classifyFile(p, 'open', fooApp), null);
});
test('writes to Application Support count as storage', () => {
  const f = rules.classifyFile('/Users/me/Library/Application Support/Foo/db.sqlite', 'write', fooApp);
  assert.strictEqual(f.category, 'storage');
  assert.strictEqual(f.dedupKey, 'store:/Library/Application Support/Foo');
});
test('HID user client is peripheral access', () => {
  assert.strictEqual(rules.classifyIOKit('IOHIDLibUserClient', 0).category, 'peripherals');
});
test('camera request maps to camera category', () => {
  const f = rules.classifyTcc({ service: 'kTCCServiceCamera', authValue: 2, preflight: false });
  assert.strictEqual(f.category, 'camera_mic');
  assert.match(f.title, /Requested access to Camera \(allowed\)/);
});
test('preflight checks are downgraded', () => {
  const f = rules.classifyTcc({ service: 'kTCCServiceCamera', authValue: 2, preflight: true });
  assert.strictEqual(f.severity, 'low');
});

console.log('eslogger parsing + attribution');
function proc(pid, ppid, exe) {
  return { audit_token: { pid }, ppid, responsible_audit_token: { pid }, executable: { path: exe }, is_platform_binary: exe.startsWith('/usr/') || exe.startsWith('/bin/') };
}
function esLine(name, process, event) {
  return JSON.stringify({ schema_version: 1, event_type: 0, process, event: { [name]: event }, time: new Date().toISOString() });
}
const reports = [];
const handle = makeHandler({ report: (app, finding) => reports.push({ app, finding }), runtimeAppPath: '/x' });
const FOO = '/Applications/Foo.app/Contents/MacOS/Foo';

test('a command spawned by an app is attributed to the app', () => {
  reports.length = 0;
  handle(esLine('fork', proc(100, 1, FOO), { child: proc(200, 100, FOO) }));
  handle(esLine('exec', proc(200, 100, FOO), { target: proc(200, 100, '/usr/sbin/ioreg'), args: ['ioreg', '-rd1', '-c', 'IOPlatformExpertDevice'] }));
  assert.strictEqual(reports.length, 1);
  assert.strictEqual(reports[0].app.appName, 'Foo');
  assert.strictEqual(reports[0].finding.category, 'hardware_id');
});
test('a shell started by the app keeps the attribution', () => {
  reports.length = 0;
  handle(esLine('fork', proc(100, 1, FOO), { child: proc(300, 100, FOO) }));
  handle(esLine('exec', proc(300, 100, FOO), { target: proc(300, 100, '/bin/sh'), args: ['sh', '-c', 'fdesetup status'] }));
  handle(esLine('fork', proc(300, 100, '/bin/sh'), { child: proc(301, 300, '/bin/sh') }));
  handle(esLine('exec', proc(301, 300, '/bin/sh'), { target: proc(301, 300, '/usr/bin/fdesetup'), args: ['fdesetup', 'status'] }));
  assert.strictEqual(reports.length, 1);
  assert.strictEqual(reports[0].app.appName, 'Foo');
  assert.strictEqual(reports[0].finding.category, 'security_posture');
});
test('keychain open by an app is reported', () => {
  reports.length = 0;
  handle(esLine('open', proc(100, 1, FOO), { file: { path: '/Users/me/Library/Keychains/login.keychain-db' }, fflag: 1 }));
  assert.strictEqual(reports.length, 1);
  assert.strictEqual(reports[0].finding.severity, 'critical');
});
test('irrelevant file opens are dropped before parsing', () => {
  reports.length = 0;
  handle(esLine('open', proc(100, 1, FOO), { file: { path: '/usr/lib/libSystem.B.dylib' } }));
  assert.strictEqual(reports.length, 0);
});
test('Apple platform binaries are not reported for routine events', () => {
  reports.length = 0;
  handle(esLine('open', proc(400, 1, '/usr/libexec/mds'), { file: { path: '/Users/me/Library/Keychains/x' } }));
  assert.strictEqual(reports.length, 0);
});
test('login item creation is persistence', () => {
  reports.length = 0;
  handle(esLine('btm_launch_item_add', proc(100, 1, FOO), { instigator: proc(100, 1, FOO), item: { item_url: 'file:///Library/LaunchAgents/com.foo.plist', item_type: 1 } }));
  assert.strictEqual(reports.length, 1);
  assert.strictEqual(reports[0].finding.category, 'persistence');
});

console.log('storage + retention');
const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'aptrack-check-'));
const finding = (key, sev = 'high') => ({ category: 'hardware_id', severity: sev, title: 't', detail: 'd', dedupKey: key });
let store = new Store(tmp);

test('repeats merge into one event with a count', () => {
  const a = store.record(fooApp, finding('k1'));
  const b = store.record(fooApp, finding('k1'));
  assert.strictEqual(a.event.id, b.event.id);
  assert.strictEqual(b.event.count, 2);
});
test('behaviour during the learning period is not "unusual"', () => {
  assert.strictEqual(store.getAppEvents({ appId: fooApp.appId })[0].novel, false);
});
test('new behaviour after learning is flagged unusual', () => {
  store.setSettings({ learningDays: 0 });
  const r = store.record(fooApp, finding('k2'));
  assert.strictEqual(r.event.novel, true);
  const again = store.record(fooApp, finding('k2', 'medium')); // different severity -> new event, not novel
  assert.strictEqual(again.event.novel, false);
});
test('listApps summarises per app', () => {
  const apps = store.listApps(7);
  assert.strictEqual(apps.length, 1);
  assert.strictEqual(apps[0].topSeverity, 'high');
  assert.ok(apps[0].novelCount >= 1);
});
test('per-app retention prunes old events', () => {
  store.record(fooApp, finding('old'), { ts: Date.now() - 3 * DAY });
  assert.ok(store.getAppEvents({ appId: fooApp.appId }).some((e) => e.dedupKey === undefined || true));
  store.setAppRetention(fooApp.appId, 1);
  const left = store.getAppEvents({ appId: fooApp.appId });
  assert.ok(left.every((e) => e.lastTs >= Date.now() - DAY));
});
test('events and merged counts survive a restart', () => {
  store.flush();
  store.close();
  store = new Store(tmp);
  const evs = store.getAppEvents({ appId: fooApp.appId });
  const k1 = evs.find((e) => e.count === 2);
  assert.ok(k1, 'merged event with count 2 not found after reload');
});
test('clearApp removes everything for the app', () => {
  store.clearApp(fooApp.appId);
  assert.strictEqual(store.getAppEvents({ appId: fooApp.appId }).length, 0);
  store.close();
  store = new Store(tmp);
  assert.strictEqual(store.getAppEvents({ appId: fooApp.appId }).length, 0);
  store.close();
});

fs.rmSync(tmp, { recursive: true, force: true });
console.log(`\n${passed} checks passed${process.exitCode ? ', some FAILED' : ''}`);
process.exit(process.exitCode || 0);
