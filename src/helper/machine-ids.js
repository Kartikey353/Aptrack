'use strict';
// Collects this Mac's own identifiers so deep mode can recognise them (raw or
// hashed) inside data an app is about to send.

const crypto = require('crypto');
const { run } = require('./proc');

let ids = []; // [{ label, needles: [string] }]

function variants(value) {
  const v = String(value).trim();
  if (!v) return [];
  const forms = new Set([v, v.toLowerCase(), v.toUpperCase(), v.replace(/[:-]/g, ''), v.replace(/[:-]/g, '').toLowerCase()]);
  for (const f of [...forms]) {
    for (const algo of ['sha256', 'sha1', 'md5']) forms.add(crypto.createHash(algo).update(f).digest('hex'));
  }
  return [...forms].filter((x) => x.length >= 8);
}

async function load() {
  const out = [];
  const plat = await run('/usr/sbin/ioreg', ['-rd1', '-c', 'IOPlatformExpertDevice']);
  const serial = (plat.match(/"IOPlatformSerialNumber"\s*=\s*"([^"]+)"/) || [])[1];
  const uuid = (plat.match(/"IOPlatformUUID"\s*=\s*"([^"]+)"/) || [])[1];
  if (serial) out.push({ label: 'hardware serial number', needles: variants(serial) });
  if (uuid) out.push({ label: 'hardware UUID', needles: variants(uuid) });
  const ifc = await run('/sbin/ifconfig', ['-a']);
  const macs = new Set();
  for (const m of ifc.matchAll(/\bether ([0-9a-f:]{17})/gi)) if (m[1] !== '00:00:00:00:00:00') macs.add(m[1]);
  for (const mac of macs) out.push({ label: 'MAC address', needles: variants(mac) });
  const name = (await run('/usr/sbin/scutil', ['--get', 'ComputerName'])).trim();
  if (name && name.length >= 4) out.push({ label: 'computer name', needles: [name] });
  ids = out;
  return out;
}

/** Return the labels of any machine identifiers found in text. */
function findIn(text) {
  if (!text) return [];
  const hits = new Set();
  for (const id of ids) if (id.needles.some((n) => text.includes(n))) hits.add(id.label);
  return [...hits];
}

module.exports = { load, findIn };
