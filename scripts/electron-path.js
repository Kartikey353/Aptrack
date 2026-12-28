'use strict';
// Prints ONLY the path of the Electron executable on stdout.
// Newer electron packages download the binary lazily on first require() and
// print progress to stdout; this does the download first, with output on stderr.

const fs = require('fs');
const path = require('path');
const { spawnSync } = require('child_process');

const pkgDir = path.join(__dirname, '..', 'node_modules', 'electron');
const pathFile = path.join(pkgDir, 'path.txt');

function resolveExe() {
  if (!fs.existsSync(pathFile)) return null;
  const exe = path.join(pkgDir, 'dist', fs.readFileSync(pathFile, 'utf8').trim());
  return fs.existsSync(exe) ? exe : null;
}

let exe = resolveExe();
if (!exe) {
  process.stderr.write('Downloading Electron binary (first run only)...\n');
  const r = spawnSync(process.execPath, [path.join(pkgDir, 'install.js')], { stdio: ['ignore', 2, 2] });
  if (r.status !== 0) {
    process.stderr.write('Electron download failed. Try: rm -rf node_modules/electron && npm install\n');
    process.exit(1);
  }
  exe = resolveExe();
}
if (!exe) {
  process.stderr.write('Electron executable not found after download.\n');
  process.exit(1);
}
process.stdout.write(exe);
