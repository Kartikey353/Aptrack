'use strict';
// Small process helpers: run a command and stream its output line by line,
// with automatic restart and backoff when it exits.

const { spawn, execFile } = require('child_process');
const log = require('./log');

/**
 * Supervise a long-running command and call onLine for every stdout line.
 * Returns a controller { stop(), running }.
 */
function superviseLines(name, cmd, args, { onLine, onStderr, onExit, env, restart = true, maxLineBytes = 1 << 20 } = {}) {
  let child = null;
  let stopped = false;
  let backoff = 1000;
  let restartTimer = null;
  const ctl = { running: false, lastError: null, stop, child: () => child };

  function start() {
    if (stopped) return;
    const startedAt = Date.now();
    try {
      child = spawn(cmd, args, { env: env || process.env, stdio: ['ignore', 'pipe', 'pipe'] });
    } catch (err) {
      ctl.lastError = err.message;
      log.error(`[${name}] spawn failed: ${err.message}`);
      return scheduleRestart();
    }
    ctl.running = true;
    let buf = '';
    child.stdout.setEncoding('utf8');
    child.stdout.on('data', (chunk) => {
      buf += chunk;
      let nl;
      while ((nl = buf.indexOf('\n')) !== -1) {
        const line = buf.slice(0, nl);
        buf = buf.slice(nl + 1);
        if (line) {
          try {
            onLine(line);
          } catch (err) {
            log.error(`[${name}] line handler error: ${err.stack || err}`);
          }
        }
      }
      if (buf.length > maxLineBytes) buf = ''; // drop runaway partial line
    });
    let errBuf = '';
    child.stderr.setEncoding('utf8');
    child.stderr.on('data', (chunk) => {
      errBuf = (errBuf + chunk).slice(-4000);
      if (onStderr) onStderr(chunk);
    });
    child.on('error', (err) => {
      ctl.lastError = err.message;
      log.error(`[${name}] error: ${err.message}`);
    });
    child.on('exit', (code, signal) => {
      ctl.running = false;
      child = null;
      if (stopped) return;
      ctl.lastError = (errBuf.trim().split('\n').pop() || `exited code=${code} signal=${signal}`).slice(0, 500);
      log.warn(`[${name}] exited code=${code} signal=${signal}: ${ctl.lastError}`);
      if (onExit) onExit({ code, signal, stderr: errBuf });
      if (Date.now() - startedAt > 60000) backoff = 1000; // it ran fine for a while
      scheduleRestart();
    });
  }

  function scheduleRestart() {
    if (!restart || stopped) return;
    clearTimeout(restartTimer);
    restartTimer = setTimeout(start, backoff);
    backoff = Math.min(backoff * 2, 60000);
  }

  function stop() {
    stopped = true;
    clearTimeout(restartTimer);
    if (child) {
      try {
        child.kill('SIGTERM');
      } catch (_) {}
    }
  }

  start();
  return ctl;
}

/** Run a command and resolve with stdout (never rejects; resolves '' on failure). */
function run(cmd, args, { timeout = 5000 } = {}) {
  return new Promise((resolve) => {
    execFile(cmd, args, { timeout, maxBuffer: 4 << 20 }, (err, stdout) => {
      resolve(err ? '' : String(stdout));
    });
  });
}

module.exports = { superviseLines, run };
