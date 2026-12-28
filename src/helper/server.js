'use strict';
// Unix-socket JSON-lines server used by the Electron app.
//
// Request:  { "id": 1, "method": "listApps", "params": { ... } }
// Response: { "id": 1, "result": ... } or { "id": 1, "error": "message" }
// Push:     { "push": "event" | "update" | "status", "data": ... }
//
// The socket file is owned by the console user (TRACKER_UID) with mode 0600,
// so only that user (and root) can talk to the helper.

const fs = require('fs');
const net = require('net');
const path = require('path');
const log = require('./log');

const MAX_REQUEST_BYTES = 1 << 20;

function startServer(socketPath, handlers, { ownerUid } = {}) {
  fs.mkdirSync(path.dirname(socketPath), { recursive: true, mode: 0o755 });
  try {
    fs.unlinkSync(socketPath);
  } catch (_) {}

  const clients = new Set();

  const server = net.createServer((sock) => {
    clients.add(sock);
    sock.setEncoding('utf8');
    let buf = '';
    sock.on('data', (chunk) => {
      buf += chunk;
      if (buf.length > MAX_REQUEST_BYTES) {
        sock.destroy();
        return;
      }
      let nl;
      while ((nl = buf.indexOf('\n')) !== -1) {
        const line = buf.slice(0, nl);
        buf = buf.slice(nl + 1);
        if (line.trim()) handle(sock, line);
      }
    });
    sock.on('error', () => {});
    sock.on('close', () => clients.delete(sock));
  });

  async function handle(sock, line) {
    let req;
    try {
      req = JSON.parse(line);
    } catch (_) {
      return;
    }
    const fn = Object.prototype.hasOwnProperty.call(handlers, req.method) ? handlers[req.method] : null;
    let reply;
    if (!fn) reply = { id: req.id, error: `unknown method ${req.method}` };
    else {
      try {
        reply = { id: req.id, result: await fn(req.params || {}) };
      } catch (err) {
        log.error(`rpc ${req.method} failed: ${err.stack || err}`);
        reply = { id: req.id, error: err.message || String(err) };
      }
    }
    write(sock, reply);
  }

  function write(sock, obj) {
    if (sock.destroyed) return;
    try {
      sock.write(JSON.stringify(obj) + '\n');
    } catch (_) {}
  }

  server.listen(socketPath, () => {
    try {
      if (ownerUid != null) fs.chownSync(socketPath, ownerUid, 0);
      fs.chmodSync(socketPath, 0o600);
    } catch (err) {
      log.error(`socket permissions: ${err.message}`);
    }
    log.info(`listening on ${socketPath}`);
  });
  server.on('error', (err) => log.error(`server error: ${err.message}`));

  return {
    push(kind, data) {
      const line = JSON.stringify({ push: kind, data }) + '\n';
      for (const c of clients) {
        if (!c.destroyed) {
          try {
            c.write(line);
          } catch (_) {}
        }
      }
    },
    close() {
      for (const c of clients) c.destroy();
      server.close();
      try {
        fs.unlinkSync(socketPath);
      } catch (_) {}
    },
  };
}

module.exports = { startServer };
