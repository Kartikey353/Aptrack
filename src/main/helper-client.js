'use strict';
// Client for the root helper's Unix socket. Reconnects automatically.

const net = require('net');
const { EventEmitter } = require('events');

const DEFAULT_SOCKET = '/Library/Application Support/Aptrack/run/aptrack.sock';

class HelperClient extends EventEmitter {
  constructor(socketPath = process.env.TRACKER_SOCKET || DEFAULT_SOCKET) {
    super();
    this.socketPath = socketPath;
    this.sock = null;
    this.connected = false;
    this.nextId = 1;
    this.pending = new Map();
    this.buf = '';
    this.retryTimer = null;
    this.stopped = false;
  }

  start() {
    this.stopped = false;
    this._connect();
  }

  stop() {
    this.stopped = true;
    clearTimeout(this.retryTimer);
    if (this.sock) this.sock.destroy();
  }

  _connect() {
    if (this.stopped) return;
    const sock = net.createConnection(this.socketPath);
    this.sock = sock;
    sock.setEncoding('utf8');
    sock.on('connect', () => {
      this.connected = true;
      this.buf = '';
      this.emit('connected');
    });
    sock.on('data', (chunk) => this._onData(chunk));
    sock.on('error', () => {});
    sock.on('close', () => {
      const was = this.connected;
      this.connected = false;
      if (this.sock === sock) this.sock = null;
      for (const [, p] of this.pending) {
        clearTimeout(p.timer);
        p.reject(new Error('Helper disconnected'));
      }
      this.pending.clear();
      if (was) this.emit('disconnected');
      clearTimeout(this.retryTimer);
      this.retryTimer = setTimeout(() => this._connect(), 2000);
    });
  }

  /** Try to connect right now (e.g. right after the helper was started). */
  reconnectSoon() {
    if (this.connected) return;
    clearTimeout(this.retryTimer);
    this.retryTimer = setTimeout(() => this._connect(), 500);
  }

  _onData(chunk) {
    this.buf += chunk;
    let nl;
    while ((nl = this.buf.indexOf('\n')) !== -1) {
      const line = this.buf.slice(0, nl);
      this.buf = this.buf.slice(nl + 1);
      let msg;
      try {
        msg = JSON.parse(line);
      } catch (_) {
        continue;
      }
      if (msg.push) {
        this.emit('push', msg.push, msg.data);
        continue;
      }
      const p = this.pending.get(msg.id);
      if (!p) continue;
      this.pending.delete(msg.id);
      clearTimeout(p.timer);
      if (msg.error) p.reject(new Error(msg.error));
      else p.resolve(msg.result);
    }
  }

  request(method, params = {}, timeoutMs = 20000) {
    if (!this.connected || !this.sock) return Promise.reject(new Error('Helper is not running'));
    const id = this.nextId++;
    return new Promise((resolve, reject) => {
      const timer = setTimeout(() => {
        this.pending.delete(id);
        reject(new Error(`Helper did not answer ${method} in time`));
      }, timeoutMs);
      this.pending.set(id, { resolve, reject, timer });
      this.sock.write(JSON.stringify({ id, method, params }) + '\n');
    });
  }
}

module.exports = { HelperClient, DEFAULT_SOCKET };
