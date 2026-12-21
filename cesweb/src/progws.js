// src/progws.js - hardened WebSocket bridge to CES Compute Services over
// /ces/lua/1 via `cesh dial`.
//
// Wire framing with Lua programs uses [u32 BE len][payload]:
//   frame 0 (cesweb -> program): HTTP upgrade handshake request
//   frame 1..N (both directions): message payloads
// Both text and binary WebSocket frames are supported cleanly.

import { isUtf8 } from 'node:buffer';
import { spawn } from 'node:child_process';

function frame(payload) {
  const buf = Buffer.isBuffer(payload) ? payload : Buffer.from(payload);
  const hdr = Buffer.allocUnsafe(4);
  hdr.writeUInt32BE(buf.length, 0);
  return Buffer.concat([hdr, buf]);
}

function sanitizeHeader(v) {
  return String(v || '').replace(/[\r\n\x00-\x1f\x7f]/g, '').trim();
}

export function buildWsHandshake(req, route, domain) {
  const reqTarget = (route.subpath || '/') + (route.search || '');
  const host = sanitizeHeader(req.headers.host) || domain || 'localhost';
  const lines = [
    `GET ${reqTarget} HTTP/1.1`,
    `Host: ${host}`,
  ];
  const proto = sanitizeHeader(req.headers['sec-websocket-protocol']);
  if (proto) lines.push(`Sec-WebSocket-Protocol: ${proto}`);
  if (route.mountPrefix) lines.push(`X-Forwarded-Prefix: ${route.mountPrefix}`);
  return lines.join('\r\n') + '\r\n\r\n';
}

export class ProgWsManager {
  constructor(opts = {}) {
    this.cesh = opts.cesh || 'cesh';
    this.wallet = opts.wallet || '';
    this.mesh = opts.mesh;
    this.serviceProxy = opts.serviceProxy;
    this.spawnFn = opts.spawnFn || spawn;
    this.log = opts.log || (() => {});

    this.maxTotal = opts.maxTotal ?? 64;
    this.maxPerIp = opts.maxPerIp ?? 16;
    this.idleMs = opts.idleMs ?? 600000;
    this.maxMs = opts.maxMs ?? 1800000;
    this.inputBps = opts.inputBps ?? 65536;
    this.maxMsg = opts.maxMsg ?? 65536;
    this.maxBytes = opts.maxBytes ?? 64 * 1024 * 1024;
    this.outBufCap = opts.outBufCap ?? 1024 * 1024;
    this.maxPendingFrames = opts.maxPendingFrames ?? 16;
    this.maxPendingBytes = opts.maxPendingBytes ?? 256 * 1024;
    this.killGraceMs = opts.killGraceMs ?? 2000;

    this.sessions = new Set();
    this.perIp = new Map();
  }

  count() {
    return this.sessions.size;
  }

  checkCapacity(ip) {
    if (this.sessions.size >= this.maxTotal) {
      return { ok: false, status: 503, reason: 'gateway socket pool is full' };
    }
    const ipN = this.perIp.get(ip) || 0;
    if (ipN >= this.maxPerIp) {
      return { ok: false, status: 429, reason: 'too many sockets from your address' };
    }
    return { ok: true };
  }

  // Pre-resolve and wake-coalesce a service target BEFORE spawning `cesh dial`.
  async prepareTarget(route) {
    if (route.kind === 'pid') {
      const node = this.mesh.nodes[0];
      let rpcInfo;
      try {
        rpcInfo = await this.mesh.resolveNodeRpc(node);
      } catch {
        return { ok: false, status: 502, reason: 'backend node unreachable' };
      }
      if (!rpcInfo || !rpcInfo.rpcPort) {
        return { ok: false, status: 502, reason: 'node has no rpc port' };
      }
      return {
        ok: true,
        node,
        rpcPort: rpcInfo.rpcPort,
        serverKey: rpcInfo.serverKey,
        dialTarget: route.pidStr,
      };
    }

    let target;
    if (route.kind === 'user_service') {
      const handle = await this.mesh.resolveHandle(route.user);
      if (handle.allNodesDown) return { ok: false, status: 502, reason: 'backend unreachable' };
      if (!handle.found) return { ok: false, status: 404, reason: 'user handle not found' };
      target = `/h/${handle.pubkey}/${route.app}`;
    } else {
      target = route.target;
    }

    const resolved = await this.mesh.resolveService(target);
    if (resolved.allNodesDown) return { ok: false, status: 502, reason: 'backend unreachable' };
    if (!resolved.found || !resolved.info || !resolved.info.exists) {
      return { ok: false, status: 404, reason: 'service not found' };
    }
    const info = resolved.info;
    if (info.state === 'offline') return { ok: false, status: 503, reason: 'service paused' };
    if (info.state === 'hibernated' && !info.canWake) {
      return { ok: false, status: 402, reason: 'service out of credits' };
    }
    if (info.state === 'online' && !info.acceptsConn) {
      return { ok: false, status: 502, reason: 'service does not accept connections' };
    }

    if (info.state === 'hibernated' && this.serviceProxy) {
      const wake = await this.serviceProxy.ensureAwake(resolved.node, target, info);
      if (!wake.ok) {
        return { ok: false, status: wake.status || 502, reason: wake.detail || wake.kind || 'wake failed' };
      }
    }

    let rpcInfo;
    try {
      rpcInfo = await this.mesh.resolveNodeRpc(resolved.node);
    } catch {
      return { ok: false, status: 502, reason: 'node rpc unreachable' };
    }
    if (!rpcInfo || !rpcInfo.rpcPort) {
      return { ok: false, status: 502, reason: 'node has no rpc port' };
    }
    return {
      ok: true,
      node: resolved.node,
      rpcPort: rpcInfo.rpcPort,
      serverKey: rpcInfo.serverKey,
      dialTarget: info.path || target,
    };
  }

  // Handle an accepted WebSocket. target may be an already-prepared object
  // ({ node, rpcPort, serverKey, dialTarget, handshake }) OR a raw route with
  // handshake (in which case prepareTarget runs before spawning cesh dial).
  handle(ws, target, meta) {
    const cap = this.checkCapacity(meta.ip);
    if (!cap.ok) return this._reject(ws, cap.reason);

    const ipN = this.perIp.get(meta.ip) || 0;
    const s = {
      ws,
      meta,
      target,
      child: null,
      down: false,
      rxBuf: Buffer.alloc(0),
      pending: [],
      pendingBytes: 0,
      stderrBuf: '',
      stderrLines: 0,
      started: Date.now(),
      lastActive: Date.now(),
      winStart: Date.now(),
      winBytes: 0,
      totalIn: 0,
      totalOut: 0,
      timer: null,
    };
    this.sessions.add(s);
    this.perIp.set(meta.ip, ipN + 1);
    this.log(`ws open (${this.sessions.size}/${this.maxTotal}) ${target.dialTarget || target.target || target.app || '?'}`);

    ws.on('message', (data, isBinary) => this._onWsMessage(s, data, isBinary));
    ws.on('close', () => this._teardown(s, 'client closed'));
    ws.on('error', () => this._teardown(s, 'client error'));
    s.timer = setInterval(() => {
      const now = Date.now();
      if (now - s.lastActive > this.idleMs) this._teardown(s, 'idle timeout');
      else if (now - s.started > this.maxMs) this._teardown(s, 'session lifetime reached');
    }, 5000);
    if (s.timer.unref) s.timer.unref();

    this._spawn(s);
  }

  async _spawn(s) {
    let dial = s.target;
    if (!dial.rpcPort || !dial.node || !dial.dialTarget) {
      const prep = await this.prepareTarget(s.target.route || s.target);
      if (s.down) return;
      if (!prep.ok) return this._teardown(s, prep.reason);
      dial = { ...prep, handshake: s.target.handshake || '' };
      s.target = dial;
    }

    const args = [];
    if (this.wallet) args.push('--wallet', this.wallet);
    args.push(
      'dial',
      '--server', dial.node,
      '--rpc-port', String(dial.rpcPort),
    );
    if (dial.serverKey) args.push('--server-key', dial.serverKey);
    args.push('--', String(dial.dialTarget));

    let child;
    try {
      child = this.spawnFn(this.cesh, args, { stdio: ['pipe', 'pipe', 'pipe'] });
    } catch {
      return this._teardown(s, 'failed to start cesh');
    }
    if (s.down) {
      this._killChild(child);
      return;
    }

    s.child = child;
    child.stdin.on('error', () => {});
    child.stdout.on('data', (d) => this._fromProgram(s, d));
    child.stderr.on('data', (d) => this._onChildStderr(s, d));
    child.on('close', () => this._teardown(s, 'session ended'));
    child.on('error', () => this._teardown(s, 'cesh error'));

    try {
      child.stdin.write(frame(dial.handshake || ''));
    } catch {}
    for (const f of s.pending) {
      try { child.stdin.write(f); } catch {}
    }
    s.pending = [];
    s.pendingBytes = 0;
  }

  _onChildStderr(s, d) {
    if (s.stderrLines >= 32) return;
    s.stderrBuf += d.toString('utf8');
    const lines = s.stderrBuf.split(/\r?\n/);
    s.stderrBuf = lines.pop() || '';
    for (const line of lines) {
      const trimmed = line.trim();
      if (!trimmed) continue;
      s.stderrLines++;
      this.log(`ws dial stderr (${s.target.dialTarget || '?'}): ${trimmed.slice(0, 256)}`);
      if (s.stderrLines >= 32) break;
    }
    if (s.stderrBuf.length > 1024) s.stderrBuf = '';
  }

  _onWsMessage(s, data) {
    if (s.down) return;
    s.lastActive = Date.now();
    const buf = Buffer.isBuffer(data) ? data : Buffer.from(data);
    if (buf.length > this.maxMsg) return this._teardown(s, 'message too large');

    const now = Date.now();
    if (now - s.winStart >= 1000) {
      s.winStart = now;
      s.winBytes = 0;
    }
    s.winBytes += buf.length;
    if (s.winBytes > this.inputBps) return this._teardown(s, 'input rate exceeded');
    s.totalIn += buf.length;
    if (s.totalIn > this.maxBytes) return this._teardown(s, 'input limit reached');

    const f = frame(buf);
    if (s.child) {
      try { s.child.stdin.write(f); } catch {}
    } else {
      if (s.pending.length >= this.maxPendingFrames || s.pendingBytes + f.length > this.maxPendingBytes) {
        return this._teardown(s, 'pending queue overflow');
      }
      s.pending.push(f);
      s.pendingBytes += f.length;
    }
  }

  _fromProgram(s, d) {
    if (s.down) return;
    s.lastActive = Date.now();
    s.totalOut += d.length;
    if (s.totalOut > this.maxBytes) return this._teardown(s, 'output limit reached');
    s.rxBuf = s.rxBuf.length ? Buffer.concat([s.rxBuf, d]) : d;
    for (;;) {
      if (s.rxBuf.length < 4) return;
      const len = s.rxBuf.readUInt32BE(0);
      if (len > this.maxMsg) return this._teardown(s, 'program message too large');
      if (s.rxBuf.length < 4 + len) return;
      const payload = Buffer.from(s.rxBuf.subarray(4, 4 + len));
      s.rxBuf = Buffer.from(s.rxBuf.subarray(4 + len));
      if (s.ws.bufferedAmount > this.outBufCap) return this._teardown(s, 'client too slow');
      const isBinary = !isUtf8(payload) || payload.includes(0);
      try {
        s.ws.send(isBinary ? payload : payload.toString('utf8'), { binary: isBinary });
      } catch {}
    }
  }

  _killChild(child) {
    if (!child) return;
    try { child.kill('SIGTERM'); } catch {}
    const timer = setTimeout(() => {
      if (child.exitCode === null && child.signalCode === null) {
        try { child.kill('SIGKILL'); } catch {}
      }
    }, this.killGraceMs);
    if (timer.unref) timer.unref();
    child.once('exit', () => clearTimeout(timer));
  }

  _reject(ws, text) {
    try { ws.close(1013, String(text || 'rejected').slice(0, 120)); } catch {}
  }

  _teardown(s, reason) {
    if (s.down) return;
    s.down = true;
    if (s.timer) clearInterval(s.timer);
    if (s.child) {
      const child = s.child;
      s.child = null;
      this._killChild(child);
    }
    try { s.ws.close(); } catch {}
    this.sessions.delete(s);
    const n = (this.perIp.get(s.meta.ip) || 1) - 1;
    if (n <= 0) this.perIp.delete(s.meta.ip);
    else this.perIp.set(s.meta.ip, n);
    this.log(`ws closed (${s.target.dialTarget || '?'}): ${reason}`);
  }

  stop() {
    for (const s of [...this.sessions]) {
      this._teardown(s, 'gateway shutting down');
    }
  }
}
