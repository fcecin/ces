// src/progws.js - hardened WebSocket bridge to CES Compute Services over
// /ces/lua/1 via `cesh dial`.
//
// Wire framing with Lua programs uses [u32 BE len][payload]:
//   frame 0 (cesweb -> program): HTTP upgrade handshake request
//   frame 1..N (both directions): message payloads
// A frame does not say if it is text. So a payload that is valid UTF-8 with no zero byte
// goes to the page as text, and each other one as binary. A page that asks for the
// subprotocol "binary" gets each one as binary.

import { isUtf8 } from 'node:buffer';
import { spawn } from 'node:child_process';
import { isStarting } from './resolver.js';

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
    this.resolver = opts.resolver;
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
    // The time for the last messages of a visitor who closed.
    this.drainMs = opts.drainMs ?? 250;

    this.sessions = new Set();
    this.reservedTotal = 0;
    this.perIp = new Map();
  }

  count() {
    return this.sessions.size;
  }

  checkCapacity(ip) {
    if (this.sessions.size + this.reservedTotal >= this.maxTotal) {
      return { ok: false, status: 503, reason: 'gateway socket pool is full' };
    }
    const ipN = this.perIp.get(ip) || 0;
    if (ipN >= this.maxPerIp) {
      return { ok: false, status: 429, reason: 'too many sockets from your address' };
    }
    return { ok: true };
  }

  // Atomically reserve a (total, perIp) slot synchronously BEFORE any async
  // pre-resolve/wake awaits so concurrent upgrades cannot race past limits.
  reserveSlot(ip) {
    const cap = this.checkCapacity(ip);
    if (!cap.ok) return cap;

    const key = String(ip || 'unknown');
    this.reservedTotal++;
    this.perIp.set(key, (this.perIp.get(key) || 0) + 1);

    let active = true;
    return {
      ok: true,
      ip: key,
      consume: () => {
        if (!active) return false;
        active = false;
        this.reservedTotal = Math.max(0, this.reservedTotal - 1);
        return true;
      },
      release: () => {
        if (!active) return;
        active = false;
        this.reservedTotal = Math.max(0, this.reservedTotal - 1);
        const n = (this.perIp.get(key) || 1) - 1;
        if (n <= 0) this.perIp.delete(key);
        else this.perIp.set(key, n);
      },
    };
  }

  // Pre-resolve and wake-coalesce a service target BEFORE spawning `cesh dial`.
  async prepareTarget(route) {
    if (route.kind === 'pid') {
      const pidRes = await this.resolver.resolvePid(route.pidStr);
      if (pidRes.busy) return { ok: false, status: 503, reason: 'gateway rpc busy' };
      if (pidRes.nodeDown) return { ok: false, status: 502, reason: 'backend node unreachable' };
      if (!pidRes.found) return { ok: false, status: 404, reason: 'instance not found' };
      const node = pidRes.node;
      let rpcInfo;
      try {
        rpcInfo = await this.resolver.resolveNodeRpc();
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
        finishWake: null,
      };
    }

    let target;
    if (route.kind === 'user_service') {
      const handle = await this.resolver.resolveHandle(route.user);
      if (handle.busy) return { ok: false, status: 503, reason: 'gateway rpc busy' };
      if (handle.nodeDown) return { ok: false, status: 502, reason: 'backend unreachable' };
      if (!handle.found) return { ok: false, status: 404, reason: 'user handle not found' };
      target = `/h/${handle.pubkey}/${route.app}`;
    } else {
      target = route.target;
    }

    const resolved = await this.resolver.resolveService(target);
    if (resolved.busy) return { ok: false, status: 503, reason: 'gateway rpc busy' };
    if (resolved.poor) return { ok: false, status: 402, reason: 'gateway out of credits' };
    if (resolved.nodeDown) return { ok: false, status: 502, reason: 'backend unreachable' };
    if (!resolved.found || !resolved.info || !resolved.info.exists) {
      return { ok: false, status: 404, reason: 'service not found' };
    }
    const info = resolved.info;
    if (info.redirect) {
      return { ok: false, status: 502, reason: 'external service alias redirects are not proxied' };
    }
    if (info.state === 'offline') return { ok: false, status: 503, reason: 'service paused' };
    if (info.state === 'hibernated' && !info.canWake) {
      return { ok: false, status: 402, reason: 'service out of credits' };
    }
    if (info.state === 'online' && !info.acceptsConn && !isStarting(info, Date.now())) {
      return { ok: false, status: 502, reason: 'service does not accept connections' };
    }

    let finishWake = null;
    if (info.state === 'hibernated' && this.serviceProxy) {
      const wake = await this.serviceProxy.ensureAwake(resolved.node, target, info, 'deferred');
      if (!wake.ok) {
        return { ok: false, status: wake.status || 502, reason: wake.detail || wake.kind || 'wake failed' };
      }
      if (wake.isWakeLeader && typeof wake.finishWake === 'function') {
        finishWake = wake.finishWake;
      }
    }

    let rpcInfo;
    try {
      rpcInfo = await this.resolver.resolveNodeRpc();
    } catch {
      if (finishWake) finishWake(false, 'node rpc unreachable');
      return { ok: false, status: 502, reason: 'node rpc unreachable' };
    }
    if (!rpcInfo || !rpcInfo.rpcPort) {
      if (finishWake) finishWake(false, 'node has no rpc port');
      return { ok: false, status: 502, reason: 'node has no rpc port' };
    }
    return {
      ok: true,
      node: resolved.node,
      rpcPort: rpcInfo.rpcPort,
      serverKey: rpcInfo.serverKey,
      dialTarget: info.path || target,
      finishWake,
    };
  }

  // Handle an accepted WebSocket. target may be an already-prepared object
  // ({ node, rpcPort, serverKey, dialTarget, handshake, finishWake }) OR a raw
  // route with handshake (in which case prepareTarget runs before spawning dial).
  handle(ws, target, meta, reservation = null) {
    const ip = String(meta?.ip || 'unknown');
    if (reservation) {
      if (!reservation.consume()) {
        if (target?.finishWake) target.finishWake(false, 'slot reservation already released');
        return this._reject(ws, 'slot reservation expired');
      }
    } else {
      const cap = this.checkCapacity(ip);
      if (!cap.ok) {
        if (target?.finishWake) target.finishWake(false, cap.reason);
        return this._reject(ws, cap.reason);
      }
      this.perIp.set(ip, (this.perIp.get(ip) || 0) + 1);
    }

    const s = {
      ws,
      meta: { ...meta, ip },
      target,
      finishWake: target?.finishWake || null,
      attached: false,
      child: null,
      ending: null,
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
      resumeTimer: null,
      waitsForDial: false,
      totalIn: 0,
      totalOut: 0,
      timer: null,
    };
    this.sessions.add(s);
    this.log(`ws open (${this.sessions.size}/${this.maxTotal}) ${target.dialTarget || target.target || target.app || '?'}`);

    ws.on('message', (data, isBinary) => this._onWsMessage(s, data, isBinary));
    ws.on('close', () => this._teardown(s, 'client closed', false, s.totalIn > 0));
    ws.on('error', () => this._teardown(s, 'client error', true));
    s.timer = setInterval(() => {
      const now = Date.now();
      if (now - s.lastActive > this.idleMs) this._teardown(s, 'idle timeout', false);
      else if (now - s.started > this.maxMs) this._teardown(s, 'session lifetime reached', false);
    }, 5000);
    if (s.timer.unref) s.timer.unref();

    this._spawn(s).catch((err) => {
      this._teardown(s, err?.message || 'spawn error', true);
    });
  }

  _markAttached(s) {
    if (s.attached) return;
    s.attached = true;
    if (s.finishWake) {
      const fn = s.finishWake;
      s.finishWake = null;
      fn(true);
    }
  }

  async _spawn(s) {
    let dial = s.target;
    if (!dial.rpcPort || !dial.node || !dial.dialTarget) {
      const prep = await this.prepareTarget(s.target.route || s.target);
      if (s.down) {
        if (prep.finishWake) prep.finishWake(false, 'client closed before dial', { left: true });
        return;
      }
      if (!prep.ok) return this._teardown(s, prep.reason, true);
      dial = { ...prep, handshake: s.target.handshake || '' };
      s.target = dial;
      s.finishWake = dial.finishWake || null;
    }

    const args = [];
    if (this.wallet) args.push('--wallet', this.wallet);
    args.push(
      'dial',
      '-v',
      '--server', dial.node,
      '--rpc-port', String(dial.rpcPort),
    );
    if (dial.serverKey) args.push('--server-key', dial.serverKey);
    args.push('--', String(dial.dialTarget));

    let child;
    try {
      child = this.spawnFn(this.cesh, args, { stdio: ['pipe', 'pipe', 'pipe'] });
    } catch {
      return this._teardown(s, 'failed to start cesh', true);
    }
    // Register 'error' immediately after spawn so async ENOENT can never crash Node.
    child.on('error', () => this._teardown(s, 'cesh error', true));
    if (s.down) {
      this._killChild(child);
      return;
    }

    s.child = child;
    child.stdin.on('error', () => {});
    child.stdout.on('data', (d) => {
      this._markAttached(s);
      this._fromProgram(s, d);
    });
    child.stderr.on('data', (d) => this._onChildStderr(s, d));
    child.on('close', (code) => {
      if (!s.attached && s.finishWake) {
        const fn = s.finishWake;
        s.finishWake = null;
        fn(false, `cesh dial exited before attach (code=${code})`);
      }
      this._teardown(s, 'session ended', code !== 0 && code !== null);
    });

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
    s.stderrBuf += d.toString('utf8');
    const lines = s.stderrBuf.split(/\r?\n/);
    s.stderrBuf = lines.pop() || '';
    for (const line of lines) {
      const trimmed = line.trim();
      if (!trimmed) continue;
      if (!s.attached && /^ATTACH ok\b/.test(trimmed)) {
        this._markAttached(s);
      }
      if (s.stderrLines < 32) {
        s.stderrLines++;
        this.log(`ws dial stderr (${s.target.dialTarget || '?'}): ${trimmed.slice(0, 256)}`);
      }
    }
    if (s.stderrBuf.length > 1024) s.stderrBuf = '';
  }

  _onWsMessage(s, data) {
    if (s.down) return;
    s.lastActive = Date.now();
    const buf = Buffer.isBuffer(data) ? data : Buffer.from(data);
    if (buf.length > this.maxMsg) return this._teardown(s, 'message too large', true);

    const now = Date.now();
    if (now - s.winStart >= 1000) {
      s.winStart = now;
      s.winBytes = 0;
    }
    s.winBytes += buf.length;
    // Over the rate, read no more until these bytes had their time. The sender waits, as
    // on a slow line.
    if (s.winBytes > this.inputBps && !s.resumeTimer) {
      s.ws.pause();
      s.resumeTimer = setTimeout(() => {
        s.resumeTimer = null;
        if (!s.waitsForDial) s.ws.resume();
      }, s.winStart + (s.winBytes * 1000) / this.inputBps - now);
    }
    s.totalIn += buf.length;
    if (s.totalIn > this.maxBytes) return this._teardown(s, 'input limit reached', true);

    const f = frame(buf);
    if (s.child) {
      const { stdin } = s.child;
      try { stdin.write(f); } catch {}
      // The dial takes no more while the program is slow. Then read no more here too.
      if (stdin.writableLength > this.maxPendingBytes && !s.waitsForDial) {
        s.waitsForDial = true;
        s.ws.pause();
        stdin.once('drain', () => {
          s.waitsForDial = false;
          if (!s.resumeTimer) s.ws.resume();
        });
      }
    } else {
      if (s.pending.length >= this.maxPendingFrames || s.pendingBytes + f.length > this.maxPendingBytes) {
        return this._teardown(s, 'pending queue overflow', true);
      }
      s.pending.push(f);
      s.pendingBytes += f.length;
    }
  }

  // O(N) cursor-based de-framing of [u32 BE len][payload] frames from the program.
  _fromProgram(s, d) {
    if (s.down) return;
    s.lastActive = Date.now();
    s.totalOut += d.length;
    if (s.totalOut > this.maxBytes) return this._teardown(s, 'output limit reached', true);

    const buf = s.rxBuf.length ? Buffer.concat([s.rxBuf, d]) : d;
    let offset = 0;
    while (offset + 4 <= buf.length) {
      const len = buf.readUInt32BE(offset);
      if (len > this.maxMsg) {
        s.rxBuf = Buffer.alloc(0);
        return this._teardown(s, 'program message too large', true);
      }
      if (offset + 4 + len > buf.length) break;
      const payload = Buffer.from(buf.subarray(offset + 4, offset + 4 + len));
      offset += 4 + len;
      if (s.ws.bufferedAmount > this.outBufCap) {
        s.rxBuf = Buffer.alloc(0);
        return this._teardown(s, 'client too slow', true);
      }
      const isBinary = s.ws.protocol === 'binary' || !isUtf8(payload) || payload.includes(0);
      try {
        s.ws.send(isBinary ? payload : payload.toString('utf8'), { binary: isBinary });
      } catch {}
    }
    s.rxBuf = offset < buf.length ? Buffer.from(buf.subarray(offset)) : Buffer.alloc(0);
  }

  // `cesh dial` sends what it read at its next tick, 10 ms at most. SIGTERM makes it
  // drop what it did not send. `drainMs` is the time for the last messages.
  _killChild(child, drainMs = 0) {
    if (!child) return;
    const term = () => { try { child.kill('SIGTERM'); } catch {} };
    let drain = null;
    if (drainMs > 0) drain = setTimeout(term, drainMs);
    else term();
    const timer = setTimeout(() => {
      if (child.exitCode === null && child.signalCode === null) {
        try { child.kill('SIGKILL'); } catch {}
      }
    }, drainMs + this.killGraceMs);
    if (timer.unref) timer.unref();
    child.once('exit', () => { clearTimeout(timer); clearTimeout(drain); });
  }

  _reject(ws, text) {
    try { ws.close(1013, String(text || 'rejected').slice(0, 120)); } catch {}
  }

  _freePlace(s) {
    if (!this.sessions.delete(s)) return;
    const n = (this.perIp.get(s.meta.ip) || 1) - 1;
    if (n <= 0) this.perIp.delete(s.meta.ip);
    else this.perIp.set(s.meta.ip, n);
  }

  _teardown(s, reason, abrupt = false, drain = false) {
    if (s.down) return;
    s.down = true;
    if (s.finishWake) {
      const fn = s.finishWake;
      s.finishWake = null;
      fn(false, reason, { left: true });
    }
    if (s.timer) clearInterval(s.timer);
    if (s.resumeTimer || s.waitsForDial) {
      clearTimeout(s.resumeTimer);
      s.ws.resume();   // a paused socket does not see the answer to a close
    }
    const child = s.child;
    s.child = null;
    if (child && child.pid !== undefined && child.exitCode === null && child.signalCode === null) {
      // A place is a process. It is free when the process is gone.
      s.ending = child;
      child.once('exit', () => this._freePlace(s));
      this._killChild(child, !drain ? 0 : (s.attached ? this.drainMs : this.killGraceMs));
    } else {
      this._freePlace(s);
    }
    try {
      if (abrupt && typeof s.ws.terminate === 'function') s.ws.terminate();
      else s.ws.close();
    } catch {}
    this.log(`ws closed (${s.target.dialTarget || '?'}): ${reason}`);
  }

  stop() {
    for (const s of [...this.sessions]) {
      if (s.down) this._killChild(s.ending);
      else this._teardown(s, 'gateway shutting down', false);
    }
  }
}
