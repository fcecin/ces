// src/service_proxy.js - zero-fork HTTP proxy for CES Compute Services.
//
// Enforces pre-dial truth gating, singleflight wake coalescing with cooldowns,
// per-service concurrency queueing, bounded Cache-Control/Vary micro-caching +
// in-flight GET coalescing, strict 408/413 request body limits, Content-Length
// and header verification, and browser security header filtering.

import { renderError, sendHtml } from './pages.js';
import { isStarting } from './resolver.js';

const HTTP_METHOD_RE = /^[A-Z]{2,16}$/;
const HTTP_TOKEN_RE = /^[!#$%&'*+\-.^_`|~0-9a-zA-Z]+$/;
const HTTP_VAL_BAD_RE = /[\r\n\x00-\x08\x0b\x0c\x0e-\x1f\x7f]/;
const MAX_UPSTREAM_HEADER_BYTES = 65536;
const MAX_LUA_HTTP_REQUEST_BYTES = 8 * 1024 * 1024;
const MAX_WAKE_STATE_ENTRIES = 4096;
const MAX_VARY_ACCEPT_KEYS = 4096;
const MAX_CHANGED_ADDRESSES = 4096;

const STRIP_HEADERS = new Set([
  'set-cookie',
  'service-worker-allowed',
  'clear-site-data',
  'strict-transport-security',
  'refresh',
  'x-powered-by',
  'connection',
  'keep-alive',
  'transfer-encoding',
  'upgrade',
  'te',
  'trailer',
  'proxy-authenticate',
  'proxy-authorization',
  'proxy-connection',
  'content-length',
]);

const ALLOWED_HEADERS = new Set([
  'content-type',
  'cache-control',
  'etag',
  'last-modified',
  'location',
  'content-security-policy',
  'content-disposition',
  'content-encoding',
  'content-language',
  'content-range',
  'accept-ranges',
  'vary',
  'retry-after',
  'expires',
  'age',
  'allow',
  'link',
  'x-request-id',
  'x-ratelimit-limit',
  'x-ratelimit-remaining',
  'x-ratelimit-reset',
]);

const MULTI_VALUE_HEADERS = new Set(['cache-control', 'vary', 'link']);

export function isLoopback(addr) {
  if (!addr) return false;
  return addr === '127.0.0.1' || addr === '::1' || addr === '::ffff:127.0.0.1';
}

function sanitizeReqHeader(val) {
  if (val == null) return '';
  const s = Array.isArray(val) ? val.join(', ') : String(val);
  return s.replace(/[\r\n\x00-\x08\x0b\x0c\x0e-\x1f\x7f]/g, '').trim();
}

function splitHttpList(raw) {
  const parts = [];
  let cur = '';
  let inQuotes = false;
  let esc = false;
  for (let i = 0; i < raw.length; i++) {
    const ch = raw[i];
    if (inQuotes) {
      cur += ch;
      if (esc) { esc = false; continue; }
      if (ch === '\\') { esc = true; continue; }
      if (ch === '"') inQuotes = false;
    } else if (ch === '"') {
      inQuotes = true;
      cur += ch;
    } else if (ch === ',') {
      if (cur.trim()) parts.push(cur.trim());
      cur = '';
    } else {
      cur += ch;
    }
  }
  if (cur.trim()) parts.push(cur.trim());
  return parts;
}

export function etagMatches(ifNoneMatch, etag) {
  if (!ifNoneMatch || !etag) return false;
  const raw = String(ifNoneMatch).trim();
  if (raw === '*') return true;
  const norm = (t) => t.trim().replace(/^W\//i, '');
  const target = norm(etag);
  for (const part of raw.split(',')) {
    if (norm(part) === target) return true;
  }
  return false;
}

// RFC 9111 Cache-Control check:
// - Rejects private / private=... / no-cache / no-cache=... / no-store.
// - Requires explicit s-maxage > 0 or max-age > 0 (never invents TTL on bare public).
export function parseCacheableTtlMs(cacheControl) {
  if (!cacheControl || typeof cacheControl !== 'string') return 0;
  const directives = splitHttpList(cacheControl.toLowerCase());
  let maxAge = null;
  let sMaxAge = null;

  for (const d of directives) {
    const eq = d.indexOf('=');
    const name = (eq > 0 ? d.slice(0, eq) : d).trim();
    if (name === 'private' || name === 'no-store' || name === 'no-cache') return 0;
    if (name === 'max-age' || name === 's-maxage') {
      if (eq < 0) return 0;
      const v = d.slice(eq + 1).trim().replace(/^"|"$/g, '');
      if (!/^\d+$/.test(v)) return 0;
      const n = parseInt(v, 10);
      if (n <= 0) return 0;
      if (name === 's-maxage') sMaxAge = n;
      else maxAge = n;
    }
  }
  const sec = sMaxAge !== null ? sMaxAge : (maxAge !== null ? maxAge : 0);
  if (sec <= 0) return 0;
  return Math.min(sec, 3600) * 1000;
}

export function parseVaryHeader(vary) {
  if (!vary || typeof vary !== 'string') return { cacheable: true, varyAccept: false };
  const fields = vary.toLowerCase().split(',').map((s) => s.trim()).filter(Boolean);
  let varyAccept = false;
  for (const f of fields) {
    if (f === '*') return { cacheable: false, varyAccept: false };
    if (f === 'accept') {
      varyAccept = true;
    } else {
      // Unkeyed header (e.g. Cookie, Authorization, User-Agent, Origin): do not cache.
      return { cacheable: false, varyAccept: false };
    }
  }
  return { cacheable: true, varyAccept };
}

function decodeChunkedBody(raw) {
  const parts = [];
  let pos = 0;
  while (pos < raw.length) {
    const crlf = raw.indexOf('\r\n', pos);
    if (crlf < 0) return null;
    const sizeLine = raw.subarray(pos, crlf).toString('ascii').split(';')[0].trim();
    if (!/^[0-9a-fA-F]+$/.test(sizeLine)) return null;
    const chunkSize = parseInt(sizeLine, 16);
    pos = crlf + 2;
    if (chunkSize === 0) {
      if (pos + 2 <= raw.length && raw[pos] === 0x0d && raw[pos + 1] === 0x0a) {
        return Buffer.concat(parts);
      }
      const endTrailers = raw.indexOf('\r\n\r\n', pos);
      if (endTrailers >= 0) return Buffer.concat(parts);
      return null;
    }
    if (pos + chunkSize + 2 > raw.length) return null;
    if (raw[pos + chunkSize] !== 0x0d || raw[pos + chunkSize + 1] !== 0x0a) return null;
    parts.push(raw.subarray(pos, pos + chunkSize));
    pos += chunkSize + 2;
  }
  return null;
}

export function getTrustedProto(req) {
  if (isLoopback(req.socket?.remoteAddress)) {
    const rawProto = sanitizeReqHeader(req.headers['x-forwarded-proto']).toLowerCase();
    if (rawProto === 'https' || rawProto === 'http') return rawProto;
  }
  return 'http';
}

export function buildUpstreamHttpRequest(req, route, body, config, { stripConditional = false } = {}) {
  const method = String(req.method || '').toUpperCase();
  const reqTarget = (route.subpath || '/') + (route.search || '');
  const host = sanitizeReqHeader(req.headers.host) || config.domain || 'localhost';
  const proto = getTrustedProto(req);

  const lines = [
    `${method} ${reqTarget} HTTP/1.1`,
    `Host: ${host}`,
    `Accept: ${sanitizeReqHeader(req.headers.accept) || '*/*'}`,
  ];

  const ct = sanitizeReqHeader(req.headers['content-type']);
  if (ct) lines.push(`Content-Type: ${ct}`);
  if (body.length > 0 || (method !== 'GET' && method !== 'HEAD')) {
    if (body.length > 0 && !ct) lines.push('Content-Type: application/octet-stream');
    lines.push(`Content-Length: ${body.length}`);
  }

  if (!stripConditional) {
    const inm = sanitizeReqHeader(req.headers['if-none-match']);
    if (inm) lines.push(`If-None-Match: ${inm}`);
    const ims = sanitizeReqHeader(req.headers['if-modified-since']);
    if (ims) lines.push(`If-Modified-Since: ${ims}`);
  }
  const range = sanitizeReqHeader(req.headers.range);
  if (range) lines.push(`Range: ${range}`);

  lines.push(`X-Forwarded-Host: ${host}`);
  lines.push(`X-Forwarded-Proto: ${proto}`);
  if (route.mountPrefix) {
    lines.push(`X-Forwarded-Prefix: ${route.mountPrefix}`);
  }
  lines.push('Connection: close');

  const head = Buffer.from(lines.join('\r\n') + '\r\n\r\n', 'utf8');
  return body.length > 0 ? Buffer.concat([head, body]) : head;
}

export function parseUpstreamHttpResponse(rawBuf, reqMethod, mountPrefix) {
  const sep = rawBuf.indexOf('\r\n\r\n');
  if (sep < 0) return { ok: false, reason: 'missing header terminator' };
  if (sep > MAX_UPSTREAM_HEADER_BYTES) {
    return { ok: false, reason: 'header block exceeds 64 KiB' };
  }

  const headStr = rawBuf.subarray(0, sep).toString('latin1');
  const lines = headStr.split('\r\n');
  const statusLine = lines.shift() || '';
  const m = statusLine.match(/^HTTP\/1\.[01] +(\d{3})(?:[ \t].*)?$/);
  if (!m) return { ok: false, reason: 'malformed status line' };
  const status = parseInt(m[1], 10);
  if (status < 200 || status > 599) return { ok: false, reason: `unsupported status ${status}` };

  const rawHeaders = [];
  const connHop = new Set();
  let declaredContentLength = null;
  let isChunked = false;

  for (const line of lines) {
    if (!line) return { ok: false, reason: 'empty header line' };
    const colon = line.indexOf(':');
    if (colon <= 0) return { ok: false, reason: 'malformed header line' };
    const rawName = line.slice(0, colon);
    if (!HTTP_TOKEN_RE.test(rawName)) {
      return { ok: false, reason: 'malformed header name' };
    }
    const rawVal = line.slice(colon + 1).trim();
    if (HTTP_VAL_BAD_RE.test(rawVal)) {
      return { ok: false, reason: 'control character in header value' };
    }

    const name = rawName.toLowerCase();
    if (name === 'connection') {
      for (const tok of rawVal.toLowerCase().split(',')) {
        const t = tok.trim();
        if (t) connHop.add(t);
      }
      continue;
    }
    if (name === 'transfer-encoding') {
      const teNorm = rawVal.toLowerCase().trim();
      if (teNorm !== 'chunked') {
        return { ok: false, reason: `unsupported Transfer-Encoding '${teNorm}'` };
      }
      isChunked = true;
      continue;
    }
    if (name === 'content-length') {
      if (!/^\d+$/.test(rawVal)) return { ok: false, reason: 'invalid Content-Length' };
      const cl = Number(rawVal);
      if (!Number.isSafeInteger(cl)) return { ok: false, reason: 'Content-Length overflow' };
      if (declaredContentLength !== null && declaredContentLength !== cl) {
        return { ok: false, reason: 'conflicting Content-Length headers' };
      }
      declaredContentLength = cl;
      continue;
    }
    rawHeaders.push([name, rawVal]);
  }

  if (isChunked && declaredContentLength !== null) {
    return { ok: false, reason: 'conflicting Content-Length and Transfer-Encoding' };
  }

  let bodyView = rawBuf.subarray(sep + 4);
  if (isChunked && reqMethod !== 'HEAD' && status !== 204 && status !== 304) {
    const decoded = decodeChunkedBody(bodyView);
    if (decoded === null) return { ok: false, reason: 'truncated or invalid chunked body' };
    bodyView = decoded;
  } else if (
    reqMethod !== 'HEAD' &&
    status !== 204 &&
    status !== 304 &&
    declaredContentLength !== null &&
    bodyView.length !== declaredContentLength
  ) {
    return { ok: false, reason: `truncated body (${bodyView.length} of ${declaredContentLength} bytes)` };
  }

  // Always detach body from rawBuf so BoundedMemCache never pins oversized ArrayBuffers.
  const body = Buffer.from(bodyView);

  const headers = {};
  for (const [name, val] of rawHeaders) {
    if (STRIP_HEADERS.has(name) || connHop.has(name)) continue;
    if (name.startsWith('access-control-') || name.startsWith('proxy-')) continue;
    if (!ALLOWED_HEADERS.has(name)) continue;
    if (MULTI_VALUE_HEADERS.has(name) && headers[name]) {
      headers[name] = `${headers[name]}, ${val}`;
    } else if (!Object.prototype.hasOwnProperty.call(headers, name)) {
      headers[name] = val;
    }
  }

  // Rewrite root-relative Location: /... to <mountPrefix>/... (never //host or double-prefix).
  if (mountPrefix && headers.location) {
    const loc = headers.location;
    if (loc.startsWith('/') && !loc.startsWith('//')) {
      const alreadyPrefixed = loc === mountPrefix ||
        loc.startsWith(mountPrefix + '/') ||
        loc.startsWith(mountPrefix + '?') ||
        loc.startsWith(mountPrefix + '#');
      if (!alreadyPrefixed) {
        headers.location = mountPrefix + loc;
      }
    }
  }

  // Gateway security headers are unconditional.
  headers['x-content-type-options'] = 'nosniff';
  headers['referrer-policy'] = 'no-referrer';
  headers['x-frame-options'] = 'SAMEORIGIN';

  let contentLength = null;
  if (status !== 204 && status !== 304) {
    if (reqMethod === 'HEAD') {
      if (declaredContentLength !== null) {
        contentLength = declaredContentLength;
        headers['content-length'] = String(contentLength);
      } else if (!isChunked) {
        contentLength = body.length;
        headers['content-length'] = String(contentLength);
      }
      // For chunked HEAD with no Content-Length, omit fabricated Content-Length: 0.
    } else {
      contentLength = body.length;
      headers['content-length'] = String(contentLength);
    }
  }

  let headerBytes = 0;
  for (const [k, v] of Object.entries(headers)) {
    headerBytes += Buffer.byteLength(k) + Buffer.byteLength(String(v)) + 4;
  }

  return { ok: true, status, headers, body, contentLength, headerBytes };
}

class BoundedMemCache {
  constructor(maxBytes, now = () => Date.now()) {
    this.maxBytes = Math.max(0, maxBytes);
    this.now = now;
    this.bytes = 0;
    this.map = new Map();
  }

  get(key) {
    if (this.maxBytes <= 0) return null;
    const entry = this.map.get(key);
    if (!entry) return null;
    if (this.now() >= entry.expiresAt) {
      this.bytes -= entry.size;
      this.map.delete(key);
      return null;
    }
    this.map.delete(key);
    this.map.set(key, entry);
    return entry;
  }

  set(key, entry) {
    if (this.maxBytes <= 0) return;
    if (entry.size > this.maxBytes) return;
    const existing = this.map.get(key);
    if (existing) {
      this.bytes -= existing.size;
      this.map.delete(key);
    }
    while (this.bytes + entry.size > this.maxBytes && this.map.size > 0) {
      const oldestKey = this.map.keys().next().value;
      const oldest = this.map.get(oldestKey);
      this.bytes -= oldest.size;
      this.map.delete(oldestKey);
    }
    this.map.set(key, entry);
    this.bytes += entry.size;
  }

  clear() {
    this.map.clear();
    this.bytes = 0;
  }
}

export class ServiceConcurrencyGate {
  constructor({ maxConcurrent = 12, maxQueue = 48, queueTimeoutMs = 5000 } = {}) {
    this.maxConcurrent = maxConcurrent;
    this.maxQueue = maxQueue;
    this.queueTimeoutMs = queueTimeoutMs;
    this.lanes = new Map();
  }

  acquire(key, res) {
    let lane = this.lanes.get(key);
    if (!lane) {
      lane = { active: 0, queue: [] };
      this.lanes.set(key, lane);
    }
    if (lane.active < this.maxConcurrent) {
      lane.active++;
      return Promise.resolve(() => this._release(key, lane));
    }
    if (lane.queue.length >= this.maxQueue) {
      return Promise.resolve(null);
    }

    return new Promise((resolve) => {
      const waiter = {
        settled: false,
        timer: null,
        onClose: null,
        grant: () => {
          if (waiter.settled) return false;
          waiter.settled = true;
          clearTimeout(waiter.timer);
          if (res && waiter.onClose) res.off('close', waiter.onClose);
          lane.active++;
          resolve(() => this._release(key, lane));
          return true;
        },
        cancel: () => {
          if (waiter.settled) return;
          waiter.settled = true;
          clearTimeout(waiter.timer);
          if (res && waiter.onClose) res.off('close', waiter.onClose);
          const idx = lane.queue.indexOf(waiter);
          if (idx >= 0) lane.queue.splice(idx, 1);
          this._cleanupLane(key, lane);
          resolve(null);
        },
      };
      waiter.timer = setTimeout(() => waiter.cancel(), this.queueTimeoutMs);
      if (waiter.timer.unref) waiter.timer.unref();
      if (res) {
        waiter.onClose = () => {
          if (!res.writableEnded) waiter.cancel();
        };
        res.once('close', waiter.onClose);
      }
      lane.queue.push(waiter);
    });
  }

  _release(key, lane) {
    lane.active = Math.max(0, lane.active - 1);
    while (lane.active < this.maxConcurrent && lane.queue.length > 0) {
      const next = lane.queue.shift();
      if (next.grant()) break;
    }
    this._cleanupLane(key, lane);
  }

  _cleanupLane(key, lane) {
    if (lane.active === 0 && lane.queue.length === 0) {
      this.lanes.delete(key);
    }
  }
}

// `timeoutMs` is the time for the whole body. 0 is no limit.
function readRequestBody(req, maxBytes, timeoutMs) {
  return new Promise((resolve) => {
    const method = (req.method || 'GET').toUpperCase();
    const rawCl = req.headers['content-length'];
    if (rawCl !== undefined) {
      const cl = Number(rawCl);
      if (Number.isFinite(cl) && cl > maxBytes) {
        return resolve({ ok: false, tooLarge: true });
      }
    }
    if ((method === 'GET' || method === 'HEAD') && !rawCl && !req.headers['transfer-encoding']) {
      return resolve({ ok: true, body: Buffer.alloc(0) });
    }

    const chunks = [];
    let len = 0;
    let done = false;
    const timer = timeoutMs > 0
      ? setTimeout(() => finish({ ok: false, timedOut: true }), timeoutMs)
      : null;
    if (timer && timer.unref) timer.unref();

    const finish = (res) => {
      if (done) return;
      done = true;
      if (timer) clearTimeout(timer);
      resolve(res);
    };

    req.on('data', (chunk) => {
      if (done) return;
      len += chunk.length;
      if (len > maxBytes) {
        finish({ ok: false, tooLarge: true });
        return;
      }
      chunks.push(chunk);
    });
    req.on('end', () => finish({ ok: true, body: chunks.length ? Buffer.concat(chunks, len) : Buffer.alloc(0) }));
    req.on('aborted', () => finish({ ok: false, aborted: true }));
    req.on('error', () => finish({ ok: false, aborted: true }));
  });
}

export class ServiceProxy {
  constructor(opts = {}) {
    this.config = opts.config;
    this.resolver = opts.resolver;
    this.rpc = opts.rpc;
    this.missLimiter = opts.missLimiter || null;
    this.openAnswers = opts.openAnswers || null;
    this.now = opts.now || (() => Date.now());
    this.log = opts.log || (() => {});
    // 0 = no limit. An hour is the most that cesh rpc takes.
    this.upstreamTimeoutMs = (this.config.max_response_seconds || 3600) * 1000;
    this.bodyTimeoutMs = opts.bodyTimeoutMs ?? this.config.max_body_seconds * 1000;
    this.maxWakesPerWindow = opts.maxWakesPerWindow ?? 2;
    this.wakeWindowMs = opts.wakeWindowMs ?? 10000;
    this.wakeFailBackoffMs = opts.wakeFailBackoffMs ?? 5000;
    this.deferredWakeTimeoutMs = opts.deferredWakeTimeoutMs ?? 5000;

    this.waking = new Map();
    this.wakeState = new Map(); // key -> { times: number[], failUntil: number }
    this.inflightGet = new Map();
    this.varyAcceptKeys = new Set();
    this.changes = 0;
    this.changedAt = new Map(); // address -> number of its last change
    this.changedBefore = 0;     // the number for the addresses that changedAt forgot
    this.memCache = new BoundedMemCache(
      (this.config.mem_cache_mb ?? 64) * 1024 * 1024,
      this.now,
    );
    this.gate = new ServiceConcurrencyGate({
      // Below the 32 lua_http lanes of rpc.js, so a slow service leaves room
      // for the others.
      maxConcurrent: opts.maxConcurrentPerService ?? 8,
      maxQueue: opts.maxQueuePerService ?? 48,
      queueTimeoutMs: opts.queueTimeoutMs ?? 5000,
    });
    // The places of one visitor. With only the gate above, a person with four slow
    // services holds all lanes.
    this.visitorGate = new ServiceConcurrencyGate({
      maxConcurrent: this.config.max_requests_per_visitor || Infinity,
      maxQueue: 48,
      queueTimeoutMs: opts.queueTimeoutMs ?? 5000,
    });
  }

  _getWakeState(key) {
    let st = this.wakeState.get(key);
    if (!st) {
      while (this.wakeState.size >= MAX_WAKE_STATE_ENTRIES) {
        const oldest = this.wakeState.keys().next().value;
        this.wakeState.delete(oldest);
      }
      st = { times: [], failUntil: 0 };
      this.wakeState.set(key, st);
    } else {
      this.wakeState.delete(key);
      this.wakeState.set(key, st);
    }
    return st;
  }

  _checkWakeCooldown(key) {
    const st = this.wakeState.get(key);
    if (!st) return { ok: true };
    const nowMs = this.now();
    if (st.failUntil > nowMs) {
      const waitSec = Math.max(1, Math.ceil((st.failUntil - nowMs) / 1000));
      return {
        ok: false,
        status: 503,
        kind: 'wake_cooldown',
        retryAfterSec: waitSec,
        detail: 'Recent service wake failed; cooling down before retrying.',
      };
    }
    const cutoff = nowMs - this.wakeWindowMs;
    st.times = st.times.filter((t) => t > cutoff);
    if (st.times.length >= this.maxWakesPerWindow) {
      const oldest = st.times[0];
      const waitSec = Math.max(1, Math.ceil((oldest + this.wakeWindowMs - nowMs) / 1000));
      return {
        ok: false,
        status: 503,
        kind: 'wake_cooldown',
        retryAfterSec: waitSec,
        detail: 'Service wake rate limit exceeded. Retry shortly.',
      };
    }
    return { ok: true };
  }

  _recordWakeAttempt(key) {
    const st = this._getWakeState(key);
    const nowMs = this.now();
    const cutoff = nowMs - this.wakeWindowMs;
    st.times = st.times.filter((t) => t > cutoff);
    st.times.push(nowMs);
    return nowMs;
  }

  _dropWakeAttempt(key, atMs) {
    const times = this.wakeState.get(key)?.times;
    const i = times ? times.lastIndexOf(atMs) : -1;
    if (i >= 0) times.splice(i, 1);
  }

  _recordWakeFailure(key) {
    const st = this._getWakeState(key);
    st.failUntil = this.now() + this.wakeFailBackoffMs;
  }

  // Singleflight wake coalescer shared with ProgWsManager.
  // - onNotOwnerWake = function: runs leader ATTACH_BY_NAME inside the singleflight
  //   lock and propagates leader failures cleanly to all waiting followers.
  // - onNotOwnerWake = 'deferred': returns { ok: true, isWakeLeader: true, finishWake }
  //   to the leader WebSocket while all followers await the deferred wake gate.
  ensureAwake(node, target, info, onNotOwnerWake = null) {
    if (!info || info.state !== 'hibernated') {
      return Promise.resolve({ ok: true, alreadyOnline: true });
    }
    if (!info.canWake) {
      return Promise.resolve({ ok: false, status: 402, kind: 'service_poor', info });
    }
    const canon = info.path || target;
    const key = `${node}\0${canon}`;
    const existing = this.waking.get(key);
    if (existing) return existing.then((r) => ({ ...r, leaderResult: null, isWakeLeader: false, finishWake: null }));

    const cooldown = this._checkWakeCooldown(key);
    if (!cooldown.ok) return Promise.resolve(cooldown);
    const attemptMs = this._recordWakeAttempt(key);

    const invalidate = () => {
      this.resolver.invalidateService(target);
      if (canon !== target) this.resolver.invalidateService(canon);
    };

    let resolveWake;
    const sharedPromise = new Promise((r) => { resolveWake = r; });
    this.waking.set(key, sharedPromise);

    const finishShared = (result) => {
      if (this.waking.get(key) === sharedPromise) this.waking.delete(key);
      resolveWake(result);
    };

    return (async () => {
      try {
        const res = await this.rpc.serviceStart(node, canon);
        invalidate();
        const out = { ok: true, pid: res.pid, wokeByStart: true, leaderResult: null };
        finishShared(out);
        return out;
      } catch (err) {
        const code = err && err.code ? err.code : 'WAKE_FAILED';
        if (code === 'NOT_OWNER') {
          invalidate();
          if (typeof onNotOwnerWake === 'function') {
            // The leader waits for its whole page. The others need only the start.
            const timer = setTimeout(() => {
              invalidate();
              finishShared({ ok: true, wokeByAttach: true, leaderResult: null });
            }, this.deferredWakeTimeoutMs);
            if (timer.unref) timer.unref();
            try {
              const leaderResult = await onNotOwnerWake();
              invalidate();
              if (!leaderResult || !leaderResult.ok) {
                this._recordWakeFailure(key);
                const failOut = {
                  ok: false,
                  status: leaderResult?.status || 503,
                  kind: leaderResult?.kind || 'upstream_error',
                  heading: leaderResult?.heading,
                  detail: leaderResult?.detail || 'Service wake failed.',
                  info,
                };
                finishShared(failOut);
                return failOut;
              }
              const okOut = { ok: true, wokeByAttach: true, leaderResult };
              finishShared({ ok: true, wokeByAttach: true, leaderResult: null });
              return okOut;
            } catch (leaderErr) {
              invalidate();
              this._recordWakeFailure(key);
              const failOut = {
                ok: false,
                status: 502,
                kind: 'upstream_error',
                detail: leaderErr?.message || 'Service wake failed.',
                info,
              };
              finishShared(failOut);
              return failOut;
            } finally {
              clearTimeout(timer);
            }
          }

          if (onNotOwnerWake === 'deferred') {
            let settled = false;
            const timer = setTimeout(() => {
              if (settled) return;
              settled = true;
              invalidate();
              finishShared({ ok: true, wokeByAttach: true, leaderResult: null });
            }, this.deferredWakeTimeoutMs);
            if (timer.unref) timer.unref();

            // `left`: the visitor of the leader went away. That says nothing about the
            // service, so the others go on and the attempt does not count.
            const finishWake = (ok, reason, { left = false } = {}) => {
              if (settled) return;
              settled = true;
              clearTimeout(timer);
              invalidate();
              if (left) this._dropWakeAttempt(key, attemptMs);
              if (ok || left) {
                finishShared({ ok: true, wokeByAttach: true, leaderResult: null });
              } else {
                this._recordWakeFailure(key);
                finishShared({
                  ok: false,
                  status: 503,
                  kind: 'upstream_error',
                  detail: reason || 'Leader WebSocket wake failed.',
                  info,
                });
              }
            };
            return { ok: true, wokeByAttach: true, isWakeLeader: true, finishWake, leaderResult: null };
          }

          const out = { ok: true, wokeByAttach: true, leaderResult: null };
          finishShared(out);
          return out;
        }

        invalidate();
        this._recordWakeFailure(key);
        let failOut;
        if (code === 'COMPUTE_FUND_TOO_LOW') {
          failOut = { ok: false, status: 402, kind: 'service_poor', info };
        } else if (code === 'COMPUTE_SERVICE_OFFLINE') {
          failOut = { ok: false, status: 503, kind: 'service_paused', info };
        } else if (code === 'RPC_BUSY') {
          failOut = { ok: false, status: 503, kind: 'busy', detail: 'Gateway RPC queue is busy.' };
        } else {
          failOut = { ok: false, status: 502, kind: 'upstream_error', detail: err.message || code };
        }
        finishShared(failOut);
        return failOut;
      }
    })();
  }

  _sendServiceError(res, method, errObj, label) {
    if (res.headersSent) return;
    if (errObj.kind === 'rate_limited') {
      return sendHtml(
        res,
        429,
        renderError(429, 'Too Many Requests', 'Too many uncached lookups from this address. Try again shortly.', { target: label }),
        { 'retry-after': String(errObj.retryAfterSec || 1), 'cache-control': 'no-store' },
        method,
      );
    }
    if (errObj.kind === 'service_poor') {
      const info = errObj.info || {};
      const prog = info.programPubkey || '';
      const svcPath = info.path || label;
      const hint = prog
        ? `cesh file deposit ${svcPath} <amount>\n# program pubkey: ${prog}`
        : `cesh file deposit ${svcPath} <amount>`;
      return sendHtml(
        res,
        402,
        renderError(
          402,
          'Service Out of Credits',
          'This service does not have enough credits to start. No wake fee was charged.',
          { target: svcPath, hint },
        ),
        { 'cache-control': 'no-store' },
        method,
      );
    }
    if (errObj.kind === 'service_paused') {
      return sendHtml(
        res,
        503,
        renderError(503, 'Service Paused', 'This service is stopped.', { target: label }),
        { 'cache-control': 'no-store' },
        method,
      );
    }
    if (errObj.kind === 'wake_cooldown') {
      return sendHtml(
        res,
        503,
        renderError(503, 'Service Unavailable', errObj.detail || 'A recent start attempt for this service failed. Try again shortly.', { target: label }),
        { 'retry-after': String(errObj.retryAfterSec || 5), 'cache-control': 'no-store' },
        method,
      );
    }
    if (errObj.kind === 'not_http') {
      return sendHtml(
        res,
        502,
        renderError(
          502,
          'Service Does Not Serve HTTP',
          'This service is running, but it does not accept HTTP requests.',
          { target: label },
        ),
        { 'cache-control': 'no-store' },
        method,
      );
    }
    if (errObj.kind === 'not_found') {
      return sendHtml(
        res,
        404,
        renderError(404, 'Service Not Found', errObj.detail || 'No service was found at this target.', { target: label }),
        { 'cache-control': 'no-store' },
        method,
      );
    }
    if (errObj.kind === 'busy') {
      return sendHtml(
        res,
        503,
        renderError(503, 'Service Busy', errObj.detail || 'This service is at its active request limit. Try again shortly.', { target: label }),
        { 'retry-after': '2', 'cache-control': 'no-store' },
        method,
      );
    }
    if (errObj.kind === 'timeout') {
      return sendHtml(
        res,
        504,
        renderError(504, 'Gateway Timeout', 'This service did not finish responding before the gateway timeout.', { target: label }),
        { 'cache-control': 'no-store' },
        method,
      );
    }
    return sendHtml(
      res,
      errObj.status || 502,
      renderError(errObj.status || 502, errObj.heading || 'Bad Gateway', errObj.detail || 'Upstream service error.', { target: label }),
      { 'cache-control': 'no-store' },
      method,
    );
  }

  // RFC 9111, section 4.4: an answered POST, PUT, ... ends the copies of its address.
  // Its number is a part of their keys, so nobody finds them again.
  _recordChange(address) {
    if (this.changedAt.size >= MAX_CHANGED_ADDRESSES && !this.changedAt.has(address)) {
      this.changedAt.clear();
      this.changedBefore = this.changes;
    }
    this.changedAt.set(address, ++this.changes);
  }

  // RFC 9111, section 5.1: a copy says how old it is, so that a browser does not keep it
  // for its full time once more.
  _withAge(hit) {
    const { parsed } = hit;
    const before = /^\d+$/.test(parsed.headers.age || '') ? parseInt(parsed.headers.age, 10) : 0;
    const age = before + Math.max(0, Math.floor((this.now() - hit.storedAt) / 1000));
    return { ...parsed, headers: { ...parsed.headers, age: String(age) } };
  }

  _emitParsedResponse(req, res, parsed) {
    const method = (req.method || 'GET').toUpperCase();
    if ((method === 'GET' || method === 'HEAD') && parsed.status === 200 && parsed.headers.etag) {
      if (etagMatches(req.headers['if-none-match'], parsed.headers.etag)) {
        const h304 = {
          etag: parsed.headers.etag,
          'x-content-type-options': 'nosniff',
          'referrer-policy': 'no-referrer',
          'x-frame-options': 'SAMEORIGIN',
        };
        if (parsed.headers['cache-control']) h304['cache-control'] = parsed.headers['cache-control'];
        if (parsed.headers.age) h304.age = parsed.headers.age;
        if (parsed.headers['last-modified']) h304['last-modified'] = parsed.headers['last-modified'];
        res.writeHead(304, h304);
        return res.end();
      }
    }
    res.writeHead(parsed.status, parsed.headers);
    if (method === 'HEAD' || parsed.status === 204 || parsed.status === 304) return res.end();
    this.openAnswers?.hold(res, parsed.body.length);
    res.end(parsed.body);
  }

  _truthGate(resolved, label) {
    if (resolved.busy) {
      return { ok: false, status: 503, kind: 'busy', detail: 'Gateway RPC worker is at capacity.' };
    }
    if (resolved.poor) {
      return {
        ok: false,
        status: 402,
        heading: 'Gateway Out of Credits',
        detail: 'The gateway wallet does not have enough credits to reach this service.',
      };
    }
    if (resolved.nodeDown) {
      return { ok: false, status: 502, heading: 'Backend Unreachable', detail: 'The CES node did not respond.' };
    }
    if (!resolved.found || !resolved.info || !resolved.info.exists) {
      return { ok: false, status: 404, kind: 'not_found', detail: `Service '${label}' was not found.` };
    }
    const info = resolved.info;
    if (info.redirect) {
      return { ok: false, status: 502, heading: 'Unsupported Redirect', detail: 'External service alias redirects are not proxied.' };
    }
    if (info.state === 'offline') {
      return { ok: false, status: 503, kind: 'service_paused', info };
    }
    if (info.state === 'hibernated' && !info.canWake) {
      return { ok: false, status: 402, kind: 'service_poor', info };
    }
    if (info.state === 'online' && !info.acceptsConn && !isStarting(info, this.now())) {
      return { ok: false, status: 502, kind: 'not_http', info };
    }
    return { ok: true, node: resolved.node, info };
  }

  async _callLuaHttpParsed(node, dialParams, req, route, body, { stripConditional = false } = {}) {
    const reqBuf = buildUpstreamHttpRequest(req, route, body, this.config, { stripConditional });
    if (reqBuf.length > MAX_LUA_HTTP_REQUEST_BYTES) {
      return {
        ok: false,
        status: 413,
        kind: 'too_large',
        heading: 'Payload Too Large',
        detail: 'Serialized upstream HTTP request exceeded 8 MiB limit.',
      };
    }
    const rpcRes = await this.rpc.luaHttp(
      node,
      {
        ...dialParams,
        request_b64: reqBuf.toString('base64'),
        max_response_bytes: this.config.max_response_bytes,
      },
      { timeoutMs: this.upstreamTimeoutMs },
    );
    const rawResp = Buffer.from(String(rpcRes.response_b64 || ''), 'base64');
    const parsed = parseUpstreamHttpResponse(rawResp, (req.method || 'GET').toUpperCase(), route.mountPrefix);
    if (!parsed.ok) {
      return { ok: false, status: 502, heading: 'Bad Gateway', detail: `Upstream service returned invalid HTTP (${parsed.reason}).` };
    }
    return { ok: true, parsed };
  }

  _mapRpcError(err, info) {
    const code = err && err.code ? err.code : 'RPC_ERROR';
    if (code === 'RPC_BUSY') {
      return { ok: false, status: 503, kind: 'busy', detail: 'Gateway RPC worker is at capacity.' };
    }
    if (code === 'COMPUTE_FUND_TOO_LOW') {
      return { ok: false, status: 402, kind: 'service_poor', info };
    }
    if (code === 'COMPUTE_SERVICE_OFFLINE') {
      return { ok: false, status: 503, kind: 'service_paused', info };
    }
    if (code === 'NOT_LISTENING') {
      return { ok: false, status: 502, kind: 'not_http', info };
    }
    if (code === 'COMPUTE_INSTANCE_NOT_FOUND') {
      return { ok: false, status: 404, kind: 'not_found', detail: 'Target service instance not found.' };
    }
    if (code === 'TOO_BIG') {
      return { ok: false, status: 502, heading: 'Response Too Large', detail: 'Upstream service response exceeded gateway max_response_bytes.' };
    }
    if (code === 'TIMEOUT' || code === 'RPC_TIMEOUT') {
      return { ok: false, status: 504, kind: 'timeout' };
    }
    return { ok: false, status: 502, heading: 'Bad Gateway', detail: err.message || code };
  }

  _consumeMissQuota(clientIp) {
    if (!this.missLimiter) return { allowed: true };
    return this.missLimiter.take(clientIp);
  }

  _sendBodyReadError(res, method, bodyRes, label) {
    if (bodyRes.tooLarge) {
      return sendHtml(
        res,
        413,
        renderError(
          413,
          'Payload Too Large',
          `Request body exceeded the gateway limit of ${this.config.max_body_bytes} bytes.`,
          { target: label },
        ),
        { 'cache-control': 'no-store', connection: 'close' },
        method,
      );
    }
    if (bodyRes.timedOut) {
      return sendHtml(
        res,
        408,
        renderError(408, 'Request Timeout', 'Timed out while reading the request body.', { target: label }),
        { 'cache-control': 'no-store', connection: 'close' },
        method,
      );
    }
    if (!res.headersSent) res.destroy();
  }

  async handle(req, res, route, { clientIp = 'unknown' } = {}) {
    const leave = await this.visitorGate.acquire(clientIp, res);
    if (!leave) {
      return this._sendServiceError(res, String(req.method || '').toUpperCase(), {
        kind: 'busy',
        detail: 'Your address has too many open requests to services. Try again shortly.',
      });
    }
    try {
      return await this._handle(req, res, route, clientIp);
    } finally {
      leave();
    }
  }

  async _handle(req, res, route, clientIp) {
    const method = String(req.method || '').toUpperCase();
    if (!HTTP_METHOD_RE.test(method)) {
      return sendHtml(
        res,
        405,
        renderError(405, 'Method Not Allowed', 'Invalid HTTP request method.'),
        { 'cache-control': 'no-store' },
        'GET',
      );
    }

    // Legacy /i/<pid>/ route.
    if (route.kind === 'pid') {
      return this._handlePid(req, res, route, clientIp);
    }

    // Resolve @user/<app> -> /h/<pubkey>/<app> first.
    let target;
    let label;
    if (route.kind === 'user_service') {
      label = `/@${route.user}/${route.app}`;
      if (!this.resolver.hasCachedHandle(route.user)) {
        const rl = this._consumeMissQuota(clientIp);
        if (!rl.allowed) {
          return this._sendServiceError(res, method, { kind: 'rate_limited', retryAfterSec: rl.retryAfterSec }, label);
        }
      }
      const handle = await this.resolver.resolveHandle(route.user);
      if (handle.busy) {
        return this._sendServiceError(res, method, { status: 503, kind: 'busy' }, label);
      }
      if (handle.nodeDown) {
        return this._sendServiceError(res, method, { status: 502, heading: 'Backend Unreachable', detail: 'The CES node did not respond.' }, label);
      }
      if (!handle.found) {
        return this._sendServiceError(res, method, { status: 404, kind: 'not_found', detail: `Handle '@${route.user}' is not registered.` }, label);
      }
      target = `/h/${handle.pubkey}/${route.app}`;
    } else {
      target = route.target;
      label = route.target;
    }

    // Read body strictly bounded + timed before dialing upstream.
    const bodyRes = await readRequestBody(req, this.config.max_body_bytes, this.bodyTimeoutMs);
    if (!bodyRes.ok) {
      return this._sendBodyReadError(res, method, bodyRes, label);
    }
    const body = bodyRes.body;

    // Rate limit uncached service lookup misses.
    if (!this.resolver.hasCachedService(target)) {
      const rl = this._consumeMissQuota(clientIp);
      if (!rl.allowed) {
        return this._sendServiceError(res, method, { kind: 'rate_limited', retryAfterSec: rl.retryAfterSec }, label);
      }
    }

    // Pre-dial truth gate.
    let resolved = await this.resolver.resolveService(target);
    let gateCheck = this._truthGate(resolved, label);
    if (!gateCheck.ok) {
      return this._sendServiceError(res, method, gateCheck, label);
    }

    let { node, info } = gateCheck;
    const canonTarget = info.path || target;

    // 64 MiB Cacheable-GET Micro-Cache lookup (GET/HEAD, no Authorization, no Range).
    const canUseCache = this.memCache.maxBytes > 0 &&
      (method === 'GET' || method === 'HEAD') &&
      !req.headers.authorization &&
      !req.headers.range;
    const normHost = (sanitizeReqHeader(req.headers.host) || this.config.domain || 'localhost').toLowerCase();
    const proto = getTrustedProto(req);
    const reqAccept = sanitizeReqHeader(req.headers.accept) || '*/*';
    const address = `${node}\0${canonTarget}\0${normHost}\0${proto}\0${route.mountPrefix || ''}\0${route.subpath}${route.search || ''}\0GET`;
    const baseCacheKey = `${address}\0${this.changedAt.get(address) ?? this.changedBefore}`;
    const lookupKey = this.varyAcceptKeys.has(baseCacheKey)
      ? `${baseCacheKey}\0accept:${reqAccept}`
      : baseCacheKey;

    // A cache entry with `notShared` has no page. It marks an address where a visitor
    // waited for another one, and the answer was for one visitor only.
    let notShared = false;
    if (canUseCache) {
      const hit = this.memCache.get(lookupKey) || (lookupKey !== baseCacheKey ? this.memCache.get(baseCacheKey) : null);
      notShared = Boolean(hit && hit.notShared);
      if (hit && !notShared && (!hit.varyAccept || hit.accept === reqAccept)) {
        return this._emitParsedResponse(req, res, this._withAge(hit));
      }
    }

    // Coalesce concurrent cacheable GET misses on the exact same URL.
    const inflightKey = lookupKey;
    if (canUseCache && method === 'GET' && !notShared && this.inflightGet.has(inflightKey)) {
      const shared = await this.inflightGet.get(inflightKey);
      if (shared && shared.cacheable && shared.parsed && (!shared.varyAccept || shared.accept === reqAccept)) {
        return this._emitParsedResponse(req, res, shared.parsed);
      }
      // For a minute, nobody waits here again. A failed request says nothing about the page.
      if (shared && shared.parsed && !shared.cacheable) {
        this.memCache.set(baseCacheKey, {
          notShared: true,
          size: baseCacheKey.length + 1024,
          expiresAt: this.now() + 60_000,
        });
      }
    }

    const stripConditional = canUseCache && method === 'GET';

    const executeUpstream = async () => {
      for (let attempt = 0; attempt < 2; attempt++) {
        if (attempt > 0) {
          resolved = await this.resolver.resolveService(target);
          gateCheck = this._truthGate(resolved, label);
          if (!gateCheck.ok) return gateCheck;
          node = gateCheck.node;
          info = gateCheck.info;
        }

        const dialTarget = info.path || target;
        const serviceKey = `${node}\0${dialTarget}`;

        // Singleflight wake coalescer if service is hibernated.
        let leaderHttpRes = null;
        if (info.state === 'hibernated') {
          const wake = await this.ensureAwake(node, target, info, async () => {
            const release = await this.gate.acquire(serviceKey, res);
            if (!release) return { ok: false, status: 503, kind: 'busy' };
            try {
              return await this._callLuaHttpParsed(node, { target: dialTarget }, req, route, body, { stripConditional });
            } catch (err) {
              return this._mapRpcError(err, info);
            } finally {
              release();
            }
          });
          if (!wake.ok) return wake;
          if (wake.leaderResult) leaderHttpRes = wake.leaderResult;
        }

        if (leaderHttpRes) return leaderHttpRes;

        // Per-service concurrency queue.
        const release = await this.gate.acquire(serviceKey, res);
        if (!release) {
          return { ok: false, status: 503, kind: 'busy' };
        }
        try {
          return await this._callLuaHttpParsed(node, { target: dialTarget }, req, route, body, { stripConditional });
        } catch (err) {
          const code = err && err.code ? err.code : '';
          if (attempt === 0 && code === 'COMPUTE_INSTANCE_NOT_FOUND' && err.preExec !== false) {
            this.resolver.invalidateService(target);
            if (dialTarget !== target) this.resolver.invalidateService(dialTarget);
            continue;
          }
          return this._mapRpcError(err, info);
        } finally {
          release();
        }
      }
      return { ok: false, status: 502, heading: 'Bad Gateway', detail: 'Service retry exhausted.' };
    };

    let outcome;
    if (canUseCache && method === 'GET' && !this.inflightGet.has(inflightKey)) {
      let resolveShared;
      const sharedPromise = new Promise((r) => { resolveShared = r; });
      this.inflightGet.set(inflightKey, sharedPromise);
      try {
        outcome = await executeUpstream();
        let cacheable = false;
        let varyAccept = false;
        if (outcome.ok) {
          const parsed = outcome.parsed;
          const ttlMs = (parsed.status === 200 || parsed.status === 204 || parsed.status === 301)
            ? parseCacheableTtlMs(parsed.headers['cache-control'])
            : 0;
          const varyInfo = parseVaryHeader(parsed.headers.vary);
          if (ttlMs > 0 && varyInfo.cacheable) {
            cacheable = true;
            varyAccept = varyInfo.varyAccept;
            let storeKey = baseCacheKey;
            if (varyAccept) {
              if (this.varyAcceptKeys.size >= MAX_VARY_ACCEPT_KEYS) {
                this.varyAcceptKeys.delete(this.varyAcceptKeys.values().next().value);
              }
              this.varyAcceptKeys.add(baseCacheKey);
              storeKey = `${baseCacheKey}\0accept:${reqAccept}`;
            }
            this.memCache.set(storeKey, {
              parsed,
              varyAccept,
              accept: reqAccept,
              storedAt: this.now(),
              // All that this keeps in memory: the key and the Accept header can be 16 KB.
              size: parsed.body.length + parsed.headerBytes + storeKey.length + reqAccept.length + 1024,
              expiresAt: this.now() + ttlMs,
            });
          }
        }
        resolveShared({ cacheable, varyAccept, accept: reqAccept, parsed: outcome.ok ? outcome.parsed : null });
      } catch (err) {
        resolveShared({ cacheable: false, varyAccept: false, accept: reqAccept, parsed: null });
        throw err;
      } finally {
        if (this.inflightGet.get(inflightKey) === sharedPromise) {
          this.inflightGet.delete(inflightKey);
        }
      }
    } else {
      outcome = await executeUpstream();
      if (!['GET', 'HEAD', 'OPTIONS'].includes(method) && outcome.ok && outcome.parsed.status < 400) {
        this._recordChange(address);
      }
    }

    if (!outcome.ok) {
      if (outcome.kind === 'too_large') {
        return sendHtml(
          res,
          413,
          renderError(413, 'Payload Too Large', outcome.detail, { target: label }),
          { 'cache-control': 'no-store', connection: 'close' },
          method,
        );
      }
      return this._sendServiceError(res, method, outcome, label);
    }
    return this._emitParsedResponse(req, res, outcome.parsed);
  }

  async _handlePid(req, res, route, clientIp) {
    const method = String(req.method || 'GET').toUpperCase();
    const label = `/i/${route.pidStr}`;

    // Check negative PID cache before touching rate limiter or RPC.
    const cachedNeg = this.resolver.pidNegCache?.get(route.pidStr, this.now());
    if (cachedNeg && !cachedNeg.found) {
      return this._sendServiceError(
        res,
        method,
        cachedNeg.nodeDown
          ? { ok: false, status: 502, heading: 'Backend Unreachable', detail: 'The CES node did not respond.' }
          : { ok: false, status: 404, kind: 'not_found', detail: `Instance ${route.pidStr} was not found.` },
        label,
      );
    }

    if (!this.resolver.hasCachedPid(route.pidStr)) {
      const rl = this._consumeMissQuota(clientIp);
      if (!rl.allowed) {
        return this._sendServiceError(res, method, { kind: 'rate_limited', retryAfterSec: rl.retryAfterSec }, label);
      }
    }

    const bodyRes = await readRequestBody(req, this.config.max_body_bytes, this.bodyTimeoutMs);
    if (!bodyRes.ok) {
      return this._sendBodyReadError(res, method, bodyRes, label);
    }

    const body = bodyRes.body;
    const node = this.resolver.node;
    const serviceKey = `${node}\0pid:${route.pidStr}`;
    const release = await this.gate.acquire(serviceKey, res);
    if (!release) {
      return this._sendServiceError(res, method, { ok: false, status: 503, kind: 'busy' }, label);
    }
    try {
      const out = await this._callLuaHttpParsed(node, { pid: route.pid }, req, route, body);
      if (!out.ok) {
        if (out.kind === 'too_large') {
          return sendHtml(
            res,
            413,
            renderError(413, 'Payload Too Large', out.detail, { target: label }),
            { 'cache-control': 'no-store', connection: 'close' },
            method,
          );
        }
        return this._sendServiceError(res, method, out, label);
      }
      return this._emitParsedResponse(req, res, out.parsed);
    } catch (err) {
      if (err && err.code === 'COMPUTE_INSTANCE_NOT_FOUND' && typeof this.resolver.markPidNotFound === 'function') {
        this.resolver.markPidNotFound(route.pidStr);
      }
      return this._sendServiceError(res, method, this._mapRpcError(err, null), label);
    } finally {
      release();
    }
  }
}
