// src/service_proxy.js - zero-fork HTTP proxy for CES Compute Services.
//
// Enforces pre-dial truth gating, singleflight wake coalescing, per-service
// concurrency queueing, bounded Cache-Control micro-caching + in-flight GET
// coalescing, strict request body limits, Content-Length verification, and
// browser security header filtering.

import { renderError, sendHtml } from './pages.js';

const HTTP_TOKEN_RE = /^[!#$%&'*+\-.^_`|~0-9a-zA-Z]+$/;
const HTTP_VAL_BAD_RE = /[\r\n\x00-\x08\x0b\x0c\x0e-\x1f\x7f]/;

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

function sanitizeReqHeader(val) {
  if (val == null) return '';
  const s = Array.isArray(val) ? val.join(', ') : String(val);
  return s.replace(/[\r\n\x00-\x08\x0b\x0c\x0e-\x1f\x7f]/g, '').trim();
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

export function parseCacheableTtlMs(cacheControl) {
  if (!cacheControl || typeof cacheControl !== 'string') return 0;
  const directives = cacheControl.toLowerCase().split(',').map((s) => s.trim()).filter(Boolean);
  let hasPublic = false;
  let maxAge = null;
  let sMaxAge = null;

  for (const d of directives) {
    if (d === 'private' || d === 'no-store' || d === 'no-cache') return 0;
    if (d === 'public') { hasPublic = true; continue; }
    const eq = d.indexOf('=');
    if (eq > 0) {
      const k = d.slice(0, eq).trim();
      const v = d.slice(eq + 1).trim().replace(/^"|"$/g, '');
      if (k === 'max-age' || k === 's-maxage') {
        if (!/^\d+$/.test(v)) return 0;
        const n = parseInt(v, 10);
        if (n <= 0) return 0;
        if (k === 's-maxage') sMaxAge = n;
        else maxAge = n;
      }
    }
  }
  const sec = sMaxAge !== null ? sMaxAge : (maxAge !== null ? maxAge : (hasPublic ? 60 : 0));
  if (sec <= 0) return 0;
  return Math.min(sec, 3600) * 1000;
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
      // Must end with CRLF (optional trailers allowed before final CRLF).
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

export function buildUpstreamHttpRequest(req, route, body, config) {
  const safeMethod = /^[A-Z]+$/.test(req.method || '') ? req.method : 'GET';
  const reqTarget = (route.subpath || '/') + (route.search || '');
  const host = sanitizeReqHeader(req.headers.host) || config.domain || 'localhost';
  const rawProto = sanitizeReqHeader(req.headers['x-forwarded-proto']).toLowerCase();
  const proto = (rawProto === 'https' || rawProto === 'http') ? rawProto : 'http';

  const lines = [
    `${safeMethod} ${reqTarget} HTTP/1.1`,
    `Host: ${host}`,
    `Accept: ${sanitizeReqHeader(req.headers.accept) || '*/*'}`,
  ];

  const ct = sanitizeReqHeader(req.headers['content-type']);
  if (ct) lines.push(`Content-Type: ${ct}`);
  if (body.length > 0 || (safeMethod !== 'GET' && safeMethod !== 'HEAD')) {
    if (body.length > 0 && !ct) lines.push('Content-Type: application/octet-stream');
    lines.push(`Content-Length: ${body.length}`);
  }

  const inm = sanitizeReqHeader(req.headers['if-none-match']);
  if (inm) lines.push(`If-None-Match: ${inm}`);
  const ims = sanitizeReqHeader(req.headers['if-modified-since']);
  if (ims) lines.push(`If-Modified-Since: ${ims}`);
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
    if (!line) continue;
    const colon = line.indexOf(':');
    if (colon <= 0) continue;
    const rawName = line.slice(0, colon).trim();
    const rawVal = line.slice(colon + 1).trim();
    if (!HTTP_TOKEN_RE.test(rawName)) continue;
    if (HTTP_VAL_BAD_RE.test(rawVal)) continue;

    const name = rawName.toLowerCase();
    if (name === 'connection') {
      for (const tok of rawVal.toLowerCase().split(',')) {
        const t = tok.trim();
        if (t) connHop.add(t);
      }
      continue;
    }
    if (name === 'transfer-encoding') {
      if (rawVal.toLowerCase().includes('chunked')) isChunked = true;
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

  let body = rawBuf.subarray(sep + 4);
  if (isChunked && reqMethod !== 'HEAD' && status !== 204 && status !== 304) {
    const decoded = decodeChunkedBody(body);
    if (decoded === null) return { ok: false, reason: 'truncated or invalid chunked body' };
    body = decoded;
  } else if (
    reqMethod !== 'HEAD' &&
    status !== 204 &&
    status !== 304 &&
    declaredContentLength !== null &&
    body.length !== declaredContentLength
  ) {
    return { ok: false, reason: `truncated body (${body.length} of ${declaredContentLength} bytes)` };
  }

  const MULTI_VALUE = new Set(['cache-control', 'vary', 'link']);
  const headers = {};
  for (const [name, val] of rawHeaders) {
    if (STRIP_HEADERS.has(name) || connHop.has(name)) continue;
    if (name.startsWith('access-control-') || name.startsWith('proxy-')) continue;
    if (!ALLOWED_HEADERS.has(name)) continue;
    if (MULTI_VALUE.has(name) && headers[name]) {
      headers[name] = `${headers[name]}, ${val}`;
    } else if (!Object.prototype.hasOwnProperty.call(headers, name)) {
      headers[name] = val;
    }
  }

  // Rewrite root-relative Location: /... to <mountPrefix>/... (never //host).
  if (mountPrefix && headers.location) {
    const loc = headers.location;
    if (loc.startsWith('/') && !loc.startsWith('//')) {
      if (loc !== mountPrefix && !loc.startsWith(mountPrefix + '/')) {
        headers.location = mountPrefix + loc;
      }
    }
  }

  // Gateway security headers are unconditional.
  headers['x-content-type-options'] = 'nosniff';
  headers['referrer-policy'] = 'no-referrer';
  headers['x-frame-options'] = 'SAMEORIGIN';

  const contentLength = (reqMethod === 'HEAD' && declaredContentLength !== null)
    ? declaredContentLength
    : body.length;
  if (status !== 204 && status !== 304) {
    headers['content-length'] = String(contentLength);
  }

  return { ok: true, status, headers, body, contentLength };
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

class ServiceConcurrencyGate {
  constructor({ maxConcurrent = 12, maxQueue = 48, queueTimeoutMs = 5000 } = {}) {
    this.maxConcurrent = maxConcurrent;
    this.maxQueue = maxQueue;
    this.queueTimeoutMs = queueTimeoutMs;
    this.lanes = new Map();
  }

  acquire(key, req) {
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
          if (req && waiter.onClose) req.off('close', waiter.onClose);
          lane.active++;
          resolve(() => this._release(key, lane));
          return true;
        },
        cancel: () => {
          if (waiter.settled) return;
          waiter.settled = true;
          clearTimeout(waiter.timer);
          if (req && waiter.onClose) req.off('close', waiter.onClose);
          const idx = lane.queue.indexOf(waiter);
          if (idx >= 0) lane.queue.splice(idx, 1);
          this._cleanupLane(key, lane);
          resolve(null);
        },
      };
      waiter.timer = setTimeout(() => waiter.cancel(), this.queueTimeoutMs);
      if (waiter.timer.unref) waiter.timer.unref();
      if (req) {
        waiter.onClose = () => waiter.cancel();
        req.once('close', waiter.onClose);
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

function readRequestBody(req, maxBytes) {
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
    const finish = (res) => {
      if (done) return;
      done = true;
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
    this.mesh = opts.mesh;
    this.rpc = opts.rpc;
    this.now = opts.now || (() => Date.now());
    this.log = opts.log || (() => {});
    this.upstreamTimeoutMs = opts.upstreamTimeoutMs || 15000;

    this.waking = new Map();
    this.inflightGet = new Map();
    this.memCache = new BoundedMemCache(
      (this.config.mem_cache_mb ?? 64) * 1024 * 1024,
      this.now,
    );
    this.gate = new ServiceConcurrencyGate({
      maxConcurrent: opts.maxConcurrentPerService ?? 12,
      maxQueue: opts.maxQueuePerService ?? 48,
      queueTimeoutMs: opts.queueTimeoutMs ?? 5000,
    });
  }

  // Singleflight wake coalescer shared with ProgWsManager.
  // For hibernated wake_on_call services, ensures only ONE wake executes while
  // all concurrent callers await the same Promise.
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
    if (existing) return existing.then((r) => ({ ...r, leaderResult: null }));

    const p = (async () => {
      try {
        const res = await this.rpc.serviceStart(node, canon, { timeoutMs: this.upstreamTimeoutMs });
        this.mesh.invalidateService(target);
        if (canon !== target) this.mesh.invalidateService(canon);
        return { ok: true, pid: res.pid, wokeByStart: true, leaderResult: null };
      } catch (err) {
        const code = err && err.code ? err.code : 'WAKE_FAILED';
        if (code === 'NOT_OWNER') {
          // Third-party wake_on_call service: wake once via leader ATTACH_BY_NAME.
          if (typeof onNotOwnerWake === 'function') {
            const leaderResult = await onNotOwnerWake();
            this.mesh.invalidateService(target);
            if (canon !== target) this.mesh.invalidateService(canon);
            return { ok: true, wokeByAttach: true, leaderResult };
          }
          return { ok: true, wokeByAttach: true, leaderResult: null };
        }
        this.mesh.invalidateService(target);
        if (canon !== target) this.mesh.invalidateService(canon);
        if (code === 'COMPUTE_FUND_TOO_LOW') {
          return { ok: false, status: 402, kind: 'service_poor', info };
        }
        if (code === 'COMPUTE_SERVICE_OFFLINE') {
          return { ok: false, status: 503, kind: 'service_paused', info };
        }
        return { ok: false, status: 502, kind: 'upstream_error', detail: err.message || code };
      }
    })().finally(() => {
      if (this.waking.get(key) === p) this.waking.delete(key);
    });

    this.waking.set(key, p);
    return p;
  }

  _sendServiceError(res, method, errObj, label) {
    if (res.headersSent) return;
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
          'This Compute Service does not have enough credits to wake. Zero wake fees were spent.',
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
        renderError(503, 'Service Paused', 'This Compute Service is currently offline.', { target: label }),
        { 'cache-control': 'no-store' },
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
          'The target Compute Service is running, but it is not accepting HTTP connections.',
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
        renderError(404, 'Service Not Found', errObj.detail || 'No Compute Service matched this target.', { target: label }),
        { 'cache-control': 'no-store' },
        method,
      );
    }
    if (errObj.kind === 'busy') {
      return sendHtml(
        res,
        503,
        renderError(503, 'Service Busy', 'This Compute Service is at concurrency capacity. Retry shortly.', { target: label }),
        { 'retry-after': '2', 'cache-control': 'no-store' },
        method,
      );
    }
    if (errObj.kind === 'timeout') {
      return sendHtml(
        res,
        504,
        renderError(504, 'Gateway Timeout', 'The Compute Service did not finish responding in time.', { target: label }),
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
        if (parsed.headers['last-modified']) h304['last-modified'] = parsed.headers['last-modified'];
        res.writeHead(304, h304);
        return res.end();
      }
    }
    res.writeHead(parsed.status, parsed.headers);
    if (method === 'HEAD' || parsed.status === 204 || parsed.status === 304) return res.end();
    res.end(parsed.body);
  }

  _truthGate(resolved, label) {
    if (resolved.allNodesDown) {
      return { ok: false, status: 502, heading: 'Backend Unreachable', detail: 'No configured CES nodes responded.' };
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
    if (info.state === 'online' && !info.acceptsConn) {
      return { ok: false, status: 502, kind: 'not_http', info };
    }
    return { ok: true, node: resolved.node, info };
  }

  async _callLuaHttpParsed(node, dialParams, req, route, body) {
    const reqBuf = buildUpstreamHttpRequest(req, route, body, this.config);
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

  async handle(req, res, route) {
    const method = (req.method || 'GET').toUpperCase();

    // Legacy /i/<pid>/ route.
    if (route.kind === 'pid') {
      return this._handlePid(req, res, route);
    }

    // Resolve @user/<app> -> /h/<pubkey>/<app> first.
    let target;
    let label;
    if (route.kind === 'user_service') {
      label = `/@${route.user}/${route.app}`;
      const handle = await this.mesh.resolveHandle(route.user);
      if (handle.allNodesDown) {
        return this._sendServiceError(res, method, { status: 502, heading: 'Backend Unreachable', detail: 'No configured CES nodes responded.' }, label);
      }
      if (!handle.found) {
        return this._sendServiceError(res, method, { status: 404, kind: 'not_found', detail: `Handle '@${route.user}' is not registered.` }, label);
      }
      target = `/h/${handle.pubkey}/${route.app}`;
    } else {
      target = route.target;
      label = route.target;
    }

    // Read body strictly bounded before dialing upstream.
    const bodyRes = await readRequestBody(req, this.config.max_body_bytes);
    if (!bodyRes.ok) {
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
      if (!res.headersSent) res.destroy();
      return;
    }
    const body = bodyRes.body;

    // Pre-dial truth gate.
    let resolved = await this.mesh.resolveService(target);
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
    const originScope = route.subdomain
      ? sanitizeReqHeader(req.headers.host).toLowerCase()
      : (route.mountPrefix || '');
    const cacheKey = `${node}\0${canonTarget}\0${originScope}\0${route.subpath}${route.search || ''}\0GET`;

    if (canUseCache) {
      const hit = this.memCache.get(cacheKey);
      if (hit) {
        return this._emitParsedResponse(req, res, hit.parsed);
      }
    }

    // Coalesce concurrent cacheable GET misses on the exact same URL.
    if (canUseCache && method === 'GET' && this.inflightGet.has(cacheKey)) {
      const shared = await this.inflightGet.get(cacheKey);
      if (shared && shared.cacheable && shared.parsed) {
        return this._emitParsedResponse(req, res, shared.parsed);
      }
    }

    const executeUpstream = async () => {
      for (let attempt = 0; attempt < 2; attempt++) {
        if (attempt > 0) {
          resolved = await this.mesh.resolveService(target);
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
            const release = await this.gate.acquire(serviceKey, req);
            if (!release) return { ok: false, status: 503, kind: 'busy' };
            try {
              return await this._callLuaHttpParsed(node, { target: dialTarget }, req, route, body);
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
        const release = await this.gate.acquire(serviceKey, req);
        if (!release) {
          return { ok: false, status: 503, kind: 'busy' };
        }
        try {
          return await this._callLuaHttpParsed(node, { target: dialTarget }, req, route, body);
        } catch (err) {
          const code = err && err.code ? err.code : '';
          if (attempt === 0 && code === 'COMPUTE_INSTANCE_NOT_FOUND' && err.preExec !== false) {
            this.mesh.invalidateService(target);
            if (dialTarget !== target) this.mesh.invalidateService(dialTarget);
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
    if (canUseCache && method === 'GET' && !this.inflightGet.has(cacheKey)) {
      let resolveShared;
      const sharedPromise = new Promise((r) => { resolveShared = r; });
      this.inflightGet.set(cacheKey, sharedPromise);
      try {
        outcome = await executeUpstream();
        let cacheable = false;
        if (outcome.ok) {
          const parsed = outcome.parsed;
          const ttlMs = (parsed.status === 200 || parsed.status === 204 || parsed.status === 301)
            ? parseCacheableTtlMs(parsed.headers['cache-control'])
            : 0;
          if (ttlMs > 0) {
            cacheable = true;
            this.memCache.set(cacheKey, {
              parsed,
              size: parsed.body.length + 512,
              expiresAt: this.now() + ttlMs,
            });
          }
        }
        resolveShared({ cacheable, parsed: outcome.ok ? outcome.parsed : null });
      } catch (err) {
        resolveShared({ cacheable: false, parsed: null });
        throw err;
      } finally {
        if (this.inflightGet.get(cacheKey) === sharedPromise) {
          this.inflightGet.delete(cacheKey);
        }
      }
    } else {
      outcome = await executeUpstream();
    }

    if (!outcome.ok) {
      return this._sendServiceError(res, method, outcome, label);
    }
    return this._emitParsedResponse(req, res, outcome.parsed);
  }

  async _handlePid(req, res, route) {
    const method = (req.method || 'GET').toUpperCase();
    const label = `/i/${route.pidStr}`;
    const bodyRes = await readRequestBody(req, this.config.max_body_bytes);
    if (!bodyRes.ok) {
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
      if (!res.headersSent) res.destroy();
      return;
    }

    const body = bodyRes.body;
    let lastErr = { ok: false, status: 404, kind: 'not_found', detail: `Instance ${route.pidStr} was not found.` };

    for (const node of this.mesh.nodes) {
      const serviceKey = `${node}\0pid:${route.pidStr}`;
      const release = await this.gate.acquire(serviceKey, req);
      if (!release) {
        return this._sendServiceError(res, method, { ok: false, status: 503, kind: 'busy' }, label);
      }
      try {
        const out = await this._callLuaHttpParsed(node, { pid: route.pid }, req, route, body);
        if (!out.ok) return this._sendServiceError(res, method, out, label);
        return this._emitParsedResponse(req, res, out.parsed);
      } catch (err) {
        if (err && err.code === 'COMPUTE_INSTANCE_NOT_FOUND') {
          lastErr = this._mapRpcError(err, null);
          continue;
        }
        return this._sendServiceError(res, method, this._mapRpcError(err, null), label);
      } finally {
        release();
      }
    }
    return this._sendServiceError(res, method, lastErr, label);
  }
}
