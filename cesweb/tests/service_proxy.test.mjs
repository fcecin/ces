// tests/service_proxy.test.mjs - comprehensive unit + HTTP integration tests for
// ServiceProxy, MeshResolver, singleflight wake coalescing, queueing, micro-cache,
// strict body/Content-Length checks, security header filtering, and retry logic.

import { test } from 'node:test';
import assert from 'node:assert/strict';
import http from 'node:http';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { validateConfig } from '../src/config.js';
import { MeshResolver } from '../src/mesh.js';
import { RpcError } from '../src/rpc.js';
import { ServiceProxy } from '../src/service_proxy.js';
import { createGateway, extractClientIp } from '../src/server.js';

function httpResp(statusLine, headers, body = '') {
  const b = Buffer.isBuffer(body) ? body : Buffer.from(body, 'utf8');
  const lines = [statusLine];
  for (const [k, v] of Object.entries(headers)) lines.push(`${k}: ${v}`);
  const head = Buffer.from(lines.join('\r\n') + '\r\n\r\n', 'latin1');
  return Buffer.concat([head, b]).toString('base64');
}

function makeTempConfig(overrides = {}) {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'cesweb-sp-'));
  const cfg = validateConfig({
    listen: '127.0.0.1:0',
    cache_dir: dir,
    nodes: ['127.0.0.1:53830'],
    ...overrides,
  });
  return { cfg, dir, cleanup: () => fs.rmSync(dir, { recursive: true, force: true }) };
}

function rawHttpRequest(port, { method = 'GET', path: reqPath = '/', headers = {}, body = null }) {
  return new Promise((resolve, reject) => {
    const req = http.request({ host: '127.0.0.1', port, method, path: reqPath, headers }, (res) => {
      const chunks = [];
      res.on('data', (c) => chunks.push(c));
      res.on('end', () => resolve({
        status: res.statusCode,
        headers: res.headers,
        body: Buffer.concat(chunks),
      }));
    });
    req.on('error', reject);
    if (body) req.write(body);
    req.end();
  });
}

test('pre-dial truth gate enforces 404, 503 paused, 402 starved (0 wake), and 502 non-HTTP', async () => {
  const { cfg, cleanup } = makeTempConfig();
  let startCalls = 0;
  let luaCalls = 0;

  const states = {
    missing: { exists: false },
    paused: { exists: true, isService: true, state: 'offline', path: '/p/paused', canWake: false },
    starved: {
      exists: true,
      isService: true,
      state: 'hibernated',
      path: '/p/starved',
      programPubkey: 'ab'.repeat(32),
      canWake: false,
      lowBalance: true,
    },
    worker: {
      exists: true,
      isService: true,
      state: 'online',
      path: '/p/worker',
      acceptsConn: false,
      canWake: true,
    },
  };

  const fakeRpc = {
    async serviceResolve(_node, target) { return states[target] || { exists: false }; },
    async serviceStart() { startCalls++; return { pid: 1 }; },
    async luaHttp() { luaCalls++; return { response_b64: '', bytes: 0 }; },
    async ping() { return { status: 'ok', rpcPort: 53831, serverPublicKey: '00'.repeat(32) }; },
    async serviceList() { return { services: [] }; },
    async close() {},
  };

  const gw = createGateway(cfg, { rpc: fakeRpc, log: () => {} });
  const { port } = await gw.listen();
  try {
    const r404 = await rawHttpRequest(port, { path: '/service/missing/' });
    assert.equal(r404.status, 404);

    const r503 = await rawHttpRequest(port, { path: '/service/paused/' });
    assert.equal(r503.status, 503);
    assert.match(r503.body.toString(), /Service Paused/);

    const r402 = await rawHttpRequest(port, { path: '/service/starved/' });
    assert.equal(r402.status, 402);
    assert.match(r402.body.toString(), /Service Out of Credits/);
    assert.match(r402.body.toString(), /cesh file deposit/);
    assert.ok(r402.body.toString().includes('ab'.repeat(32)));

    const r502 = await rawHttpRequest(port, { path: '/service/worker/' });
    assert.equal(r502.status, 502);
    assert.match(r502.body.toString(), /Service Does Not Serve HTTP/);

    assert.equal(startCalls, 0, 'zero serviceStart calls on truth-gate rejections');
    assert.equal(luaCalls, 0, 'zero luaHttp calls on truth-gate rejections');
  } finally {
    await gw.close();
    cleanup();
  }
});

test('50 concurrent readers on a hibernated service trigger EXACTLY 1 serviceStart wake', async () => {
  const { cfg, cleanup } = makeTempConfig();
  let state = 'hibernated';
  let startCalls = 0;
  let activeLua = 0;
  let maxConcurrentLua = 0;

  const fakeRpc = {
    async serviceResolve() {
      return {
        exists: true,
        isService: true,
        state,
        path: '/p/blog',
        canWake: true,
        acceptsConn: state === 'online',
      };
    },
    async serviceStart() {
      startCalls++;
      await new Promise((r) => setTimeout(r, 40));
      state = 'online';
      return { pid: 77, startedAtUs: Date.now() * 1000 };
    },
    async luaHttp(_node, params) {
      activeLua++;
      maxConcurrentLua = Math.max(maxConcurrentLua, activeLua);
      await new Promise((r) => setTimeout(r, 15));
      activeLua--;
      const reqStr = Buffer.from(params.request_b64, 'base64').toString('utf8');
      const m = reqStr.match(/^GET (\S+)/);
      const body = `ok:${m ? m[1] : ''}`;
      return {
        response_b64: httpResp('HTTP/1.1 200 OK', {
          'Content-Type': 'text/plain',
          'Content-Length': String(body.length),
        }, body),
        bytes: body.length,
      };
    },
    async ping() { return { status: 'ok', rpcPort: 53831 }; },
    async serviceList() { return { services: [] }; },
    async close() {},
  };

  const gw = createGateway(cfg, { rpc: fakeRpc, log: () => {} });
  const { port } = await gw.listen();
  try {
    const reqs = Array.from({ length: 50 }, (_, i) =>
      rawHttpRequest(port, { path: `/service/blog/post/${i}` }),
    );
    const resps = await Promise.all(reqs);
    for (let i = 0; i < 50; i++) {
      assert.equal(resps[i].status, 200);
      assert.equal(resps[i].body.toString(), `ok:/post/${i}`);
    }
    assert.equal(startCalls, 1, 'must execute exactly 1 wake for 50 concurrent readers');
    assert.ok(maxConcurrentLua <= 12, `per-service concurrency exceeded 12: ${maxConcurrentLua}`);
  } finally {
    await gw.close();
    cleanup();
  }
});

test('third-party NOT_OWNER wake_on_call service coalesces concurrent readers behind leader attach', async () => {
  const { cfg, cleanup } = makeTempConfig();
  let state = 'hibernated';
  let startCalls = 0;
  let wakesOnAttach = 0;

  const fakeRpc = {
    async serviceResolve() {
      return {
        exists: true,
        isService: true,
        state,
        path: '/h/' + '11'.repeat(32) + '/blog',
        canWake: true,
        acceptsConn: state === 'online',
      };
    },
    async serviceStart() {
      startCalls++;
      throw new RpcError('NOT_OWNER', 'not owner', true);
    },
    async luaHttp() {
      if (state === 'hibernated') {
        wakesOnAttach++;
        await new Promise((r) => setTimeout(r, 35));
        state = 'online';
      }
      const body = 'woken';
      return {
        response_b64: httpResp('HTTP/1.1 200 OK', { 'Content-Length': String(body.length) }, body),
        bytes: body.length,
      };
    },
    async close() {},
  };

  const gw = createGateway(cfg, { rpc: fakeRpc, log: () => {} });
  const { port } = await gw.listen();
  try {
    const resps = await Promise.all(
      Array.from({ length: 12 }, (_, i) => rawHttpRequest(port, { path: `/service/third/p/${i}` })),
    );
    for (const r of resps) {
      assert.equal(r.status, 200);
      assert.equal(r.body.toString(), 'woken');
    }
    assert.equal(startCalls, 1);
    assert.equal(wakesOnAttach, 1, 'only 1 leader attach should pay wake fee');
  } finally {
    await gw.close();
    cleanup();
  }
});

test('per-service concurrency queue caps active+queued and returns 503 Busy on overflow', async () => {
  const { cfg, cleanup } = makeTempConfig();
  let releaseAll;
  const barrier = new Promise((r) => { releaseAll = r; });

  const fakeRpc = {
    async serviceResolve() {
      return { exists: true, isService: true, state: 'online', acceptsConn: true, canWake: true, path: '/p/slow' };
    },
    async luaHttp() {
      await barrier;
      return {
        response_b64: httpResp('HTTP/1.1 200 OK', { 'Content-Length': '2' }, 'ok'),
        bytes: 2,
      };
    },
    async close() {},
  };

  const mesh = new MeshResolver({ nodes: cfg.nodes, rpc: fakeRpc });
  const serviceProxy = new ServiceProxy({
    config: cfg,
    mesh,
    rpc: fakeRpc,
    maxConcurrentPerService: 2,
    maxQueuePerService: 2,
    queueTimeoutMs: 5000,
  });
  const gw = createGateway(cfg, { rpc: fakeRpc, mesh, serviceProxy, log: () => {} });
  const { port } = await gw.listen();
  try {
    // 2 active + 2 queued = 4 accepted; 5th and 6th overflow immediately with 503.
    const pending = Array.from({ length: 6 }, (_, i) =>
      rawHttpRequest(port, { path: `/service/slow/r/${i}` }),
    );
    await new Promise((r) => setTimeout(r, 40));
    releaseAll();
    const resps = await Promise.all(pending);
    const okCount = resps.filter((r) => r.status === 200).length;
    const busyCount = resps.filter((r) => r.status === 503 && r.headers['retry-after'] === '2').length;
    assert.equal(okCount, 4);
    assert.equal(busyCount, 2);
  } finally {
    await gw.close();
    cleanup();
  }
});

test('micro-cache caches public Cache-Control, serves 304 from RAM, and bypasses private/no-store/Auth', async () => {
  const { cfg, cleanup } = makeTempConfig({ mem_cache_mb: 1 });
  let hits = 0;

  const fakeRpc = {
    async serviceResolve() {
      return { exists: true, isService: true, state: 'online', acceptsConn: true, canWake: true, path: '/p/app' };
    },
    async luaHttp(_node, params) {
      hits++;
      const reqStr = Buffer.from(params.request_b64, 'base64').toString('utf8');
      const m = reqStr.match(/^\S+ (\S+)/);
      const p = m ? m[1] : '/';
      if (p === '/public') {
        const b = `pub-${hits}`;
        return {
          response_b64: httpResp('HTTP/1.1 200 OK', {
            'Content-Type': 'text/plain',
            'Cache-Control': 'public, max-age=60',
            ETag: '"etag-1"',
            'Content-Length': String(b.length),
          }, b),
        };
      }
      if (p === '/private') {
        const b = `priv-${hits}`;
        return {
          response_b64: httpResp('HTTP/1.1 200 OK', {
            'Cache-Control': 'private, max-age=60',
            'Content-Length': String(b.length),
          }, b),
        };
      }
      const b = `nostore-${hits}`;
      return {
        response_b64: httpResp('HTTP/1.1 200 OK', {
          'Cache-Control': 'no-store',
          'Content-Length': String(b.length),
        }, b),
      };
    },
    async close() {},
  };

  const gw = createGateway(cfg, { rpc: fakeRpc, log: () => {} });
  const { port } = await gw.listen();
  try {
    const r1 = await rawHttpRequest(port, { path: '/service/app/public' });
    assert.equal(r1.status, 200);
    assert.equal(r1.body.toString(), 'pub-1');
    assert.equal(hits, 1);

    // Cached hit from RAM.
    const r2 = await rawHttpRequest(port, { path: '/service/app/public' });
    assert.equal(r2.status, 200);
    assert.equal(r2.body.toString(), 'pub-1');
    assert.equal(hits, 1);

    // 304 Not Modified directly from RAM.
    const r304 = await rawHttpRequest(port, {
      path: '/service/app/public',
      headers: { 'If-None-Match': '"etag-1"' },
    });
    assert.equal(r304.status, 304);
    assert.equal(r304.body.length, 0);
    assert.equal(hits, 1);

    // Authorization header bypasses cache.
    const rAuth = await rawHttpRequest(port, {
      path: '/service/app/public',
      headers: { Authorization: 'Bearer secret' },
    });
    assert.equal(rAuth.status, 200);
    assert.equal(rAuth.body.toString(), 'pub-2');
    assert.equal(hits, 2);

    // private and no-store are never cached.
    const p1 = await rawHttpRequest(port, { path: '/service/app/private' });
    const p2 = await rawHttpRequest(port, { path: '/service/app/private' });
    assert.notEqual(p1.body.toString(), p2.body.toString());

    const n1 = await rawHttpRequest(port, { path: '/service/app/nostore' });
    const n2 = await rawHttpRequest(port, { path: '/service/app/nostore' });
    assert.notEqual(n1.body.toString(), n2.body.toString());
  } finally {
    await gw.close();
    cleanup();
  }
});

test('enforces 413 oversize body (no truncation), Content-Length truncation -> 502, header allowlist, Location rewrite, and HEAD', async () => {
  const { cfg, cleanup } = makeTempConfig({
    max_body_bytes: 32,
    service_domain: 'svc.example.org',
  });
  const aliceHex = 'cd'.repeat(32);
  let lastReqText = '';
  let luaCalls = 0;

  const fakeRpc = {
    async keynameResolve(_node, name) {
      return name === 'alice' ? { found: true, key: aliceHex } : { found: false, key: '' };
    },
    async serviceResolve(_node, target) {
      return { exists: true, isService: true, state: 'online', acceptsConn: true, canWake: true, path: target };
    },
    async luaHttp(_node, params) {
      luaCalls++;
      lastReqText = Buffer.from(params.request_b64, 'base64').toString('utf8');
      const m = lastReqText.match(/^(\S+) (\S+)/);
      const method = m[1];
      const p = m[2];

      if (p === '/truncated') {
        return {
          response_b64: httpResp('HTTP/1.1 200 OK', { 'Content-Length': '100' }, 'only10byte'),
        };
      }
      if (p === '/headers') {
        // Includes forbidden security headers AND malformed header name/value that would crash Node without validation.
        const raw = [
          'HTTP/1.1 200 OK',
          'Content-Type: text/html; charset=utf-8',
          'Content-Security-Policy: default-src \'self\'',
          'Cache-Control: public, max-age=30',
          'Set-Cookie: sid=evil; Path=/',
          'Service-Worker-Allowed: /',
          'Clear-Site-Data: "*"',
          'Strict-Transport-Security: max-age=99999',
          'Access-Control-Allow-Origin: *',
          'Access-Control-Expose-Headers: X-Foo',
          'Access-Control-Max-Age: 86400',
          'Refresh: 0; url=https://evil.example',
          'X-Powered-By: evil-lua',
          'Bad Header Name: boom',
          'X-Request-Id: bad\x07ctrl',
          'Content-Length: 2',
          '',
          'ok',
        ].join('\r\n');
        return { response_b64: Buffer.from(raw, 'latin1').toString('base64') };
      }
      if (p === '/redir') {
        return {
          response_b64: httpResp('HTTP/1.1 302 Found', { Location: '/posts/99', 'Content-Length': '0' }, ''),
        };
      }
      if (p === '/proto-redir') {
        return {
          response_b64: httpResp('HTTP/1.1 302 Found', { Location: '//other.example/x', 'Content-Length': '0' }, ''),
        };
      }
      if (p === '/head-check' && method === 'HEAD') {
        return {
          response_b64: httpResp('HTTP/1.1 200 OK', { 'Content-Type': 'text/plain', 'Content-Length': '1234' }, ''),
        };
      }
      return {
        response_b64: httpResp('HTTP/1.1 200 OK', { 'Content-Length': '2' }, 'ok'),
      };
    },
    async close() {},
  };

  const gw = createGateway(cfg, { rpc: fakeRpc, log: () => {} });
  const { port } = await gw.listen();
  try {
    // 1a. Oversize body via Content-Length -> 413 immediately, zero luaHttp calls.
    const big = Buffer.alloc(64, 'x');
    const r413 = await rawHttpRequest(port, {
      method: 'POST',
      path: '/@alice/blog/upload',
      headers: { 'Content-Type': 'text/plain', 'Content-Length': String(big.length) },
      body: big,
    });
    assert.equal(r413.status, 413);
    assert.equal(r413.headers.connection, 'close');
    assert.equal(luaCalls, 0);

    // 1b. Oversize chunked body (no Content-Length) -> 413 immediately, zero luaHttp calls.
    const r413Chunked = await rawHttpRequest(port, {
      method: 'POST',
      path: '/@alice/blog/upload',
      headers: { 'Content-Type': 'text/plain', 'Transfer-Encoding': 'chunked' },
      body: Buffer.alloc(64, 'y'),
    });
    assert.equal(r413Chunked.status, 413);
    assert.equal(luaCalls, 0);

    // 2. Truncated upstream Content-Length -> 502 instead of broken 200.
    const rTrunc = await rawHttpRequest(port, { path: '/@alice/blog/truncated' });
    assert.equal(rTrunc.status, 502);

    // 3. Strict browser security header allowlist + malformed header resilience.
    const rHdr = await rawHttpRequest(port, { path: '/@alice/blog/headers' });
    assert.equal(rHdr.status, 200);
    assert.equal(rHdr.body.toString(), 'ok');
    assert.equal(rHdr.headers['set-cookie'], undefined);
    assert.equal(rHdr.headers['service-worker-allowed'], undefined);
    assert.equal(rHdr.headers['clear-site-data'], undefined);
    assert.equal(rHdr.headers['strict-transport-security'], undefined);
    assert.equal(rHdr.headers['access-control-allow-origin'], undefined);
    assert.equal(rHdr.headers['access-control-expose-headers'], undefined);
    assert.equal(rHdr.headers['access-control-max-age'], undefined);
    assert.equal(rHdr.headers['refresh'], undefined);
    assert.equal(rHdr.headers['x-powered-by'], undefined);
    assert.equal(rHdr.headers['x-request-id'], undefined);
    assert.equal(rHdr.headers['content-security-policy'], "default-src 'self'");
    assert.equal(rHdr.headers['cache-control'], 'public, max-age=30');
    assert.equal(rHdr.headers['x-content-type-options'], 'nosniff');
    assert.equal(rHdr.headers['referrer-policy'], 'no-referrer');
    assert.equal(rHdr.headers['x-frame-options'], 'SAMEORIGIN');
    assert.match(lastReqText, /X-Forwarded-Prefix: \/@alice\/blog\r\n/);

    // 4. Root-relative Location rewrite in prefix mode, untouched in subdomain mode, never rewrites //host.
    const rRedir = await rawHttpRequest(port, { path: '/@alice/blog/redir' });
    assert.equal(rRedir.status, 302);
    assert.equal(rRedir.headers.location, '/@alice/blog/posts/99');

    const rSubRedir = await rawHttpRequest(port, {
      path: '/redir',
      headers: { Host: 'blog.svc.example.org' },
    });
    assert.equal(rSubRedir.status, 302);
    assert.equal(rSubRedir.headers.location, '/posts/99');

    const rProtoRedir = await rawHttpRequest(port, { path: '/@alice/blog/proto-redir' });
    assert.equal(rProtoRedir.status, 302);
    assert.equal(rProtoRedir.headers.location, '//other.example/x');

    // 5. HEAD preserves Content-Length with empty body.
    const rHead = await rawHttpRequest(port, { method: 'HEAD', path: '/@alice/blog/head-check' });
    assert.equal(rHead.status, 200);
    assert.equal(rHead.headers['content-length'], '1234');
    assert.equal(rHead.body.length, 0);
  } finally {
    await gw.close();
    cleanup();
  }
});

test('retries once on stale COMPUTE_INSTANCE_NOT_FOUND and fleet mesh picks best replica', async () => {
  const { cfg, cleanup } = makeTempConfig({
    nodes: ['127.0.0.1:53830', '127.0.0.1:53840'],
  });
  let resolveCount = 0;
  let luaCount = 0;
  let startCount = 0;

  const fakeRpc = {
    async serviceResolve(node) {
      resolveCount++;
      // First pass: node 0 offline, node 1 online (stale).
      // Second pass (after invalidation): node 1 hibernated & wakeable.
      if (node === '127.0.0.1:53830') {
        return { exists: true, isService: true, state: 'offline', canWake: false, path: '/p/flaky' };
      }
      if (resolveCount <= 2) {
        return { exists: true, isService: true, state: 'online', acceptsConn: true, canWake: true, path: '/p/flaky' };
      }
      return { exists: true, isService: true, state: 'hibernated', acceptsConn: false, canWake: true, path: '/p/flaky' };
    },
    async serviceStart(node) {
      assert.equal(node, '127.0.0.1:53840');
      startCount++;
      return { pid: 55 };
    },
    async luaHttp(node) {
      assert.equal(node, '127.0.0.1:53840');
      luaCount++;
      if (luaCount === 1) {
        throw new RpcError('COMPUTE_INSTANCE_NOT_FOUND', 'instance hibernated', true);
      }
      return { response_b64: httpResp('HTTP/1.1 200 OK', { 'Content-Length': '9' }, 'recovered') };
    },
    async close() {},
  };

  const gw = createGateway(cfg, { rpc: fakeRpc, log: () => {} });
  const { port } = await gw.listen();
  try {
    const r = await rawHttpRequest(port, { path: '/service/flaky/' });
    assert.equal(r.status, 200);
    assert.equal(r.body.toString(), 'recovered');
    assert.equal(startCount, 1);
    assert.equal(luaCount, 2);
  } finally {
    await gw.close();
    cleanup();
  }
});

test('extractClientIp trusts X-Real-IP and rightmost untrusted X-Forwarded-For only from loopback', () => {
  assert.equal(
    extractClientIp({
      socket: { remoteAddress: '127.0.0.1' },
      headers: { 'x-real-ip': '203.0.113.5' },
    }),
    '203.0.113.5',
  );
  assert.equal(
    extractClientIp({
      socket: { remoteAddress: '127.0.0.1' },
      headers: { 'x-forwarded-for': '1.2.3.4, 198.51.100.9, 127.0.0.1' },
    }),
    '198.51.100.9',
  );
  // Direct non-loopback peer cannot spoof X-Real-IP or X-Forwarded-For.
  assert.equal(
    extractClientIp({
      socket: { remoteAddress: '198.51.100.77' },
      headers: { 'x-real-ip': '10.0.0.1', 'x-forwarded-for': '10.0.0.2' },
    }),
    '198.51.100.77',
  );
});
