// tests/service_proxy.test.mjs - comprehensive unit + HTTP integration tests for
// ServiceProxy, NodeResolver, wake coalescing/cooldowns, queueing/disconnects,
// micro-cache + Vary + ArrayBuffer detachment, 408/413, strict header validation,
// split pos/neg LRU, rate limiting, and portal clickjacking headers.

import { test } from 'node:test';
import assert from 'node:assert/strict';
import http from 'node:http';
import net from 'node:net';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { validateConfig } from '../src/config.js';
import { NodeResolver } from '../src/resolver.js';
import { TokenBucketPool } from '../src/ratelimit.js';
import { RpcError } from '../src/rpc.js';
import { parseCacheableTtlMs, parseUpstreamHttpResponse, ServiceProxy } from '../src/service_proxy.js';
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
    node: '127.0.0.1:53830',
    ...overrides,
  });
  return { cfg, dir, cleanup: () => fs.rmSync(dir, { recursive: true, force: true }) };
}

// The real one, also in a test that stops the clock.
const { setImmediate } = globalThis;

// One turn of the event loop: each promise that waits for no I/O goes on.
const turn = () => new Promise((resolve) => setImmediate(resolve));

// Resolves when the gateway got `n` more requests, one turn after the last one.
function requests(gw, n = 1) {
  return new Promise((resolve) => {
    gw.server.on('request', () => { if (--n === 0) setImmediate(resolve); });
  });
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

test('pre-dial truth gate enforces 404, 503 paused, 402 starved (0 wake), 502 non-HTTP, and portal clickjacking CSP', async () => {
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
    const rPortal = await rawHttpRequest(port, { path: '/' });
    assert.equal(rPortal.status, 200);
    assert.equal(rPortal.headers['x-frame-options'], 'DENY');
    assert.match(rPortal.headers['content-security-policy'], /frame-ancestors 'none'/);
    assert.match(rPortal.body.toString(), /<span class="dot ok"><\/span><strong>online<\/strong>/);
    assert.doesNotMatch(rPortal.body.toString(), /nodes online/);

    const rHealth = await rawHttpRequest(port, { path: '/healthz' });
    assert.equal(rHealth.status, 200);
    const health = JSON.parse(rHealth.body.toString());
    assert.equal(health.ok, true);
    assert.equal(health.node_up, true);
    assert.equal(health.online_services, 0);
    assert.equal(health.hibernated_services, 0);
    assert.equal(health.nodes_up, undefined);
    assert.equal(health.nodes_total, undefined);

    const r404 = await rawHttpRequest(port, { path: '/service/missing/' });
    assert.equal(r404.status, 404);
    assert.equal(r404.headers['x-frame-options'], 'DENY');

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

    assert.equal(startCalls, 0);
    assert.equal(luaCalls, 0);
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
  let allCame;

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
      await allCame;
      state = 'online';
      return { pid: 77, startedAtUs: Date.now() * 1000 };
    },
    async luaHttp(_node, params) {
      activeLua++;
      maxConcurrentLua = Math.max(maxConcurrentLua, activeLua);
      await turn();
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
    allCame = requests(gw, 50);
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

test('NOT_OWNER leader wake failure propagates to all waiting followers (no stampede) and triggers wake cooldown', async () => {
  const { cfg, cleanup } = makeTempConfig({ max_requests_per_visitor: 0 });
  let fakeNow = 10_000;
  let startCalls = 0;
  let luaCalls = 0;
  let failLeader = true;
  let allCame;

  const fakeRpc = {
    async serviceResolve() {
      return {
        exists: true,
        isService: true,
        state: 'hibernated',
        path: '/h/' + '11'.repeat(32) + '/blog',
        canWake: true,
        acceptsConn: false,
      };
    },
    async serviceStart() {
      startCalls++;
      throw new RpcError('NOT_OWNER', 'not owner', true);
    },
    async luaHttp() {
      luaCalls++;
      await allCame;
      if (failLeader) {
        throw new RpcError('COMPUTE_FUND_TOO_LOW', 'ran out of wake funds', true);
      }
      return {
        response_b64: httpResp('HTTP/1.1 200 OK', { 'Content-Length': '2' }, 'ok'),
      };
    },
    async close() {},
  };

  const resolver = new NodeResolver({ node: cfg.node, rpc: fakeRpc, now: () => fakeNow });
  const serviceProxy = new ServiceProxy({
    config: cfg,
    resolver,
    rpc: fakeRpc,
    now: () => fakeNow,
    maxWakesPerWindow: 2,
    wakeWindowMs: 10000,
    wakeFailBackoffMs: 5000,
  });
  const gw = createGateway(cfg, { rpc: fakeRpc, resolver, serviceProxy, log: () => {} });
  const { port } = await gw.listen();
  try {
    // 1. 10 concurrent requests hit a third-party hibernated service whose leader attach fails with 402.
    // Leader failure MUST propagate to all 9 followers without any follower calling luaHttp!
    allCame = requests(gw, 10);
    const resps = await Promise.all(
      Array.from({ length: 10 }, (_, i) => rawHttpRequest(port, { path: `/service/third/p/${i}` })),
    );
    for (const r of resps) assert.equal(r.status, 402);
    assert.equal(startCalls, 1);
    assert.equal(luaCalls, 1, 'followers must NOT stampede luaHttp after leader failure');

    // 2. Immediately hitting it again hits the 5s wake failure cooldown -> 503 with 0 extra wakes!
    const rCool = await rawHttpRequest(port, { path: '/service/third/again' });
    assert.equal(rCool.status, 503);
    assert.ok(rCool.headers['retry-after']);
    assert.equal(startCalls, 1);
    assert.equal(luaCalls, 1);

    // 3. Advance clock past 5s fail backoff and trigger 2 successful wakes within 10s window; 3rd wake hits cooldown!
    failLeader = false;
    fakeNow += 6000;
    const rOk1 = await rawHttpRequest(port, { path: '/service/third/w1' });
    assert.equal(rOk1.status, 200);
    fakeNow += 1000;
    const rCool2 = await rawHttpRequest(port, { path: '/service/third/w2' });
    // Attempt 1 (t=10000) + Attempt 2 (t=16000) = 2 wakes within 10s window -> 3rd at t=17000 hits wake rate limit!
    assert.equal(rCool2.status, 503);
    assert.ok(rCool2.headers['retry-after']);
  } finally {
    await gw.close();
    cleanup();
  }
});

test('split positive/negative LRU prevents random-miss floods from evicting live services + 429 miss rate limit', async () => {
  const { cfg, cleanup } = makeTempConfig();
  let resolveLiveCount = 0;

  const fakeRpc = {
    async serviceResolve(_n, target) {
      if (target === 'live') {
        resolveLiveCount++;
        return { exists: true, isService: true, state: 'online', acceptsConn: true, canWake: true, path: '/p/live' };
      }
      return { exists: false };
    },
    async luaHttp() {
      return { response_b64: httpResp('HTTP/1.1 200 OK', { 'Content-Length': '2' }, 'ok') };
    },
    async close() {},
  };

  const resolver = new NodeResolver({
    node: cfg.node,
    rpc: fakeRpc,
    maxPosEntries: 4,
    maxNegEntries: 4,
  });
  // Warm live service in positive cache.
  assert.equal((await resolver.resolveService('live')).found, true);
  assert.equal(resolveLiveCount, 1);

  // Flood 20 distinct missing services (5x maxNegEntries).
  for (let i = 0; i < 20; i++) {
    assert.equal((await resolver.resolveService(`rand-${i}`)).found, false);
  }
  // Positive cache MUST still hold 'live' (zero extra resolve RPC!).
  assert.equal((await resolver.resolveService('live')).found, true);
  assert.equal(resolveLiveCount, 1, 'miss flood must NEVER evict positive service cache');

  // Verify 429 miss rate limiter on gateway.
  const missLimiter = new TokenBucketPool({
    perIpRps: 1, perIpBurst: 2, globalRps: 100, globalBurst: 100, now: () => 0,
  });
  const gw = createGateway(cfg, { rpc: fakeRpc, resolver, missLimiter, log: () => {} });
  const { port } = await gw.listen();
  try {
    const r1 = await rawHttpRequest(port, { path: '/service/miss-a/' });
    const r2 = await rawHttpRequest(port, { path: '/service/miss-b/' });
    const r3 = await rawHttpRequest(port, { path: '/service/miss-c/' });
    assert.equal(r1.status, 404);
    assert.equal(r2.status, 404);
    assert.equal(r3.status, 429);
    assert.ok(r3.headers['retry-after']);

    // Already-cached positive service STILL succeeds with 200 even while miss bucket is dry!
    const rLive = await rawHttpRequest(port, { path: '/service/live/' });
    assert.equal(rLive.status, 200);
  } finally {
    await gw.close();
    cleanup();
  }
});

test('each limit on lookups is a setting that is off at 0', async () => {
  const fakeRpc = { async serviceResolve() { return { exists: false }; }, async close() {} };
  // The visitors a and b look up three names each.
  const statuses = async (limits) => {
    const { cfg, cleanup } = makeTempConfig(limits);
    const gw = createGateway(cfg, { rpc: fakeRpc, log: () => {} });
    gw.missLimiter.now = () => 0;   // the clock stands, so nobody gets a lookup back
    const { port } = await gw.listen();
    try {
      const got = [];
      for (const name of ['a1', 'a2', 'a3', 'b1', 'b2', 'b3']) {
        const headers = { 'X-Forwarded-For': name[0] };
        got.push((await rawHttpRequest(port, { path: `/service/${name}/`, headers })).status);
      }
      return got;
    } finally {
      await gw.close();
      cleanup();
    }
  };
  assert.deepEqual(await statuses({ visitor_lookup_burst: 2, total_lookup_burst: 3 }),
    [404, 404, 429, 404, 429, 429]);
  assert.deepEqual(await statuses({ visitor_lookup_burst: 0, total_lookup_burst: 3 }),
    [404, 404, 404, 429, 429, 429]);
  assert.deepEqual(await statuses({ visitor_lookup_burst: 2, total_lookup_rate: 0 }),
    [404, 404, 429, 404, 404, 429]);
});

test('per-service concurrency queue cancels queued POST-with-body on client disconnect via res.once(close)', async () => {
  const { cfg, cleanup } = makeTempConfig();
  let releaseFirst;
  const firstBlocked = new Promise((r) => { releaseFirst = r; });
  let luaCount = 0;

  const fakeRpc = {
    async serviceResolve() {
      return { exists: true, isService: true, state: 'online', acceptsConn: true, canWake: true, path: '/p/q' };
    },
    async luaHttp() {
      luaCount++;
      if (luaCount === 1) await firstBlocked;
      return { response_b64: httpResp('HTTP/1.1 200 OK', { 'Content-Length': '2' }, 'ok') };
    },
    async close() {},
  };

  const resolver = new NodeResolver({ node: cfg.node, rpc: fakeRpc });
  const serviceProxy = new ServiceProxy({
    config: cfg,
    resolver,
    rpc: fakeRpc,
    maxConcurrentPerService: 1,
    maxQueuePerService: 1,
    queueTimeoutMs: 5000,
  });
  const gw = createGateway(cfg, { rpc: fakeRpc, resolver, serviceProxy, log: () => {} });
  const { port } = await gw.listen();
  try {
    // 1. First request occupies the 1 active slot.
    const firstCame = requests(gw);
    const p1 = rawHttpRequest(port, { path: '/service/q/first' });
    await firstCame;

    // 2. Second request is a POST WITH BODY that finishes sending its body, then waits in queue,
    // then client abruptly aborts TCP socket. res.once('close') must cancel its queued slot!
    const queued = new Promise((resolve) => {
      gw.server.once('request', (req, res) => {
        req.on('end', () => setImmediate(resolve, res));
      });
    });
    const req2 = http.request({
      host: '127.0.0.1',
      port,
      method: 'POST',
      path: '/service/q/second',
      headers: { 'Content-Type': 'text/plain', 'Content-Length': '5' },
    });
    req2.on('error', () => {});
    req2.write('hello');
    req2.end();
    const res2 = await queued;
    const [lane] = serviceProxy.gate.lanes.values();
    assert.equal(lane.queue.length, 1, 'the POST waits in the queue');
    const gone = new Promise((resolve) => res2.on('close', resolve));
    req2.destroy();
    await gone;

    // 3. Because req2's queue slot was freed on disconnect, req3 enters the 1-slot queue instead of 503!
    const thirdCame = requests(gw);
    const p3 = rawHttpRequest(port, { path: '/service/q/third' });
    await thirdCame;
    releaseFirst();

    const [r1, r3] = await Promise.all([p1, p3]);
    assert.equal(r1.status, 200);
    assert.equal(r3.status, 200);
    assert.equal(luaCount, 2, 'aborted queued POST must never run luaHttp');
  } finally {
    await gw.close();
    cleanup();
  }
});

test('the visitors of a page that cannot be shared do not wait for each other', async () => {
  const { cfg, cleanup } = makeTempConfig();
  const asked = []; // the requests that the service did not answer yet
  const fakeRpc = {
    async serviceResolve() {
      return { exists: true, isService: true, state: 'online', acceptsConn: true, canWake: true, path: '/p/slow' };
    },
    luaHttp() { return new Promise((resolve, reject) => asked.push({ resolve, reject })); },
    async close() {},
  };
  const gw = createGateway(cfg, { rpc: fakeRpc, log: () => {} });
  const { port } = await gw.listen();
  const visitors = [];
  const visit = async (page) => {
    const came = requests(gw);
    visitors.push(rawHttpRequest(port, { path: `/service/slow/${page}` }));
    await came;
  };
  const answer = (headers = {}) => asked.shift().resolve({
    response_b64: httpResp('HTTP/1.1 200 OK', { 'Content-Length': '2', ...headers }, 'ok'),
  });
  try {
    await visit('own');
    await visit('own');
    assert.equal(asked.length, 1, 'the second visitor waits, because the page can be one for both');
    answer();
    assert.equal((await visitors[0]).status, 200);
    assert.equal(asked.length, 1, 'the answer was for one visitor only, so the second one asks too');
    await visit('own');
    assert.equal(asked.length, 2, 'the third visitor must not wait for the second one');

    // A page that can be shared again takes the place of the mark.
    answer({ 'Cache-Control': 'max-age=60' });
    answer();
    for (const r of await Promise.all(visitors)) assert.equal(r.status, 200);
    await visit('own');
    assert.equal(asked.length, 0);
    assert.equal((await visitors[3]).status, 200);

    // After a failed request, the visitors still share the next page.
    await visit('shared');
    await visit('shared');
    asked.shift().reject(new RpcError('TIMEOUT', 'no answer', false));
    assert.equal((await visitors[4]).status, 504);
    await visit('shared');
    assert.equal(asked.length, 1);
    answer({ 'Cache-Control': 'max-age=60' });
    for (const r of await Promise.all(visitors.slice(5))) assert.equal(r.status, 200);
    assert.equal(asked.length, 0);
  } finally {
    await gw.close();
    cleanup();
  }
});

test('micro-cache: Vary:*/Cookie bypass, Vary:Accept keying, detached Buffer, parameterized private/no-cache, bare public no-cache, stripped conditional', async () => {
  // Unit checks for parseCacheableTtlMs & ArrayBuffer detachment.
  assert.equal(parseCacheableTtlMs('public'), 0, 'bare public without max-age must not invent TTL');
  assert.equal(parseCacheableTtlMs('public, max-age=60'), 60000);
  assert.equal(parseCacheableTtlMs('private="Set-Cookie", max-age=60'), 0);
  assert.equal(parseCacheableTtlMs('no-cache="Set-Cookie", max-age=60'), 0);
  assert.equal(parseCacheableTtlMs('public, s-maxage=30, max-age=60'), 30000);

  // ArrayBuffer detachment & 64 KiB header cap check:
  // a 4-byte body parsed out of a 64 KiB rawBuf must NOT pin the 64 KiB ArrayBuffer.
  const bigBacking = Buffer.from(
    'HTTP/1.1 200 OK\r\n' +
    'X-Request-Id: ' + 'x'.repeat(60000) + '\r\n' +
    'Content-Length: 4\r\n\r\ntest',
    'latin1',
  );
  const parsedDetached = parseUpstreamHttpResponse(bigBacking, 'GET', '');
  assert.equal(parsedDetached.ok, true);
  assert.notStrictEqual(parsedDetached.body.buffer, bigBacking.buffer, 'body must not pin rawBuf ArrayBuffer');
  assert.ok(parsedDetached.body.buffer.byteLength <= 8192, 'detached body must not retain 60 KiB slab');
  assert.ok(parsedDetached.headerBytes > 60000, 'headerBytes must account for retained headers');

  const hugeHeaders = Buffer.from(
    'HTTP/1.1 200 OK\r\n' + 'X-Request-Id: ' + 'a'.repeat(70000) + '\r\n\r\n',
  );
  assert.equal(parseUpstreamHttpResponse(hugeHeaders, 'GET', '').ok, false);

  const { cfg, cleanup } = makeTempConfig({ mem_cache_mb: 1 });
  let hits = 0;
  let lastReqText = '';

  const fakeRpc = {
    async serviceResolve() {
      return { exists: true, isService: true, state: 'online', acceptsConn: true, canWake: true, path: '/p/app' };
    },
    async luaHttp(_node, params) {
      hits++;
      lastReqText = Buffer.from(params.request_b64, 'base64').toString('utf8');
      const m = lastReqText.match(/^\S+ (\S+)/);
      const p = m ? m[1] : '/';
      const accept = lastReqText.match(/Accept:\s*([^\r\n]+)/i)?.[1] || '';

      if (p === '/vary-star') {
        const b = `vs-${hits}`;
        return {
          response_b64: httpResp('HTTP/1.1 200 OK', {
            'Cache-Control': 'public, max-age=60',
            Vary: '*',
            'Content-Length': String(b.length),
          }, b),
        };
      }
      if (p === '/vary-cookie') {
        const b = `vc-${hits}`;
        return {
          response_b64: httpResp('HTTP/1.1 200 OK', {
            'Cache-Control': 'public, max-age=60',
            Vary: 'Cookie',
            'Content-Length': String(b.length),
          }, b),
        };
      }
      if (p === '/vary-accept') {
        const b = `${accept}:${hits}`;
        return {
          response_b64: httpResp('HTTP/1.1 200 OK', {
            'Cache-Control': 'public, max-age=60',
            Vary: 'Accept',
            'Content-Length': String(b.length),
          }, b),
        };
      }
      if (p === '/cond') {
        const b = 'fresh-body';
        return {
          response_b64: httpResp('HTTP/1.1 200 OK', {
            'Cache-Control': 'public, max-age=60',
            ETag: '"v1"',
            'Content-Length': String(b.length),
          }, b),
        };
      }
      const b = `bare-${hits}`;
      return {
        response_b64: httpResp('HTTP/1.1 200 OK', {
          'Cache-Control': 'public',
          'Content-Length': String(b.length),
        }, b),
      };
    },
    async close() {},
  };

  const gw = createGateway(cfg, { rpc: fakeRpc, log: () => {} });
  const { port } = await gw.listen();
  try {
    // Vary: * and Vary: Cookie never cached.
    const vs1 = await rawHttpRequest(port, { path: '/service/app/vary-star' });
    const vs2 = await rawHttpRequest(port, { path: '/service/app/vary-star' });
    assert.notEqual(vs1.body.toString(), vs2.body.toString());

    const vc1 = await rawHttpRequest(port, { path: '/service/app/vary-cookie' });
    const vc2 = await rawHttpRequest(port, { path: '/service/app/vary-cookie' });
    assert.notEqual(vc1.body.toString(), vc2.body.toString());

    // Bare Cache-Control: public is not cached.
    const b1 = await rawHttpRequest(port, { path: '/service/app/bare' });
    const b2 = await rawHttpRequest(port, { path: '/service/app/bare' });
    assert.notEqual(b1.body.toString(), b2.body.toString());

    // Vary: Accept caches distinct variants cleanly.
    const vaHtml1 = await rawHttpRequest(port, { path: '/service/app/vary-accept', headers: { Accept: 'text/html' } });
    const vaJson1 = await rawHttpRequest(port, { path: '/service/app/vary-accept', headers: { Accept: 'application/json' } });
    const vaHtml2 = await rawHttpRequest(port, { path: '/service/app/vary-accept', headers: { Accept: 'text/html' } });
    const vaJson2 = await rawHttpRequest(port, { path: '/service/app/vary-accept', headers: { Accept: 'application/json' } });
    assert.equal(vaHtml1.body.toString(), vaHtml2.body.toString());
    assert.equal(vaJson1.body.toString(), vaJson2.body.toString());
    assert.notEqual(vaHtml1.body.toString(), vaJson1.body.toString());

    // Conditional If-None-Match on cold miss is stripped upstream, populates cache, and still answers 304 locally!
    const hitsBefore = hits;
    const rCond = await rawHttpRequest(port, {
      path: '/service/app/cond',
      headers: { 'If-None-Match': '"v1"' },
    });
    assert.equal(rCond.status, 304);
    assert.equal(hits, hitsBefore + 1);
    assert.ok(!/If-None-Match:/i.test(lastReqText), 'conditional header must be stripped on cacheable miss fetch');

    // Subsequent unconditional GET hits the populated RAM cache with 0 upstream calls!
    const rPopulated = await rawHttpRequest(port, { path: '/service/app/cond' });
    assert.equal(rPopulated.status, 200);
    assert.equal(rPopulated.body.toString(), 'fresh-body');
    assert.equal(hits, hitsBefore + 1);
  } finally {
    await gw.close();
    cleanup();
  }
});

test('Slowloris body timeout returns 408 Request Timeout with Connection: close', async () => {
  const { cfg, cleanup } = makeTempConfig();
  const fakeRpc = {
    async serviceResolve() {
      return { exists: true, isService: true, state: 'online', acceptsConn: true, canWake: true, path: '/p/up' };
    },
    async luaHttp() {
      return { response_b64: httpResp('HTTP/1.1 200 OK', { 'Content-Length': '2' }, 'ok') };
    },
    async close() {},
  };

  const resolver = new NodeResolver({ node: cfg.node, rpc: fakeRpc });
  const serviceProxy = new ServiceProxy({
    config: cfg,
    resolver,
    rpc: fakeRpc,
    bodyTimeoutMs: 1,
  });
  const gw = createGateway(cfg, { rpc: fakeRpc, resolver, serviceProxy, log: () => {} });
  const { port } = await gw.listen();
  try {
    const resp = await new Promise((resolve, reject) => {
      const sock = net.connect(port, '127.0.0.1', () => {
        // Send headers promising 100 bytes, then stall forever.
        sock.write('POST /service/up/upload HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Length: 100\r\n\r\nhi');
      });
      const chunks = [];
      sock.on('data', (d) => chunks.push(d));
      sock.on('end', () => resolve(Buffer.concat(chunks).toString('utf8')));
      sock.on('error', reject);
    });
    assert.match(resp, /^HTTP\/1\.1 408 /);
    assert.match(resp, /connection:\s*close/i);
  } finally {
    await gw.close();
    cleanup();
  }
});

test('an upload has max_body_seconds and 0 is no limit', async (t) => {
  t.mock.timers.enable();
  let body = '';
  const fakeRpc = {
    async serviceResolve() {
      return { exists: true, isService: true, state: 'online', acceptsConn: true, canWake: true, path: '/p/up' };
    },
    async luaHttp(_node, params) {
      body = Buffer.from(params.request_b64, 'base64').toString('utf8').split('\r\n\r\n')[1];
      return { response_b64: httpResp('HTTP/1.1 200 OK', { 'Content-Length': '2' }, 'ok') };
    },
    async close() {},
  };
  const withGateway = async (overrides, fn) => {
    const { cfg, cleanup } = makeTempConfig(overrides);
    const gw = createGateway(cfg, { rpc: fakeRpc, log: () => {} });
    const { port } = await gw.listen();
    try {
      await fn(gw, port);
    } finally {
      await gw.close();
      cleanup();
    }
  };
  // Sends the first 3 of 6 bytes. `status` is the answer of the gateway.
  const startUpload = async (gw, port) => {
    const came = requests(gw);
    const req = http.request({
      host: '127.0.0.1', port, method: 'POST', path: '/service/up/', headers: { 'Content-Length': '6' },
    });
    const status = new Promise((resolve, reject) => {
      req.on('response', (res) => { res.resume(); resolve(res.statusCode); });
      req.on('error', reject);
    });
    req.write('012');
    await came;
    return { req, status };
  };

  await withGateway({}, async (gw, port) => {
    assert.ok(gw.server.requestTimeout > 180_000, 'Node must not end an upload before the gateway does');
    const slow = await startUpload(gw, port);
    t.mock.timers.tick(179_000);
    slow.req.end('345');
    assert.equal(await slow.status, 200);
    assert.equal(body, '012345');

    const stuck = await startUpload(gw, port);
    t.mock.timers.tick(180_000);
    assert.equal(await stuck.status, 408);
  });

  await withGateway({ max_body_seconds: 0 }, async (gw, port) => {
    assert.equal(gw.server.requestTimeout, 0);
    const slow = await startUpload(gw, port);
    t.mock.timers.tick(3_600_000);
    slow.req.end('345');
    assert.equal(await slow.status, 200);
  });
});

test('enforces 413 oversize body, strict upstream header/TE/CL validation -> 502, header allowlist, Location rewrite, and HEAD', async () => {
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
        return { response_b64: httpResp('HTTP/1.1 200 OK', { 'Content-Length': '100' }, 'only10byte') };
      }
      if (p === '/malformed-hdr') {
        const raw = 'HTTP/1.1 200 OK\r\nBad Header Name: boom\r\nContent-Length: 2\r\n\r\nok';
        return { response_b64: Buffer.from(raw, 'latin1').toString('base64') };
      }
      if (p === '/ctrl-hdr') {
        const raw = 'HTTP/1.1 200 OK\r\nX-Request-Id: bad\x07ctrl\r\nContent-Length: 2\r\n\r\nok';
        return { response_b64: Buffer.from(raw, 'latin1').toString('base64') };
      }
      if (p === '/ambiguous-cl-te') {
        const raw = 'HTTP/1.1 200 OK\r\nContent-Length: 2\r\nTransfer-Encoding: chunked\r\n\r\n2\r\nok\r\n0\r\n\r\n';
        return { response_b64: Buffer.from(raw, 'latin1').toString('base64') };
      }
      if (p === '/bad-te') {
        const raw = 'HTTP/1.1 200 OK\r\nTransfer-Encoding: gzip\r\n\r\nok';
        return { response_b64: Buffer.from(raw, 'latin1').toString('base64') };
      }
      if (p === '/headers') {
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
          'Content-Length: 2',
          '',
          'ok',
        ].join('\r\n');
        return { response_b64: Buffer.from(raw, 'latin1').toString('base64') };
      }
      if (p === '/redir') {
        return { response_b64: httpResp('HTTP/1.1 302 Found', { Location: '/posts/99', 'Content-Length': '0' }, '') };
      }
      if (p === '/redir-q') {
        return { response_b64: httpResp('HTTP/1.1 302 Found', { Location: '/@alice/blog?page=2', 'Content-Length': '0' }, '') };
      }
      if (p === '/proto-redir') {
        return { response_b64: httpResp('HTTP/1.1 302 Found', { Location: '//other.example/x', 'Content-Length': '0' }, '') };
      }
      if (p === '/head-check' && method === 'HEAD') {
        return { response_b64: httpResp('HTTP/1.1 200 OK', { 'Content-Type': 'text/plain', 'Content-Length': '1234' }, '') };
      }
      if (p === '/head-chunked' && method === 'HEAD') {
        return { response_b64: httpResp('HTTP/1.1 200 OK', { 'Content-Type': 'text/plain', 'Transfer-Encoding': 'chunked' }, '') };
      }
      return { response_b64: httpResp('HTTP/1.1 200 OK', { 'Content-Length': '2' }, 'ok') };
    },
    async close() {},
  };

  const gw = createGateway(cfg, { rpc: fakeRpc, log: () => {} });
  const { port } = await gw.listen();
  try {
    // 1. Oversize body (Content-Length & chunked) -> 413 with Connection: close, 0 luaHttp calls.
    const r413 = await rawHttpRequest(port, {
      method: 'POST',
      path: '/@alice/blog/upload',
      headers: { 'Content-Type': 'text/plain', 'Content-Length': '64' },
      body: Buffer.alloc(64, 'x'),
    });
    assert.equal(r413.status, 413);
    assert.equal(r413.headers.connection, 'close');

    const r413Chunked = await rawHttpRequest(port, {
      method: 'POST',
      path: '/@alice/blog/upload',
      headers: { 'Content-Type': 'text/plain', 'Transfer-Encoding': 'chunked' },
      body: Buffer.alloc(64, 'y'),
    });
    assert.equal(r413Chunked.status, 413);
    assert.equal(luaCalls, 0);

    // 2. Truncated CL, malformed header name, control char, ambiguous CL+TE, non-chunked TE -> 502.
    for (const badPath of ['/truncated', '/malformed-hdr', '/ctrl-hdr', '/ambiguous-cl-te', '/bad-te']) {
      const r = await rawHttpRequest(port, { path: `/@alice/blog${badPath}` });
      assert.equal(r.status, 502, `expected 502 for ${badPath}`);
    }

    // 3. Strict browser security header allowlist.
    const rHdr = await rawHttpRequest(port, { path: '/@alice/blog/headers' });
    assert.equal(rHdr.status, 200);
    assert.equal(rHdr.headers['set-cookie'], undefined);
    assert.equal(rHdr.headers['service-worker-allowed'], undefined);
    assert.equal(rHdr.headers['clear-site-data'], undefined);
    assert.equal(rHdr.headers['strict-transport-security'], undefined);
    assert.equal(rHdr.headers['access-control-allow-origin'], undefined);
    assert.equal(rHdr.headers['refresh'], undefined);
    assert.equal(rHdr.headers['x-powered-by'], undefined);
    assert.equal(rHdr.headers['content-security-policy'], "default-src 'self'");
    assert.equal(rHdr.headers['cache-control'], 'public, max-age=30');
    assert.equal(rHdr.headers['x-content-type-options'], 'nosniff');
    assert.equal(rHdr.headers['referrer-policy'], 'no-referrer');
    assert.equal(rHdr.headers['x-frame-options'], 'SAMEORIGIN');
    assert.match(lastReqText, /X-Forwarded-Prefix: \/@alice\/blog\r\n/);

    // 4. Location rewrite (including ?/# no-double-prefix, subdomain, and //host safety).
    const rRedir = await rawHttpRequest(port, { path: '/@alice/blog/redir' });
    assert.equal(rRedir.headers.location, '/@alice/blog/posts/99');

    const rRedirQ = await rawHttpRequest(port, { path: '/@alice/blog/redir-q' });
    assert.equal(rRedirQ.headers.location, '/@alice/blog?page=2');

    const rSubRedir = await rawHttpRequest(port, { path: '/redir', headers: { Host: 'blog.svc.example.org' } });
    assert.equal(rSubRedir.headers.location, '/posts/99');

    const rProtoRedir = await rawHttpRequest(port, { path: '/@alice/blog/proto-redir' });
    assert.equal(rProtoRedir.headers.location, '//other.example/x');

    // 5. HEAD preserves declared Content-Length and omits fabricated Content-Length on chunked HEAD.
    const rHead = await rawHttpRequest(port, { method: 'HEAD', path: '/@alice/blog/head-check' });
    assert.equal(rHead.status, 200);
    assert.equal(rHead.headers['content-length'], '1234');
    assert.equal(rHead.body.length, 0);

    const rHeadChunked = await rawHttpRequest(port, { method: 'HEAD', path: '/@alice/blog/head-chunked' });
    assert.equal(rHeadChunked.status, 200);
    assert.equal(rHeadChunked.headers['content-length'], undefined);
  } finally {
    await gw.close();
    cleanup();
  }
});

test('retries once on stale COMPUTE_INSTANCE_NOT_FOUND and reports offline node cleanly on portal and /healthz', async () => {
  const { cfg, cleanup } = makeTempConfig({
    node: '127.0.0.1:53840',
  });
  let resolveCount = 0;
  let luaCount = 0;
  let startCount = 0;
  let nodeDown = false;

  const fakeRpc = {
    async ping(node) {
      assert.equal(node, '127.0.0.1:53840');
      if (nodeDown) throw new RpcError('RPC_ERROR', 'connection refused', true);
      return { status: 'ok', rpcPort: 53841 };
    },
    async serviceList() {
      return { services: [] };
    },
    async serviceResolve(node) {
      assert.equal(node, '127.0.0.1:53840');
      if (nodeDown) throw new RpcError('RPC_ERROR', 'connection refused', true);
      resolveCount++;
      if (resolveCount === 1) {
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

  let fakeNow = 1000;
  const resolver = new NodeResolver({ node: cfg.node, rpc: fakeRpc, now: () => fakeNow });
  const gw = createGateway(cfg, { rpc: fakeRpc, resolver, log: () => {} });
  const { port } = await gw.listen();
  try {
    const r = await rawHttpRequest(port, { path: '/service/flaky/' });
    assert.equal(r.status, 200);
    assert.equal(r.body.toString(), 'recovered');
    assert.equal(startCount, 1);
    assert.equal(luaCount, 2);

    // When the CES node goes offline, portal shows offline, /healthz returns 503 with node_up=false,
    // and uncached service lookups return 502 with singular node wording.
    nodeDown = true;
    fakeNow += 20000;
    const rDownHealth = await rawHttpRequest(port, { path: '/healthz' });
    assert.equal(rDownHealth.status, 503);
    const downHealth = JSON.parse(rDownHealth.body.toString());
    assert.equal(downHealth.ok, false);
    assert.equal(downHealth.node_up, false);

    const rDownPortal = await rawHttpRequest(port, { path: '/' });
    assert.equal(rDownPortal.status, 200);
    assert.match(rDownPortal.body.toString(), /<span class="dot off"><\/span><strong>offline<\/strong>/);

    const rDownSvc = await rawHttpRequest(port, { path: '/service/other/' });
    assert.equal(rDownSvc.status, 502);
    assert.match(rDownSvc.body.toString(), /The CES node did not respond\./);
  } finally {
    await gw.close();
    cleanup();
  }
});

test('extractClientIp prefers rightmost non-loopback X-Forwarded-For over X-Real-IP and ignores headers from non-loopback peers', () => {
  assert.equal(
    extractClientIp({
      socket: { remoteAddress: '127.0.0.1' },
      headers: { 'x-real-ip': '10.9.9.9', 'x-forwarded-for': '1.2.3.4, 198.51.100.9, 127.0.0.1' },
    }),
    '198.51.100.9',
  );
  assert.equal(
    extractClientIp({
      socket: { remoteAddress: '127.0.0.1' },
      headers: { 'x-real-ip': '203.0.113.5' },
    }),
    '203.0.113.5',
  );
  assert.equal(
    extractClientIp({
      socket: { remoteAddress: '198.51.100.77' },
      headers: { 'x-real-ip': '10.0.0.1', 'x-forwarded-for': '10.0.0.2' },
    }),
    '198.51.100.77',
  );

  const via = (xff) => extractClientIp({
    socket: { remoteAddress: '127.0.0.1' }, headers: { 'x-forwarded-for': xff },
  });
  assert.equal(via('2001:db8:1:2:aaaa::1'), via('2001:db8:1:2:bbbb:cccc:dddd:eeee'), 'one /64 is one visitor');
  assert.equal(via('2001:db8:1:2::1'), via('2001:0DB8:0001:0002::9'), 'the spelling does not matter');
  assert.notEqual(via('2001:db8:1:2::1'), via('2001:db8:1:3::1'));
  assert.notEqual(via('2001:db8::1'), via('2001:db8:0:1::1'));
  assert.equal(via('::ffff:198.51.100.9'), '198.51.100.9');
  assert.equal(via('198.51.100.9'), '198.51.100.9');
});

test('a service that started a moment ago gets the request; one with no listener gets 502', async () => {
  const { cfg, cleanup } = makeTempConfig();
  const startedAgoMs = { boot: 100, old: 10_000 };
  let luaCalls = 0;
  const fakeRpc = {
    async serviceResolve(_node, target) {
      return {
        exists: true, isService: true, state: 'online', acceptsConn: false, canWake: true,
        path: `/p/${target}`, startedAtUs: (Date.now() - startedAgoMs[target]) * 1000,
      };
    },
    async luaHttp() {
      luaCalls++;
      return { response_b64: httpResp('HTTP/1.1 200 OK', { 'Content-Length': '2' }, 'ok') };
    },
    async close() {},
  };
  const gw = createGateway(cfg, { rpc: fakeRpc, log: () => {} });
  const { port } = await gw.listen();
  try {
    assert.equal((await rawHttpRequest(port, { path: '/service/boot/' })).status, 200);
    assert.equal(luaCalls, 1);
    assert.equal((await rawHttpRequest(port, { path: '/service/old/' })).status, 502);
    assert.equal(luaCalls, 1);
  } finally {
    await gw.close();
    cleanup();
  }
});

test('an empty gateway wallet is not called a dead node', async () => {
  const { cfg, cleanup } = makeTempConfig();
  const fakeRpc = {
    async serviceResolve() {
      throw new RpcError('INSUFFICIENT_BALANCE', 'service_resolve: CES_ERROR_INSUFFICIENT_BALANCE', true);
    },
    async close() {},
  };
  const gw = createGateway(cfg, { rpc: fakeRpc, log: () => {} });
  const { port } = await gw.listen();
  try {
    const r = await rawHttpRequest(port, { path: '/service/blog/' });
    assert.equal(r.status, 402);
    assert.match(r.body.toString(), /Gateway Out of Credits/);
    assert.doesNotMatch(r.body.toString(), /did not respond/);
  } finally {
    await gw.close();
    cleanup();
  }
});

test('the page cache counts the addresses that it keeps', async () => {
  const { cfg, cleanup } = makeTempConfig({ mem_cache_mb: 1 });
  const fakeRpc = {
    async serviceResolve() {
      return { exists: true, isService: true, state: 'online', acceptsConn: true, canWake: true, path: '/p/x' };
    },
    async luaHttp() {
      return { response_b64: httpResp('HTTP/1.1 200 OK', { 'Cache-Control': 'max-age=3600', 'Content-Length': '0' }) };
    },
    async close() {},
  };
  const gw = createGateway(cfg, { rpc: fakeRpc, log: () => {} });
  const { port } = await gw.listen();
  try {
    for (let i = 0; i < 100; i++) {
      const r = await rawHttpRequest(port, { path: `/service/x/?${i}${'a'.repeat(14_000)}` });
      assert.equal(r.status, 200);
    }
    const kept = [...gw.serviceProxy.memCache.map.keys()].reduce((n, k) => n + k.length, 0);
    assert.ok(kept <= 1024 * 1024, `the keys alone have ${kept} bytes in a cache of 1 MB`);
  } finally {
    await gw.close();
    cleanup();
  }
});

test('one visitor with five slow services leaves places for the others', async () => {
  const { cfg, cleanup } = makeTempConfig();
  let answer;
  const answered = new Promise((r) => { answer = r; });
  let open = 0;
  const fakeRpc = {
    async serviceResolve(_node, target) {
      return { exists: true, isService: true, state: 'online', acceptsConn: true, canWake: true, path: target };
    },
    async luaHttp(_node, params) {
      if (params.target !== '/p/blog') {
        open++;
        await answered;
      }
      return { response_b64: httpResp('HTTP/1.1 200 OK', { 'Content-Length': '2' }, 'ok') };
    },
    async close() {},
  };
  const gw = createGateway(cfg, { rpc: fakeRpc, log: () => {} });
  const { port } = await gw.listen();
  const get = (ip, p) => rawHttpRequest(port, { path: p, headers: { 'X-Forwarded-For': ip } });
  try {
    const allCame = requests(gw, 40);
    const slow = Array.from({ length: 40 }, (_, i) =>
      get('198.51.100.1', `/service/%2Fp%2Fslow${i % 5}/${i}`));
    await allCame;
    assert.equal(open, 8, 'the gateway has 32 places for all visitors');
    assert.equal((await get('198.51.100.2', '/service/%2Fp%2Fblog/')).status, 200);
    answer();
    const got = await Promise.all(slow);
    assert.deepEqual(got.map((r) => r.status), Array(40).fill(200), 'the others waited for their turn');
  } finally {
    await gw.close();
    cleanup();
  }
});

test('a service has max_response_seconds for its page, and 0 is no limit', async () => {
  const asked = [];
  const fakeRpc = {
    async serviceResolve() {
      return { exists: true, isService: true, state: 'online', acceptsConn: true, canWake: true, path: '/p/plan' };
    },
    async luaHttp(_node, _params, opts) {
      asked.push(opts.timeoutMs);
      return { response_b64: httpResp('HTTP/1.1 200 OK', { 'Content-Length': '2' }, 'ok') };
    },
    async close() {},
  };
  for (const overrides of [{}, { max_response_seconds: 300 }, { max_response_seconds: 0 }]) {
    const { cfg, cleanup } = makeTempConfig(overrides);
    const gw = createGateway(cfg, { rpc: fakeRpc, log: () => {} });
    const { port } = await gw.listen();
    try {
      assert.equal((await rawHttpRequest(port, { path: '/service/plan/' })).status, 200);
    } finally {
      await gw.close();
      cleanup();
    }
  }
  assert.deepEqual(asked, [60_000, 300_000, 3_600_000]);
});

test('the others behind a wake do not wait for the whole page of the first visitor', async () => {
  const { cfg, cleanup } = makeTempConfig();
  let finishPage;
  const page = new Promise((r) => { finishPage = r; });
  let bothCame;
  const fakeRpc = {
    async serviceResolve() {
      return { exists: true, isService: true, state: 'hibernated', acceptsConn: false, canWake: true, path: '/p/w' };
    },
    async serviceStart() {
      await bothCame;
      throw new RpcError('NOT_OWNER', 'not owner', true);
    },
    async luaHttp(_node, params) {
      const req = Buffer.from(params.request_b64, 'base64').toString('utf8');
      if (req.startsWith('GET /slow ')) await page;
      return { response_b64: httpResp('HTTP/1.1 200 OK', { 'Content-Length': '2' }, 'ok') };
    },
    async close() {},
  };
  const resolver = new NodeResolver({ node: cfg.node, rpc: fakeRpc });
  const serviceProxy = new ServiceProxy({ config: cfg, resolver, rpc: fakeRpc, deferredWakeTimeoutMs: 1 });
  const gw = createGateway(cfg, { rpc: fakeRpc, resolver, serviceProxy, log: () => {} });
  const { port } = await gw.listen();
  try {
    const firstCame = requests(gw);
    bothCame = requests(gw, 2);
    const slow = rawHttpRequest(port, { path: '/service/w/slow' });
    await firstCame;
    const quick = rawHttpRequest(port, { path: '/service/w/' });
    assert.equal((await quick).status, 200);
    finishPage();
    assert.equal((await slow).status, 200);
  } finally {
    await gw.close();
    cleanup();
  }
});

test('a POST ends the cached copies of its address, also the ones for other Accept headers', async () => {
  const { cfg, cleanup } = makeTempConfig();
  let entries = 0;
  const fakeRpc = {
    async serviceResolve() {
      return { exists: true, isService: true, state: 'online', acceptsConn: true, canWake: true, path: '/p/book' };
    },
    async luaHttp(_node, params) {
      const req = Buffer.from(params.request_b64, 'base64').toString('utf8');
      if (req.startsWith('POST ')) {
        entries++;
        return { response_b64: httpResp('HTTP/1.1 303 See Other', { Location: '/', 'Content-Length': '0' }) };
      }
      const b = `entries: ${entries}`;
      return {
        response_b64: httpResp('HTTP/1.1 200 OK', {
          'Cache-Control': 'public, max-age=60', Vary: 'Accept', 'Content-Length': String(b.length),
        }, b),
      };
    },
    async close() {},
  };
  const gw = createGateway(cfg, { rpc: fakeRpc, log: () => {} });
  const { port } = await gw.listen();
  const page = async (accept) =>
    (await rawHttpRequest(port, { path: '/service/book/', headers: { Accept: accept } })).body.toString();
  try {
    assert.equal(await page('text/html'), 'entries: 0');
    assert.equal(await page('application/json'), 'entries: 0');
    const r = await rawHttpRequest(port, {
      method: 'POST', path: '/service/book/', headers: { 'Content-Length': '5' }, body: 'hello',
    });
    assert.equal(r.status, 303);
    assert.equal(await page('text/html'), 'entries: 1');
    assert.equal(await page('application/json'), 'entries: 1');
    entries = 7;   // the new copies are kept again
    assert.equal(await page('text/html'), 'entries: 1');
  } finally {
    await gw.close();
    cleanup();
  }
});

test('a page from the cache says its age', async () => {
  const { cfg, cleanup } = makeTempConfig();
  let fakeNow = 1_000_000;
  const fakeRpc = {
    async serviceResolve() {
      return { exists: true, isService: true, state: 'online', acceptsConn: true, canWake: true, path: '/p/n' };
    },
    async luaHttp() {
      return {
        response_b64: httpResp('HTTP/1.1 200 OK', {
          'Cache-Control': 'public, max-age=3600', ETag: '"v1"', 'Content-Length': '2',
        }, 'ok'),
      };
    },
    async close() {},
  };
  const resolver = new NodeResolver({ node: cfg.node, rpc: fakeRpc, now: () => fakeNow });
  const serviceProxy = new ServiceProxy({ config: cfg, resolver, rpc: fakeRpc, now: () => fakeNow });
  const gw = createGateway(cfg, { rpc: fakeRpc, resolver, serviceProxy, log: () => {} });
  const { port } = await gw.listen();
  try {
    assert.equal((await rawHttpRequest(port, { path: '/service/n/' })).headers.age, undefined);
    fakeNow += 3_000_000;
    assert.equal((await rawHttpRequest(port, { path: '/service/n/' })).headers.age, '3000');
    const same = await rawHttpRequest(port, { path: '/service/n/', headers: { 'If-None-Match': '"v1"' } });
    assert.equal(same.status, 304);
    assert.equal(same.headers.age, '3000');
  } finally {
    await gw.close();
    cleanup();
  }
});

test('an address with no last slash keeps the method and the data of a form', async () => {
  const { cfg, cleanup } = makeTempConfig();
  const gw = createGateway(cfg, { rpc: { async close() {} }, log: () => {} });
  const { port } = await gw.listen();
  try {
    const page = await rawHttpRequest(port, { path: '/service/book?x=1' });
    assert.equal(page.status, 301);
    const form = await rawHttpRequest(port, {
      method: 'POST', path: '/service/book?x=1', headers: { 'Content-Length': '2' }, body: 'hi',
    });
    assert.equal(form.status, 308);
    assert.equal(form.headers.location, '/service/book/?x=1');
  } finally {
    await gw.close();
    cleanup();
  }
});

test('the log gives the reason when a page says that the node did not respond', async () => {
  const { cfg, cleanup } = makeTempConfig();
  const lines = [];
  const fail = async () => { throw new RpcError('BAD_WALLET', 'cannot read the wallet /x/wallet.txt', true); };
  const fakeRpc = { serviceResolve: fail, fileStat: fail, async close() {} };
  const gw = createGateway(cfg, { rpc: fakeRpc, log: (...a) => lines.push(a.join(' ')) });
  const { port } = await gw.listen();
  try {
    assert.equal((await rawHttpRequest(port, { path: '/service/blog/' })).status, 502);
    assert.equal((await rawHttpRequest(port, { path: '/p/a.txt' })).status, 502);
    const about = lines.filter((l) => l.includes('BAD_WALLET'));
    assert.equal(about.length, 1, 'one line for each kind of failure in 10 s');
    assert.match(about[0], /cannot read the wallet/);
  } finally {
    await gw.close();
    cleanup();
  }
});
