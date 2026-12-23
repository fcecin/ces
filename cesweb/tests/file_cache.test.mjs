// tests/file_cache.test.mjs - instant zero-price static file cache tests.

import { test } from 'node:test';
import assert from 'node:assert/strict';
import http from 'node:http';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { validateConfig } from '../src/config.js';
import { FileCache } from '../src/file_cache.js';
import { NodeResolver } from '../src/resolver.js';
import { RpcError } from '../src/rpc.js';
import { createGateway } from '../src/server.js';

function reqHttp(port, { method = 'GET', path: reqPath = '/', headers = {} }) {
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
    req.end();
  });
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

function makeTemp(overrides = {}) {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'cesweb-fc-'));
  const cfg = validateConfig({
    listen: '127.0.0.1:0',
    cache_dir: dir,
    node: '127.0.0.1:53830',
    ...overrides,
  });
  return { cfg, dir, cleanup: () => fs.rmSync(dir, { recursive: true, force: true }) };
}

test('rejects paid files (pricePerKb > 0 on STAT and PRICE_TOO_HIGH on file_get) with 402 and 0 credits', async () => {
  const { cfg, cleanup } = makeTemp();
  let getCalls = 0;
  let lastGetParams = null;

  const fakeRpc = {
    async fileStat(_node, p) {
      if (p === '/p/paid-stat.txt') {
        return { remote: p, size: 100, pricePerKb: 50, modifiedUs: 1000000 };
      }
      if (p === '/p/paid-race.txt') {
        return { remote: p, size: 100, pricePerKb: 0, modifiedUs: 1000000 };
      }
      throw new RpcError('FILE_NOT_FOUND', 'missing', true);
    },
    async fileGet(_node, params) {
      getCalls++;
      lastGetParams = params;
      if (params.path === '/p/paid-race.txt') {
        throw new RpcError('PRICE_TOO_HIGH', 'price changed mid-fetch', true);
      }
      throw new RpcError('FILE_NOT_FOUND', 'missing', true);
    },
    async close() {},
  };

  const gw = createGateway(cfg, { rpc: fakeRpc, log: () => {} });
  const { port } = await gw.listen();
  try {
    const r1 = await reqHttp(port, { path: '/p/paid-stat.txt' });
    assert.equal(r1.status, 402);
    assert.match(r1.body.toString(), /Paid File Not Proxied/);
    assert.equal(getCalls, 0);

    const r2 = await reqHttp(port, { path: '/p/paid-race.txt' });
    assert.equal(r2.status, 402);
    assert.equal(getCalls, 1);
    assert.equal(lastGetParams.max_price_per_kb, 0);
  } finally {
    await gw.close();
    cleanup();
  }
});

test('resolveFile 5s negative cache stops repeated 404 storms + untrusted single-file cap returns 413 before file_get', async () => {
  const { cfg, dir, cleanup } = makeTemp({ cache_mb: 1 });
  let statCalls = 0;
  let getCalls = 0;

  const fakeRpc = {
    async fileStat(_node, p) {
      statCalls++;
      if (p === '/p/huge.bin') {
        return { remote: p, size: 600 * 1024, pricePerKb: 0, modifiedUs: 1000 };
      }
      if (p === '/s/huge.bin') {
        return { remote: p, size: 600 * 1024, pricePerKb: 0, modifiedUs: 1000 };
      }
      throw new RpcError('FILE_NOT_FOUND', 'missing', true);
    },
    async fileGet(_node, params) {
      getCalls++;
      fs.writeFileSync(params.out_path, Buffer.alloc(600 * 1024, 7));
      return { remote: params.path, size: 600 * 1024, pricePerKb: 0, modifiedUs: 1000 };
    },
    async close() {},
  };

  const resolver = new NodeResolver({ node: cfg.node, rpc: fakeRpc });
  const fileCache = new FileCache({ cacheDir: dir, cacheMb: 1, resolver, rpc: fakeRpc, log: () => {} });
  const gw = createGateway(cfg, { rpc: fakeRpc, resolver, fileCache, log: () => {} });
  const { port } = await gw.listen();
  try {
    // 1. Repeated 404 on missing file hits negative cache after first miss.
    const r404a = await reqHttp(port, { path: '/p/missing.txt' });
    const r404b = await reqHttp(port, { path: '/p/missing.txt' });
    const r404c = await reqHttp(port, { path: '/p/missing.txt' });
    assert.equal(r404a.status, 404);
    assert.equal(r404b.status, 404);
    assert.equal(r404c.status, 404);
    assert.equal(statCalls, 1, 'repeated 404s must hit 5s negative cache');

    // 2. Untrusted /p/huge.bin (600 KiB > 256 KiB untrusted cap = 1 MiB / 4) -> 413 with 0 file_get!
    const rHugeUntrusted = await reqHttp(port, { path: '/p/huge.bin' });
    assert.equal(rHugeUntrusted.status, 413);
    assert.equal(getCalls, 0);

    // 3. Trusted /s/huge.bin (600 KiB <= 1 MiB cache_mb) succeeds!
    const rHugeTrusted = await reqHttp(port, { path: '/s/huge.bin' });
    assert.equal(rHugeTrusted.status, 200);
    assert.equal(rHugeTrusted.body.length, 600 * 1024);
    assert.equal(getCalls, 1);
  } finally {
    await gw.close();
    cleanup();
  }
});

test('inline singleflight cold miss serves real bytes + ETag/304 + Range/If-Range/206/416 + 0-byte + X-Frame-Options', async () => {
  const { cfg, cleanup } = makeTemp();
  let statCalls = 0;
  let getCalls = 0;
  const modUs = 1700000000_000000;
  let allCame;
  const files = {
    '/p/hello.txt': Buffer.from('0123456789abcdefghij'),
    '/p/empty.bin': Buffer.alloc(0),
  };

  const fakeRpc = {
    async fileStat(_node, p) {
      statCalls++;
      const buf = files[p];
      if (!buf) throw new RpcError('FILE_NOT_FOUND', 'not found', true);
      await allCame;
      return { remote: p, size: buf.length, pricePerKb: 0, modifiedUs: modUs };
    },
    async fileGet(_node, params) {
      getCalls++;
      assert.equal(params.max_price_per_kb, 0);
      const buf = files[params.path];
      fs.writeFileSync(params.out_path, buf);
      return { remote: params.path, size: buf.length, pricePerKb: 0, modifiedUs: modUs, out_path: params.out_path };
    },
    async close() {},
  };

  const gw = createGateway(cfg, { rpc: fakeRpc, log: () => {} });
  const { port } = await gw.listen();
  try {
    allCame = requests(gw, 10);
    const burst = await Promise.all(
      Array.from({ length: 10 }, () => reqHttp(port, { path: '/p/hello.txt' })),
    );
    for (const r of burst) {
      assert.equal(r.status, 200);
      assert.equal(r.body.toString(), '0123456789abcdefghij');
      assert.equal(r.headers['content-type'], 'text/plain; charset=utf-8');
      assert.equal(r.headers['x-frame-options'], 'SAMEORIGIN');
    }
    assert.equal(statCalls, 1);
    assert.equal(getCalls, 1);

    const etag = burst[0].headers.etag;
    const lastMod = burst[0].headers['last-modified'];
    assert.equal(etag, `W/"20-${modUs}"`);
    assert.ok(lastMod);

    const r304 = await reqHttp(port, { path: '/p/hello.txt', headers: { 'If-None-Match': etag } });
    assert.equal(r304.status, 304);
    assert.equal(r304.body.length, 0);

    const r304ims = await reqHttp(port, { path: '/p/hello.txt', headers: { 'If-Modified-Since': lastMod } });
    assert.equal(r304ims.status, 304);

    const r206 = await reqHttp(port, { path: '/p/hello.txt', headers: { Range: 'bytes=5-9' } });
    assert.equal(r206.status, 206);
    assert.equal(r206.headers['content-range'], 'bytes 5-9/20');
    assert.equal(r206.body.toString(), '56789');

    const rSuffix = await reqHttp(port, { path: '/p/hello.txt', headers: { Range: 'bytes=-4' } });
    assert.equal(rSuffix.status, 206);
    assert.equal(rSuffix.body.toString(), 'ghij');

    const rIfRangeOk = await reqHttp(port, {
      path: '/p/hello.txt',
      headers: { Range: 'bytes=0-3', 'If-Range': lastMod },
    });
    assert.equal(rIfRangeOk.status, 206);
    assert.equal(rIfRangeOk.body.toString(), '0123');

    const rIfRangeWeak = await reqHttp(port, {
      path: '/p/hello.txt',
      headers: { Range: 'bytes=0-3', 'If-Range': etag },
    });
    assert.equal(rIfRangeWeak.status, 200);
    assert.equal(rIfRangeWeak.body.length, 20);

    const r416 = await reqHttp(port, { path: '/p/hello.txt', headers: { Range: 'bytes=99-120' } });
    assert.equal(r416.status, 416);
    assert.equal(r416.headers['content-range'], 'bytes */20');

    const rEmpty = await reqHttp(port, { path: '/p/empty.bin' });
    assert.equal(rEmpty.status, 200);
    assert.equal(rEmpty.headers['content-length'], '0');
    assert.equal(rEmpty.body.length, 0);

    const rEmptyRange = await reqHttp(port, { path: '/p/empty.bin', headers: { Range: 'bytes=0-0' } });
    assert.equal(rEmptyRange.status, 416);
    assert.equal(rEmptyRange.headers['content-range'], 'bytes */0');
  } finally {
    await gw.close();
    cleanup();
  }
});

test('immutable versioned blobs keep serveEntry safe across concurrent background revalidation swaps', async () => {
  const { cfg, dir, cleanup } = makeTemp();
  let fakeNow = 1000;
  let version = 1;
  const v1 = Buffer.from('V1-ORIGINAL-CONTENT');
  const v2 = Buffer.from('V2-UPDATED-LONGER-CONTENT-HERE');

  const fakeRpc = {
    async fileStat(_node, p) {
      if (p !== '/p/doc.txt') throw new RpcError('FILE_NOT_FOUND', 'missing', true);
      const buf = version === 1 ? v1 : v2;
      return { remote: p, size: buf.length, pricePerKb: 0, modifiedUs: version * 1000000 };
    },
    async fileGet(_node, params) {
      const buf = version === 1 ? v1 : v2;
      fs.writeFileSync(params.out_path, buf);
      return { remote: params.path, size: buf.length, pricePerKb: 0, modifiedUs: version * 1000000 };
    },
    async close() {},
  };

  const resolver = new NodeResolver({ node: cfg.node, rpc: fakeRpc, now: () => fakeNow });
  const fileCache = new FileCache({
    cacheDir: dir,
    cacheMb: 1,
    resolver,
    rpc: fakeRpc,
    now: () => fakeNow,
    revalidateTtlMs: 100,
    log: () => {},
  });
  const gw = createGateway(cfg, { rpc: fakeRpc, resolver, fileCache, log: () => {} });
  const { port } = await gw.listen();
  try {
    const r1 = await reqHttp(port, { path: '/p/doc.txt' });
    assert.equal(r1.status, 200);
    assert.equal(r1.body.toString(), v1.toString());
    const blob1 = fileCache.entries.get('/p/doc.txt').diskPath;

    // Advance past revalidateTtlMs and flip upstream to v2.
    version = 2;
    fakeNow += 500;
    const rStale = await reqHttp(port, { path: '/p/doc.txt' });
    // Stale-while-revalidate serves exact immutable v1 cleanly while v2 swaps into a NEW blob filename!
    assert.equal(rStale.status, 200);
    assert.equal(rStale.body.toString(), v1.toString());
    assert.equal(rStale.headers.etag, `W/"${v1.length}-1000000"`);

    // The fakeRpc answers at once, so the update ended before the old copy arrived.
    const blob2 = fileCache.entries.get('/p/doc.txt').diskPath;
    assert.notEqual(blob2, blob1, 'revalidation must write to a new immutable versioned blob');

    const rFresh = await reqHttp(port, { path: '/p/doc.txt' });
    assert.equal(rFresh.status, 200);
    assert.equal(rFresh.body.toString(), v2.toString());
    assert.equal(rFresh.headers.etag, `W/"${v2.length}-2000000"`);
  } finally {
    await gw.close();
    cleanup();
  }
});

test('static XSS neutralization: CSP sandbox on untrusted zones & SVG everywhere; trusted /s/ HTML allowed', async () => {
  const { cfg, cleanup } = makeTemp();
  const aliceHex = 'ef'.repeat(32);
  const sealed = `/c/${'ab'.repeat(32)}`;
  const files = {
    [`/h/${aliceHex}/doc.html`]: Buffer.from('<h1>untrusted</h1>'),
    [sealed]: Buffer.from('a library that many pages share'),
    '/p/site/page.html': Buffer.from('<h1>public</h1>'),
    '/p/site/title.woff2': Buffer.from('font'),
    '/s/index.html': Buffer.from('<h1>operator</h1>'),
    '/s/icon.svg': Buffer.from('<svg xmlns="http://www.w3.org/2000/svg"/>'),
    '/s/title.woff2': Buffer.from('font'),
  };
  // Downloads and new tabs. No scripts, no forms and no origin.
  const pageCsp = 'sandbox allow-downloads allow-popups allow-popups-to-escape-sandbox';

  const fakeRpc = {
    async keynameResolve(_node, name) {
      return name === 'alice' ? { found: true, key: aliceHex } : { found: false, key: '' };
    },
    async fileStat(_node, p) {
      const buf = files[p];
      if (!buf) throw new RpcError('FILE_NOT_FOUND', 'missing', true);
      return { remote: p, size: buf.length, pricePerKb: 0, modifiedUs: 1000000 };
    },
    async fileGet(_node, params) {
      fs.writeFileSync(params.out_path, files[params.path]);
      return { remote: params.path, size: files[params.path].length, pricePerKb: 0, modifiedUs: 1000000 };
    },
    async close() {},
  };

  const gw = createGateway(cfg, { rpc: fakeRpc, log: () => {} });
  const { port } = await gw.listen();
  try {
    const rUser = await reqHttp(port, { path: '/@alice/files/doc.html' });
    assert.equal(rUser.status, 200);
    assert.equal(rUser.headers['content-security-policy'], pageCsp);
    assert.equal(rUser.headers['x-content-type-options'], 'nosniff');
    assert.equal(rUser.headers['x-frame-options'], 'SAMEORIGIN');

    const rPub = await reqHttp(port, { path: '/p/site/page.html' });
    assert.equal(rPub.status, 200);
    assert.equal(rPub.headers['content-security-policy'], pageCsp);
    assert.equal(rPub.headers['access-control-allow-origin'], undefined);

    // The page has the origin "null", so its fonts and the sealed files need the header,
    // also in a 304 and a 206.
    for (const [p, type] of [
      ['/p/site/title.woff2', 'font/woff2'], ['/s/title.woff2', 'font/woff2'],
      [sealed, 'application/octet-stream'],
    ]) {
      const r200 = await reqHttp(port, { path: p });
      assert.equal(r200.status, 200);
      assert.equal(r200.headers['content-type'], type);
      const r304 = await reqHttp(port, { path: p, headers: { 'If-None-Match': r200.headers.etag } });
      assert.equal(r304.status, 304);
      const r206 = await reqHttp(port, { path: p, headers: { Range: 'bytes=0-1' } });
      assert.equal(r206.status, 206);
      for (const r of [r200, r304, r206]) assert.equal(r.headers['access-control-allow-origin'], '*', p);
    }
    const rSealed = await reqHttp(port, { path: sealed });
    assert.equal(rSealed.headers['content-security-policy'], pageCsp);

    const rSvg = await reqHttp(port, { path: '/s/icon.svg' });
    assert.equal(rSvg.status, 200);
    assert.equal(
      rSvg.headers['content-security-policy'],
      "default-src 'none'; style-src 'unsafe-inline'; sandbox",
    );

    const rOp = await reqHttp(port, { path: '/s/' });
    assert.equal(rOp.status, 200);
    assert.equal(rOp.headers['content-security-policy'], undefined);
    assert.equal(rOp.headers['x-content-type-options'], 'nosniff');
    assert.equal(rOp.headers['x-frame-options'], 'SAMEORIGIN');
  } finally {
    await gw.close();
    cleanup();
  }
});

test('page_sandbox sets what a page of an untrusted zone may do', async () => {
  const fakeRpc = {
    async fileStat(_node, p) { return { remote: p, size: 1, pricePerKb: 0, modifiedUs: 1000000 }; },
    async fileGet(_node, params) {
      fs.writeFileSync(params.out_path, 'x');
      return { remote: params.path, size: 1, pricePerKb: 0, modifiedUs: 1000000 };
    },
    async close() {},
  };
  for (const [words, csp] of [['', 'sandbox'], ['allow-forms', 'sandbox allow-forms']]) {
    const { cfg, cleanup } = makeTemp({ page_sandbox: words });
    const gw = createGateway(cfg, { rpc: fakeRpc, log: () => {} });
    const { port } = await gw.listen();
    try {
      const page = await reqHttp(port, { path: '/p/a.html' });
      assert.equal(page.headers['content-security-policy'], csp);
    } finally {
      await gw.close();
      cleanup();
    }
  }
});

test('bounded disk LRU evicts oldest unused entries and background revalidation honors hard timeout', async (t) => {
  t.mock.timers.enable();
  const { cfg, dir, cleanup } = makeTemp();
  let fakeNow = 1000;
  let hangRevalidate = false;
  const blobs = {
    '/p/a.bin': Buffer.alloc(600, 1),
    '/p/b.bin': Buffer.alloc(600, 2),
    '/p/c.bin': Buffer.alloc(600, 3),
  };

  const fakeRpc = {
    async fileStat(_node, p) {
      if (hangRevalidate) return new Promise(() => {});
      const b = blobs[p];
      if (!b) throw new RpcError('FILE_NOT_FOUND', 'missing', true);
      return { remote: p, size: b.length, pricePerKb: 0, modifiedUs: 1000 };
    },
    async fileGet(_node, params) {
      fs.writeFileSync(params.out_path, blobs[params.path]);
      return { remote: params.path, size: blobs[params.path].length, pricePerKb: 0, modifiedUs: 1000 };
    },
  };

  const resolver = new NodeResolver({ node: cfg.node, rpc: fakeRpc, now: () => fakeNow });
  const cache = new FileCache({
    cacheDir: dir,
    cacheMb: 1,
    untrustedMaxFileBytes: 1000,
    resolver,
    rpc: fakeRpc,
    now: () => fakeNow,
    revalidateTtlMs: 50,
    revalidateTimeoutMs: 60,
    log: () => {},
  });
  cache.maxBytes = 1300;

  try {
    assert.equal((await cache.get('/p/a.bin')).ok, true);
    fakeNow += 10;
    assert.equal((await cache.get('/p/b.bin')).ok, true);
    fakeNow += 10;
    assert.equal((await cache.get('/p/a.bin')).cacheHit, true);
    fakeNow += 10;
    assert.equal((await cache.get('/p/c.bin')).ok, true);

    assert.equal(cache.entries.has('/p/a.bin'), true);
    assert.equal(cache.entries.has('/p/c.bin'), true);
    assert.equal(cache.entries.has('/p/b.bin'), false);
    assert.equal(cache.totalBytes, 1200);

    fakeNow += 1000;
    hangRevalidate = true;
    const hit = await cache.get('/p/a.bin');
    assert.equal(hit.ok, true);
    t.mock.timers.tick(59);
    await turn();
    assert.equal(cache.revalidating.has('/p/a.bin'), true);
    t.mock.timers.tick(1);
    await turn();
    assert.equal(cache.revalidating.has('/p/a.bin'), false);
  } finally {
    cache.close();
    cleanup();
  }
});

test('single-node 404 wording and unreachable backend 502 handling', async () => {
  const { cfg, cleanup } = makeTemp();
  let unreachable = false;

  const fakeRpc = {
    async fileStat(node) {
      assert.equal(node, '127.0.0.1:53830');
      if (unreachable) throw new RpcError('RPC_ERROR', 'connection refused', true);
      throw new RpcError('FILE_NOT_FOUND', 'missing', true);
    },
    async close() {},
  };

  const gw = createGateway(cfg, { rpc: fakeRpc, log: () => {} });
  const { port } = await gw.listen();
  try {
    const r404 = await reqHttp(port, { path: '/p/missing-one.txt' });
    assert.equal(r404.status, 404);
    assert.match(r404.body.toString(), /not found on the CES node\./);

    unreachable = true;
    const r502 = await reqHttp(port, { path: '/p/down-file.txt' });
    assert.equal(r502.status, 502);
  } finally {
    await gw.close();
    cleanup();
  }
});

test('a visitor that leaves during a cold fetch leaves no open file behind', async () => {
  const { cfg, dir, cleanup } = makeTemp();
  const body = Buffer.alloc(200 * 1024, 7);
  let releaseFetch;
  const fetchGate = new Promise((r) => { releaseFetch = r; });
  const fakeRpc = {
    async fileStat(_node, p) {
      return { remote: p, size: body.length, pricePerKb: 0, modifiedUs: 1000000 };
    },
    async fileGet(_node, params) {
      await fetchGate;
      fs.writeFileSync(params.out_path, body);
      return { remote: params.path, size: body.length, pricePerKb: 0, modifiedUs: 1000000 };
    },
    async close() {},
  };
  const gw = createGateway(cfg, { rpc: fakeRpc, log: () => {} });
  const { port } = await gw.listen();
  const openInCache = () => fs.readdirSync('/proc/self/fd').filter((n) => {
    try { return fs.readlinkSync(`/proc/self/fd/${n}`).startsWith(dir); } catch { return false; }
  }).length;
  try {
    const allLeft = new Promise((resolve) => {
      let here = 0;
      gw.server.on('request', (_req, res) => {
        here++;
        res.on('close', () => { if (--here === 0) resolve(); });
      });
    });
    const allCame = requests(gw, 5);
    const reqs = Array.from({ length: 5 }, () => {
      const r = http.get({ host: '127.0.0.1', port, path: '/p/photo.bin' });
      r.on('error', () => {});
      return r;
    });
    await allCame;
    for (const r of reqs) r.destroy();
    await allLeft;
    releaseFetch();
    await turn();
    assert.equal(openInCache(), 0, 'each request that left must not keep the file open');

    // A visitor who stays still gets the file.
    const ok = await reqHttp(port, { path: '/p/photo.bin' });
    assert.equal(ok.status, 200);
    assert.equal(ok.body.length, body.length);
  } finally {
    await gw.close();
    cleanup();
  }
});

test('a missing sealed file or head is one question to the server, with no index.html', async () => {
  const { cfg, cleanup } = makeTemp();
  const asked = [];
  const fakeRpc = {
    async fileStat(_node, p) {
      asked.push(p);
      throw new RpcError('FILE_NOT_FOUND', 'missing', true);
    },
    async close() {},
  };
  const gw = createGateway(cfg, { rpc: fakeRpc, log: () => {} });
  const { port } = await gw.listen();
  const paths = [`/c/${'ab'.repeat(32)}`, `/k/${'ab'.repeat(32)}/site`];
  try {
    for (const p of paths) assert.equal((await reqHttp(port, { path: p })).status, 404);
    assert.deepEqual(asked, paths);
    assert.equal((await reqHttp(port, { path: '/p/site' })).status, 404);
    assert.deepEqual(asked.slice(2), ['/p/site', '/p/site/index.html']);
  } finally {
    await gw.close();
    cleanup();
  }
});

test('a file in quarantine leaves the cache, also when the server names the quarantine', async () => {
  const { cfg, dir, cleanup } = makeTemp();
  const casPath = `/c/${'ab'.repeat(32)}`;
  let fakeNow = 1000;
  let quarantined = false;
  const fakeRpc = {
    async fileStat(_node, p) {
      if (quarantined) throw new RpcError('QUARANTINED', 'file_stat: CES_ERROR_QUARANTINED', true);
      return { remote: p, size: 3, pricePerKb: 0, modifiedUs: 1000000 };
    },
    async fileGet(_node, params) {
      if (quarantined) throw new RpcError('QUARANTINED', 'file_get: CES_ERROR_QUARANTINED', true);
      fs.writeFileSync(params.out_path, 'bad');
      return { remote: params.path, size: 3, pricePerKb: 0, modifiedUs: 1000000 };
    },
    async close() {},
  };
  const resolver = new NodeResolver({ node: cfg.node, rpc: fakeRpc, now: () => fakeNow });
  const fileCache = new FileCache({
    cacheDir: dir, cacheMb: 1, resolver, rpc: fakeRpc, now: () => fakeNow, revalidateTtlMs: 100, log: () => {},
  });
  const gw = createGateway(cfg, { rpc: fakeRpc, resolver, fileCache, log: () => {} });
  const { port } = await gw.listen();
  try {
    assert.equal((await reqHttp(port, { path: casPath })).status, 200);

    quarantined = true;
    fakeNow += 500;
    await reqHttp(port, { path: casPath });          // starts the question to the server, which answers at once
    assert.equal((await reqHttp(port, { path: casPath })).status, 404);

    // With no copy the answer is 404 too, and not "Could not reach CES backend".
    assert.equal((await reqHttp(port, { path: `/c/${'cd'.repeat(32)}` })).status, 404);
  } finally {
    await gw.close();
    cleanup();
  }
});

test('a file of an untrusted zone is not served as a service worker', async () => {
  const { cfg, cleanup } = makeTemp();
  const body = Buffer.from('self.onfetch = () => {};');
  const fakeRpc = {
    async fileStat(_node, p) { return { remote: p, size: body.length, pricePerKb: 0, modifiedUs: 1000000 }; },
    async fileGet(_node, params) {
      fs.writeFileSync(params.out_path, body);
      return { remote: params.path, size: body.length, pricePerKb: 0, modifiedUs: 1000000 };
    },
    async close() {},
  };
  const gw = createGateway(cfg, { rpc: fakeRpc, log: () => {} });
  const { port } = await gw.listen();
  const worker = { 'Service-Worker': 'script' };
  try {
    assert.equal((await reqHttp(port, { path: '/p/sw.js' })).status, 200);
    assert.equal((await reqHttp(port, { path: '/p/sw.js', headers: worker })).status, 403);
    assert.equal((await reqHttp(port, { path: '/s/sw.js', headers: worker })).status, 200);
  } finally {
    await gw.close();
    cleanup();
  }
});

test('an update gets the time of a first copy, and a file that grew over the limit loses its old copy', async () => {
  const { cfg, dir, cleanup } = makeTemp();
  let fakeNow = 1000;
  let size = 10;
  let version = 1;
  const timeouts = [];
  const fakeRpc = {
    async fileStat(_node, p) { return { remote: p, size, pricePerKb: 0, modifiedUs: version * 1000000 }; },
    async fileGet(_node, params, opts) {
      timeouts.push(opts.timeoutMs);
      fs.writeFileSync(params.out_path, Buffer.alloc(size, version));
      return { remote: params.path, size, pricePerKb: 0, modifiedUs: version * 1000000 };
    },
    async close() {},
  };
  const resolver = new NodeResolver({ node: cfg.node, rpc: fakeRpc, now: () => fakeNow });
  const cache = new FileCache({
    cacheDir: dir, cacheMb: 1, untrustedMaxFileBytes: 1000, resolver, rpc: fakeRpc,
    now: () => fakeNow, revalidateTtlMs: 50, revalidateTimeoutMs: 100, fetchTimeoutMs: 6000, log: () => {},
  });
  const update = async () => {
    fakeNow += 10_000;
    await cache.get('/p/x.bin');
    await turn();
  };
  try {
    assert.equal((await cache.get('/p/x.bin')).ok, true);
    version = 2;
    await update();
    assert.deepEqual(timeouts, [6000, 6000], 'the update needs as long as the first copy');
    assert.equal(cache.entries.get('/p/x.bin').modifiedUs, 2000000);

    version = 3;
    size = 5000;
    await update();
    assert.equal(cache.entries.has('/p/x.bin'), false, 'the copy of the old version must go');
    assert.equal((await cache.get('/p/x.bin')).kind, 'too_large');
  } finally {
    cache.close();
    cleanup();
  }
});

test('the cache counts the files on the disk, not only their content', async () => {
  const { cfg, dir, cleanup } = makeTemp();
  const fakeRpc = {
    async fileStat(_node, p) { return { remote: p, size: 1, pricePerKb: 0, modifiedUs: 1000000 }; },
    async fileGet(_node, params) {
      fs.writeFileSync(params.out_path, 'x');
      return { remote: params.path, size: 1, pricePerKb: 0, modifiedUs: 1000000 };
    },
    async close() {},
  };
  const resolver = new NodeResolver({ node: cfg.node, rpc: fakeRpc });
  const cache = new FileCache({ cacheDir: dir, cacheMb: 1, resolver, rpc: fakeRpc, log: () => {} });
  try {
    for (let i = 0; i < 300; i++) assert.equal((await cache.get(`/p/${i}`)).ok, true);
    // 1 MB of disk is 256 blocks of 4 KB, and an entry takes two.
    assert.ok(cache.entries.size <= 128, `${cache.entries.size} entries in a cache of 1 MB`);
    assert.ok(fs.readdirSync(path.join(dir, 'blobs')).length <= 256);
    assert.equal(cache.entries.has('/p/299'), true, 'the newest file stays');
  } finally {
    cache.close();
    cleanup();
  }
});

test('a page with 150 new files comes up complete', async () => {
  const { cfg, dir, cleanup } = makeTemp();
  // This `cesh rpc` answers no lookup before the line "free", so all files wait at one time.
  cfg.cesh = path.join(dir, 'fake-cesh.mjs');
  fs.writeFileSync(cfg.cesh, `#!/usr/bin/env node
import fs from 'node:fs';
import readline from 'node:readline';
let free;
const freed = new Promise((r) => { free = r; });
readline.createInterface({ input: process.stdin }).on('line', async (line) => {
  const { id, method, params } = JSON.parse(line);
  if (method === 'free') return free();
  if (method === 'file_stat') await freed;
  if (method === 'file_get') fs.writeFileSync(params.out_path, 'x');
  const result = { remote: params.path, size: 1, pricePerKb: 0, modifiedUs: 1000000 };
  process.stdout.write(JSON.stringify({ id, ok: true, result }) + '\\n');
  if (method === 'shutdown') process.exit(0);
});
`, { mode: 0o755 });
  const gw = createGateway(cfg, { log: () => {} });
  const { port } = await gw.listen();
  try {
    const allCame = requests(gw, 150);
    const page = Array.from({ length: 150 }, (_, i) => reqHttp(port, { path: `/p/trip/${i}.jpg` }));
    await allCame;
    gw.rpc.lookup.child.stdin.write('{"method":"free"}\n');
    const got = await Promise.all(page);
    assert.deepEqual(got.map((r) => r.status), Array(150).fill(200));
  } finally {
    await gw.close();
    cleanup();
  }
});

test('the updates of many old copies leave room for a new file', async () => {
  const { cfg, dir, cleanup } = makeTemp();
  let fakeNow = 1000;
  let held = null;       // the lookups wait for it
  let running = 0;
  const fakeRpc = {
    async fileStat(_node, p) {
      running++;
      await held;
      running--;
      return { remote: p, size: 1, pricePerKb: 0, modifiedUs: 1000000 };
    },
    async fileGet(_node, params) {
      fs.writeFileSync(params.out_path, 'x');
      return { remote: params.path, size: 1, pricePerKb: 0, modifiedUs: 1000000 };
    },
  };
  const resolver = new NodeResolver({ node: cfg.node, rpc: fakeRpc, now: () => fakeNow });
  const cache = new FileCache({
    cacheDir: dir, cacheMb: 1, resolver, rpc: fakeRpc, now: () => fakeNow, revalidateTtlMs: 50, log: () => {},
  });
  const photos = Array.from({ length: 10 }, (_, i) => `/p/${i}.jpg`);
  try {
    for (const p of photos) assert.equal((await cache.get(p)).ok, true);
    fakeNow += 1000;
    let release;
    held = new Promise((r) => { release = r; });
    for (const p of photos) assert.equal((await cache.get(p)).cacheHit, true);
    await turn();
    assert.equal(running, 4, 'only some updates run at one time');
    release();
    await turn();
    for (const p of photos) assert.equal(cache.entries.get(p).fetchedMs, fakeNow, `${p} is up to date`);
  } finally {
    cache.close();
    cleanup();
  }
});

test('a copy that nobody checked for a day is checked before a visitor gets it', async () => {
  const { cfg, dir, cleanup } = makeTemp();
  const DAY = 24 * 3600 * 1000;
  let fakeNow = DAY;
  let server = 'v1'; // the file on the server. null: deleted. 'down': no answer.
  let hangs = null;  // a server that does not even say that it is down
  const stat = () => {
    if (server === 'down') throw new RpcError('UNREACHABLE', 'no reply', true);
    if (server === null) throw new RpcError('FILE_NOT_FOUND', 'missing', true);
    return { size: 2, pricePerKb: 0, modifiedUs: Number(server[1]) * 1000000 };
  };
  const fakeRpc = {
    async fileStat() {
      if (hangs) await hangs;
      return stat();
    },
    async fileGet(_node, params) {
      const got = stat();
      fs.writeFileSync(params.out_path, server);
      return got;
    },
    async close() {},
  };
  const now = () => fakeNow;
  const resolver = new NodeResolver({ node: cfg.node, rpc: fakeRpc, now });
  const fileCache = new FileCache({ cacheDir: dir, cacheMb: 1, resolver, rpc: fakeRpc, now, log: () => {} });
  const gw = createGateway(cfg, { rpc: fakeRpc, resolver, fileCache, log: () => {} });
  const { port } = await gw.listen();
  const open = async (p) => {
    const r = await reqHttp(port, { path: p });
    return r.status === 200 ? r.body.toString() : r.status;
  };
  const openTheNextDay = () => {
    fakeNow += DAY;
    return open('/p/page.txt');
  };
  try {
    assert.equal(await openTheNextDay(), 'v1');
    server = 'v2';
    assert.equal(await openTheNextDay(), 'v2');
    assert.equal(await open('/p/style.txt'), 'v2');
    server = 'down';
    assert.equal(await openTheNextDay(), 'v2', 'with no answer the old copy is still good');
    let answer;
    hangs = new Promise((r) => { answer = r; });
    assert.equal(await open('/p/style.txt'), 'v2', 'only the first file waits for a server that is down');
    hangs = null;
    answer();
    server = null;
    assert.equal(await openTheNextDay(), 404);
  } finally {
    await gw.close();
    cleanup();
  }
});
