// tests/file_cache.test.mjs - instant zero-price static file cache tests.

import { test } from 'node:test';
import assert from 'node:assert/strict';
import http from 'node:http';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { validateConfig } from '../src/config.js';
import { FileCache } from '../src/file_cache.js';
import { MeshResolver } from '../src/mesh.js';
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

function makeTemp(overrides = {}) {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'cesweb-fc-'));
  const cfg = validateConfig({
    listen: '127.0.0.1:0',
    cache_dir: dir,
    nodes: ['127.0.0.1:53830'],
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
    // 1. pricePerKb > 0 rejected on STAT without even calling file_get.
    const r1 = await reqHttp(port, { path: '/p/paid-stat.txt' });
    assert.equal(r1.status, 402);
    assert.match(r1.body.toString(), /Paid File Not Proxied/);
    assert.equal(getCalls, 0);

    // 2. Price raised between STAT and GET: file_get passes max_price_per_kb: 0 and maps PRICE_TOO_HIGH -> 402.
    const r2 = await reqHttp(port, { path: '/p/paid-race.txt' });
    assert.equal(r2.status, 402);
    assert.equal(getCalls, 1);
    assert.equal(lastGetParams.max_price_per_kb, 0);
  } finally {
    await gw.close();
    cleanup();
  }
});

test('inline singleflight cold miss serves real bytes immediately (no sitrep) + ETag/304 + Range/If-Range/206/416 + 0-byte', async () => {
  const { cfg, cleanup } = makeTemp();
  let statCalls = 0;
  let getCalls = 0;
  const modUs = 1700000000_000000;
  const files = {
    '/p/hello.txt': Buffer.from('0123456789abcdefghij'),
    '/p/empty.bin': Buffer.alloc(0),
  };

  const fakeRpc = {
    async fileStat(_node, p) {
      statCalls++;
      const buf = files[p];
      if (!buf) throw new RpcError('FILE_NOT_FOUND', 'not found', true);
      await new Promise((r) => setTimeout(r, 20));
      return { remote: p, size: buf.length, pricePerKb: 0, modifiedUs: modUs };
    },
    async fileGet(_node, params) {
      getCalls++;
      assert.equal(params.max_price_per_kb, 0);
      const buf = files[params.path];
      await new Promise((r) => setTimeout(r, 20));
      fs.writeFileSync(params.out_path, buf);
      return { remote: params.path, size: buf.length, pricePerKb: 0, modifiedUs: modUs, out_path: params.out_path };
    },
    async close() {},
  };

  const gw = createGateway(cfg, { rpc: fakeRpc, log: () => {} });
  const { port } = await gw.listen();
  try {
    // 10 concurrent cold misses -> 1 STAT + 1 GET, all return real bytes immediately.
    const burst = await Promise.all(
      Array.from({ length: 10 }, () => reqHttp(port, { path: '/p/hello.txt' })),
    );
    for (const r of burst) {
      assert.equal(r.status, 200);
      assert.equal(r.body.toString(), '0123456789abcdefghij');
      assert.equal(r.headers['content-type'], 'text/plain; charset=utf-8');
    }
    assert.equal(statCalls, 1);
    assert.equal(getCalls, 1);

    const etag = burst[0].headers.etag;
    const lastMod = burst[0].headers['last-modified'];
    assert.equal(etag, `W/"20-${modUs}"`);
    assert.ok(lastMod);

    // 304 via If-None-Match
    const r304 = await reqHttp(port, { path: '/p/hello.txt', headers: { 'If-None-Match': etag } });
    assert.equal(r304.status, 304);
    assert.equal(r304.body.length, 0);

    // 304 via If-Modified-Since
    const r304ims = await reqHttp(port, { path: '/p/hello.txt', headers: { 'If-Modified-Since': lastMod } });
    assert.equal(r304ims.status, 304);

    // Range 206 + suffix range + 416
    const r206 = await reqHttp(port, { path: '/p/hello.txt', headers: { Range: 'bytes=5-9' } });
    assert.equal(r206.status, 206);
    assert.equal(r206.headers['content-range'], 'bytes 5-9/20');
    assert.equal(r206.body.toString(), '56789');

    const rSuffix = await reqHttp(port, { path: '/p/hello.txt', headers: { Range: 'bytes=-4' } });
    assert.equal(rSuffix.status, 206);
    assert.equal(rSuffix.body.toString(), 'ghij');

    // If-Range with matching Last-Modified -> 206; with mismatched date or weak ETag -> full 200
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

    // 0-byte empty file -> 200 (0 bytes), Range on 0-byte -> 416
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

test('static XSS neutralization: CSP sandbox on untrusted zones & SVG everywhere; trusted /s/ HTML allowed', async () => {
  const { cfg, cleanup } = makeTemp();
  const aliceHex = 'ef'.repeat(32);
  const files = {
    [`/h/${aliceHex}/doc.html`]: Buffer.from('<h1>untrusted</h1>'),
    '/p/site/page.html': Buffer.from('<h1>public</h1>'),
    '/s/index.html': Buffer.from('<h1>operator</h1>'),
    '/s/icon.svg': Buffer.from('<svg xmlns="http://www.w3.org/2000/svg"/>'),
  };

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
    assert.equal(rUser.headers['content-security-policy'], 'sandbox');
    assert.equal(rUser.headers['x-content-type-options'], 'nosniff');

    const rPub = await reqHttp(port, { path: '/p/site/page.html' });
    assert.equal(rPub.status, 200);
    assert.equal(rPub.headers['content-security-policy'], 'sandbox');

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
  } finally {
    await gw.close();
    cleanup();
  }
});

test('bounded disk LRU evicts oldest unused entries and background revalidation honors hard timeout', async () => {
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
      if (hangRevalidate) {
        return new Promise(() => {}); // hangs forever to prove timeout guard!
      }
      const b = blobs[p];
      if (!b) throw new RpcError('FILE_NOT_FOUND', 'missing', true);
      return { remote: p, size: b.length, pricePerKb: 0, modifiedUs: 1000 };
    },
    async fileGet(_node, params) {
      fs.writeFileSync(params.out_path, blobs[params.path]);
      return { remote: params.path, size: blobs[params.path].length, pricePerKb: 0, modifiedUs: 1000 };
    },
  };

  const mesh = new MeshResolver({ nodes: cfg.nodes, rpc: fakeRpc, now: () => fakeNow });
  const cache = new FileCache({
    cacheDir: dir,
    cacheMb: 1,
    mesh,
    rpc: fakeRpc,
    now: () => fakeNow,
    revalidateTtlMs: 50,
    revalidateTimeoutMs: 60,
    log: () => {},
  });
  cache.maxBytes = 1300; // fits 2 x 600B files, forces eviction on 3rd!

  try {
    assert.equal((await cache.get('/p/a.bin')).ok, true);
    fakeNow += 10;
    assert.equal((await cache.get('/p/b.bin')).ok, true);
    fakeNow += 10;
    // Touch a.bin so b.bin becomes the oldest LRU entry.
    assert.equal((await cache.get('/p/a.bin')).cacheHit, true);
    fakeNow += 10;
    assert.equal((await cache.get('/p/c.bin')).ok, true);

    assert.equal(cache.entries.has('/p/a.bin'), true, 'recently used a.bin kept');
    assert.equal(cache.entries.has('/p/c.bin'), true, 'new c.bin kept');
    assert.equal(cache.entries.has('/p/b.bin'), false, 'oldest b.bin evicted');
    assert.equal(cache.totalBytes, 1200);

    // Trigger hanging background revalidation and verify lock clears after revalidateTimeoutMs.
    fakeNow += 1000;
    hangRevalidate = true;
    const hit = await cache.get('/p/a.bin');
    assert.equal(hit.ok, true);
    assert.equal(cache.revalidating.has('/p/a.bin'), true);
    await new Promise((r) => setTimeout(r, 120));
    assert.equal(cache.revalidating.has('/p/a.bin'), false, 'revalidation lock cleared on timeout');
  } finally {
    cleanup();
  }
});

test('fleet file fallback serves static file hosted on a local peer node', async () => {
  const { cfg, cleanup } = makeTemp({
    nodes: ['127.0.0.1:53830', '127.0.0.1:53840'],
  });
  const payload = Buffer.from('from-peer-node');

  const fakeRpc = {
    async fileStat(node, p) {
      if (node === '127.0.0.1:53830') throw new RpcError('FILE_NOT_FOUND', 'not on primary', true);
      if (node === '127.0.0.1:53840' && p === '/p/peer.txt') {
        return { remote: p, size: payload.length, pricePerKb: 0, modifiedUs: 5000 };
      }
      throw new RpcError('FILE_NOT_FOUND', 'missing', true);
    },
    async fileGet(node, params) {
      assert.equal(node, '127.0.0.1:53840');
      fs.writeFileSync(params.out_path, payload);
      return { remote: params.path, size: payload.length, pricePerKb: 0, modifiedUs: 5000 };
    },
    async close() {},
  };

  const gw = createGateway(cfg, { rpc: fakeRpc, log: () => {} });
  const { port } = await gw.listen();
  try {
    const r = await reqHttp(port, { path: '/p/peer.txt' });
    assert.equal(r.status, 200);
    assert.equal(r.body.toString(), 'from-peer-node');
  } finally {
    await gw.close();
    cleanup();
  }
});
