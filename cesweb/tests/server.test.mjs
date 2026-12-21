// Black-box test of the HTTP responder: spawn the real src/server.js as a
// subprocess wired to the fake cesh, and drive it over HTTP. Proves the wiring
// end to end — sitrep-then-content, Range serving, the status endpoint, and the
// error mappings (404 / 402 / 403 / 400). Run with: node --test

import { test, before, after } from 'node:test';
import assert from 'node:assert/strict';
import { spawn } from 'node:child_process';
import fs from 'node:fs';
import path from 'node:path';
import { tmpDir, writeFixture, SERVER, FAKECESH, sleep } from './util.mjs';

let child, base;

before(async () => {
  const cache = tmpDir();
  const fx = writeFixture(cache, {
    ping: { rpcPort: 40000, serverKey: 'ab'.repeat(32) },
    files: {
      '/p/a.txt': { bytes: 'hello world', modifiedUs: 100 },
      '/p/empty.txt': { bytes: '', modifiedUs: 100 },
      '/p/gone.txt': { statError: 'FILE_NOT_FOUND' },
      '/p/poor.bin': { size: 50, getError: 'INSUFFICIENT_BALANCE' },
      '/s/index.html': { bytes: 'catalog', modifiedUs: 1 },
      '/s/blog/index.html': { bytes: '<h1>blog</h1>', modifiedUs: 1 },
    },
    dial: { http: 'HTTP/1.1 200 OK\r\nContent-Type: text/html; charset=utf-8\r\nX-From: lua\r\nConnection: close\r\n\r\n<h1>hello from lua</h1>' },
  });
  child = spawn('node', [SERVER], {
    env: {
      ...process.env,
      FAKECESH_FIXTURE: fx,
      CESWEB_PORT: '0',                 // OS-assigned; we read it back from the log
      CESWEB_BIND: '127.0.0.1',
      CESWEB_CESH: FAKECESH,
      CESWEB_CACHE_DIR: cache,
      CESWEB_DEFAULT_HOST: 'localhost',
      CESWEB_DEFAULT_CES_PORT: '53830',
      CESWEB_ALLOW_HOSTS: 'localhost',
      CESWEB_ALLOW_PRIVATE_HOSTS: '1',   // the harness talks to localhost
      CESWEB_FAIL_TTL_MS: '30',          // failures expire between polls: the error must still show
    },
  });
  const port = await new Promise((resolve, reject) => {
    let buf = '';
    const to = setTimeout(() => reject(new Error('server did not start: ' + buf)), 5000);
    child.stderr.on('data', (d) => {
      buf += d.toString();
      const m = buf.match(/http:\/\/127\.0\.0\.1:(\d+)/);
      if (m) { clearTimeout(to); resolve(parseInt(m[1], 10)); }
    });
  });
  base = `http://127.0.0.1:${port}`;
});

after(() => { if (child) child.kill('SIGKILL'); });

async function get(p, headers, init = {}) {
  const r = await fetch(base + p, { headers, ...init });
  return {
    status: r.status,
    ct: r.headers.get('content-type') || '',
    cr: r.headers.get('content-range'),
    ar: r.headers.get('accept-ranges'),
    loc: r.headers.get('location'),
    body: await r.text(),
  };
}
async function poll(p, until, { timeout = 8000, interval = 50, ...init } = {}) {
  const t0 = Date.now();
  for (;;) {
    const r = await get(p, undefined, init);
    if (until(r)) return r;
    if (Date.now() - t0 > timeout) throw new Error('poll timeout: ' + JSON.stringify(r).slice(0, 200));
    await sleep(interval);
  }
}

test('cold request shows the resolving page (10s client countdown, no stale bytes), then content', async () => {
  const first = await get('/p/a.txt');                 // first hit: host not yet resolved
  assert.equal(first.status, 200);
  assert.match(first.ct, /text\/html/);                // a page, not the file yet
  assert.match(first.body, /Resolving cache entry/);   // the resolving page
  assert.match(first.body, /id=cesweb-cd>10</);        // client-side 10s countdown element
  assert.match(first.body, /location\.reload/);        // retries client-side, not a meta-refresh
  assert.doesNotMatch(first.body, /hello world/);      // never serves stale/partial content
  const ready = await poll('/p/a.txt', (r) => r.ct.includes('text/plain'));
  assert.equal(ready.body, 'hello world');
});

test('warm file serves a byte range (206)', async () => {
  await poll('/p/a.txt', (r) => r.ct.includes('text/plain'));   // ensure warm
  const r = await get('/p/a.txt', { Range: 'bytes=0-4' });
  assert.equal(r.status, 206);
  assert.equal(r.cr, 'bytes 0-4/11');
  assert.equal(r.ar, 'bytes');
  assert.equal(r.body, 'hello');
});

test('an empty file serves 200 with length 0, and 416 for a byte range', async () => {
  await poll('/p/empty.txt', (r) => r.ct.includes('text/plain'));
  for (const method of ['GET', 'HEAD']) {
    const r = await fetch(base + '/p/empty.txt', { method });
    assert.equal(r.status, 200, method);
    assert.equal(r.headers.get('content-length'), '0', method);
    assert.equal(await r.text(), '', method);
  }
  for (const range of ['bytes=0-', 'bytes=0-4', 'bytes=-5']) {
    const r = await get('/p/empty.txt', { Range: range });
    assert.equal(r.status, 416, range);
    assert.equal(r.cr, 'bytes */0', range);
    assert.equal(r.body, '', range);
  }
});

test('status endpoint reports engine state as JSON (at /status)', async () => {
  const r = await get('/status');
  assert.equal(r.status, 200);
  assert.match(r.ct, /application\/json/);
  const j = JSON.parse(r.body);
  assert.ok(Array.isArray(j.items));                          // live-only; cache itself is not enumerated
  assert.ok(typeof j.freeBytes === 'number' && typeof j.hits === 'number');
  const old = await get('/__cesweb/status');     // moved off the old gateway-internal prefix
  assert.notEqual(old.status, 200);
});

test('missing file → 404', async () => {
  const r = await poll('/p/gone.txt', (x) => x.status === 404);
  assert.equal(r.status, 404);
});

// A directory URL must land on its index.html, and via a REDIRECT: serving it
// under the slashless URL would resolve the page's relative links one level up.
test('a directory → 301 to the trailing slash → index.html', async () => {
  const r = await poll('/s/blog', (x) => x.status !== 200, { redirect: 'manual' });
  assert.equal(r.status, 301);
  assert.equal(r.loc, '/s/blog/');
  const idx = await poll('/s/blog/', (x) => x.body === '<h1>blog</h1>');   // the sitrep page is text/html too
  assert.equal(idx.ct, 'text/html; charset=utf-8');
  const q = await poll('/s/blog?x=1', (x) => x.status === 301, { redirect: 'manual' });  // the query survives
  assert.equal(q.loc, '/s/blog/?x=1');
});

test('a bare zone → 301 to the zone root', async () => {
  const r = await get('/s', undefined, { redirect: 'manual' });
  assert.equal(r.status, 301);
  assert.equal(r.loc, '/s/');
  const idx = await poll('/s/', (x) => x.body === 'catalog');
  assert.equal(idx.body, 'catalog');
});

// The sitrep page reloads on a fixed countdown; a failure must be reported when
// that reload lands, whatever the fail-TTL is. Regression: an expired entry used
// to restart the job, so the reload got another sitrep instead of the error.
test('a slashless path with no index → 404, never a stale sitrep', async () => {
  for (let i = 0; i < 3; i++) {
    const r = await poll('/s/nothinghere', (x) => x.status !== 200, { redirect: 'manual' });
    assert.equal(r.status, 404);
    await sleep(60);                       // outlive the fail TTL, then ask again
  }
});

test('out-of-credits → 402', async () => {
  const r = await poll('/p/poor.bin', (x) => x.status === 402);
  assert.equal(r.status, 402);
});

test('disallowed host → 403', async () => {
  const r = await get('/evil.com/p/a.txt');
  assert.equal(r.status, 403);
});

test('non-zone path → 400', async () => {
  const r = await get('/localhost/notazone');
  assert.equal(r.status, 400);
});

// Program browse (/i/): the gateway dials the instance on its OWN wallet, sends
// an HTTP request, and re-emits the program's HTTP response verbatim (minus
// hop-by-hop headers), never cached. Both the explicit-host and default-host
// (numeric-first-segment) forms reach the same instance; a disallowed host 403s.
test('program browse proxies the program HTTP response, uncached', async () => {
  const r = await fetch(base + '/i/localhost/12345/');
  assert.equal(r.status, 200);
  assert.match(r.headers.get('content-type') || '', /text\/html/);
  assert.equal(r.headers.get('cache-control'), 'no-store');   // live proxy, never cached
  assert.equal(r.headers.get('x-from'), 'lua');               // program headers pass through
  assert.equal(await r.text(), '<h1>hello from lua</h1>');

  const r2 = await fetch(base + '/i/12345');                  // default-host form
  assert.equal(r2.status, 200);
  assert.equal(await r2.text(), '<h1>hello from lua</h1>');

  const bad = await fetch(base + '/i/evil.com/12345');        // not allow-listed
  assert.equal(bad.status, 403);
});

// The /i/ program scope forwards any method + body (unlike the read-only file
// scope, which is GET/HEAD). A POST reaches the program instead of a 405.
test('program browse forwards POST with a body', async () => {
  const r = await fetch(base + '/i/localhost/12345/submit', {
    method: 'POST', headers: { 'content-type': 'application/x-www-form-urlencoded' },
    body: 'name=ada&n=42',
  });
  assert.equal(r.status, 200);
  assert.equal(await r.text(), '<h1>hello from lua</h1>');
});

// The /i/ HTTP path caps concurrency so a bot cannot flood the gateway with
// cesh-dial spawns. Per-IP cap of 1 + a slow dial: a second concurrent request
// from the same address is turned away (429) while the first is in flight.
test('program HTTP path caps concurrent requests per IP', async () => {
  const cache = tmpDir();
  const fx = writeFixture(cache, {
    ping: { rpcPort: 40000, serverKey: 'ab'.repeat(32) },
    dial: { http: 'HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nConnection: close\r\n\r\nok', httpDelayMs: 500 },
  });
  const child = spawn('node', [SERVER], { env: {
    ...process.env, FAKECESH_FIXTURE: fx, CESWEB_PORT: '0', CESWEB_BIND: '127.0.0.1',
    CESWEB_CESH: FAKECESH, CESWEB_CACHE_DIR: cache, CESWEB_DEFAULT_HOST: 'localhost',
    CESWEB_ALLOW_HOSTS: 'localhost', CESWEB_ALLOW_PRIVATE_HOSTS: '1', CESWEB_PROG_MAX_PER_IP: '1',
  } });
  const port = await new Promise((resolve, reject) => {
    let buf = ''; const to = setTimeout(() => reject(new Error('no start: ' + buf)), 5000);
    child.stderr.on('data', (d) => { buf += d.toString(); const m = buf.match(/http:\/\/127\.0\.0\.1:(\d+)/); if (m) { clearTimeout(to); resolve(parseInt(m[1], 10)); } });
  });
  const b = `http://127.0.0.1:${port}`;
  try {
    const first = fetch(b + '/i/localhost/12345/').then((x) => x.status);
    await sleep(80);                                     // first now holds the per-IP slot
    const second = await fetch(b + '/i/localhost/12345/').then((x) => x.status);
    assert.equal(second, 429);                           // capped while the first is in flight
    assert.equal(await first, 200);                      // the first still completes
  } finally { child.kill('SIGKILL'); }
});

// The open `/<ces-host>/<path>` form (a browser pointing the gateway at a CES
// server named in the URL), with NO allowlist — proves the feature end to end:
// a DNS-named server is fetched + served; an IP host is refused at the engine
// (400 badname), not merely by an allowlist.
test('open form: a DNS-named CES host is served; an IP host is refused (400)', async () => {
  const cache = tmpDir();
  const fx = writeFixture(cache, {
    ping: { rpcPort: 40000, serverKey: 'ab'.repeat(32) },
    files: { '/p/a.txt': { bytes: 'open world', modifiedUs: 1 } },
  });
  const child2 = spawn('node', [SERVER], {
    env: {
      ...process.env, FAKECESH_FIXTURE: fx, CESWEB_PORT: '0', CESWEB_BIND: '127.0.0.1',
      CESWEB_CESH: FAKECESH, CESWEB_CACHE_DIR: cache,
      CESWEB_ALLOW_HOSTS: '',               // OPEN: any host the URL names
      CESWEB_ALLOW_PRIVATE_HOSTS: '1',      // the fake cesh stands in for resolution
    },
  });
  const port2 = await new Promise((resolve, reject) => {
    let buf = ''; const to = setTimeout(() => reject(new Error('no start: ' + buf)), 5000);
    child2.stderr.on('data', (d) => { buf += d.toString(); const m = buf.match(/http:\/\/127\.0\.0\.1:(\d+)/); if (m) { clearTimeout(to); resolve(parseInt(m[1], 10)); } });
  });
  const b2 = `http://127.0.0.1:${port2}`;
  const g2 = async (p) => { const r = await fetch(b2 + p); return { status: r.status, ct: r.headers.get('content-type') || '', body: await r.text() }; };
  try {
    const ready = await (async () => {
      const t0 = Date.now();
      for (;;) { const r = await g2('/ok.example/p/a.txt'); if (r.ct.includes('text/plain')) return r; if (Date.now() - t0 > 8000) throw new Error('timeout ' + JSON.stringify(r).slice(0, 120)); await sleep(50); }
    })();
    assert.equal(ready.body, 'open world');                       // DNS-named open fetch works
    assert.ok(fs.existsSync(path.join(cache, 'ok.example', 'p', 'a.txt')), 'cached under the DNS-named tree');
    const ip = await g2('/1.2.3.4/p/a.txt');                      // IP host refused at the engine, not an allowlist
    assert.equal(ip.status, 400);
  } finally { child2.kill('SIGKILL'); }
});

test('whole-word /service/... routes redirect canonically and proxy HTTP into named services', async () => {
  // Bare /service/<name> -> 301 trailing slash
  const r1 = await get('/service/lobby@alice', undefined, { redirect: 'manual' });
  assert.equal(r1.status, 301);
  assert.equal(r1.loc, '/service/lobby@alice/');

  // /service/@alice/lobby -> 301 /service/lobby@alice/
  const r2 = await get('/service/@alice/lobby?k=1', undefined, { redirect: 'manual' });
  assert.equal(r2.status, 301);
  assert.equal(r2.loc, '/service/lobby@alice/?k=1');

  // /service/@coolchat -> 301 /service/coolchat/
  const r3 = await get('/service/@coolchat', undefined, { redirect: 'manual' });
  assert.equal(r3.status, 301);
  assert.equal(r3.loc, '/service/coolchat/');

  // Canonical /service/lobby@alice/ proxies HTTP directly into the service
  const ok1 = await fetch(base + '/service/lobby@alice/');
  assert.equal(ok1.status, 200);
  assert.equal(await ok1.text(), '<h1>hello from lua</h1>');

  // Explicit host + port form /service/localhost-53830/lobby@alice/sub
  const ok2 = await fetch(base + '/service/localhost-53830/lobby@alice/sub');
  assert.equal(ok2.status, 200);
  assert.equal(await ok2.text(), '<h1>hello from lua</h1>');

  // Disallowed host -> 403
  const bad = await fetch(base + '/service/evil.com/lobby@alice/');
  assert.equal(bad.status, 403);

  // CRLF / header injection in subpath -> 404 (never forwarded into upstream HTTP)
  const crlf = await fetch(base + '/service/lobby@alice/x%0d%0aX-Evil:1');
  assert.equal(crlf.status, 404);

  // Leading-dash service target (option injection into cesh) -> 404
  const dash = await fetch(base + '/service/--wallet/');
  assert.equal(dash.status, 404);
});
