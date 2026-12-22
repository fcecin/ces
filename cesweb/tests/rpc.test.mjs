// tests/rpc.test.mjs - persistent RpcWorker framing, maxPending cap, oversize line
// abort, crash recovery with backoff, and clean shutdown teardown.

import { test } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import http from 'node:http';
import os from 'node:os';
import path from 'node:path';
import { validateConfig } from '../src/config.js';
import { RpcWorker } from '../src/rpc.js';
import { createGateway } from '../src/server.js';

function createFakeRpcScript(dir) {
  const p = path.join(dir, 'fake-rpc.mjs');
  fs.writeFileSync(p, `#!/usr/bin/env node
import readline from 'node:readline';
const rl = readline.createInterface({ input: process.stdin, crlfDelay: Infinity });
rl.on('line', (line) => {
  if (!line.trim()) return;
  const req = JSON.parse(line);
  if (req.method === 'shutdown') {
    process.stdout.write(JSON.stringify({ id: req.id, ok: true, result: {} }) + '\\n');
    process.exit(0);
  }
  if (req.method === 'crash') {
    process.exit(2);
  }
  if (req.method === 'slow') {
    setTimeout(() => {
      process.stdout.write(JSON.stringify({ id: req.id, ok: true, result: { slow: true } }) + '\\n');
    }, 120);
    return;
  }
  if (req.method === 'oversize') {
    process.stdout.write('x'.repeat(2048) + '\\n');
    return;
  }
  if (req.method === 'chunked') {
    const out = JSON.stringify({ id: req.id, ok: true, result: { msg: 'split-ok' } }) + '\\n';
    process.stdout.write(out.slice(0, 10));
    setTimeout(() => process.stdout.write(out.slice(10)), 15);
    return;
  }
  if (req.method === 'fail') {
    process.stdout.write(JSON.stringify({
      id: req.id,
      ok: false,
      error: { code: 'FILE_NOT_FOUND', pre_exec: true, message: 'missing' },
    }) + '\\n');
    return;
  }
  process.stdout.write(JSON.stringify({
    id: req.id,
    ok: true,
    result: { pid: process.pid, echo: req.params.msg || '' },
  }) + '\\n');
});
`, { mode: 0o755 });
  return p;
}

test('RpcWorker reuses child, handles split chunks, enforces maxPending RPC_BUSY, aborts oversize lines, and restarts', async () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'cesweb-rpc-'));
  const script = createFakeRpcScript(dir);
  const worker = new RpcWorker({
    name: 'test-rpc',
    cesh: script,
    args: [],
    backoffBaseMs: 25,
    backoffMaxMs: 100,
    maxPending: 2,
    maxLineBytes: 512,
    log: () => {},
  });

  try {
    const r1 = await worker.call('echo', { msg: 'one' });
    const r2 = await worker.call('chunked', {});
    assert.equal(r1.echo, 'one');
    assert.equal(r2.msg, 'split-ok');

    // maxPending = 2: 3rd concurrent call fails fast with RPC_BUSY instead of deadlocking stdin.
    const s1 = worker.call('slow', {});
    const s2 = worker.call('slow', {});
    await assert.rejects(
      () => worker.call('echo', { msg: 'overflow' }),
      (err) => err.code === 'RPC_BUSY' && err.preExec === true,
    );
    await Promise.all([s1, s2]);

    await assert.rejects(
      () => worker.call('fail', {}),
      (err) => err.code === 'FILE_NOT_FOUND' && err.preExec === true,
    );

    // Oversize stdout line (> maxLineBytes) aborts and restarts worker cleanly.
    await assert.rejects(
      () => worker.call('oversize', {}),
      (err) => err.code === 'RPC_CRASHED',
    );
    const rAfterBig = await worker.call('echo', { msg: 'recovered' });
    assert.equal(rAfterBig.echo, 'recovered');
    assert.notEqual(rAfterBig.pid, r1.pid);

    // Unexpected crash recovers automatically too.
    await assert.rejects(
      () => worker.call('crash', {}),
      (err) => err.code === 'RPC_CRASHED',
    );
    const r3 = await worker.call('echo', { msg: 'after-crash' });
    assert.equal(r3.echo, 'after-crash');
    assert.notEqual(r3.pid, rAfterBig.pid);

    await worker.close();
    await assert.rejects(
      () => worker.call('echo', {}),
      (err) => err.code === 'RPC_CLOSED',
    );
  } finally {
    await worker.close();
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

test('12 open requests to a slow service leave a lane for another service', async () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'cesweb-lanes-'));
  const script = path.join(dir, 'fake-cesh.mjs');
  // As `cesh rpc`: at most 8 lua_http of one key run at a time, and the others wait in line.
  fs.writeFileSync(script, `#!/usr/bin/env node
import readline from 'node:readline';
const out = (o) => process.stdout.write(JSON.stringify(o) + '\\n');
const page = Buffer.from('HTTP/1.1 200 OK\\r\\nContent-Length: 2\\r\\n\\r\\nok').toString('base64');
let running = 0;
const line = [];
function pump() {
  while (running < 8 && line.length) {
    const r = line.shift();
    running++;
    setTimeout(() => {
      running--;
      out({ id: r.id, ok: true, result: { response_b64: page } });
      pump();
    }, r.params.target === '/p/slow' ? 3000 : 5);
  }
}
readline.createInterface({ input: process.stdin }).on('line', (l) => {
  const r = JSON.parse(l);
  if (r.method === 'lua_http') { line.push(r); return pump(); }
  if (r.method === 'service_resolve') {
    return out({ id: r.id, ok: true, result: {
      exists: true, isService: true, state: 'online', acceptsConn: true, canWake: true, path: r.params.target } });
  }
  out({ id: r.id, ok: true, result: {} });
  if (r.method === 'shutdown') process.exit(0);
});
`, { mode: 0o755 });

  const cfg = validateConfig({
    listen: '127.0.0.1:0', cache_dir: path.join(dir, 'cache'), cesh: script, wallet: '/dev/null',
  });
  const gw = createGateway(cfg, { log: () => {} });
  const { port } = await gw.listen();
  const get = (p) => new Promise((resolve, reject) => {
    http.get({ host: '127.0.0.1', port, path: p }, (res) => {
      res.resume();
      res.on('end', () => resolve(res.statusCode));
    }).on('error', reject);
  });
  try {
    const slow = Array.from({ length: 12 }, (_, i) => get(`/service/%2Fp%2Fslow/${i}`));
    await new Promise((r) => setTimeout(r, 400));
    const t0 = Date.now();
    assert.equal(await get('/service/%2Fp%2Ffast/'), 200);
    assert.ok(Date.now() - t0 < 1500, `the fast service waited ${Date.now() - t0} ms for the slow one`);
    await Promise.all(slow);
  } finally {
    await gw.close();
    fs.rmSync(dir, { recursive: true, force: true });
  }
});
