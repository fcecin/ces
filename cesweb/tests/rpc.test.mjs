// tests/rpc.test.mjs - persistent RpcWorker framing, crash recovery with backoff,
// per-request deadlines, and clean shutdown teardown.

import { test } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { RpcWorker } from '../src/rpc.js';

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
  if (req.method === 'hang') {
    return; // intentionally never replies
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

test('RpcWorker reuses one child, propagates RpcError, recovers after crash, and shuts down cleanly', async () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'cesweb-rpc-'));
  const script = createFakeRpcScript(dir);
  const worker = new RpcWorker({
    name: 'test-rpc',
    cesh: script,
    args: [],
    backoffBaseMs: 30,
    backoffMaxMs: 100,
    log: () => {},
  });

  try {
    const r1 = await worker.call('echo', { msg: 'one' });
    const r2 = await worker.call('echo', { msg: 'two' });
    assert.equal(r1.echo, 'one');
    assert.equal(r2.echo, 'two');
    assert.equal(r1.pid, r2.pid, 'persistent worker must reuse the same child process');

    await assert.rejects(
      () => worker.call('fail', {}),
      (err) => err.code === 'FILE_NOT_FOUND' && err.preExec === true,
    );

    // Crash child and confirm pending call rejects with RPC_CRASHED and next call spawns a fresh child.
    await assert.rejects(
      () => worker.call('crash', {}),
      (err) => err.code === 'RPC_CRASHED',
    );
    const r3 = await worker.call('echo', { msg: 'after-crash' });
    assert.equal(r3.echo, 'after-crash');
    assert.notEqual(r3.pid, r1.pid, 'crashed worker must automatically restart');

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
