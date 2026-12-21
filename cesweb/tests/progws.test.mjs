// tests/progws.test.mjs - hardened WebSocket bridge tests:
// pre-resolve + singleflight wake coalescing, text+binary framing,
// bounded pending queue, and SIGTERM -> SIGKILL teardown escalation.

import { test } from 'node:test';
import assert from 'node:assert/strict';
import { EventEmitter } from 'node:events';
import { spawn } from 'node:child_process';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { WebSocket } from 'ws';
import { validateConfig } from '../src/config.js';
import { MeshResolver } from '../src/mesh.js';
import { ProgWsManager } from '../src/progws.js';
import { ServiceProxy } from '../src/service_proxy.js';
import { createGateway } from '../src/server.js';

// Tiny fake `cesh dial` script speaking the [u32 BE len][payload] WS frame wire protocol.
function createFakeDialScript(dir, mode = 'echo') {
  const scriptPath = path.join(dir, `fake-dial-${mode}.mjs`);
  let code;
  if (mode === 'echo') {
    code = `#!/usr/bin/env node
let buf = Buffer.alloc(0);
let frameIndex = 0;
function send(payload) {
  const hdr = Buffer.allocUnsafe(4);
  hdr.writeUInt32BE(payload.length, 0);
  process.stdout.write(Buffer.concat([hdr, payload]));
}
process.stderr.write('dial connected\\n');
process.stdin.on('data', (d) => {
  buf = Buffer.concat([buf, d]);
  while (buf.length >= 4) {
    const len = buf.readUInt32BE(0);
    if (buf.length < 4 + len) break;
    const payload = buf.subarray(4, 4 + len);
    buf = buf.subarray(4 + len);
    if (frameIndex === 0) {
      const firstLine = payload.toString('utf8').split('\\r\\n')[0];
      send(Buffer.from('hs:' + firstLine, 'utf8'));
    } else {
      send(payload);
    }
    frameIndex++;
  }
});
process.stdin.on('end', () => process.exit(0));
`;
  } else {
    // Ignores SIGTERM to test SIGTERM -> SIGKILL escalation.
    code = `#!/usr/bin/env node
process.on('SIGTERM', () => {
  process.stderr.write('ignored SIGTERM\\n');
});
setInterval(() => {}, 1000);
`;
  }
  fs.writeFileSync(scriptPath, code, { mode: 0o755 });
  return scriptPath;
}

function makeTemp(overrides = {}) {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'cesweb-ws-'));
  const cfg = validateConfig({
    listen: '127.0.0.1:0',
    cache_dir: dir,
    nodes: ['127.0.0.1:53830'],
    ...overrides,
  });
  return { cfg, dir, cleanup: () => fs.rmSync(dir, { recursive: true, force: true }) };
}

test('WS pre-resolves, wake-coalesces once, and preserves both text and binary frames across /@user/app and /service/', async () => {
  const { cfg, dir, cleanup } = makeTemp({ service_domain: 'svc.example.org' });
  const fakeDial = createFakeDialScript(dir, 'echo');
  const aliceHex = 'aa'.repeat(32);
  let state = 'hibernated';
  let startCalls = 0;

  const fakeRpc = {
    async ping() { return { status: 'ok', rpcPort: 53831, serverPublicKey: 'bb'.repeat(32) }; },
    async keynameResolve(_n, u) { return u === 'alice' ? { found: true, key: aliceHex } : { found: false, key: '' }; },
    async serviceResolve(_n, target) {
      if (target === 'missing') return { exists: false };
      if (target === 'starved') {
        return { exists: true, isService: true, state: 'hibernated', canWake: false, path: '/p/starved' };
      }
      return {
        exists: true,
        isService: true,
        state,
        canWake: true,
        acceptsConn: state === 'online',
        path: target,
      };
    },
    async serviceStart() {
      startCalls++;
      await new Promise((r) => setTimeout(r, 30));
      state = 'online';
      return { pid: 99 };
    },
    async close() {},
  };

  const mesh = new MeshResolver({ nodes: cfg.nodes, rpc: fakeRpc });
  const serviceProxy = new ServiceProxy({ config: cfg, mesh, rpc: fakeRpc });
  const progWs = new ProgWsManager({
    cesh: fakeDial,
    mesh,
    serviceProxy,
    log: () => {},
  });
  const gw = createGateway(cfg, { rpc: fakeRpc, mesh, serviceProxy, progWs, log: () => {} });
  const { port } = await gw.listen();

  try {
    // 1. Pre-upgrade truth gate rejects missing (404) and starved (402) without opening WS.
    for (const [badPath, expectedStatus] of [['/service/missing/', 404], ['/service/starved/', 402]]) {
      const code = await new Promise((resolve) => {
        const ws = new WebSocket(`ws://127.0.0.1:${port}${badPath}`);
        ws.on('unexpected-response', (_req, res) => resolve(res.statusCode));
        ws.on('open', () => { ws.close(); resolve(101); });
        ws.on('error', () => {});
      });
      assert.equal(code, expectedStatus);
    }

    // 2. Concurrent upgrades to hibernated /@alice/chat/ws trigger EXACTLY 1 wake.
    const openClient = (urlPath, headers = {}) => new Promise((resolve, reject) => {
      const ws = new WebSocket(`ws://127.0.0.1:${port}${urlPath}`, { headers });
      const msgs = [];
      ws.on('message', (data, isBinary) => msgs.push({ data, isBinary }));
      ws.on('open', () => resolve({ ws, msgs }));
      ws.on('error', reject);
    });

    const [c1, c2] = await Promise.all([
      openClient('/@alice/chat/ws?room=1'),
      openClient('/@alice/chat/ws?room=2'),
    ]);
    assert.equal(startCalls, 1, 'concurrent WS upgrades must coalesce into 1 wake');

    // Send a UTF-8 text frame AND a binary frame with non-UTF-8 + NUL bytes.
    const binPayload = Buffer.from([0x00, 0x01, 0xde, 0xad, 0xbe, 0xef]);
    c1.ws.send('hello-utf8');
    c1.ws.send(binPayload);

    const waitFor = async (pred, ms = 3000) => {
      const t0 = Date.now();
      while (!pred()) {
        if (Date.now() - t0 > ms) throw new Error('timed out waiting for WS messages');
        await new Promise((r) => setTimeout(r, 15));
      }
    };

    await waitFor(() => c1.msgs.length >= 3);
    assert.equal(c1.msgs[0].isBinary, false);
    assert.equal(c1.msgs[0].data.toString('utf8'), 'hs:GET /ws?room=1 HTTP/1.1');

    assert.equal(c1.msgs[1].isBinary, false);
    assert.equal(c1.msgs[1].data.toString('utf8'), 'hello-utf8');

    assert.equal(c1.msgs[2].isBinary, true);
    assert.deepEqual(Buffer.from(c1.msgs[2].data), binPayload);

    // 3. Subdomain WS upgrade works cleanly too.
    const cSub = await openClient('/live', { Host: 'blog-2026.svc.example.org' });
    await waitFor(() => cSub.msgs.length >= 1);
    assert.equal(cSub.msgs[0].data.toString('utf8'), 'hs:GET /live HTTP/1.1');

    c1.ws.close();
    c2.ws.close();
    cSub.ws.close();
  } finally {
    await gw.close();
    cleanup();
  }
});

test('bounded pending queue rejects > 16 frames while spawning and teardown escalates SIGTERM -> SIGKILL', async () => {
  const { cfg, dir, cleanup } = makeTemp();
  const stubChildScript = createFakeDialScript(dir, 'stubborn');

  let releaseResolve;
  const slowResolve = new Promise((r) => { releaseResolve = r; });

  const fakeRpc = {
    async ping() { return { status: 'ok', rpcPort: 53831, serverPublicKey: 'bb'.repeat(32) }; },
    async serviceResolve() {
      await slowResolve;
      return { exists: true, isService: true, state: 'online', acceptsConn: true, canWake: true, path: '/p/s' };
    },
  };
  const mesh = new MeshResolver({ nodes: cfg.nodes, rpc: fakeRpc });
  const mgr = new ProgWsManager({
    cesh: stubChildScript,
    mesh,
    maxPendingFrames: 16,
    maxPendingBytes: 256 * 1024,
    killGraceMs: 120,
    log: () => {},
  });

  try {
    // 1. Bounded pending queue: 17th message while spawn is awaiting resolve closes the socket.
    const fakeWs = new EventEmitter();
    let closed = false;
    fakeWs.close = () => { closed = true; };
    fakeWs.send = () => {};
    fakeWs.bufferedAmount = 0;

    mgr.handle(fakeWs, { route: { kind: 'service', target: 's', subpath: '/' }, handshake: 'GET / HTTP/1.1\r\n\r\n' }, { ip: '1.2.3.4' });
    for (let i = 0; i < 16; i++) fakeWs.emit('message', Buffer.from(`m${i}`), false);
    assert.equal(closed, false, '16 pending frames must fit');
    fakeWs.emit('message', Buffer.from('overflow'), false);
    assert.equal(closed, true, '17th pending frame must close session');
    releaseResolve();

    // 2. SIGTERM -> SIGKILL escalation when dial child ignores SIGTERM.
    let spawnedChild = null;
    const mgrKill = new ProgWsManager({
      cesh: stubChildScript,
      mesh,
      killGraceMs: 120,
      spawnFn: (cmd, args, opts) => {
        spawnedChild = spawn(cmd, args, opts);
        return spawnedChild;
      },
      log: () => {},
    });
    const ws2 = new EventEmitter();
    ws2.close = () => {};
    ws2.send = () => {};
    ws2.bufferedAmount = 0;

    mgrKill.handle(ws2, {
      node: '127.0.0.1:53830',
      rpcPort: 53831,
      serverKey: 'bb'.repeat(32),
      dialTarget: '/p/s',
      handshake: 'GET / HTTP/1.1\r\n\r\n',
    }, { ip: '1.2.3.5' });

    // Wait briefly so stubborn child installs its SIGTERM trap.
    await new Promise((r) => setTimeout(r, 150));
    assert.ok(spawnedChild && spawnedChild.exitCode === null);

    const exitSig = new Promise((resolve) => {
      spawnedChild.once('exit', (_code, sig) => resolve(sig));
    });
    mgrKill.stop();
    const sig = await exitSig;
    assert.equal(sig, 'SIGKILL', 'child ignoring SIGTERM must be escalated to SIGKILL');
  } finally {
    mgr.stop();
    cleanup();
  }
});
