// tests/progws.test.mjs - hardened WebSocket bridge tests:
// pre-resolve + singleflight wake coalescing (owner & NOT_OWNER deferred),
// mid-upgrade ECONNRESET survival, maxPayload rejection, atomic capacity
// reservation (anti-TOCTOU), text+binary framing, bounded pending queue,
// legacy PID verification, and SIGTERM -> SIGKILL teardown escalation.

import { test } from 'node:test';
import assert from 'node:assert/strict';
import { EventEmitter } from 'node:events';
import { spawn } from 'node:child_process';
import fs from 'node:fs';
import http from 'node:http';
import net from 'node:net';
import os from 'node:os';
import path from 'node:path';
import { PassThrough } from 'node:stream';
import { WebSocket } from 'ws';
import { validateConfig } from '../src/config.js';
import { NodeResolver } from '../src/resolver.js';
import { ProgWsManager } from '../src/progws.js';
import { RpcError } from '../src/rpc.js';
import { ServiceProxy } from '../src/service_proxy.js';
import { createGateway } from '../src/server.js';

// The real ones, also in a test that stops the clock.
const { setImmediate, setTimeout } = globalThis;

// One turn of the event loop: each promise that waits for no I/O goes on.
const turn = () => new Promise((resolve) => setImmediate(resolve));

// The arguments of the `n`th `event` from now, one turn after it. The limit only ends a wait that cannot end.
function seen(emitter, event, n = 1) {
  return new Promise((resolve, reject) => {
    setTimeout(() => reject(new Error(`no '${event}' event`)), 30_000).unref();
    emitter.on(event, function count(...args) {
      if (--n > 0) return;
      emitter.off(event, count);
      setImmediate(resolve, args);
    });
  });
}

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
process.stderr.write('ATTACH ok\\n');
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
  } else if (mode === 'fail') {
    code = `#!/usr/bin/env node
let got = '';
process.stdin.on('data', (d) => {
  got += d;
  if (!got.includes('refuse')) return;
  process.stderr.write('attach refused\\n');
  process.exit(1);
});
`;
  } else {
    code = `#!/usr/bin/env node
process.on('SIGTERM', () => {
  process.stderr.write('ignored SIGTERM\\n');
});
process.stderr.write('ready\\n');
setInterval(() => {}, 1000);
`;
  }
  fs.writeFileSync(scriptPath, code, { mode: 0o755 });
  return scriptPath;
}

// A `cesh dial` in this process: what it read goes out at its next tick, and a signal drops the rest.
function createFakeDial() {
  let queue = [];
  const dial = Object.assign(new EventEmitter(), {
    pid: 1,
    exitCode: null,
    signalCode: null,
    stdin: { on() {}, write(d) { queue.push(d); } },
    stdout: new PassThrough(),
    stderr: new PassThrough(),
    sent: '',
    signals: [],
    tick() {
      dial.sent += Buffer.concat(queue).toString('latin1');
      queue = [];
    },
    kill(signal) {
      dial.signals.push(signal);
      queue = [];
    },
  });
  dial.stderr.write('ATTACH ok\n');
  return dial;
}

function makeTemp(overrides = {}) {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'cesweb-ws-'));
  const cfg = validateConfig({
    listen: '127.0.0.1:0',
    cache_dir: dir,
    node: '127.0.0.1:53830',
    ...overrides,
  });
  return { cfg, dir, cleanup: () => fs.rmSync(dir, { recursive: true, force: true }) };
}

test('WS pre-resolves, wake-coalesces once, enforces maxPayload, and preserves text+binary frames across /@user/app and /service/', async () => {
  const { cfg, dir, cleanup } = makeTemp({ service_domain: 'svc.example.org', legacy_pid: true });
  const fakeDial = createFakeDialScript(dir, 'echo');
  const aliceHex = 'aa'.repeat(32);
  let state = 'hibernated';
  let startCalls = 0;
  let bothCame;

  const fakeRpc = {
    async ping() { return { status: 'ok', rpcPort: 53831, serverPublicKey: 'bb'.repeat(32) }; },
    async keynameResolve(_n, u) { return u === 'alice' ? { found: true, key: aliceHex } : { found: false, key: '' }; },
    async computeStat(_n, pid) {
      if (pid !== 42) throw new RpcError('COMPUTE_INSTANCE_NOT_FOUND', 'no such pid', true);
      return { pid };
    },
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
      await bothCame;
      state = 'online';
      return { pid: 99 };
    },
    async close() {},
  };

  const resolver = new NodeResolver({ node: cfg.node, rpc: fakeRpc });
  const serviceProxy = new ServiceProxy({ config: cfg, resolver, rpc: fakeRpc });
  const progWs = new ProgWsManager({
    cesh: fakeDial,
    resolver,
    serviceProxy,
    maxMsg: 1024,
    log: () => {},
  });
  const gw = createGateway(cfg, { rpc: fakeRpc, resolver, serviceProxy, progWs, log: () => {} });
  const { port } = await gw.listen();

  try {
    // 1. Pre-upgrade truth gate rejects missing (404), starved (402), and missing legacy PID (404).
    for (const [badPath, expectedStatus] of [
      ['/service/missing/', 404],
      ['/service/starved/', 402],
      ['/i/99999/', 404],
    ]) {
      const code = await new Promise((resolve) => {
        const ws = new WebSocket(`ws://127.0.0.1:${port}${badPath}`);
        ws.on('unexpected-response', (_req, res) => resolve(res.statusCode));
        ws.on('open', () => { ws.close(); resolve(101); });
        ws.on('error', () => {});
      });
      assert.equal(code, expectedStatus);
    }

    const openClient = (urlPath, headers = {}, protocols = []) => new Promise((resolve, reject) => {
      const ws = new WebSocket(`ws://127.0.0.1:${port}${urlPath}`, protocols, { headers });
      const msgs = [];
      ws.on('message', (data, isBinary) => msgs.push({ data, isBinary }));
      ws.on('open', () => resolve({ ws, msgs }));
      ws.on('error', reject);
    });

    const received = async (c, n) => {
      while (c.msgs.length < n) await seen(c.ws, 'message');
    };

    // 2. Concurrent upgrades to hibernated /@alice/chat/ws trigger EXACTLY 1 wake.
    bothCame = seen(gw.server, 'upgrade', 2);
    const [c1, c2] = await Promise.all([
      openClient('/@alice/chat/ws?room=1'),
      openClient('/@alice/chat/ws?room=2'),
    ]);
    assert.equal(startCalls, 1);

    const binPayload = Buffer.from([0x00, 0x01, 0xde, 0xad, 0xbe, 0xef]);
    c1.ws.send('hello-utf8');
    c1.ws.send(binPayload);

    await received(c1, 3);
    assert.equal(c1.msgs[0].isBinary, false);
    assert.equal(c1.msgs[0].data.toString('utf8'), 'hs:GET /ws?room=1 HTTP/1.1');
    assert.equal(c1.msgs[1].isBinary, false);
    assert.equal(c1.msgs[1].data.toString('utf8'), 'hello-utf8');
    assert.equal(c1.msgs[2].isBinary, true);
    assert.deepEqual(Buffer.from(c1.msgs[2].data), binPayload);

    // 3. WebSocketServer maxPayload enforces hard cap (1024) at frame layer -> close code 1009.
    const cBig = await openClient('/service/blog/big');
    const closeCode = await new Promise((resolve) => {
      cBig.ws.on('close', (code) => resolve(code));
      cBig.ws.on('error', () => {});
      cBig.ws.send(Buffer.alloc(2048, 'A'));
    });
    assert.equal(closeCode, 1009, 'oversize WS frame must be rejected by WebSocketServer maxPayload');

    // 4. Verified legacy PID 42 + subdomain WS upgrades work cleanly.
    const cPid = await openClient('/i/42/live');
    await received(cPid, 1);
    assert.equal(cPid.msgs[0].data.toString('utf8'), 'hs:GET /live HTTP/1.1');

    const cSub = await openClient('/live', { Host: 'blog-2026.svc.example.org' });
    await received(cSub, 1);
    assert.equal(cSub.msgs[0].data.toString('utf8'), 'hs:GET /live HTTP/1.1');

    // An address with no last slash. A WebSocket does not follow a redirect.
    const cNoSlash = await openClient('/service/blog');
    await received(cNoSlash, 1);
    assert.equal(cNoSlash.msgs[0].data.toString('utf8'), 'hs:GET / HTTP/1.1');
    cNoSlash.ws.close();

    // 5. A page that asks for "binary" also gets the bytes that look like text as binary.
    const looksLikeText = Buffer.from([0x08, 0x01]);
    const cBin = await openClient('/service/blog/game', {}, ['binary']);
    cBin.ws.send(looksLikeText);
    await received(cBin, 2);
    assert.deepEqual(cBin.msgs.map((m) => m.isBinary), [true, true]);
    assert.deepEqual(Buffer.from(cBin.msgs[1].data), looksLikeText);

    c1.ws.close();
    c2.ws.close();
    cPid.ws.close();
    cSub.ws.close();
    cBin.ws.close();
  } finally {
    await gw.close();
    cleanup();
  }
});

test('mid-upgrade ECONNRESET survives cleanly and atomic WS reserveSlot prevents TOCTOU race past maxTotal', async () => {
  const { cfg, dir, cleanup } = makeTemp();
  const fakeDial = createFakeDialScript(dir, 'echo');
  let releaseResolve;
  const resolveGate = new Promise((r) => { releaseResolve = r; });

  const fakeRpc = {
    async ping() { return { status: 'ok', rpcPort: 53831, serverPublicKey: 'bb'.repeat(32) }; },
    async serviceResolve(_n, target) {
      if (target === 'slow') await resolveGate;
      return { exists: true, isService: true, state: 'online', acceptsConn: true, canWake: true, path: `/p/${target}` };
    },
    async close() {},
  };

  const resolver = new NodeResolver({ node: cfg.node, rpc: fakeRpc });
  const serviceProxy = new ServiceProxy({ config: cfg, resolver, rpc: fakeRpc });
  const progWs = new ProgWsManager({
    cesh: fakeDial,
    resolver,
    serviceProxy,
    maxTotal: 2,
    maxPerIp: 2,
    log: () => {},
  });
  const gw = createGateway(cfg, { rpc: fakeRpc, resolver, serviceProxy, progWs, log: () => {} });
  const { port } = await gw.listen();

  try {
    // 1. Mid-upgrade abrupt TCP reset (RST / destroy) while prepareTarget awaits MUST NOT crash Node
    // and MUST release the reserved slot cleanly!
    const upgraded = seen(gw.server, 'upgrade');
    const rawSock = net.connect(port, '127.0.0.1', () => {
      rawSock.write(
        'GET /service/slow/ws HTTP/1.1\r\n' +
        'Host: 127.0.0.1\r\n' +
        'Upgrade: websocket\r\n' +
        'Connection: Upgrade\r\n' +
        'Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n' +
        'Sec-WebSocket-Version: 13\r\n\r\n',
      );
    });
    const [, socket] = await upgraded;
    const gone = seen(socket, 'close');
    rawSock.resetAndDestroy ? rawSock.resetAndDestroy() : rawSock.destroy();
    await gone;

    // 2. Concurrent TOCTOU burst: 5 simultaneous upgrades against maxTotal=2 while resolveGate is pending.
    // Atomic reserveSlot guarantees EXACTLY 2 reserve+open (after release) and 3 get 503/429!
    releaseResolve();
    await turn();
    assert.equal(progWs.reservedTotal, 0, 'aborted mid-upgrade slot must be released');

    let gate2Release;
    const gate2 = new Promise((r) => { gate2Release = r; });
    resolver.invalidateAllServices();
    fakeRpc.serviceResolve = async (_n, target) => {
      await gate2;
      return { exists: true, isService: true, state: 'online', acceptsConn: true, canWake: true, path: `/p/${target}` };
    };

    const allCame = seen(gw.server, 'upgrade', 5);
    const attempts = Array.from({ length: 5 }, (_, i) => new Promise((resolve) => {
      const ws = new WebSocket(`ws://127.0.0.1:${port}/service/race-${i}/ws`);
      ws.on('open', () => resolve({ ok: true, ws }));
      ws.on('unexpected-response', (_req, res) => resolve({ ok: false, status: res.statusCode }));
      ws.on('error', () => {});
    }));
    await allCame;
    gate2Release();
    const outcomes = await Promise.all(attempts);
    const opened = outcomes.filter((o) => o.ok);
    const rejected = outcomes.filter((o) => !o.ok);
    assert.equal(opened.length, 2, 'atomic slot reservation must cap concurrent upgrades at maxTotal=2');
    assert.equal(rejected.length, 3);
    for (const o of opened) o.ws.close();
  } finally {
    await gw.close();
    cleanup();
  }
});

test('NOT_OWNER WS wake holds followers behind leader dial and propagates leader failure without stampede', async () => {
  const { cfg, dir, cleanup } = makeTemp();
  const failDial = createFakeDialScript(dir, 'fail');
  let startCalls = 0;

  const fakeRpc = {
    async ping() { return { status: 'ok', rpcPort: 53831, serverPublicKey: 'bb'.repeat(32) }; },
    async serviceResolve() {
      return { exists: true, isService: true, state: 'hibernated', canWake: true, acceptsConn: false, path: '/h/' + '11'.repeat(32) + '/chat' };
    },
    async serviceStart() {
      startCalls++;
      throw new RpcError('NOT_OWNER', 'not owner', true);
    },
    async close() {},
  };

  const resolver = new NodeResolver({ node: cfg.node, rpc: fakeRpc });
  const serviceProxy = new ServiceProxy({ config: cfg, resolver, rpc: fakeRpc });
  const progWs = new ProgWsManager({
    cesh: failDial,
    resolver,
    serviceProxy,
    log: () => {},
  });
  const gw = createGateway(cfg, { rpc: fakeRpc, resolver, serviceProxy, progWs, log: () => {} });
  const { port } = await gw.listen();

  try {
    // Leader upgrades and spawns failDial (exits 1 before attach); follower waiting on deferred wake
    // receives 503 pre-upgrade instead of spawning a second doomed dial!
    const leader = new WebSocket(`ws://127.0.0.1:${port}/service/chat/ws`);
    const pLeader = new Promise((resolve) => {
      leader.on('close', () => resolve('leader-closed'));
      leader.on('unexpected-response', (_req, res) => resolve(`leader-${res.statusCode}`));
      leader.on('error', () => {});
    });
    await seen(leader, 'open');
    const followerCame = seen(gw.server, 'upgrade');
    const pFollower = new Promise((resolve) => {
      const ws = new WebSocket(`ws://127.0.0.1:${port}/service/chat/ws`);
      ws.on('unexpected-response', (_req, res) => resolve(res.statusCode));
      ws.on('open', () => { ws.close(); resolve(101); });
      ws.on('error', () => {});
    });
    await followerCame;
    leader.send('refuse');

    const [leaderRes, followerStatus] = await Promise.all([pLeader, pFollower]);
    assert.equal(leaderRes, 'leader-closed');
    assert.equal(followerStatus, 503);
    assert.equal(startCalls, 1);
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
  const resolver = new NodeResolver({ node: cfg.node, rpc: fakeRpc });
  const mgr = new ProgWsManager({
    cesh: stubChildScript,
    resolver,
    maxPendingFrames: 16,
    maxPendingBytes: 256 * 1024,
    killGraceMs: 120,
    log: () => {},
  });

  try {
    const fakeWs = new EventEmitter();
    let terminated = false;
    fakeWs.close = () => {};
    fakeWs.terminate = () => { terminated = true; };
    fakeWs.send = () => {};
    fakeWs.bufferedAmount = 0;

    mgr.handle(fakeWs, { route: { kind: 'service', target: 's', subpath: '/' }, handshake: 'GET / HTTP/1.1\r\n\r\n' }, { ip: '1.2.3.4' });
    for (let i = 0; i < 16; i++) fakeWs.emit('message', Buffer.from(`m${i}`), false);
    assert.equal(terminated, false, '16 pending frames must fit');
    fakeWs.emit('message', Buffer.from('overflow'), false);
    assert.equal(terminated, true, '17th pending frame must abruptly terminate session');
    releaseResolve();

    let spawnedChild = null;
    let onReady;
    const ready = new Promise((r) => { onReady = r; });
    const signals = [];
    const mgrKill = new ProgWsManager({
      cesh: stubChildScript,
      resolver,
      killGraceMs: 1,
      spawnFn: (cmd, args, opts) => {
        spawnedChild = spawn(cmd, args, opts);
        spawnedChild.stderr.once('data', onReady);
        const kill = spawnedChild.kill.bind(spawnedChild);
        spawnedChild.kill = (sig) => { signals.push(sig); return kill(sig); };
        return spawnedChild;
      },
      log: () => {},
    });
    const ws2 = new EventEmitter();
    ws2.close = () => {};
    ws2.terminate = () => {};
    ws2.send = () => {};
    ws2.bufferedAmount = 0;

    mgrKill.handle(ws2, {
      node: '127.0.0.1:53830',
      rpcPort: 53831,
      serverKey: 'bb'.repeat(32),
      dialTarget: '/p/s',
      handshake: 'GET / HTTP/1.1\r\n\r\n',
    }, { ip: '1.2.3.5' });

    await ready;
    assert.equal(spawnedChild.exitCode, null);

    const exitSig = new Promise((resolve) => {
      spawnedChild.once('exit', (_code, sig) => resolve(sig));
    });
    mgrKill.stop();
    const sig = await exitSig;
    assert.equal(sig, 'SIGKILL', 'child ignoring SIGTERM must be escalated to SIGKILL');
    assert.deepEqual(signals, ['SIGTERM', 'SIGKILL']);
  } finally {
    mgr.stop();
    cleanup();
  }
});

test('an upgrade that never opens gives its slot back: bad handshake and a client that left', async () => {
  const { cfg, dir, cleanup } = makeTemp();
  const fakeDial = createFakeDialScript(dir, 'echo');
  let releaseResolve;
  const resolveGate = new Promise((r) => { releaseResolve = r; });
  const fakeRpc = {
    async ping() { return { status: 'ok', rpcPort: 53831, serverPublicKey: 'bb'.repeat(32) }; },
    async serviceResolve(_n, target) {
      if (target === 'slow') await resolveGate;
      return { exists: true, isService: true, state: 'online', acceptsConn: true, canWake: true, path: `/p/${target}` };
    },
    async close() {},
  };
  const resolver = new NodeResolver({ node: cfg.node, rpc: fakeRpc });
  const serviceProxy = new ServiceProxy({ config: cfg, resolver, rpc: fakeRpc });
  const progWs = new ProgWsManager({ cesh: fakeDial, resolver, serviceProxy, log: () => {} });
  const gw = createGateway(cfg, { rpc: fakeRpc, resolver, serviceProxy, progWs, log: () => {} });
  const { port } = await gw.listen();

  const upgrade = (target, headers) => {
    const sock = net.connect(port, '127.0.0.1');
    sock.on('error', () => {});
    sock.resume();
    const closed = new Promise((r) => sock.on('close', r));
    sock.write(
      `GET /service/${target}/ws HTTP/1.1\r\nHost: 127.0.0.1\r\n` +
      `Upgrade: websocket\r\nConnection: Upgrade\r\n${headers}\r\n`,
    );
    return { sock, closed };
  };

  try {
    // 1. No Sec-WebSocket-Key: ws answers 400 and does not call back.
    await upgrade('a', 'Sec-WebSocket-Version: 13\r\n').closed;
    assert.equal(progWs.reservedTotal, 0, 'a refused handshake must not keep a slot');
    assert.equal(progWs.perIp.size, 0);

    // 2. The visitor closes the tab (a FIN, no reset) while the lookup waits.
    const upgraded = seen(gw.server, 'upgrade');
    const left = upgrade(
      'slow',
      'Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\n',
    );
    const [, socket] = await upgraded;
    const fin = seen(socket, 'end');
    left.sock.end();
    await fin;
    releaseResolve();
    await left.closed;
    assert.equal(progWs.reservedTotal, 0, 'a visitor that left must not keep a slot');
    assert.equal(progWs.perIp.size, 0);
  } finally {
    await gw.close();
    cleanup();
  }
});

test('a visitor that leaves during the start of a service does not block it for the others', async () => {
  const { cfg, dir, cleanup } = makeTemp();
  const fakeDial = createFakeDialScript(dir, 'echo');
  let state = 'hibernated';
  let releaseStart;
  const startGate = new Promise((r) => { releaseStart = r; });
  let starts = 0;
  const fakeRpc = {
    async ping() { return { status: 'ok', rpcPort: 53831, serverPublicKey: 'bb'.repeat(32) }; },
    async serviceResolve() {
      return { exists: true, isService: true, state, canWake: true, acceptsConn: state === 'online', path: '/p/chat' };
    },
    async serviceStart() { starts++; await startGate; throw new RpcError('NOT_OWNER', 'not owner', true); },
    async luaHttp() {
      state = 'online';
      return { response_b64: Buffer.from('HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok').toString('base64') };
    },
    async close() {},
  };
  const resolver = new NodeResolver({ node: cfg.node, rpc: fakeRpc });
  const serviceProxy = new ServiceProxy({ config: cfg, resolver, rpc: fakeRpc });
  const progWs = new ProgWsManager({ cesh: fakeDial, resolver, serviceProxy, log: () => {} });
  const gw = createGateway(cfg, { rpc: fakeRpc, resolver, serviceProxy, progWs, log: () => {} });
  const { port } = await gw.listen();
  try {
    const upgraded = seen(gw.server, 'upgrade');
    const sock = net.connect(port, '127.0.0.1');
    sock.on('error', () => {});
    sock.write(
      'GET /service/chat/ws HTTP/1.1\r\nHost: 127.0.0.1\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n' +
      'Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\n\r\n',
    );
    const [, socket] = await upgraded;
    const gone = seen(socket, 'close');
    sock.resetAndDestroy();
    await gone;
    assert.equal(starts, 1, 'the visitor left during the start');
    releaseStart();
    await turn();
    assert.equal(serviceProxy.wakeState.get(`${cfg.node}\0/p/chat`)?.times.length ?? 0, 0,
      'a start that did not happen must not count');

    const res = await fetch(`http://127.0.0.1:${port}/service/chat/`);
    assert.equal(res.status, 200, 'the next visitor must be able to start the service');
  } finally {
    await gw.close();
    cleanup();
  }
});

test('a WebSocket to /i/<pid>/ works for a program of another owner and does not hide its page', async () => {
  const { cfg, dir, cleanup } = makeTemp({ legacy_pid: true });
  const page = Buffer.from('HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok').toString('base64');
  const fakeRpc = {
    async ping() { return { status: 'ok', rpcPort: 53831, serverPublicKey: 'bb'.repeat(32) }; },
    async computePs() { return { instances: [] }; },     // the key of the gateway launched nothing
    async computeStat(_n, pid) {
      if (pid !== 7) throw new RpcError('COMPUTE_INSTANCE_NOT_FOUND', 'no such pid', true);
      return { pid };
    },
    async luaHttp() { return { response_b64: page }; },
    async close() {},
  };
  const resolver = new NodeResolver({ node: cfg.node, rpc: fakeRpc });
  const serviceProxy = new ServiceProxy({ config: cfg, resolver, rpc: fakeRpc });
  const progWs = new ProgWsManager({
    cesh: createFakeDialScript(dir, 'echo'), resolver, serviceProxy, log: () => {},
  });
  const gw = createGateway(cfg, { rpc: fakeRpc, resolver, serviceProxy, progWs, log: () => {} });
  const { port } = await gw.listen();
  const open = (p) => new Promise((resolve) => {
    const ws = new WebSocket(`ws://127.0.0.1:${port}${p}`);
    ws.on('open', () => { ws.close(); resolve(101); });
    ws.on('unexpected-response', (_req, res) => resolve(res.statusCode));
    ws.on('error', () => {});
  });
  try {
    assert.equal(await open('/i/7/ws'), 101);
    assert.equal((await fetch(`http://127.0.0.1:${port}/i/7/`)).status, 200);
    assert.equal(await open('/i/8/ws'), 404);
  } finally {
    await gw.close();
    cleanup();
  }
});

test('a message right before the close reaches the program, and the place is free after it', async (t) => {
  t.mock.timers.enable();
  const { cfg, cleanup } = makeTemp();
  const dial = createFakeDial();
  const fakeRpc = {
    async ping() { return { status: 'ok', rpcPort: 53831, serverPublicKey: 'bb'.repeat(32) }; },
    async serviceResolve() {
      return { exists: true, isService: true, state: 'online', acceptsConn: true, canWake: true, path: '/p/notes' };
    },
    async close() {},
  };
  const resolver = new NodeResolver({ node: cfg.node, rpc: fakeRpc });
  const serviceProxy = new ServiceProxy({ config: cfg, resolver, rpc: fakeRpc });
  const progWs = new ProgWsManager({ resolver, serviceProxy, spawnFn: () => dial, log: () => {} });
  const gw = createGateway(cfg, { rpc: fakeRpc, resolver, serviceProxy, progWs, log: () => {} });
  const { port } = await gw.listen();
  try {
    const ws = new WebSocket(`ws://127.0.0.1:${port}/service/notes/ws`);
    await seen(ws, 'open');
    const [session] = progWs.sessions;
    const closed = seen(session.ws, 'close');
    ws.send('the last words');
    ws.close();
    await closed;
    t.mock.timers.tick(100);
    dial.tick();
    assert.match(dial.sent, /GET \/ws.*the last words/s, 'the last message must reach the program');
    t.mock.timers.tick(progWs.drainMs);
    assert.deepEqual(dial.signals, ['SIGTERM']);
    assert.equal(progWs.count(), 1, 'the place is taken while the dial runs');
    dial.emit('exit', null, 'SIGTERM');
    assert.equal(progWs.count(), 0, 'the place is free when the dial is gone');
    assert.equal(progWs.perIp.size, 0);
  } finally {
    await gw.close();
    cleanup();
  }
});

test('a visitor over the input rate is slowed down and not cut off', async (t) => {
  t.mock.timers.enable();
  const { cfg, dir, cleanup } = makeTemp();
  const fakeRpc = {
    async ping() { return { status: 'ok', rpcPort: 53831, serverPublicKey: 'bb'.repeat(32) }; },
    async serviceResolve() {
      return { exists: true, isService: true, state: 'online', acceptsConn: true, canWake: true, path: '/p/up' };
    },
    async close() {},
  };
  const resolver = new NodeResolver({ node: cfg.node, rpc: fakeRpc });
  const serviceProxy = new ServiceProxy({ config: cfg, resolver, rpc: fakeRpc });
  const progWs = new ProgWsManager({
    cesh: createFakeDialScript(dir, 'echo'), resolver, serviceProxy, inputBps: 4096, log: () => {},
  });
  const gw = createGateway(cfg, { rpc: fakeRpc, resolver, serviceProxy, progWs, log: () => {} });
  const { port } = await gw.listen();
  try {
    const ws = new WebSocket(`ws://127.0.0.1:${port}/service/up/ws`);
    const got = [];
    ws.on('message', (d) => got.push(d.length));
    await seen(ws, 'open');
    const [s] = progWs.sessions;
    const sendTwo = () => { for (let i = 0; i < 2; i++) ws.send('x'.repeat(3000)); };

    const over = seen(s.ws, 'message', 2);
    sendTwo();                                                   // 6 KB at 4 KB each second
    await over;
    assert.equal(s.down, false, 'the visitor must not be cut off');

    sendTwo();
    const [page] = await seen(http.get({ host: '127.0.0.1', port, path: '/dev' }), 'response');
    page.resume();
    assert.equal(s.totalIn, 6000, 'the gateway must read no more until these bytes had their time');

    while (got.length < 5) {
      t.mock.timers.tick(5000);
      await seen(ws, 'message');
    }
    assert.deepEqual(got.slice(1), [3000, 3000, 3000, 3000]);    // got[0] is the handshake
    ws.close();
  } finally {
    await gw.close();
    cleanup();
  }
});

test('a visitor waits while the program does not read', () => {
  const stdin = Object.assign(new EventEmitter(), {
    writableLength: 0,
    write(d) { this.writableLength += d.length; return false; },
  });
  const dial = Object.assign(new EventEmitter(), {
    pid: 1, exitCode: null, signalCode: null, stdin, kill() {},
    stdout: new PassThrough(), stderr: new PassThrough(),
  });
  const ws = Object.assign(new EventEmitter(), {
    paused: false, bufferedAmount: 0, send() {}, close() {}, terminate() {},
    pause() { this.paused = true; },
    resume() { this.paused = false; },
  });
  const mgr = new ProgWsManager({ spawnFn: () => dial, inputBps: 1 << 30, log: () => {} });
  mgr.handle(ws, { node: 'n:1', rpcPort: 1, dialTarget: '/p/s', handshake: '' }, { ip: '1.2.3.4' });
  try {
    for (let i = 0; i < 100 && !ws.paused; i++) ws.emit('message', Buffer.alloc(60_000), true);
    assert.equal(ws.paused, true, 'the gateway must stop reading');
    assert.ok(stdin.writableLength <= 400_000, `${stdin.writableLength} bytes wait for the program`);
    stdin.writableLength = 0;
    stdin.emit('drain');
    assert.equal(ws.paused, false, 'the visitor goes on when the program took the messages');
  } finally {
    mgr.stop();
    dial.emit('exit', 0, null);
  }
});
