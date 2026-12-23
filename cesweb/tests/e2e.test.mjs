// tests/e2e.test.mjs - real-node E2E against CES 6d7e981 (ces + cesluaworkerd + cesh rpc).

import { test } from 'node:test';
import assert from 'node:assert/strict';
import { execFileSync, spawn } from 'node:child_process';
import dgram from 'node:dgram';
import fs from 'node:fs';
import http from 'node:http';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { validateConfig } from '../src/config.js';
import { createGateway } from '../src/server.js';

const HERE = path.dirname(fileURLToPath(import.meta.url));
const BUILD_DIR = path.resolve(HERE, '../../build/debug');
const CES_BIN = path.join(BUILD_DIR, 'ces');
const CESH_BIN = path.join(BUILD_DIR, 'cesh');
const WORKER_BIN = path.join(BUILD_DIR, 'cesluaworkerd');

function getFreePort() {
  return new Promise((resolve, reject) => {
    const sock = dgram.createSocket('udp6');
    sock.on('error', reject);
    sock.bind(0, () => {
      const { port } = sock.address();
      sock.close(() => resolve(port));
    });
  });
}

function httpReq(port, { method = 'GET', path: reqPath = '/', headers = {}, body = null }) {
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

function genKeypair() {
  const out = execFileSync(CES_BIN, ['--genkeypair'], { encoding: 'utf8' });
  const priv = out.match(/Private Key:\s*([0-9a-fA-F]{64})/i)?.[1];
  const pub = out.match(/Public Key:\s*([0-9a-fA-F]{64})/i)?.[1];
  assert.ok(priv && pub, `failed to parse genkeypair: ${out}`);
  return { priv: priv.toLowerCase(), pub: pub.toLowerCase() };
}

test('real CES node E2E: portal, healthz, /dev 410, cold-wake lua_http + 304 cache, /@user/app, /@user/files, 402 paid file & starved service', { timeout: 90000 }, async () => {
  assert.ok(fs.existsSync(CES_BIN), `missing ${CES_BIN}`);
  assert.ok(fs.existsSync(CESH_BIN), `missing ${CESH_BIN}`);
  assert.ok(fs.existsSync(WORKER_BIN), `missing ${WORKER_BIN}`);

  const workDir = fs.mkdtempSync(path.join(os.tmpdir(), 'cesweb-e2e-'));
  const dataDir = path.join(workDir, 'data');
  const cacheDir = path.join(workDir, 'cache');
  fs.mkdirSync(dataDir, { recursive: true });
  fs.mkdirSync(cacheDir, { recursive: true });

  const cesPort = await getFreePort();
  const rpcPort = await getFreePort();
  const nodeAddr = `127.0.0.1:${cesPort}`;

  // Two keys: gw (gateway wallet) and alice (service/file author) so we prove
  // third-party read-price and wake protection with distinct accounts.
  const gwKey = genKeypair();
  const aliceKey = genKeypair();
  const gwWallet = path.join(workDir, 'gw-wallet.txt');
  const aliceWallet = path.join(workDir, 'alice-wallet.txt');
  fs.writeFileSync(gwWallet, `00${gwKey.priv}\n`, { mode: 0o600 });
  fs.writeFileSync(aliceWallet, `00${aliceKey.priv}\n`, { mode: 0o600 });

  execFileSync(CES_BIN, ['-d', dataDir, 'credit', '1000000000000', gwKey.pub], { stdio: 'pipe' });
  execFileSync(CES_BIN, ['-d', dataDir, 'credit', '1000000000000', aliceKey.pub], { stdio: 'pipe' });

  const cesProc = spawn(CES_BIN, [
    '-d', dataDir,
    '--port', String(cesPort),
    '--rpcport', String(rpcPort),
    '--mindiff', '1',
    '--nopowengine',
    '--filestoremaxbytes', '64000000',
    '--cesplexmount', '/ces/file/1=builtin:file',
    '--cesplexmount', '/ces/compute/1=builtin:compute',
    '--cesplexmount', '/ces/lua/1=builtin:lua',
    '--computemaxinstances', '16',
    '--computeuser', '',
    '--webport', '0',
  ], { stdio: ['ignore', 'pipe', 'pipe'] });
  let cesLog = '';
  const running = new Promise((resolve, reject) => {
    const read = (d) => {
      cesLog += d;
      if (cesLog.includes('ces running server')) resolve();
    };
    cesProc.stdout.on('data', read);
    cesProc.stderr.on('data', read);
    cesProc.once('close', () => reject(new Error(`ces ended early: ${cesLog}`)));
    setTimeout(() => reject(new Error(`ces did not start: ${cesLog}`)), 60_000).unref();
  });

  let gw = null;
  try {
    await running;

    const ceshAlice = (args) => execFileSync(
      CESH_BIN,
      ['-q', '--server', nodeAddr, '--rpc-port', String(rpcPort), '-r', aliceWallet, ...args],
      { encoding: 'utf8', timeout: 15000 },
    );

    // 1. Register handle @alice and upload micro-tier Lua HTTP service code + static files.
    ceshAlice(['keyname', 'register', 'alice']);

    const luaSrc = `
local bufs = {}
ces.conn.set_listener({
  on_data = function(conn, data)
    local id = conn.id
    local acc = (bufs[id] or "") .. data
    bufs[id] = acc
    local hdrEnd = acc:find("\\r\\n\\r\\n", 1, true)
    if not hdrEnd then return end
    local head = acc:sub(1, hdrEnd - 1)
    local rest = acc:sub(hdrEnd + 4)
    local method, path = "", "/"
    local cl = 0
    local prefix = ""
    local pos = 1
    local first = true
    while pos <= #head do
      local nl = head:find("\\r\\n", pos, true) or (#head + 1)
      local line = head:sub(pos, nl - 1)
      pos = nl + 2
      if first then
        first = false
        local sp1 = line:find(" ", 1, true)
        if sp1 then
          method = line:sub(1, sp1 - 1)
          local sp2 = line:find(" ", sp1 + 1, true) or (#line + 1)
          path = line:sub(sp1 + 1, sp2 - 1)
        end
      else
        local col = line:find(":", 1, true)
        if col then
          local k = line:sub(1, col - 1):lower()
          local v = line:sub(col + 1):gsub("^%s+", "")
          if k == "content-length" then cl = tonumber(v) or 0
          elseif k == "x-forwarded-prefix" then prefix = v end
        end
      end
    end
    if #rest < cl then return end
    bufs[id] = nil
    if path == "/" then
      local b = "hello-cesweb-v2:" .. prefix
      conn:write(
        "HTTP/1.1 200 OK\\r\\n" ..
        "Content-Type: text/plain; charset=utf-8\\r\\n" ..
        "Cache-Control: public, max-age=60\\r\\n" ..
        "ETag: \\"v1\\"\\r\\n" ..
        "Set-Cookie: should_be_stripped=1\\r\\n" ..
        "Content-Length: " .. #b .. "\\r\\n" ..
        "Connection: close\\r\\n\\r\\n" .. b
      )
      conn:close()
    elseif path == "/echo" then
      local b = method .. ":" .. rest:sub(1, cl)
      conn:write(
        "HTTP/1.1 200 OK\\r\\n" ..
        "Content-Type: text/plain\\r\\n" ..
        "Cache-Control: no-store\\r\\n" ..
        "Content-Length: " .. #b .. "\\r\\n" ..
        "Connection: close\\r\\n\\r\\n" .. b
      )
      conn:close()
    elseif path == "/redir" then
      conn:write(
        "HTTP/1.1 302 Found\\r\\n" ..
        "Location: /posts/1\\r\\n" ..
        "Content-Length: 0\\r\\n" ..
        "Connection: close\\r\\n\\r\\n"
      )
      conn:close()
    else
      conn:write("HTTP/1.1 404 Not Found\\r\\nContent-Length: 4\\r\\nConnection: close\\r\\n\\r\\nnope")
      conn:close()
    end
  end
})
ces.run()
`;
    const luaFile = path.join(workDir, 'blog.lua');
    const freeFile = path.join(workDir, 'hello.txt');
    const svgFile = path.join(workDir, 'icon.svg');
    const paidFile = path.join(workDir, 'paid.txt');
    fs.writeFileSync(luaFile, luaSrc);
    fs.writeFileSync(freeFile, 'free static bytes from ces');
    fs.writeFileSync(svgFile, '<svg xmlns="http://www.w3.org/2000/svg"><circle r="10"/></svg>');
    fs.writeFileSync(paidFile, 'premium paid bytes');

    ceshAlice(['file', 'put', luaFile, 'blog.lua', '--deposit', '10000000']);
    ceshAlice(['file', 'put', freeFile, 'hello.txt', '--deposit', '5000000']);
    ceshAlice(['file', 'put', svgFile, 'icon.svg', '--deposit', '5000000']);
    ceshAlice(['file', 'put', paidFile, 'paid.txt', '--deposit', '5000000']);
    ceshAlice(['file', 'set-price', 'paid.txt', '50000']);

    const codePath = `/h/${aliceKey.pub}/blog.lua`;
    // Hibernated wake_on_call blog service owned by alice.
    ceshAlice(['compute', 'service', 'create', 'blog@alice', '--code', codePath, '--deposit', '50000000']);

    // Starved wake_on_call service: withdraw its balance down below serviceComputeReserve so canWake === false.
    ceshAlice(['compute', 'service', 'create', 'starved@alice', '--code', codePath, '--deposit', '50000000']);
    const starvedStat = JSON.parse(ceshAlice(['file', 'stat', `/h/${aliceKey.pub}/starved`]));
    // Leave just 10000 credits (enough to survive shell rent, far below 24h reserve + 60s wake).
    const withdrawAmt = Math.max(0, Number(starvedStat.balance) - 10000);
    if (withdrawAmt > 0) {
      ceshAlice(['file', 'withdraw', `/h/${aliceKey.pub}/starved`, String(withdrawAmt)]);
    }
    const starvedResolve = JSON.parse(ceshAlice(['compute', 'service', 'resolve', 'starved@alice']));
    assert.equal(starvedResolve.state, 'hibernated');
    assert.equal(starvedResolve.canWake, false, `expected starved canWake=false, got ${JSON.stringify(starvedResolve)}`);

    // Start cesweb v2 backed by real persistent cesh rpc workers!
    const cfg = validateConfig({
      listen: '127.0.0.1:0',
      domain: 'ces.test.local',
      title: 'ces.test.local',
      cesh: CESH_BIN,
      wallet: gwWallet,
      cache_dir: cacheDir,
      node: nodeAddr,
    });
    gw = createGateway(cfg, { log: () => {} });
    const { port } = await gw.listen();

    // 2. GET / portal, GET /healthz, GET /dev (410)
    const rPortal = await httpReq(port, { path: '/' });
    assert.equal(rPortal.status, 200);
    assert.match(rPortal.body.toString(), /<span class="dot ok"><\/span><strong>online<\/strong>/);
    assert.match(rPortal.body.toString(), /ces\.test\.local/);

    const rHealth = await httpReq(port, { path: '/healthz' });
    assert.equal(rHealth.status, 200);
    const health = JSON.parse(rHealth.body.toString());
    assert.equal(health.ok, true);
    assert.equal(health.node_up, true);
    assert.equal(health.nodes_up, undefined);
    assert.equal(health.nodes_total, undefined);

    const rDev = await httpReq(port, { path: '/dev' });
    assert.equal(rDev.status, 410);

    // 3. Cold wake via /service/blog@alice/ over zero-fork lua_http + 304 micro-cache hit!
    const rCold = await httpReq(port, { path: '/service/blog@alice/' });
    assert.equal(rCold.status, 200, `cold wake failed: ${rCold.body.toString()}`);
    assert.equal(rCold.body.toString(), 'hello-cesweb-v2:/service/blog@alice');
    assert.equal(rCold.headers.etag, '"v1"');
    assert.equal(rCold.headers['set-cookie'], undefined, 'Set-Cookie must be stripped');
    assert.equal(rCold.headers['x-content-type-options'], 'nosniff');

    const r304 = await httpReq(port, {
      path: '/service/blog@alice/',
      headers: { 'If-None-Match': '"v1"' },
    });
    assert.equal(r304.status, 304);

    // 4. Clean human URL /@alice/blog/ (stays at /@alice/blog/, forwards prefix, rewrites Location, POST works)
    const rUser = await httpReq(port, { path: '/@alice/blog/' });
    assert.equal(rUser.status, 200);
    assert.equal(rUser.body.toString(), 'hello-cesweb-v2:/@alice/blog');

    const rRedir = await httpReq(port, { path: '/@alice/blog/redir' });
    assert.equal(rRedir.status, 302);
    assert.equal(rRedir.headers.location, '/@alice/blog/posts/1');

    const rPost = await httpReq(port, {
      method: 'POST',
      path: '/@alice/blog/echo',
      headers: { 'Content-Type': 'text/plain', 'Content-Length': '9' },
      body: 'ping-body',
    });
    assert.equal(rPost.status, 200, `POST failed: ${rPost.body.toString()}`);
    assert.equal(rPost.body.toString(), 'POST:ping-body');

    // 5. /@alice/files/hello.txt instant cold fetch (zero sitrep!) + CSP sandbox + ETag 304
    const t0 = Date.now();
    const rStatic = await httpReq(port, { path: '/@alice/files/hello.txt' });
    const elapsedMs = Date.now() - t0;
    assert.equal(rStatic.status, 200);
    assert.equal(rStatic.body.toString(), 'free static bytes from ces');
    assert.equal(
      rStatic.headers['content-security-policy'],
      'sandbox allow-downloads allow-popups allow-popups-to-escape-sandbox',
    );
    assert.equal(rStatic.headers['x-content-type-options'], 'nosniff');
    assert.ok(elapsedMs < 5000, `cold static fetch took ${elapsedMs}ms`);

    const rStatic304 = await httpReq(port, {
      path: '/@alice/files/hello.txt',
      headers: { 'If-None-Match': rStatic.headers.etag },
    });
    assert.equal(rStatic304.status, 304);

    const rSvg = await httpReq(port, { path: '/@alice/files/icon.svg' });
    assert.equal(rSvg.status, 200);
    assert.equal(
      rSvg.headers['content-security-policy'],
      "default-src 'none'; style-src 'unsafe-inline'; sandbox",
    );

    // The path of a sealed file is its address here, and a page of each origin can use it.
    const kitPath = path.join(workDir, 'kit.js');
    fs.writeFileSync(kitPath, 'export const kit = 1;');
    ceshAlice(['file', 'put', kitPath, 'kit.js', '--deposit', '5000000']);
    const sealed = JSON.parse(ceshAlice(['file', 'seal', 'kit.js'])).remote;
    const rSealed = await httpReq(port, { path: sealed });
    assert.equal(rSealed.status, 200, `${sealed}: ${rSealed.body.toString()}`);
    assert.equal(rSealed.body.toString(), 'export const kit = 1;');
    assert.equal(rSealed.headers['access-control-allow-origin'], '*');

    // 6. Paid file /h/<alice>/paid.txt -> 402 with 0 read-price credits credited to the file!
    const paidBefore = JSON.parse(ceshAlice(['file', 'stat', `/h/${aliceKey.pub}/paid.txt`]));
    const rPaid = await httpReq(port, { path: `/h/${aliceKey.pub}/paid.txt` });
    assert.equal(rPaid.status, 402);
    assert.match(rPaid.body.toString(), /Paid File Not Proxied/);
    const paidAfter = JSON.parse(ceshAlice(['file', 'stat', `/h/${aliceKey.pub}/paid.txt`]));
    assert.ok(
      Number(paidAfter.balance) <= Number(paidBefore.balance),
      `paid file balance must not increase (before=${paidBefore.balance}, after=${paidAfter.balance})`,
    );

    // 7. Starved service (canWake: false) -> 402 with 0 wake credits charged!
    const gwBalBefore = JSON.parse(execFileSync(
      CESH_BIN,
      ['-q', '--server', nodeAddr, 'query', gwKey.pub],
      { encoding: 'utf8' },
    )).balance;
    // First call does RESOLVE (1 query fee at most); second call hits 5s negative cache (0 fees!).
    const rStarved1 = await httpReq(port, { path: '/service/starved@alice/' });
    assert.equal(rStarved1.status, 402);
    assert.match(rStarved1.body.toString(), /Service Out of Credits/);
    const gwBalAfter1 = JSON.parse(execFileSync(
      CESH_BIN,
      ['-q', '--server', nodeAddr, 'query', gwKey.pub],
      { encoding: 'utf8' },
    )).balance;
    const rStarved2 = await httpReq(port, { path: '/service/starved@alice/' });
    assert.equal(rStarved2.status, 402);
    const gwBalAfter2 = JSON.parse(execFileSync(
      CESH_BIN,
      ['-q', '--server', nodeAddr, 'query', gwKey.pub],
      { encoding: 'utf8' },
    )).balance;
    assert.equal(gwBalAfter2, gwBalAfter1, 'cached starved 402 must spend 0 credits');
    const starvedAfter = JSON.parse(ceshAlice(['compute', 'service', 'resolve', 'starved@alice']));
    assert.equal(starvedAfter.state, 'hibernated', 'starved service must never be woken');
    assert.ok(Number(gwBalAfter1) <= Number(gwBalBefore));
  } finally {
    if (gw) await gw.close();
    if (cesProc.exitCode === null) {
      cesProc.kill('SIGTERM');
      await new Promise((resolve) => {
        const t = setTimeout(() => {
          try { cesProc.kill('SIGKILL'); } catch {}
          resolve();
        }, 3000);
        cesProc.once('exit', () => { clearTimeout(t); resolve(); });
      });
    }
    fs.rmSync(workDir, { recursive: true, force: true });
  }
});
