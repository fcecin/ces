#!/usr/bin/env node
// cesweb — HTTP gateway to a CES server's L2 file store.
//
// This file is the WEB RESPONDER and nothing else. It parses a request, asks
// the engine for the content's current state, and renders that state: a ready
// cache file (streamed, range-capable) → a sitrep page that auto-refreshes
// while the engine works → an error page. It NEVER fetches, validates, evicts,
// or blocks. All of that lives in engine.js, off the request path. A request
// always returns immediately with the content's current state (e.g. downloading
// 43%, queued).
//
// cesweb speaks no CES itself: the engine shells out to the `cesh` CLI in pipe
// mode. Node owns the web; cesh owns CES; the engine is the state machine in
// between.

import http from 'node:http';
import fs from 'node:fs';
import path from 'node:path';
import { WebSocketServer } from 'ws';
import { parseRequestPath, parseDialPath, parseProgPath, parseServicePath } from './url.js';
import { contentTypeFor } from './mime.js';
import { gatewayPubkey, queryBalance, dialHttp } from './cesh.js';
import { Engine, State, fmtBytes } from './engine.js';
import { TerminalManager } from './term.js';
import { ProgWsManager } from './progws.js';
import { PAGE_SIGN_JS } from './pagesign.js';

const PORT = parseInt(process.env.CESWEB_PORT || '8088', 10);
const BIND = process.env.CESWEB_BIND || '127.0.0.1';
const CESH = process.env.CESWEB_CESH || 'cesh';
const DEFAULT_CES_PORT = parseInt(process.env.CESWEB_DEFAULT_CES_PORT || '53830', 10);
const DEFAULT_HOST = process.env.CESWEB_DEFAULT_HOST || '';
const ALLOW = (process.env.CESWEB_ALLOW_HOSTS || '')
  .split(',').map((s) => s.trim()).filter(Boolean);
const walletOpts = {
  walletInline: process.env.CESWEB_WALLET || undefined,
  walletFile: process.env.CESWEB_WALLET_FILE || undefined,
};
let GATEWAY_PUBKEY = process.env.CESWEB_PUBKEY || '';

// The gateway's own balance on the default server (raw credits), refreshed in
// the background and shown on the home page. null = not known yet / no default.
let GATEWAY_BALANCE = null;
async function refreshBalance() {
  if (!DEFAULT_HOST || !GATEWAY_PUBKEY) { GATEWAY_BALANCE = null; return; }
  const bal = await queryBalance(CESH, `${DEFAULT_HOST}:${DEFAULT_CES_PORT}`,
                                 GATEWAY_PUBKEY, walletOpts);
  if (bal != null) GATEWAY_BALANCE = bal;          // keep the last good value on a blip
}

const CACHE_DIR = process.env.CESWEB_CACHE_DIR || path.join(process.cwd(), 'cache');
const MB = 1024 * 1024;
const num = (v, d) => { const n = parseInt(v, 10); return Number.isFinite(n) ? n : d; };

const engine = new Engine({
  cesh: CESH,
  cacheDir: CACHE_DIR,
  walletOpts,
  maxFileBytes:  num(process.env.CESWEB_MAX_FILE_MB, 1024) * MB,
  minFreeBytes:  num(process.env.CESWEB_MIN_FREE_MB, 2048) * MB,   // keep this much disk free; evict to maintain it
  maxAgeMs:      num(process.env.CESWEB_MAX_AGE_HOURS, 24) * 3600 * 1000,
  maxInflight:   num(process.env.CESWEB_MAX_INFLIGHT, 1),         // one fetch worker
  validateTtlMs: num(process.env.CESWEB_VALIDATE_TTL_MS, 15000),
  resolveTtlMs:  num(process.env.CESWEB_RESOLVE_TTL_MS, 60000),
  maxResolveEntries: num(process.env.CESWEB_MAX_RESOLVE_ENTRIES, 4096),
  maxStatusItems: num(process.env.CESWEB_MAX_STATUS_ITEMS, 200),
  defaultCesPort: DEFAULT_CES_PORT,
  getTimeoutMs:  num(process.env.CESWEB_GET_TIMEOUT_MS, 900000),
  stallTimeoutMs:num(process.env.CESWEB_STALL_TIMEOUT_MS, 60000),
  failTtlMs:     num(process.env.CESWEB_FAIL_TTL_MS, 10000),
  allowPrivateHosts: process.env.CESWEB_ALLOW_PRIVATE_HOSTS === '1',
}).start();

// Program browse (/i/): proxy HTTP into a compute instance by pid, on the
// gateway's own wallet, uncached. Off with CESWEB_PROG_ENABLED=0.
const PROG_ENABLED = process.env.CESWEB_PROG_ENABLED !== '0';
const PROG_TIMEOUT_MS = num(process.env.CESWEB_PROG_TIMEOUT_MS, 15000);
const PROG_MAX_BYTES = num(process.env.CESWEB_PROG_MAX_MB, 8) * MB;
// Entry-point caps for the /i/ HTTP path (each request spawns a cesh dial): a
// global in-flight ceiling and a per-source-IP ceiling. A bot hits the per-IP
// cap; aggregate load hits the global one. The WS path caps itself separately.
const PROG_MAX_INFLIGHT = num(process.env.CESWEB_PROG_MAX_INFLIGHT, 64);
const PROG_MAX_PER_IP = num(process.env.CESWEB_PROG_MAX_PER_IP, 8);
let progInflight = 0;
const progPerIp = new Map();

const ZONES = ['/h/', '/f/', '/p/', '/s/'];

// Web terminal: bridges a browser WebSocket to `cesh dial <pid>` into a running
// Lua L2 program. Reuses the engine's resolve cache for the host's rpcPort/key.
const terminals = new TerminalManager({
  cesh: CESH,
  resolve: (target) => engine.resolve(target),
  allowHost: (h) => !ALLOW.length || ALLOW.includes(h),
  log: (...a) => console.error('[term]', ...a),
});

// Program WebSocket bridge: browser WS <-> gateway-key `cesh dial` into an
// instance, framed as messages. Same allow-check + resolve as the terminal.
const progWs = new ProgWsManager({
  cesh: CESH,
  resolve: (target) => engine.resolve(target),
  allowHost: (h) => !ALLOW.length || ALLOW.includes(h),
  walletOpts,
  log: (...a) => console.error('[ws]', ...a),
});
const wss = new WebSocketServer({ noServer: true });

// A bad request or dropped socket must never take the gateway down.
process.on('uncaughtException', (e) => console.error('uncaughtException:', e?.stack || e));
process.on('unhandledRejection', (e) => console.error('unhandledRejection:', e));
process.on('SIGTERM', () => { terminals.stop(); progWs.stop(); engine.stop(); process.exit(0); });
process.on('SIGINT', () => { terminals.stop(); progWs.stop(); engine.stop(); process.exit(0); });

const clientIp = (req) => {
  const xff = req.headers['x-forwarded-for'];
  if (xff) return String(xff).split(',')[0].trim();
  return req.socket.remoteAddress || 'unknown';
};

function esc(s) {
  return String(s).replace(/[&<>"]/g, (c) =>
    ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;' }[c]));
}

function page(title, body, { refresh, countdown } = {}) {
  const meta = (refresh && !countdown) ? `<meta http-equiv=refresh content="${refresh}">` : '';
  const cd = countdown ? `<script>(function(){var n=${countdown},e=document.getElementById('cesweb-cd');
var t=setInterval(function(){n--;if(e)e.textContent=n;if(n<=0){clearInterval(t);location.reload();}},1000);})();</script>` : '';
  return `<!doctype html><html lang=en><meta charset=utf-8>
<meta name=viewport content="width=device-width,initial-scale=1">${meta}
<title>${esc(title)}</title>
<style>
:root{color-scheme:light}
body{font:16px/1.6 system-ui,-apple-system,sans-serif;max-width:44rem;
margin:3rem auto;padding:0 1.2rem;background:#fff;color:#1b1b1f}
h1{font-size:1.6rem;margin:.2em 0 .6em}h2{font-size:1.05rem;margin:1.6em 0 .4em;color:#555}
code,pre{background:#00000010;border-radius:5px;font-size:.92em}
code{padding:.12em .4em}pre{padding:.7em .9em;overflow:auto}
ul{padding-left:0;list-style:none}li{padding:.25em 0;border-bottom:1px solid #00000010}
a{color:#0a7d33;text-decoration:none}a:hover{text-decoration:underline}
.muted{color:#888;font-size:.9rem;margin-top:2rem}
.big{font-size:3rem;margin:0}
.bar{height:.7rem;background:#00000018;border-radius:6px;overflow:hidden;margin:.8em 0}
.bar>span{display:block;height:100%;background:#0a7d33;transition:width .4s}
.pct{font-size:1.3rem;font-weight:600}
</style>
${body}${cd}`;
}

function sendHtml(res, status, body, extra = {}) {
  const buf = Buffer.from(body, 'utf8');
  res.writeHead(status, { 'content-type': 'text/html; charset=utf-8',
                          'content-length': buf.length, ...extra });
  res.end(buf);
}

// A path that names a directory gets the trailing slash a browser needs for the
// relative links inside its index.html to resolve under it, not beside it.
function redirectSlash(res, u) {
  res.writeHead(301, { location: `${u.pathname}/${u.search || ''}`, 'content-length': 0 });
  res.end();
}

function sendJson(res, status, obj) {
  const buf = Buffer.from(JSON.stringify(obj, null, 2), 'utf8');
  res.writeHead(status, { 'content-type': 'application/json; charset=utf-8', 'content-length': buf.length });
  res.end(buf);
}

function landing() {
  const acct = GATEWAY_PUBKEY || '(account not set — CESWEB_PUBKEY)';
  const def = DEFAULT_HOST;
  const port = DEFAULT_CES_PORT;
  // Other servers worth advertising: the allowlist, minus the default and minus
  // anything plainly private (localhost has no business on the public page; the
  // engine refuses non-routable hosts anyway).
  const others = ALLOW.filter((h) =>
    h && h !== def && h !== 'localhost' &&
    !/^(127\.|10\.|192\.168\.|169\.254\.|172\.(1[6-9]|2\d|3[01])\.)/.test(h));
  const open = ALLOW.length === 0;

  const zones = `<ul>
<li><code>/s/&lt;path&gt;</code> &mdash; what the operator put up (browse it: <a href="/s/index.html">/s/index.html</a>)</li>
<li><code>/p/&lt;path&gt;</code> &mdash; public files</li>
<li><code>/h/&lt;pubkey&gt;/&lt;path&gt;</code> &mdash; someone's home directory</li>
<li><code>/f/&lt;name&gt;/&lt;path&gt;</code> &mdash; a named directory</li>
</ul>`;

  const CES = '<a href="https://github.com/fcecin/ces">CES</a>';
  let body;
  if (def) {
    body = `<p>Serves files out of the ${CES} server <b>${esc(def)}</b> to your browser.
CES only speaks UDP, so this is the way in from the web.</p>
<p>Files go by their path on the server. Leave the host off and it means
<code>${esc(def)}</code>:</p>
${zones}
<p>So <code><a href="/s/welcome/index.html">/s/welcome/index.html</a></code> pulls
the demo page every CES server ships. A path ending in <code>/</code> gets
<code>index.html</code>.</p>`;
    if (others.length)
      body += `<p>It can also reach ${others.map((h) => `<code>${esc(h)}</code>`).join(', ')} &mdash;
put the host first: <code>/&lt;host&gt;[-port]/&lt;path&gt;</code>.</p>`;
    else if (open)
      body += `<p>Point it at another server by naming it:
<code>/&lt;host&gt;[-port]/&lt;path&gt;</code>.</p>`;
  } else {
    body = `<p>Serves files out of ${CES} servers to your browser — CES only speaks
UDP, so this is the way in from the web. Name the server in every URL:</p>
<pre><code>/&lt;host&gt;[-&lt;port&gt;]/&lt;path&gt;</code></pre>
<p>Zones: <code>/s/</code> (operator's, browsable) &middot; <code>/p/</code>
(public) &middot; <code>/h/&lt;pubkey&gt;/</code> &middot; <code>/f/&lt;name&gt;/</code>.
A path ending in <code>/</code> gets <code>index.html</code>.</p>` +
      (open ? '' : `<p>Reachable: ${others.map((h) => `<code>${esc(h)}</code>`).join(', ') || '(none)'}.</p>`);
  }

  // What it costs — only meaningful when there's a default server to report on.
  let cost = '';
  if (def) {
    const bal = GATEWAY_BALANCE != null
      ? `holds <b>${Number(GATEWAY_BALANCE).toLocaleString('en-US')}</b> credits right now`
      : 'balance isn’t available right now';
    cost = `<h2>What it costs</h2>
<p>Reading a file costs the gateway a little on <code>${esc(def)}</code>. Its account there &mdash;</p>
<pre><code>${esc(acct)}</code></pre>
<p>&mdash; ${bal}. Anyone can chip in by sending it credits from their own wallet:</p>
<pre><code>cesh --server ${esc(def)}:${port} transfer ${esc(acct)} &lt;amount&gt;</code></pre>
<p>(Run <code>${esc(def)}</code> yourself? Just mint to it:
<code>ces credit &lt;amount&gt; ${esc(acct)}</code>.) When it runs dry, file pages
come back <b>402</b>.</p>`;
  }

  return page('cesweb', `<h1>cesweb</h1>
${body}
${cost}
<h2>Dev tools</h2>
<p>Interactive things &mdash; a terminal into a running program, like the
<code>/s/dice</code> game. See <a href="/dev">/dev</a>.</p>`);
}

// A live progress page. Returned immediately for any non-ready, non-failed
// state; it auto-refreshes so the browser lands on the real content (or an
// error page) the moment the engine finishes.
// Every not-ready state is a page reload (not streaming), so it uses one gentle
// client-side 10s countdown — never a tight meta-refresh. DOWNLOADING also shows
// the progress bar, which advances each reload.
function sitrepPage(snap, target) {
  const file = esc(snap.cesPath || '');
  const on = esc(target);
  let head, body;
  switch (snap.state) {
    case State.RESOLVING:
      head = 'Resolving cache entry';
      body = `<p>Reaching <code>${on}</code> and matching <code>${file}</code> in the gateway cache&hellip;</p>`;
      break;
    case State.STATTING:
      head = 'Checking the file';
      body = `<p>Looking up <code>${file}</code> on <code>${on}</code>&hellip;</p>`;
      break;
    case State.QUEUED:
      head = 'Queued';
      body = `<p><code>${file}</code> is waiting for the fetch worker` +
             (snap.queueAhead ? ` (${snap.queueAhead} ahead)` : '') + '&hellip;</p>';
      break;
    case State.DOWNLOADING: {
      const want = snap.wantSize || 0, got = snap.gotBytes || 0;
      const pct = want ? Math.min(100, Math.floor((got / want) * 100)) : 0;
      head = 'Downloading from CES';
      body =
        `<p>Pulling <code>${file}</code> from <code>${on}</code> into the gateway cache.
         CES reads in chunks, so a large file takes a while.</p>
         <div class=bar><span style="width:${pct}%"></span></div>
         <p class=pct>${pct}%</p>
         <p class=muted>${fmtBytes(got)} of ${want ? fmtBytes(want) : '?'}</p>`;
      break;
    }
    default:
      head = 'Working'; body = '<p>One moment&hellip;</p>';
  }
  body += `<p class=muted>Refreshing in <b id=cesweb-cd>10</b>s&hellip;</p>`;
  return page(head, `<h1>${head}</h1>${body}`, { countdown: 10 });
}

// errKind (from cesh/engine) -> HTTP status + page.
function errPage(res, kind, target, cesPath) {
  const t = esc(target), p = esc(cesPath || '');
  switch (kind) {
    case 'poor': {
      const acct = GATEWAY_PUBKEY || '(set CESWEB_PUBKEY)';
      return sendHtml(res, 402, page('402 Payment Required', `<p class=big>402</p>
<h1>This gateway is out of credits on <code>${t}</code></h1>
<p>Serving a file costs the gateway a small fee on that server, and its account
there is empty. Crediting it is free for the server's operator:</p>
<pre><code>ces credit &lt;amount&gt; ${esc(acct)}</code></pre>`));
    }
    case 'notfound':
      return sendHtml(res, 404, page('404 Not Found',
        `<h1>404</h1><p><code>${p}</code> not found on <code>${t}</code>.</p>`));
    case 'badname':
      return sendHtml(res, 400, page('400 Bad Request', '<h1>400</h1><p>Malformed path.</p>'));
    case 'toobig':
      return sendHtml(res, 413, page('413 Too Large',
        `<h1>413</h1><p><code>${p}</code> is larger than this gateway will cache.</p>`));
    case 'unreachable':
      return sendHtml(res, 502, page('502 Bad Gateway',
        `<h1>502</h1><p>Can't reach <code>${t}</code>.</p>`));
    case 'nofileservice':
      return sendHtml(res, 502, page('502 Bad Gateway',
        `<h1>502</h1><p><code>${t}</code> has no file service.</p>`));
    default:
      return sendHtml(res, 502, page('502 Bad Gateway',
        `<h1>502</h1><p>Upstream error from <code>${t}</code>.</p>`));
  }
}

// Stream a local cache file, honoring Range (so media streams + seeks). This is
// the only "heavy" thing the responder does — and it's just a local file read,
// the actual job of a web server.
function serveLocal(req, res, file, type, knownSize) {
  let total = knownSize;
  if (total == null) {
    try { total = fs.statSync(file).size; }
    catch { return sendHtml(res, 404, page('404 Not Found', '<h1>404</h1>')); }
  }
  const base = { 'content-type': type, 'accept-ranges': 'bytes', 'cache-control': 'no-cache' };
  const range = req.headers.range;
  let start = 0, end = total - 1, status = 200;
  if (range) {
    const m = /^bytes=(\d*)-(\d*)$/.exec(range.trim());
    if (m && (m[1] !== '' || m[2] !== '')) {
      if (m[1] === '') { start = Math.max(0, total - parseInt(m[2], 10)); end = total - 1; }
      else { start = parseInt(m[1], 10); end = m[2] === '' ? total - 1 : Math.min(parseInt(m[2], 10), total - 1); }
      if (!Number.isFinite(start) || start > end || start >= total) {
        res.writeHead(416, { 'content-range': `bytes */${total}` });
        return res.end();
      }
      status = 206;
      base['content-range'] = `bytes ${start}-${end}/${total}`;
    }
  }
  base['content-length'] = end - start + 1;
  res.writeHead(status, base);
  // An empty file has no byte range that createReadStream takes.
  if (req.method === 'HEAD' || total === 0) return res.end();
  const rs = fs.createReadStream(file, { start, end });
  rs.on('error', () => { try { res.destroy(); } catch {} });
  res.on('close', () => rs.destroy());
  rs.pipe(res);
}

// The embedded web terminal — a dev tool. The key is imported and used to SIGN
// entirely in the browser via native WebCrypto Ed25519 (non-extractable) — it
// never leaves the page. cesweb only relays signatures. The TARGET (server +
// pid) is entered in the page, not the URL: the session runs on the user's own
// key, so it isn't tied to a server. The page sends {hello, pubkey, host,
// cesPort, pid}, gets the server hello {serverKey, challenge}, signs the bind
// and the ATTACH over it, returns {sigs}, then it's a raw byte pipe. ed25519
// keys only; no native Ed25519 → it errors.
// `pre` is the optional URL prefill (may be null).
function termPage(pre) {
  const host = esc(pre?.host || DEFAULT_HOST || '');
  const port = pre?.cesPort || DEFAULT_CES_PORT;
  const pid = esc(pre?.pid || '');
  return `<!doctype html><html lang=en><meta charset=utf-8>
<meta name=viewport content="width=device-width,initial-scale=1">
<title>cesweb terminal</title>
<style>
:root{color-scheme:dark}
body{font:14px/1.5 ui-monospace,SFMono-Regular,Menlo,Consolas,monospace;
margin:0;background:#0d0f12;color:#cdd3da;height:100vh;display:flex;flex-direction:column}
header{padding:.5rem .8rem;background:#15181d;border-bottom:1px solid #ffffff14;
font-size:.85rem;color:#8b94a0}
header b{color:#cdd3da}
header a{color:#6fae57;text-decoration:none}
#out{flex:1;overflow:auto;padding:.6rem .8rem;white-space:pre-wrap;word-break:break-word;cursor:text}
#out:focus{outline:none}
#out .s{color:#8b94a0;font-style:italic}
.cur{display:inline-block;width:.55ch;height:1.05em;background:#cdd3da;vertical-align:text-bottom;animation:bl 1.06s steps(1) infinite}
@keyframes bl{50%{opacity:0}}
#out:not(:focus) .cur{animation:none;opacity:.35}
form{display:flex;flex-wrap:wrap;gap:.5rem;padding:.5rem .8rem;background:#15181d;border-top:1px solid #ffffff14}
input{flex:1;min-width:7rem;background:#0d0f12;color:#cdd3da;border:1px solid #ffffff22;border-radius:5px;
padding:.45rem .6rem;font:inherit}
#connkey{flex-basis:100%}
button{background:#1f6f3f;color:#fff;border:0;border-radius:5px;padding:.45rem .9rem;font:inherit;cursor:pointer}
button:disabled{opacity:.5;cursor:default}
</style>
<header><a href="/">cesweb</a> &middot; <a href="/dev">dev tools</a> &middot; <b id=tgt>dial a CES compute instance</b></header>
<div id=out tabindex=0><span id=inl style=display:none><span id=ed></span><span class=cur></span></span></div>
<form id=connform>
<input id=srv autocomplete=off placeholder="server host" value="${host}">
<input id=port type=number autocomplete=off placeholder="port" value="${port}">
<input id=pid type=text autocomplete=off spellcheck=false placeholder="instance id (pid) or service (e.g. lobby@alice)" value="${pid}">
<input id=connkey type=text autocomplete=off spellcheck=false placeholder="paste your ed25519 private key (00 + 64 hex) — signs locally, never sent">
<button type=submit>Attach</button>
</form>
<script>
const out=document.getElementById('out');
const connform=document.getElementById('connform');
const srv=document.getElementById('srv'), portin=document.getElementById('port'), pidin=document.getElementById('pid'), keyin=document.getElementById('connkey');
const inl=document.getElementById('inl'), ed=document.getElementById('ed');
const tgt=document.getElementById('tgt');
const dec=new TextDecoder(), enc=new TextEncoder();
// Scrollback is everything before the live input line; #inl stays last.
function add(t,cls){const s=document.createElement('span');if(cls)s.className=cls;s.textContent=t;out.insertBefore(s,inl);out.scrollTop=out.scrollHeight;}
function status(t){if(t)add(t+'\\n','s');}

// ---- native WebCrypto Ed25519 signing (the key never leaves this page) ----
// The helpers come from src/pagesign.js; tests/webcrypto.test.mjs runs them.
${PAGE_SIGN_JS}
let signKey=null,pubHex=null,pubBytes=null,target=null;
async function importKey(dec66){const k=await importEd25519(dec66);signKey=k.signKey;pubBytes=k.pubBytes;pubHex=k.pubHex;}
// The bind signs the server hello (its key and its challenge, a decimal u64
// string). The ATTACH signs the digest of that bind.
async function signBindAttach(timeUs,serverKey,challenge){
  const d=await bindDigest('/ces/lua/1',timeUs,pubBytes,serverKey,challenge);
  const ad=/^\\d+$/.test(target.pid)?await attachDigest(target.pid,d):await attachByNameDigest(target.pid,d);
  return {bindSig:await signDigest(signKey,d),attachSig:await signDigest(signKey,ad)};
}

let ws, live=false, lineBuf='';
function renderInput(){ ed.textContent=lineBuf; out.scrollTop=out.scrollHeight; }
// Local echo is plain — exactly the bytes you typed, no injected prompt or color
// (the program's output is rendered verbatim; only the cursor is ours).
function commitLine(){ add(lineBuf+'\\n'); try{ws.send(enc.encode(lineBuf+'\\n'));}catch{} lineBuf=''; renderInput(); }
function setConnected(){ if(live)return; live=true; inl.style.display=''; connform.style.display='none'; renderInput(); out.focus(); }
function setDisconnected(){ live=false; lineBuf=''; inl.style.display='none'; connform.style.display='flex'; }
function connectWs(){
  for(let n=out.firstChild;n;){const nx=n.nextSibling;if(n!==inl)out.removeChild(n);n=nx;}  // fresh screen each attach
  status('key imported locally (never sent) — dialing '+target.host+':'+target.port+' pid '+target.pid+'…');
  const proto=location.protocol==='https:'?'wss:':'ws:';
  ws=new WebSocket(proto+'//'+location.host+'/dev/dial');
  ws.binaryType='arraybuffer';
  let signed=false;   // one server hello, so one pair of signatures, per WebSocket
  ws.onopen=()=>{ ws.send(JSON.stringify({t:'hello',pubkey:pubHex,host:target.host,cesPort:target.port,pid:target.pid})); };
  ws.onmessage=async (ev)=>{
    if(typeof ev.data==='string'){
      let m; try{m=JSON.parse(ev.data);}catch{return;}
      if(m.t==='serverHello'){
        if(signed){status('✗ a second server hello');ws.close();return;}
        if(!/^[0-9a-f]{64}$/.test(m.serverKey||'')||!/^\\d+$/.test(m.challenge||'')){status('✗ bad server hello');ws.close();return;}
        signed=true;
        const time=Date.now()*1000;
        const s=await signBindAttach(time,m.serverKey,m.challenge);
        ws.send(JSON.stringify({t:'sigs',time,bindSig:s.bindSig,attachSig:s.attachSig}));
        return;
      }
      if(m.t==='ready'){ setConnected(); return; }
      if(m._cesweb) status(m._cesweb);
      if(m._end){ setDisconnected(); }
    } else { add(dec.decode(ev.data)); setConnected(); }
  };
  ws.onclose=()=>{ status('— disconnected —'); setDisconnected(); };
  ws.onerror=()=>status('— connection error —');
}
connform.addEventListener('submit',async (e)=>{
  e.preventDefault();
  const host=srv.value.trim(), port=parseInt(portin.value,10), pid=pidin.value.trim(), k=keyin.value.trim();
  if(!host){status('✗ enter a server host');return;}
  if(!Number.isInteger(port)||port<1||port>65535){status('✗ enter a valid port');return;}
  if(!pid||/[\\s\\x00-\\x1f\\x7f]/.test(pid)){status('✗ enter an instance id (pid) or service name (e.g. lobby@alice)');return;}
  if(!k){status('✗ paste your ed25519 private key');return;}
  try{await importKey(k);}catch(err){status('✗ '+err.message);return;}
  target={host,port,pid};
  tgt.textContent=host+':'+port+' · pid '+pid;
  connectWs();
});
// Type directly in the pane (click it, then type) — no input box. Cooked mode:
// local echo + line editing; the whole line is sent on Enter (the programs are
// line REPLs).
out.addEventListener('click',()=>{ if(live) out.focus(); });
out.addEventListener('keydown',(e)=>{
  if(!live||!ws||ws.readyState!==1) return;
  if(e.ctrlKey||e.metaKey||e.altKey) return;          // leave copy/paste/devtools alone
  if(e.key==='Enter'){ e.preventDefault(); commitLine(); }
  else if(e.key==='Backspace'){ e.preventDefault(); lineBuf=lineBuf.slice(0,-1); renderInput(); }
  else if(e.key.length===1){ e.preventDefault(); lineBuf+=e.key; renderInput(); }
});
out.addEventListener('paste',(e)=>{
  if(!live) return;
  e.preventDefault();
  const t=((e.clipboardData||window.clipboardData).getData('text')||'').replace(/\\r\\n?/g,'\\n');
  for(const ch of t){ if(ch==='\\n'){ commitLine(); } else if(ch>=' '){ lineBuf+=ch; } }
  renderInput();
});
</script>`;
}

function devIndex() {
  return page('cesweb · dev tools', `<h1>dev tools</h1>
<p>Bits that run on <b>your</b> key, not the gateway's: you paste it, it signs in
your browser, and it never reaches this gateway.</p>
<h2>dial</h2>
<p>A terminal into a running CES program. Give it the server, the instance id
(the <code>pid</code>, from <code>cesh compute ps</code>), and your key, then type
at it like a shell &mdash; e.g. the <code>/s/dice</code> game.</p>
<p><a href="/dev/dial">&rarr; open the terminal</a></p>
<p class=muted><a href="/">&larr; home</a></p>`);
}

// --- Program browse (/i/): proxy one HTTP exchange into a compute instance ---

// The HTTP/1.1 request the gateway sends into the instance. The /i/ scope is a
// program, so any method is forwarded verbatim and a request body (POST/PUT/...)
// is re-framed with its Content-Type and a trusted Content-Length. Connection:
// close makes the Lua program answer once and close, giving cesh a clean EOF.
function sanitizeHeaderVal(v) {
  return String(v || '').replace(/[\r\n\x00-\x1f\x7f]/g, '');
}

function buildProgRequest(req, requestTarget, hostHeader, body) {
  const safeTarget = (requestTarget || '/').replace(/[\s\r\n\x00-\x1f\x7f]/g, '');
  const safeHost = sanitizeHeaderVal(hostHeader);
  const safeMethod = /^[A-Z]+$/.test(req.method || '') ? req.method : 'GET';
  const lines = [
    `${safeMethod} ${safeTarget || '/'} HTTP/1.1`,
    `Host: ${safeHost}`,
    'Accept: */*',
  ];
  if (body && body.length) {
    const ct = sanitizeHeaderVal(req.headers['content-type']) || 'application/octet-stream';
    lines.push(`Content-Type: ${ct}`);
    lines.push(`Content-Length: ${body.length}`);
  }
  lines.push('Connection: close');
  const head = Buffer.from(lines.join('\r\n') + '\r\n\r\n', 'utf8');
  return (body && body.length) ? Buffer.concat([head, body]) : head;
}

// Collect a request body up to a cap. GET/HEAD carry none.
function readBody(req, cap) {
  return new Promise((resolve) => {
    if (req.method === 'GET' || req.method === 'HEAD') return resolve(Buffer.alloc(0));
    const chunks = []; let len = 0, settled = false;
    const done = () => { if (!settled) { settled = true; resolve(Buffer.concat(chunks)); } };
    req.on('data', (d) => {
      if (len + d.length > cap) { chunks.push(d.subarray(0, cap - len)); len = cap; done(); try { req.destroy(); } catch {} return; }
      chunks.push(d); len += d.length;
    });
    req.on('end', done);
    req.on('error', done);
  });
}

// Re-emit the program's HTTP/1.1 response through the Node response. Hop-by-hop
// and framing headers are stripped (cesweb sets its own); the whole thing is
// no-store - this scope is a live proxy, never cached.
function emitProgResponse(req, res, buf) {
  const sep = buf.indexOf('\r\n\r\n');
  if (sep < 0) return sendHtml(res, 502, page('502',
    '<h1>502</h1><p>the program did not return an HTTP response.</p>'));
  const head = buf.subarray(0, sep).toString('latin1').split('\r\n');
  const statusLine = head.shift() || '';
  const m = statusLine.match(/^HTTP\/1\.[01] +(\d{3})\b/);
  if (!m) return sendHtml(res, 502, page('502',
    '<h1>502</h1><p>the program returned a malformed status line.</p>'));
  const HOP = new Set(['connection', 'keep-alive', 'transfer-encoding',
    'content-length', 'proxy-connection', 'upgrade', 'te', 'trailer']);
  const headers = {};
  for (const line of head) {
    const i = line.indexOf(':');
    if (i < 0) continue;
    const name = line.slice(0, i).trim().toLowerCase();
    if (!name || HOP.has(name)) continue;
    headers[name] = line.slice(i + 1).trim();
  }
  const body = buf.subarray(sep + 4);
  headers['content-length'] = String(body.length);
  headers['cache-control'] = 'no-store';
  res.writeHead(parseInt(m[1], 10), headers);
  if (req.method === 'HEAD') return res.end();
  res.end(body);
}

async function proxyProgramTarget(req, res, u, { host, cesPort, dialTarget, subPath }) {
  const ip = clientIp(req);
  if (progInflight >= PROG_MAX_INFLIGHT)
    return sendHtml(res, 503, page('503', '<h1>503</h1><p>gateway busy, try again shortly.</p>'), { 'retry-after': '2' });
  if ((progPerIp.get(ip) || 0) >= PROG_MAX_PER_IP)
    return sendHtml(res, 429, page('429', '<h1>429</h1><p>too many requests from your address.</p>'), { 'retry-after': '2' });
  progInflight++;
  progPerIp.set(ip, (progPerIp.get(ip) || 0) + 1);
  try {
    if (ALLOW.length && !ALLOW.includes(host)) return sendHtml(res, 403, page('403',
      `<h1>403</h1><p><code>${esc(host)}</code> is not allowed by this gateway.</p>`));

    const target = `${host}:${cesPort}`;
    let info;
    try { info = await engine.resolve(target); }
    catch (e) { return sendHtml(res, 502, page('502',
      `<h1>502</h1><p>${esc(String(e?.message || e))}</p>`)); }
    if (!info || !info.rpcPort) return sendHtml(res, 502, page('502',
      '<h1>502</h1><p>server has no compute/rpc service.</p>'));

    const body = await readBody(req, PROG_MAX_BYTES);
    const reqBytes = buildProgRequest(req, subPath + (u.search || ''), host, body);
    const r = await dialHttp(CESH, target, info.rpcPort, info.serverKey, dialTarget, reqBytes,
      { ...walletOpts, timeoutMs: PROG_TIMEOUT_MS, maxBytes: PROG_MAX_BYTES });
    if (!r.ok) return sendHtml(res, 502, page('502',
      `<h1>502</h1><p>the program did not answer${r.truncated ? ' (response too large)' : ''}.</p>`));
    return emitProgResponse(req, res, r.stdout);
  } catch (e) {
    console.error('proxyProgram error:', e?.stack || e);
    try { sendHtml(res, 500, page('500', '<h1>500</h1>')); } catch {}
  } finally {
    progInflight--;
    const n = (progPerIp.get(ip) || 1) - 1;
    if (n <= 0) progPerIp.delete(ip); else progPerIp.set(ip, n);
  }
}

async function proxyProgram(req, res, u) {
  const parsed = parseProgPath(u.pathname, DEFAULT_CES_PORT, DEFAULT_HOST);
  if (!parsed) return sendHtml(res, 404, page('404',
    '<h1>404</h1><p>Usage: <code>/i/&lt;host&gt;[-port]/&lt;pid&gt;[/path]</code></p>'));
  return proxyProgramTarget(req, res, u, {
    host: parsed.host, cesPort: parsed.cesPort, dialTarget: parsed.pid, subPath: parsed.subPath,
  });
}

async function proxyService(req, res, u) {
  const parsed = parseServicePath(u.pathname, DEFAULT_CES_PORT, DEFAULT_HOST);
  if (!parsed) return sendHtml(res, 404, page('404',
    '<h1>404</h1><p>Usage: <code>/service/&lt;name&gt;[/path]</code> or <code>/service/&lt;host&gt;[-port]/&lt;name&gt;[/path]</code></p>'));
  if (parsed.redirect) {
    res.writeHead(301, { location: parsed.redirect + (u.search || ''), 'content-length': 0 });
    return res.end();
  }
  return proxyProgramTarget(req, res, u, {
    host: parsed.host, cesPort: parsed.cesPort, dialTarget: parsed.target, subPath: parsed.subPath,
  });
}

const httpd = http.createServer((req, res) => {
  try {
    const u = new URL(req.url, 'http://gateway');

    // The /i/ program scope forwards the whole request (any method, any body) to
    // the compute instance -- it is a program, not a static file, so it is not
    // limited to GET/HEAD like the read-only file/dev scopes below.
    if (PROG_ENABLED && (u.pathname === '/i' || u.pathname.startsWith('/i/'))) {
      proxyProgram(req, res, u);
      return;
    }
    // Whole-word Compute Service browse scope (/service/...): resolves and dials
    // by permanent service name (with canonical trailing-slash / @user redirects).
    if (PROG_ENABLED && (u.pathname === '/service' || u.pathname.startsWith('/service/'))) {
      proxyService(req, res, u);
      return;
    }

    if (req.method !== 'GET' && req.method !== 'HEAD') {
      return sendHtml(res, 405, page('405', '<h1>405</h1>'), { allow: 'GET, HEAD' });
    }
    if (u.pathname === '/status' || u.pathname === '/status/') return sendJson(res, 200, engine.stats());

    // Dev tools index.
    if (u.pathname === '/dev' || u.pathname === '/dev/') return sendHtml(res, 200, devIndex());

    // Web terminal page (a dev tool; its WebSocket upgrade is handled below). The
    // target server + pid live in the page — the session runs on the user's own
    // key, so it isn't namespaced to a server in the URL. The path MAY prefill
    // them: /dev/dial/<host>[-port]/<pid> or /dev/dial/<pid>.
    if (u.pathname === '/dev/dial' || u.pathname.startsWith('/dev/dial/')) {
      return sendHtml(res, 200, termPage(parseDialPath(u.pathname, DEFAULT_CES_PORT, DEFAULT_HOST)));
    }

    // A bare zone letter is the zone root: /s -> /s/ -> /s/index.html.
    if (DEFAULT_HOST && /^\/(h|f|p|s)$/.test(u.pathname)) return redirectSlash(res, u);

    const parsed = parseRequestPath(u.pathname, DEFAULT_CES_PORT, DEFAULT_HOST);
    if (parsed.kind === 'favicon') { res.writeHead(204); return res.end(); }
    if (parsed.kind === 'root') return sendHtml(res, 200, landing());

    const { host, cesPort, cesPath } = parsed;
    const target = `${host}:${cesPort}`;
    if (ALLOW.length && !ALLOW.includes(host)) {
      return sendHtml(res, 403, page('403',
        `<h1>403</h1><p><code>${esc(host)}</code> is not allowed by this gateway.</p>`));
    }
    if (!ZONES.some((z) => cesPath.startsWith(z))) {
      return sendHtml(res, 400, page('400',
        `<h1>400</h1><p>Path must start with a CES zone: <code>/h/ /f/ /p/ /s/</code>.</p>`));
    }

    // The whole web path: read the engine's state and render it.
    const snap = engine.requestContent(host, cesPort, cesPath);
    if (snap.state === State.READY) {
      return serveLocal(req, res, snap.file, contentTypeFor(cesPath), snap.size || null);
    }
    if (snap.state === State.FAILED) {
      if (snap.errKind === 'isdir') return redirectSlash(res, u);
      return errPage(res, snap.errKind, target, cesPath);
    }
    // resolving / statting / queued / downloading → live sitrep, auto-refresh.
    return sendHtml(res, 200, sitrepPage(snap, target));
  } catch (e) {
    // After the headers there is no 500 to send, so end the connection.
    if (res.headersSent) res.destroy();
    else try { sendHtml(res, 500, page('500', '<h1>500</h1>')); } catch {}
    console.error('handler error:', e?.stack || e);
  }
});

// WebSocket upgrade → web terminal. One fixed endpoint, /dev/dial: the target
// server + pid arrive in the hello frame (the terminal manager validates +
// allow-checks them), since the session runs on the user's own key.
httpd.on('upgrade', (req, socket, head) => {
  let u;
  try { u = new URL(req.url, 'http://gateway'); } catch { return socket.destroy(); }

  // /dev/dial: user-key terminal (target rides the hello frame).
  if (u.pathname === '/dev/dial') {
    return wss.handleUpgrade(req, socket, head, (ws) => terminals.handle(ws, { ip: clientIp(req) }));
  }

  // /i/<host>[-port]/<pid>[/sub]: gateway-key WebSocket into a compute instance.
  // Same scope as the /i/ HTTP proxy; the program frames messages over CesPlex.
  if (PROG_ENABLED && (u.pathname === '/i' || u.pathname.startsWith('/i/'))) {
    const p = parseProgPath(u.pathname, DEFAULT_CES_PORT, DEFAULT_HOST);
    if (!p) return socket.destroy();
    if (ALLOW.length && !ALLOW.includes(p.host)) return socket.destroy();
    const reqTarget = p.subPath + (u.search || '');
    if (/[\s\r\n\x00-\x1f\x7f]/.test(reqTarget)) return socket.destroy();
    const hs = [`GET ${reqTarget} HTTP/1.1`, `Host: ${p.host}`];
    if (req.headers['sec-websocket-protocol']) {
      const proto = sanitizeHeaderVal(req.headers['sec-websocket-protocol']);
      if (proto) hs.push(`Sec-WebSocket-Protocol: ${proto}`);
    }
    const handshake = hs.join('\r\n') + '\r\n\r\n';
    return wss.handleUpgrade(req, socket, head, (ws) =>
      progWs.handle(ws, { host: p.host, cesPort: p.cesPort, pid: p.pid, handshake }, { ip: clientIp(req) }));
  }

  // /service/[<host>[-port]/]<name>[/sub]: gateway-key WebSocket into a named Compute Service.
  // Never forward gateway cookies or Authorization headers to untrusted services.
  if (PROG_ENABLED && (u.pathname === '/service' || u.pathname.startsWith('/service/'))) {
    const p = parseServicePath(u.pathname, DEFAULT_CES_PORT, DEFAULT_HOST);
    if (!p || p.redirect) return socket.destroy();
    if (ALLOW.length && !ALLOW.includes(p.host)) return socket.destroy();
    const reqTarget = p.subPath + (u.search || '');
    if (/[\s\r\n\x00-\x1f\x7f]/.test(reqTarget)) return socket.destroy();
    const hs = [`GET ${reqTarget} HTTP/1.1`, `Host: ${p.host}`];
    if (req.headers['sec-websocket-protocol']) {
      const proto = sanitizeHeaderVal(req.headers['sec-websocket-protocol']);
      if (proto) hs.push(`Sec-WebSocket-Protocol: ${proto}`);
    }
    const handshake = hs.join('\r\n') + '\r\n\r\n';
    return wss.handleUpgrade(req, socket, head, (ws) =>
      progWs.handle(ws, { host: p.host, cesPort: p.cesPort, pid: p.target, handshake }, { ip: clientIp(req) }));
  }

  socket.destroy();
});

httpd.listen(PORT, BIND, async () => {
  if (!GATEWAY_PUBKEY) {
    try { GATEWAY_PUBKEY = (await gatewayPubkey(CESH, walletOpts)) || ''; } catch {}
  }
  // Prime + keep the home page's "balance on the default server" fresh.
  refreshBalance().catch(() => {});
  const bt = setInterval(() => refreshBalance().catch(() => {}), 120000);
  if (bt.unref) bt.unref();
  const realPort = httpd.address().port;   // honors PORT=0 (OS-assigned) for tests
  const s = engine.stats();
  console.error(
    `cesweb on http://${BIND}:${realPort}  cesh=${CESH}  defaultHost=${DEFAULT_HOST || '(none)'}` +
    `  cache=${CACHE_DIR} (${fmtBytes(s.freeBytes)} free)` +
    `  account=${GATEWAY_PUBKEY || '(none)'}`
  );
});
