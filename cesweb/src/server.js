#!/usr/bin/env node
// src/server.js - cesweb v2 HTTP and WebSocket gateway.

import http from 'node:http';
import net from 'node:net';
import { pathToFileURL } from 'node:url';
import { WebSocketServer } from 'ws';
import { generateConfigToml, loadConfig, usageText } from './config.js';
import { FileCache } from './file_cache.js';
import { NodeResolver } from './resolver.js';
import { OpenAnswers } from './open_answers.js';
import { renderError, renderPortal, sendHtml, sendJson } from './pages.js';
import { buildWsHandshake, ProgWsManager } from './progws.js';
import { TokenBucketPool } from './ratelimit.js';
import { RpcPool } from './rpc.js';
import { isLoopback, ServiceProxy } from './service_proxy.js';
import { parseUrl } from './url.js';

// One line with IPv6 has a /64 or more. So the limits count the network, and not
// each of its addresses.
function limitKey(addr) {
  if (!net.isIPv6(addr)) return addr;
  const v4 = /^::ffff:(\d+\.\d+\.\d+\.\d+)$/i.exec(addr);
  if (v4) return v4[1];
  const [head, tail] = addr.split('::');
  const left = head ? head.split(':') : [];
  const right = tail ? tail.split(':') : [];
  const gap = tail === undefined ? 0 : Math.max(0, 8 - left.length - right.length);
  const groups = [...left, ...Array(gap).fill('0'), ...right];
  return `${groups.slice(0, 4).map((g) => parseInt(g, 16).toString(16)).join(':')}::/64`;
}

// The visitor, as the limits count one. Trust rightmost non-loopback
// X-Forwarded-For hop (Caddy native) before falling back to X-Real-IP, and only
// when the direct TCP peer is loopback.
export function extractClientIp(req) {
  const remote = req.socket?.remoteAddress || 'unknown';
  if (!isLoopback(remote)) return limitKey(remote);

  const xff = req.headers['x-forwarded-for'];
  if (xff && typeof xff === 'string') {
    const hops = xff.split(',').map((s) => s.trim()).filter(Boolean);
    for (let i = hops.length - 1; i >= 0; i--) {
      if (!isLoopback(hops[i])) return limitKey(hops[i]);
    }
    if (hops.length) return hops[hops.length - 1];
  }
  const realIp = req.headers['x-real-ip'];
  if (realIp && typeof realIp === 'string' && realIp.trim()) {
    return limitKey(realIp.trim());
  }
  return remote;
}

function rejectUpgrade(socket, status, text) {
  if (socket.destroyed) return;
  const reason = {
    400: 'Bad Request',
    402: 'Payment Required',
    404: 'Not Found',
    410: 'Gone',
    429: 'Too Many Requests',
    502: 'Bad Gateway',
    503: 'Service Unavailable',
  }[status] || 'Error';
  try {
    socket.write(
      `HTTP/1.1 ${status} ${reason}\r\n` +
      `Content-Type: text/plain; charset=utf-8\r\n` +
      `Connection: close\r\n` +
      `Content-Length: ${Buffer.byteLength(text)}\r\n\r\n${text}`,
    );
  } catch {}
  try { socket.destroy(); } catch {}
}

function sendStaticError(res, method, err, target, rawUrl) {
  if (err.kind === 'is_dir') {
    const q = rawUrl.indexOf('?');
    const p = q >= 0 ? rawUrl.slice(0, q) : rawUrl;
    const s = q >= 0 ? rawUrl.slice(q) : '';
    const loc = (p.endsWith('/') ? p : p + '/') + s;
    res.writeHead(301, { location: loc, 'content-length': '0' });
    return res.end();
  }
  if (err.kind === 'busy') {
    return sendHtml(
      res,
      503,
      renderError(503, 'Service Unavailable', 'The gateway RPC worker is busy. Try again in a few seconds.', { target }),
      { 'retry-after': '2', 'cache-control': 'no-store' },
      method,
    );
  }
  if (err.kind === 'paid_file') {
    return sendHtml(
      res,
      402,
      renderError(
        402,
        'Paid File Not Proxied',
        'This file charges a read fee (pricePerKb > 0). This gateway serves only free static files.',
        { target },
      ),
      { 'cache-control': 'no-store' },
      method,
    );
  }
  if (err.kind === 'gateway_poor') {
    return sendHtml(
      res,
      402,
      renderError(
        402,
        'Gateway Out of Credits',
        'The gateway wallet does not have enough credits to read this file from the CES node.',
        { target },
      ),
      { 'cache-control': 'no-store' },
      method,
    );
  }
  if (err.kind === 'too_large') {
    return sendHtml(
      res,
      413,
      renderError(413, 'Payload Too Large', 'This file exceeds the gateway cache size limit.', { target }),
      { 'cache-control': 'no-store' },
      method,
    );
  }
  if (err.kind === 'not_found') {
    return sendHtml(
      res,
      404,
      renderError(404, 'Not Found', 'This file was not found on the CES node.', { target }),
      { 'cache-control': 'no-store' },
      method,
    );
  }
  if (err.kind === 'bad_name') {
    return sendHtml(
      res,
      400,
      renderError(400, 'Bad Request', 'Malformed CES file path.', { target }),
      { 'cache-control': 'no-store' },
      method,
    );
  }
  if (err.kind === 'timeout') {
    return sendHtml(
      res,
      504,
      renderError(504, 'Gateway Timeout', 'Timed out while reading this file from the CES node.', { target }),
      { 'cache-control': 'no-store' },
      method,
    );
  }
  return sendHtml(
    res,
    err.status || 502,
    renderError(err.status || 502, 'Bad Gateway', err.detail || 'Could not reach CES backend.', { target }),
    { 'cache-control': 'no-store' },
    method,
  );
}

export function createGateway(config, deps = {}) {
  const log = deps.log || ((...a) => console.error('[cesweb]', ...a));
  const ownsRpc = !deps.rpc;
  const rpc = deps.rpc || new RpcPool({
    cesh: config.cesh,
    wallet: config.wallet,
    log,
  });
  const resolver = deps.resolver || new NodeResolver({
    node: config.node,
    rpc,
    log,
  });
  const missLimiter = deps.missLimiter !== undefined
    ? deps.missLimiter
    : new TokenBucketPool({
      perIpBurst: config.visitor_lookup_burst,
      perIpRps: config.visitor_lookup_rate,
      globalBurst: config.total_lookup_burst,
      globalRps: config.total_lookup_rate,
    });
  const fileCache = deps.fileCache || new FileCache({
    cacheDir: config.cache_dir,
    cacheMb: config.cache_mb,
    pageSandbox: config.page_sandbox,
    resolver,
    rpc,
    log,
  });
  const openAnswers = new OpenAnswers({
    maxOpen: config.max_open_requests,
    maxBytes: config.max_unread_mb * 1024 * 1024,
  });
  const serviceProxy = deps.serviceProxy || new ServiceProxy({
    config,
    resolver,
    rpc,
    missLimiter,
    openAnswers,
    log,
  });
  const progWs = deps.progWs || new ProgWsManager({
    cesh: config.cesh,
    wallet: config.wallet,
    resolver,
    serviceProxy,
    log,
  });

  const wss = new WebSocketServer({
    noServer: true,
    maxPayload: progWs.maxMsg,
  });

  const serveStaticPath = async (req, res, method, cesPath, trusted, label, clientIp) => {
    // A service worker answers for the whole directory of its script, and /p/ belongs to
    // everybody. Browsers mark this request. It is refused with each `page_sandbox`.
    if (!trusted && req.headers['service-worker'] !== undefined) {
      return sendHtml(
        res,
        403,
        renderError(403, 'Forbidden', 'A file of this zone cannot be a service worker.', { target: label }),
        { 'cache-control': 'no-store' },
        method,
      );
    }
    for (let attempt = 0; attempt < 2; attempt++) {
      if (!fileCache.hasCached(cesPath) && !resolver.hasCachedFileMiss(cesPath) && missLimiter) {
        const rl = missLimiter.take(clientIp);
        if (!rl.allowed) {
          return sendHtml(
            res,
            429,
            renderError(429, 'Too Many Requests', 'Too many uncached lookups from this address. Try again shortly.', { target: label }),
            { 'retry-after': String(rl.retryAfterSec), 'cache-control': 'no-store' },
            method,
          );
        }
      }
      const got = await fileCache.get(cesPath, { trusted });
      if (!got.ok) return sendStaticError(res, method, got, label, req.url);
      if (fileCache.serveEntry(req, res, got.entry, { trusted })) return;
    }
    return sendHtml(
      res,
      503,
      renderError(503, 'Service Unavailable', 'The cached file changed while being read. Try again.', { target: label }),
      { 'retry-after': '1', 'cache-control': 'no-store' },
      method,
    );
  };

  const server = http.createServer(async (req, res) => {
    openAnswers.add(res);
    const method = (req.method || 'GET').toUpperCase();
    const clientIp = extractClientIp(req);
    try {
      const route = parseUrl(req.url || '/', req.headers.host || '', config);

      if (route.kind === 'bad_request') {
        return sendHtml(
          res,
          400,
          renderError(400, 'Bad Request', 'Malformed URL or invalid path syntax.'),
          { 'cache-control': 'no-store' },
          method,
        );
      }
      if (route.kind === 'gone') {
        return sendHtml(
          res,
          410,
          renderError(
            410,
            'Gone',
            'The /dev browser terminal is no longer served here. Connect directly with cesh:',
            { hint: 'cesh dial <service-or-pid>' },
          ),
          { 'cache-control': 'public, max-age=3600' },
          method,
        );
      }
      if (route.kind === 'redirect') {
        // After a 301 a browser turns a POST into a GET with no body. A 308 keeps both.
        const status = method === 'GET' || method === 'HEAD' ? 301 : 308;
        res.writeHead(status, { location: route.location, 'content-length': '0' });
        return res.end();
      }
      if (route.kind === 'favicon') {
        res.writeHead(204, { 'cache-control': 'public, max-age=86400' });
        return res.end();
      }

      if (route.kind === 'service' || route.kind === 'user_service' || route.kind === 'pid') {
        await serviceProxy.handle(req, res, route, { clientIp });
        return;
      }

      if (method !== 'GET' && method !== 'HEAD') {
        return sendHtml(
          res,
          405,
          renderError(405, 'Method Not Allowed', 'Only GET and HEAD are allowed on this route.'),
          { allow: 'GET, HEAD', 'cache-control': 'no-store' },
          method,
        );
      }

      if (route.kind === 'portal') {
        const pulse = await resolver.nodePulse();
        return sendHtml(
          res,
          200,
          renderPortal(config, pulse),
          { 'cache-control': 'no-cache' },
          method,
        );
      }

      if (route.kind === 'healthz') {
        const pulse = await resolver.nodePulse();
        const ok = Boolean(pulse.node_up);
        return sendJson(
          res,
          ok ? 200 : 503,
          {
            ok,
            node_up: ok,
            online_services: pulse.online_services,
            hibernated_services: pulse.hibernated_services,
            ws_active: progWs.count(),
          },
          {},
          method,
        );
      }

      if (route.kind === 'user_file') {
        const label = `/@${route.user}/files/${route.relPath}`;
        if (!resolver.hasCachedHandle(route.user) && missLimiter) {
          const rl = missLimiter.take(clientIp);
          if (!rl.allowed) {
            return sendHtml(
              res,
              429,
              renderError(429, 'Too Many Requests', 'Too many uncached lookups from this address. Try again shortly.', { target: label }),
              { 'retry-after': String(rl.retryAfterSec), 'cache-control': 'no-store' },
              method,
            );
          }
        }
        const handle = await resolver.resolveHandle(route.user);
        if (handle.busy) {
          return sendStaticError(res, method, { status: 503, kind: 'busy' }, label, req.url);
        }
        if (handle.nodeDown) {
          return sendStaticError(res, method, { status: 502, kind: 'unreachable' }, label, req.url);
        }
        if (!handle.found) {
          return sendHtml(
            res,
            404,
            renderError(404, 'Not Found', `Handle '@${route.user}' is not registered.`, { target: label }),
            { 'cache-control': 'no-store' },
            method,
          );
        }
        const cesPath = `/h/${handle.pubkey}/${route.relPath}`;
        return serveStaticPath(req, res, method, cesPath, false, label, clientIp);
      }

      if (route.kind === 'static') {
        return serveStaticPath(req, res, method, route.cesPath, route.trusted, route.cesPath, clientIp);
      }

      // Not Found (including usage pages for bare /service/, /@user/, /i/).
      let hint;
      if (route.reason === 'service_usage') hint = '/service/<name>/';
      else if (route.reason === 'user_usage') hint = '/@<user>/<app>/\n/@<user>/files/<path>';
      else if (route.reason === 'pid_usage') hint = '/i/<pid>/';
      return sendHtml(
        res,
        404,
        renderError(404, 'Not Found', 'This path does not match any gateway route.', { hint }),
        { 'cache-control': 'no-store' },
        method,
      );
    } catch (err) {
      log('request error:', err?.stack || err);
      if (res.headersSent) {
        try { res.destroy(); } catch {}
      } else {
        try {
          sendHtml(
            res,
            500,
            renderError(500, 'Internal Server Error', 'Unexpected gateway error.'),
            { 'cache-control': 'no-store' },
            method,
          );
        } catch {}
      }
    }
  });

  // Slowloris and idle header protection. ServiceProxy ends a slow body with its own page, so
  // the limit for the whole request comes a little later.
  server.headersTimeout = deps.headersTimeout ?? 10_000;
  server.requestTimeout = deps.requestTimeout ??
    (config.max_body_seconds > 0 ? config.max_body_seconds * 1000 + 15_000 : 0);

  server.on('upgrade', async (req, socket, head) => {
    // Always attach an error listener first so mid-upgrade ECONNRESET never crashes Node.
    socket.on('error', () => { try { socket.destroy(); } catch {} });

    let reservation = null;
    let prep = null;
    let handedOff = false;
    try {
      const host = req.headers.host || '';
      let route = parseUrl(req.url || '/', host, config);
      // A WebSocket does not follow a redirect, so take the address with the last slash here.
      if (route.kind === 'redirect') route = parseUrl(route.location, host, config);
      if (route.kind === 'gone') return rejectUpgrade(socket, 410, 'Gone');
      if (route.kind === 'bad_request') return rejectUpgrade(socket, 400, 'Bad Request');
      if (route.kind !== 'service' && route.kind !== 'user_service' && route.kind !== 'pid') {
        return rejectUpgrade(socket, 404, 'Not Found');
      }

      const ip = extractClientIp(req);
      // Rate-limit uncached WS lookup misses (including uncached apps under a cached handle).
      const cachedH = route.kind === 'user_service' ? resolver.cachedHandle(route.user) : null;
      const wsSvcTarget = route.kind === 'service'
        ? route.target
        : (cachedH && cachedH.found && cachedH.pubkey ? `/h/${cachedH.pubkey}/${route.app}` : null);
      const needsLookup =
        (route.kind === 'user_service' && !cachedH) ||
        (wsSvcTarget !== null && !resolver.hasCachedService(wsSvcTarget)) ||
        (route.kind === 'pid' && !resolver.hasCachedPid(route.pidStr));
      if (needsLookup && missLimiter) {
        const rl = missLimiter.take(ip);
        if (!rl.allowed) return rejectUpgrade(socket, 429, 'Too Many Requests');
      }

      // Atomically reserve (total, perIp) slot BEFORE any async pre-resolve/wake awaits.
      const resv = progWs.reserveSlot(ip);
      if (!resv.ok) {
        return rejectUpgrade(socket, resv.status || 503, resv.reason || 'Too Many Connections');
      }
      reservation = resv;

      prep = await progWs.prepareTarget(route);
      if (socket.destroyed) return;
      if (!prep.ok) return rejectUpgrade(socket, prep.status || 502, prep.reason || 'Bad Gateway');

      const handshake = buildWsHandshake(req, route, config.domain);
      // ws does not call back when it refuses the handshake, or when the client
      // already left. The slot then goes back in `finally`.
      wss.handleUpgrade(req, socket, head, (ws) => {
        handedOff = true;
        progWs.handle(ws, { ...prep, handshake }, { ip }, reservation);
      });
    } catch (err) {
      log('upgrade error:', err?.stack || err);
      rejectUpgrade(socket, 502, 'Bad Gateway');
    } finally {
      if (!handedOff) {
        if (prep && typeof prep.finishWake === 'function') {
          prep.finishWake(false, 'upgrade aborted before handoff', { left: true });
        }
        if (reservation) reservation.release();
      }
    }
  });

  let closed = false;

  return {
    server,
    rpc,
    resolver,
    missLimiter,
    fileCache,
    serviceProxy,
    progWs,
    listen(port = config.port, bind = config.bind) {
      return new Promise((resolve, reject) => {
        const onErr = (err) => reject(err);
        server.once('error', onErr);
        server.listen(port, bind, () => {
          server.off('error', onErr);
          const addr = server.address();
          resolve({
            bind: addr.address,
            port: addr.port,
            url: `http://${addr.address}:${addr.port}`,
          });
        });
      });
    },
    async close() {
      if (closed) return;
      closed = true;
      progWs.stop();
      fileCache.close();
      wss.close();
      await new Promise((resolve) => {
        if (!server.listening) return resolve();
        server.close(() => resolve());
        if (typeof server.closeAllConnections === 'function') {
          server.closeAllConnections();
        }
      });
      if (ownsRpc && rpc && typeof rpc.close === 'function') {
        await rpc.close();
      }
    },
  };
}

async function main() {
  let loaded;
  try {
    loaded = loadConfig(process.argv.slice(2));
  } catch (err) {
    console.error(`cesweb: ${err.message}`);
    process.exit(1);
  }
  if (loaded.help) {
    process.stdout.write(usageText());
    process.exit(0);
  }
  if (loaded.generateConfig) {
    process.stdout.write(generateConfigToml());
    process.exit(0);
  }

  const { config } = loaded;
  const gw = createGateway(config);

  let shuttingDown = false;
  const shutdown = async (sig) => {
    if (shuttingDown) return;
    shuttingDown = true;
    console.error(`[cesweb] received ${sig}, shutting down...`);
    try {
      await gw.close();
    } finally {
      process.exit(0);
    }
  };
  process.on('SIGINT', () => shutdown('SIGINT'));
  process.on('SIGTERM', () => shutdown('SIGTERM'));

  const bound = await gw.listen();
  console.error(
    `[cesweb] listening on ${bound.url} domain=${config.domain} node=${config.node} cache=${config.cache_dir}`,
  );
}

const isMain = process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href;
if (isMain) {
  main().catch((err) => {
    console.error('[cesweb] fatal:', err?.stack || err);
    process.exit(1);
  });
}
