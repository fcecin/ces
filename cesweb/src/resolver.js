// src/resolver.js - single-node resolver over the configured CES server.
//
// Zero remote arbitrary-host proxying and zero port leakage. Operates strictly
// against config.node. Positive and negative LRU caches are strictly split so
// random-miss floods cannot evict legitimate cached services or handles.

import { parseHostPort } from './config.js';

const INTERNAL_SERVICE_PREFIX = '/p/shimu/svc/';

class TtlLru {
  constructor(maxEntries = 4096) {
    this.maxEntries = maxEntries;
    this.map = new Map();
  }

  get(key, nowMs) {
    const entry = this.map.get(key);
    if (!entry) return undefined;
    if (nowMs >= entry.expiresAt) {
      this.map.delete(key);
      return undefined;
    }
    this.map.delete(key);
    this.map.set(key, entry);
    return entry.value;
  }

  set(key, value, ttlMs, nowMs) {
    if (ttlMs <= 0) return;
    if (this.map.has(key)) this.map.delete(key);
    while (this.map.size >= this.maxEntries) {
      const oldest = this.map.keys().next().value;
      this.map.delete(oldest);
    }
    this.map.set(key, { value, expiresAt: nowMs + ttlMs });
  }

  delete(key) {
    this.map.delete(key);
  }

  clear() {
    this.map.clear();
  }
}

function isServiceUsable(info) {
  if (!info || !info.exists || info.redirect) return false;
  return (info.state === 'online' && info.acceptsConn) ||
    (info.state === 'hibernated' && info.canWake);
}

// ATTACH_BY_NAME waits for the listener of a service that started less than 2 s ago
// (kWakeListenTimeoutMs in compute_lua_handler.cpp).
const START_GRACE_US = 2_000_000;

// True while the program of a service is on its way to `set_listener`.
export function isStarting(info, nowMs) {
  return Boolean(info.isService) && info.state === 'online' && !info.acceptsConn &&
    info.startedAtUs > 0 && nowMs * 1000 - info.startedAtUs < START_GRACE_US;
}

function stateRank(state) {
  if (state === 'online') return 3;
  if (state === 'hibernated') return 2;
  if (state === 'offline') return 1;
  return 0;
}

function displayNameForServicePath(p) {
  if (!p) return '';
  if (p.startsWith('/s/')) return p.slice(3).replace(/\.lua$/, '');
  if (p.startsWith('/p/')) return p.slice(3);
  if (p.startsWith('/f/')) return p.slice(3);
  const m = p.match(/^\/h\/[0-9a-f]{64}\/(.+)$/i);
  if (m) return m[1];
  return p;
}

export class NodeResolver {
  constructor(opts = {}) {
    const rawNode = typeof opts.node === 'string' && opts.node.trim()
      ? opts.node.trim()
      : '127.0.0.1:53830';
    const { host, port } = parseHostPort(rawNode, { allowZeroPort: false });
    this.node = host.includes(':') ? `[${host}]:${port}` : `${host}:${port}`;

    this.rpc = opts.rpc;
    this.now = opts.now || (() => Date.now());
    this.log = opts.log || (() => {});
    this.loggedAt = new Map(); // error code -> time of its last line
    this.serviceTtlMs = opts.serviceTtlMs ?? 30000;
    this.negTtlMs = opts.negTtlMs ?? 5000;
    this.handleTtlMs = opts.handleTtlMs ?? 30000;
    this.pulseTtlMs = opts.pulseTtlMs ?? 15000;
    this.rpcInfoTtlMs = opts.rpcInfoTtlMs ?? 60000;
    this.maxPosEntries = opts.maxPosEntries ?? opts.maxCacheEntries ?? 4096;
    this.maxNegEntries = opts.maxNegEntries ?? opts.maxCacheEntries ?? 4096;

    // Split positive and negative caches so random miss storms never evict live entries.
    this.servicePosCache = new TtlLru(this.maxPosEntries);
    this.serviceNegCache = new TtlLru(this.maxNegEntries);
    this.serviceGen = 0; // bounded monotonic invalidation generation
    this.serviceInflight = new Map();

    this.handlePosCache = new TtlLru(this.maxPosEntries);
    this.handleNegCache = new TtlLru(this.maxNegEntries);
    this.handleInflight = new Map();

    this.fileNegCache = new TtlLru(this.maxNegEntries);
    this.fileInflight = new Map();

    this.pidPosCache = new TtlLru(1024);
    this.pidNegCache = new TtlLru(this.maxNegEntries);
    this.pidInflight = new Map();

    this.rpcInfoCache = null;
    this.rpcInfoExpiresAt = 0;
    this.rpcInfoInflight = null;

    this.pulseCache = null;
    this.pulseExpiresAt = 0;
    this.pulseInflight = null;
  }

  // A visitor reads only "did not respond". The operator needs the reason, for example a
  // wallet file that is not there. One line for each kind in 10 s.
  _logFailure(err) {
    const code = err?.code || 'RPC_ERROR';
    const nowMs = this.now();
    if (nowMs - (this.loggedAt.get(code) ?? -Infinity) < 10_000) return;
    this.loggedAt.set(code, nowMs);
    this.log(`[resolver] ${this.node}: ${code}: ${String(err?.message || '').replace(/[\x00-\x1f\x7f]/g, ' ')}`);
  }

  _singleflight(map, key, fn) {
    const existing = map.get(key);
    if (existing) return existing;
    const p = Promise.resolve().then(fn).finally(() => {
      if (map.get(key) === p) map.delete(key);
    });
    map.set(key, p);
    return p;
  }

  hasCachedService(target) {
    const nowMs = this.now();
    return this.servicePosCache.get(target, nowMs) !== undefined ||
      this.serviceNegCache.get(target, nowMs) !== undefined;
  }

  hasCachedHandle(user) {
    return this.cachedHandle(user) !== undefined;
  }

  cachedHandle(user) {
    const nowMs = this.now();
    const pos = this.handlePosCache.get(user, nowMs);
    if (pos !== undefined) return pos;
    return this.handleNegCache.get(user, nowMs);
  }

  hasCachedFileMiss(cesPath) {
    return this.fileNegCache.get(cesPath, this.now()) !== undefined;
  }

  hasCachedPid(pidStr) {
    const nowMs = this.now();
    return this.pidPosCache.get(pidStr, nowMs) !== undefined ||
      this.pidNegCache.get(pidStr, nowMs) !== undefined;
  }

  invalidateService(target) {
    if (!target) return;
    this.serviceGen++;
    this.servicePosCache.delete(target);
    this.serviceNegCache.delete(target);
  }

  invalidateAllServices() {
    this.serviceGen++;
    this.servicePosCache.clear();
    this.serviceNegCache.clear();
  }

  invalidateFile(cesPath) {
    if (!cesPath) return;
    this.fileNegCache.delete(cesPath);
  }

  markPidNotFound(pidStr) {
    if (!pidStr) return;
    this.pidPosCache.delete(pidStr);
    this.pidNegCache.set(pidStr, { found: false, node: this.node, nodeDown: false }, this.negTtlMs, this.now());
  }

  resolveService(target) {
    const nowMs = this.now();
    const pos = this.servicePosCache.get(target, nowMs);
    if (pos) return Promise.resolve(pos);
    const neg = this.serviceNegCache.get(target, nowMs);
    if (neg) return Promise.resolve(neg);

    const startGen = this.serviceGen;
    return this._singleflight(this.serviceInflight, target, async () => {
      try {
        const info = await this.rpc.serviceResolve(this.node, target);
        let result;
        if (info && info.exists) {
          result = { found: true, node: this.node, info, nodeDown: false, busy: false };
          if (this.serviceGen === startGen) {
            if (isServiceUsable(info)) {
              this.servicePosCache.set(target, result, this.serviceTtlMs, this.now());
            } else if (!isStarting(info, this.now())) {
              this.serviceNegCache.set(target, result, this.negTtlMs, this.now());
            }
          }
        } else {
          result = { found: false, node: this.node, info: null, nodeDown: false, busy: false };
          if (this.serviceGen === startGen) {
            this.serviceNegCache.set(target, result, this.negTtlMs, this.now());
          }
        }
        return result;
      } catch (err) {
        this._logFailure(err);
        const busy = Boolean(err && err.code === 'RPC_BUSY');
        // The server answered, and the key of the gateway cannot pay the lookup.
        const poor = Boolean(err && err.code === 'INSUFFICIENT_BALANCE');
        const result = { found: false, node: this.node, info: null, nodeDown: !poor, busy, poor };
        if (this.serviceGen === startGen && !busy) {
          this.serviceNegCache.set(target, result, this.negTtlMs, this.now());
        }
        return result;
      }
    });
  }

  resolveHandle(user) {
    const nowMs = this.now();
    const pos = this.handlePosCache.get(user, nowMs);
    if (pos) return Promise.resolve(pos);
    const neg = this.handleNegCache.get(user, nowMs);
    if (neg) return Promise.resolve(neg);

    return this._singleflight(this.handleInflight, user, async () => {
      try {
        const res = await this.rpc.keynameResolve(this.node, user);
        if (res && res.found && res.key) {
          const out = { found: true, pubkey: String(res.key).toLowerCase(), node: this.node, nodeDown: false, busy: false };
          this.handlePosCache.set(user, out, this.handleTtlMs, this.now());
          return out;
        }
        const out = { found: false, pubkey: '', node: this.node, nodeDown: false, busy: false };
        this.handleNegCache.set(user, out, this.negTtlMs, this.now());
        return out;
      } catch (err) {
        this._logFailure(err);
        const busy = Boolean(err && err.code === 'RPC_BUSY');
        const out = { found: false, pubkey: '', node: this.node, nodeDown: true, busy };
        if (!busy) {
          this.handleNegCache.set(user, out, this.negTtlMs, this.now());
        }
        return out;
      }
    });
  }

  resolveFile(cesPath, { bypassNegCache = false } = {}) {
    if (!bypassNegCache) {
      const neg = this.fileNegCache.get(cesPath, this.now());
      if (neg) return Promise.resolve(neg);
    }

    return this._singleflight(this.fileInflight, cesPath, async () => {
      try {
        const stat = await this.rpc.fileStat(this.node, cesPath);
        this.fileNegCache.delete(cesPath);
        return { found: true, node: this.node, stat, nodeDown: false, busy: false };
      } catch (err) {
        const code = err && err.code ? err.code : 'RPC_ERROR';
        if (code === 'RPC_BUSY') {
          return { found: false, code: 'RPC_BUSY', node: this.node, nodeDown: true, busy: true };
        }
        // The server names a quarantine only under /p/cas/ and /p/key/. For the web
        // it is a missing file, so a cached copy goes too.
        if (code === 'FILE_NOT_FOUND' || code === 'QUARANTINED') {
          const out = { found: false, code: 'FILE_NOT_FOUND', node: this.node, nodeDown: false, busy: false };
          this.fileNegCache.set(cesPath, out, this.negTtlMs, this.now());
          return out;
        }
        if (code === 'BAD_NAME' || code === 'NOT_OWNER' || code === 'INSUFFICIENT_BALANCE') {
          const out = { found: false, code, node: this.node, nodeDown: false, busy: false };
          if (code === 'BAD_NAME') this.fileNegCache.set(cesPath, out, this.negTtlMs, this.now());
          return out;
        }
        this._logFailure(err);
        const out = { found: false, code: 'UNREACHABLE', node: this.node, nodeDown: true, busy: false };
        this.fileNegCache.set(cesPath, out, this.negTtlMs, this.now());
        return out;
      }
    });
  }

  // Verify PID existence on the CES server (used by legacy /i/<pid>/).
  resolvePid(pidStr) {
    const nowMs = this.now();
    const pos = this.pidPosCache.get(pidStr, nowMs);
    if (pos) return Promise.resolve(pos);
    const neg = this.pidNegCache.get(pidStr, nowMs);
    if (neg) return Promise.resolve(neg);

    return this._singleflight(this.pidInflight, pidStr, async () => {
      if (typeof this.rpc.computeStat !== 'function') {
        return { found: true, node: this.node, nodeDown: false, busy: false, unverified: true };
      }
      try {
        const instance = await this.rpc.computeStat(this.node, Number(pidStr), { timeoutMs: 5000 });
        const out = { found: true, node: this.node, instance, nodeDown: false, busy: false };
        this.pidPosCache.set(pidStr, out, 15000, this.now());
        return out;
      } catch (err) {
        const busy = Boolean(err && err.code === 'RPC_BUSY');
        const gone = Boolean(err && err.code === 'COMPUTE_INSTANCE_NOT_FOUND');
        if (!gone) this._logFailure(err);
        const out = { found: false, node: this.node, nodeDown: !gone, busy };
        if (!busy) {
          this.pidNegCache.set(pidStr, out, this.negTtlMs, this.now());
        }
        return out;
      }
    });
  }

  resolveNodeRpc() {
    const nowMs = this.now();
    if (this.rpcInfoCache && nowMs < this.rpcInfoExpiresAt) {
      return Promise.resolve(this.rpcInfoCache);
    }
    if (this.rpcInfoInflight) return this.rpcInfoInflight;

    const p = (async () => {
      const res = await this.rpc.ping(this.node);
      const info = {
        rpcPort: Number(res.rpcPort) || 0,
        serverKey: String(res.serverPublicKey || ''),
      };
      if (info.rpcPort > 0) {
        this.rpcInfoCache = info;
        this.rpcInfoExpiresAt = this.now() + this.rpcInfoTtlMs;
      }
      return info;
    })().finally(() => {
      if (this.rpcInfoInflight === p) this.rpcInfoInflight = null;
    });

    this.rpcInfoInflight = p;
    return p;
  }

  invalidateNodeRpc() {
    this.rpcInfoCache = null;
    this.rpcInfoExpiresAt = 0;
  }

  nodePulse() {
    const nowMs = this.now();
    if (this.pulseCache && nowMs < this.pulseExpiresAt) {
      return Promise.resolve(this.pulseCache);
    }
    if (this.pulseInflight) return this.pulseInflight;

    const p = (async () => {
      let nodeUp = false;
      let busy = false;
      let rawServices = [];
      try {
        const ping = await this.rpc.ping(this.node, { timeoutMs: 4000 });
        if (ping && ping.status === 'ok') nodeUp = true;
      } catch (err) {
        nodeUp = false;
        busy = Boolean(err && err.code === 'RPC_BUSY');
      }

      if (nodeUp) {
        try {
          const listed = await this.rpc.serviceList(this.node, { timeoutMs: 5000 });
          if (listed && Array.isArray(listed.services)) rawServices = listed.services;
        } catch {
          // Compute may be off or wallet may have no services; node is still up.
        }
      }

      const byPath = new Map();
      for (const s of rawServices) {
        if (!s || typeof s.path !== 'string' || !s.path) continue;
        if (s.path.startsWith(INTERNAL_SERVICE_PREFIX)) continue;
        if (!byPath.has(s.path)) {
          byPath.set(s.path, {
            path: s.path,
            name: displayNameForServicePath(s.path),
            state: s.state || 'offline',
            tier: s.tier || 'micro',
            wakePolicy: s.wakePolicy || 'wake_on_call',
            url: `/service/${encodeURIComponent(s.path)}/`,
          });
        }
      }

      const services = [...byPath.values()].sort((a, b) => {
        const rd = stateRank(b.state) - stateRank(a.state);
        if (rd !== 0) return rd;
        return a.name.localeCompare(b.name);
      });

      let onlineServices = 0;
      let hibernatedServices = 0;
      let offlineServices = 0;
      for (const s of services) {
        if (s.state === 'online') onlineServices++;
        else if (s.state === 'hibernated') hibernatedServices++;
        else offlineServices++;
      }

      const snap = {
        ts: this.now(),
        node_up: nodeUp,
        online_services: onlineServices,
        hibernated_services: hibernatedServices,
        offline_services: offlineServices,
        services,
      };
      if (!busy) {
        this.pulseCache = snap;
        this.pulseExpiresAt = this.now() + (nodeUp ? this.pulseTtlMs : this.negTtlMs);
      }
      return snap;
    })().finally(() => {
      if (this.pulseInflight === p) this.pulseInflight = null;
    });

    this.pulseInflight = p;
    return p;
  }
}
