// src/mesh.js - operator fleet resolver over configured local CES nodes.
//
// Zero remote arbitrary-host proxying and zero port leakage. Operates strictly
// across config.nodes (primary first, local fleet peers next).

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

export function serviceReplicaRank(info) {
  if (!info || !info.exists) return -1;
  if (info.state === 'online' && info.acceptsConn) return 4;
  if (info.state === 'hibernated' && info.canWake) return 3;
  if (info.state === 'online') return 2;
  if (info.state === 'hibernated') return 1;
  if (info.state === 'offline') return 0;
  return -1;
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

export class MeshResolver {
  constructor(opts = {}) {
    this.nodes = Array.isArray(opts.nodes) && opts.nodes.length ? [...opts.nodes] : ['127.0.0.1:53830'];
    this.rpc = opts.rpc;
    this.now = opts.now || (() => Date.now());
    this.serviceTtlMs = opts.serviceTtlMs ?? 30000;
    this.negTtlMs = opts.negTtlMs ?? 5000;
    this.handleTtlMs = opts.handleTtlMs ?? 30000;
    this.pulseTtlMs = opts.pulseTtlMs ?? 15000;
    this.rpcInfoTtlMs = opts.rpcInfoTtlMs ?? 60000;
    this.maxCacheEntries = opts.maxCacheEntries ?? 4096;

    this.serviceCache = new TtlLru(this.maxCacheEntries);
    this.serviceEpoch = new Map();
    this.serviceInflight = new Map();

    this.handleCache = new TtlLru(this.maxCacheEntries);
    this.handleInflight = new Map();

    this.fileInflight = new Map();

    this.rpcInfoCache = new TtlLru(64);
    this.rpcInfoInflight = new Map();

    this.pulseCache = null;
    this.pulseExpiresAt = 0;
    this.pulseInflight = null;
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

  invalidateService(target) {
    if (!target) return;
    this.serviceCache.delete(target);
    this.serviceEpoch.set(target, (this.serviceEpoch.get(target) || 0) + 1);
  }

  invalidateAllServices() {
    this.serviceCache.clear();
    for (const k of this.serviceEpoch.keys()) {
      this.serviceEpoch.set(k, (this.serviceEpoch.get(k) || 0) + 1);
    }
  }

  resolveService(target) {
    const cached = this.serviceCache.get(target, this.now());
    if (cached) return Promise.resolve(cached);

    const startEpoch = this.serviceEpoch.get(target) || 0;
    return this._singleflight(this.serviceInflight, target, async () => {
      const settled = await Promise.allSettled(
        this.nodes.map((node) => this.rpc.serviceResolve(node, target)),
      );
      let anyOk = false;
      let best = null;
      let bestRank = -1;

      for (let i = 0; i < settled.length; i++) {
        const s = settled[i];
        if (s.status !== 'fulfilled') continue;
        anyOk = true;
        const info = s.value;
        const rank = serviceReplicaRank(info);
        if (rank > bestRank) {
          bestRank = rank;
          best = { node: this.nodes[i], info };
        }
      }

      let result;
      let ttl;
      if (best && bestRank >= 0) {
        result = { found: true, node: best.node, info: best.info, allNodesDown: false };
        ttl = bestRank >= 3 ? this.serviceTtlMs : this.negTtlMs;
      } else {
        result = { found: false, node: this.nodes[0], info: null, allNodesDown: !anyOk };
        ttl = this.negTtlMs;
      }

      if ((this.serviceEpoch.get(target) || 0) === startEpoch) {
        this.serviceCache.set(target, result, ttl, this.now());
      }
      return result;
    });
  }

  resolveHandle(user) {
    const cached = this.handleCache.get(user, this.now());
    if (cached) return Promise.resolve(cached);

    return this._singleflight(this.handleInflight, user, async () => {
      let anyOk = false;
      for (const node of this.nodes) {
        try {
          const res = await this.rpc.keynameResolve(node, user);
          anyOk = true;
          if (res && res.found && res.key) {
            const out = { found: true, pubkey: String(res.key).toLowerCase(), node, allNodesDown: false };
            this.handleCache.set(user, out, this.handleTtlMs, this.now());
            return out;
          }
        } catch {
          // Try next fleet peer.
        }
      }
      const out = { found: false, pubkey: '', node: null, allNodesDown: !anyOk };
      this.handleCache.set(user, out, this.negTtlMs, this.now());
      return out;
    });
  }

  resolveFile(cesPath) {
    return this._singleflight(this.fileInflight, cesPath, async () => {
      let anyOk = false;
      for (const node of this.nodes) {
        try {
          const stat = await this.rpc.fileStat(node, cesPath);
          return { found: true, node, stat, allNodesDown: false };
        } catch (err) {
          const code = err && err.code ? err.code : 'RPC_ERROR';
          if (code === 'FILE_NOT_FOUND') {
            anyOk = true;
            continue;
          }
          if (code === 'BAD_NAME' || code === 'NOT_OWNER' || code === 'INSUFFICIENT_BALANCE') {
            return { found: false, code, node, allNodesDown: false };
          }
          // Network/unreachable error: try next local fleet peer.
        }
      }
      return {
        found: false,
        code: anyOk ? 'FILE_NOT_FOUND' : 'UNREACHABLE',
        node: this.nodes[0],
        allNodesDown: !anyOk,
      };
    });
  }

  resolveNodeRpc(node) {
    const cached = this.rpcInfoCache.get(node, this.now());
    if (cached) return Promise.resolve(cached);

    return this._singleflight(this.rpcInfoInflight, node, async () => {
      const res = await this.rpc.ping(node);
      const info = {
        rpcPort: Number(res.rpcPort) || 0,
        serverKey: String(res.serverPublicKey || ''),
      };
      if (info.rpcPort > 0) {
        this.rpcInfoCache.set(node, info, this.rpcInfoTtlMs, this.now());
      }
      return info;
    });
  }

  invalidateNodeRpc(node) {
    this.rpcInfoCache.delete(node);
  }

  fleetPulse() {
    const nowMs = this.now();
    if (this.pulseCache && nowMs < this.pulseExpiresAt) {
      return Promise.resolve(this.pulseCache);
    }
    if (this.pulseInflight) return this.pulseInflight;

    const p = (async () => {
      const checks = await Promise.all(
        this.nodes.map(async (node) => {
          let up = false;
          try {
            const ping = await this.rpc.ping(node, { timeoutMs: 4000 });
            if (ping && ping.status === 'ok') up = true;
          } catch {
            return { node, up: false, services: [] };
          }
          let services = [];
          try {
            const listed = await this.rpc.serviceList(node, { timeoutMs: 5000 });
            if (listed && Array.isArray(listed.services)) services = listed.services;
          } catch {
            // Compute may be off or wallet may have no services; node is still up.
          }
          return { node, up, services };
        }),
      );

      let nodesUp = 0;
      const byPath = new Map();
      for (const c of checks) {
        if (!c.up) continue;
        nodesUp++;
        for (const s of c.services) {
          if (!s || typeof s.path !== 'string' || !s.path) continue;
          if (s.path.startsWith(INTERNAL_SERVICE_PREFIX)) continue;
          const prev = byPath.get(s.path);
          if (!prev || stateRank(s.state) > stateRank(prev.state)) {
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
        nodes_up: nodesUp,
        nodes_total: this.nodes.length,
        online_services: onlineServices,
        hibernated_services: hibernatedServices,
        offline_services: offlineServices,
        services,
      };
      this.pulseCache = snap;
      this.pulseExpiresAt = this.now() + this.pulseTtlMs;
      return snap;
    })().finally(() => {
      if (this.pulseInflight === p) this.pulseInflight = null;
    });

    this.pulseInflight = p;
    return p;
  }
}
