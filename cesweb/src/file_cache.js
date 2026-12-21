// src/file_cache.js - instant zero-price static file engine over cesh rpc.
//
// Enforces hard pricePerKb === 0 gating (both on STAT and atomic
// max_price_per_kb: 0 on file_get), inline singleflight cold fetches with zero
// HTML sitrep delays, bounded in-RAM LRU disk cache, conditional 304/Range
// serving, and static XSS sandbox headers.

import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import { contentTypeFor } from './mime.js';
import { etagMatches } from './service_proxy.js';

function hashKey(cesPath) {
  return crypto.createHash('sha256').update(cesPath).digest('hex');
}

function makeEtag(size, modifiedUs) {
  return `W/"${size}-${modifiedUs}"`;
}

function withTimeout(promise, ms, label) {
  let timer;
  const timeout = new Promise((_, reject) => {
    timer = setTimeout(() => {
      const err = new Error(`${label} timed out after ${ms}ms`);
      err.code = 'REVALIDATE_TIMEOUT';
      reject(err);
    }, ms);
    if (timer.unref) timer.unref();
  });
  return Promise.race([promise, timeout]).finally(() => clearTimeout(timer));
}

export class FileCache {
  constructor(opts = {}) {
    this.cacheDir = opts.cacheDir;
    this.blobsDir = path.join(this.cacheDir, 'blobs');
    this.maxBytes = (opts.cacheMb ?? 256) * 1024 * 1024;
    this.mesh = opts.mesh;
    this.rpc = opts.rpc;
    this.now = opts.now || (() => Date.now());
    this.log = opts.log || (() => {});
    this.revalidateTtlMs = opts.revalidateTtlMs ?? 60000;
    this.revalidateTimeoutMs = opts.revalidateTimeoutMs ?? 10000;
    this.fetchTimeoutMs = opts.fetchTimeoutMs ?? 60000;

    this.entries = new Map(); // cesPath -> entry (insertion order = LRU)
    this.totalBytes = 0;
    this.inflight = new Map();
    this.revalidating = new Set();

    fs.mkdirSync(this.blobsDir, { recursive: true });
    this._loadExisting();
  }

  _blobPaths(cesPath) {
    const id = hashKey(cesPath);
    return {
      diskPath: path.join(this.blobsDir, id),
      metaPath: path.join(this.blobsDir, `${id}.meta.json`),
    };
  }

  _loadExisting() {
    let names;
    try {
      names = fs.readdirSync(this.blobsDir);
    } catch {
      return;
    }
    const loaded = [];
    for (const name of names) {
      if (name.includes('.tmp.')) {
        try { fs.unlinkSync(path.join(this.blobsDir, name)); } catch {}
        continue;
      }
      if (!name.endsWith('.meta.json')) continue;
      const metaPath = path.join(this.blobsDir, name);
      const diskPath = metaPath.slice(0, -'.meta.json'.length);
      try {
        const meta = JSON.parse(fs.readFileSync(metaPath, 'utf8'));
        const st = fs.statSync(diskPath);
        if (!meta || typeof meta.path !== 'string' || !st.isFile() || st.size !== meta.size) {
          try { fs.unlinkSync(metaPath); } catch {}
          try { fs.unlinkSync(diskPath); } catch {}
          continue;
        }
        loaded.push({
          path: meta.path,
          node: meta.node || '',
          size: meta.size,
          modifiedUs: meta.modifiedUs || 0,
          fetchedMs: meta.fetchedMs || 0,
          lastUsedMs: meta.lastUsedMs || meta.fetchedMs || 0,
          diskPath,
          metaPath,
        });
      } catch {
        try { fs.unlinkSync(metaPath); } catch {}
      }
    }
    loaded.sort((a, b) => a.lastUsedMs - b.lastUsedMs);
    for (const e of loaded) {
      this.entries.set(e.path, e);
      this.totalBytes += e.size;
    }
    this._evictIfNeeded(null);
  }

  _touch(entry) {
    entry.lastUsedMs = this.now();
    this.entries.delete(entry.path);
    this.entries.set(entry.path, entry);
  }

  _removeEntry(cesPath) {
    const entry = this.entries.get(cesPath);
    if (!entry) return;
    this.entries.delete(cesPath);
    this.totalBytes = Math.max(0, this.totalBytes - entry.size);
    try { fs.unlinkSync(entry.diskPath); } catch {}
    try { fs.unlinkSync(entry.metaPath); } catch {}
  }

  _evictIfNeeded(protectedPath) {
    if (this.totalBytes <= this.maxBytes) return;
    for (const key of [...this.entries.keys()]) {
      if (this.totalBytes <= this.maxBytes) break;
      if (key === protectedPath) continue;
      this._removeEntry(key);
    }
  }

  _putEntry(entry) {
    const prev = this.entries.get(entry.path);
    if (prev) {
      this.totalBytes = Math.max(0, this.totalBytes - prev.size);
      this.entries.delete(entry.path);
    }
    this.entries.set(entry.path, entry);
    this.totalBytes += entry.size;
    this._evictIfNeeded(entry.path);
  }

  async _fetchIntoCache(cesPath, node, stat, timeoutMs) {
    const size = Number(stat.size) || 0;
    const pricePerKb = Number(stat.pricePerKb) || 0;
    const modifiedUs = Number(stat.modifiedUs) || 0;

    if (pricePerKb > 0) {
      return { ok: false, status: 402, kind: 'paid_file', pricePerKb };
    }
    if (size > this.maxBytes) {
      return { ok: false, status: 413, kind: 'too_large', size };
    }

    const { diskPath, metaPath } = this._blobPaths(cesPath);
    const tmpPath = `${diskPath}.tmp.${process.pid}.${Math.random().toString(16).slice(2)}`;

    try {
      const got = await this.rpc.fileGet(
        node,
        {
          path: cesPath,
          out_path: tmpPath,
          max_bytes: this.maxBytes,
          max_price_per_kb: 0,
        },
        { timeoutMs },
      );

      // Ensure 0-byte file exists on disk even if a mocked RPC did not touch disk.
      if (!fs.existsSync(tmpPath) && size === 0) {
        fs.writeFileSync(tmpPath, Buffer.alloc(0));
      }
      const st = fs.statSync(tmpPath);
      const finalSize = st.size;
      const finalModUs = Number(got && got.modifiedUs != null ? got.modifiedUs : modifiedUs) || 0;

      if (finalSize > this.maxBytes) {
        try { fs.unlinkSync(tmpPath); } catch {}
        return { ok: false, status: 413, kind: 'too_large', size: finalSize };
      }

      fs.renameSync(tmpPath, diskPath);
      const nowMs = this.now();
      const entry = {
        path: cesPath,
        node,
        size: finalSize,
        modifiedUs: finalModUs,
        fetchedMs: nowMs,
        lastUsedMs: nowMs,
        diskPath,
        metaPath,
      };
      const metaTmp = `${metaPath}.tmp.${process.pid}.${Math.random().toString(16).slice(2)}`;
      fs.writeFileSync(metaTmp, JSON.stringify({
        path: entry.path,
        node: entry.node,
        size: entry.size,
        modifiedUs: entry.modifiedUs,
        fetchedMs: entry.fetchedMs,
        lastUsedMs: entry.lastUsedMs,
      }));
      fs.renameSync(metaTmp, metaPath);

      this._putEntry(entry);
      return { ok: true, entry };
    } catch (err) {
      try { fs.unlinkSync(tmpPath); } catch {}
      const code = err && err.code ? err.code : 'RPC_ERROR';
      if (code === 'PRICE_TOO_HIGH') {
        return { ok: false, status: 402, kind: 'paid_file' };
      }
      if (code === 'TOO_BIG') {
        return { ok: false, status: 413, kind: 'too_large' };
      }
      if (code === 'FILE_NOT_FOUND') {
        return { ok: false, status: 404, kind: 'not_found' };
      }
      if (code === 'INSUFFICIENT_BALANCE') {
        return { ok: false, status: 402, kind: 'gateway_poor' };
      }
      if (code === 'TIMEOUT' || code === 'RPC_TIMEOUT' || code === 'REVALIDATE_TIMEOUT') {
        return { ok: false, status: 504, kind: 'timeout', detail: err.message };
      }
      return { ok: false, status: 502, kind: 'upstream_error', detail: err.message || code };
    }
  }

  _scheduleRevalidate(entry) {
    const cesPath = entry.path;
    if (this.revalidating.has(cesPath)) return;
    this.revalidating.add(cesPath);

    const run = async () => {
      const probe = await this.mesh.resolveFile(cesPath);
      if (probe.allNodesDown) return;
      if (!probe.found) {
        if (probe.code === 'FILE_NOT_FOUND') this._removeEntry(cesPath);
        return;
      }
      const stat = probe.stat;
      if (Number(stat.pricePerKb) > 0) {
        this._removeEntry(cesPath);
        return;
      }
      const cur = this.entries.get(cesPath);
      if (!cur) return;
      if (Number(stat.size) === cur.size && Number(stat.modifiedUs) === cur.modifiedUs) {
        cur.fetchedMs = this.now();
        return;
      }
      await this._fetchIntoCache(cesPath, probe.node, stat, this.revalidateTimeoutMs);
    };

    withTimeout(run(), this.revalidateTimeoutMs, `revalidate ${cesPath}`)
      .catch((err) => {
        this.log(`[cache] revalidate failed for ${cesPath}: ${err.message}`);
      })
      .finally(() => {
        this.revalidating.delete(cesPath);
      });
  }

  async get(cesPath) {
    const existing = this.entries.get(cesPath);
    if (existing && fs.existsSync(existing.diskPath)) {
      this._touch(existing);
      if (this.now() - existing.fetchedMs >= this.revalidateTtlMs) {
        this._scheduleRevalidate(existing);
      }
      return { ok: true, entry: existing, cacheHit: true };
    }
    if (existing) {
      this._removeEntry(cesPath);
    }

    const inFlight = this.inflight.get(cesPath);
    if (inFlight) return inFlight;

    const p = (async () => {
      const probe = await this.mesh.resolveFile(cesPath);
      if (probe.allNodesDown) {
        return { ok: false, status: 502, kind: 'unreachable' };
      }
      if (!probe.found) {
        if (probe.code === 'INSUFFICIENT_BALANCE') {
          return { ok: false, status: 402, kind: 'gateway_poor' };
        }
        if (probe.code === 'BAD_NAME') {
          return { ok: false, status: 400, kind: 'bad_name' };
        }
        // Directory hint: probe <cesPath>/index.html when last segment has no dot.
        const lastSeg = cesPath.slice(cesPath.lastIndexOf('/') + 1);
        if (lastSeg && !lastSeg.includes('.') && !cesPath.endsWith('/index.html')) {
          const dirProbe = await this.mesh.resolveFile(`${cesPath}/index.html`);
          if (dirProbe.found) {
            return { ok: false, status: 301, kind: 'is_dir' };
          }
        }
        return { ok: false, status: 404, kind: 'not_found' };
      }
      return this._fetchIntoCache(cesPath, probe.node, probe.stat, this.fetchTimeoutMs);
    })().finally(() => {
      if (this.inflight.get(cesPath) === p) this.inflight.delete(cesPath);
    });

    this.inflight.set(cesPath, p);
    return p;
  }

  serveEntry(req, res, entry, { trusted = false } = {}) {
    const method = (req.method || 'GET').toUpperCase();
    const contentType = contentTypeFor(entry.path);
    const etag = makeEtag(entry.size, entry.modifiedUs);
    const mtimeMs = entry.modifiedUs > 0 ? Math.floor(entry.modifiedUs / 1000) : 0;
    const lastModified = mtimeMs > 0 ? new Date(mtimeMs).toUTCString() : null;

    const headers = {
      'content-type': contentType,
      etag,
      'cache-control': 'public, max-age=60, stale-while-revalidate=300',
      'accept-ranges': 'bytes',
      'x-content-type-options': 'nosniff',
      'referrer-policy': 'no-referrer',
    };
    if (lastModified) headers['last-modified'] = lastModified;

    // Static XSS neutralization:
    // - SVG everywhere gets a strict non-script sandbox CSP.
    // - Untrusted zones (/h/, /p/, /f/, /@user/files/) get CSP: sandbox.
    // - Operator /s/ non-SVG content stays trusted.
    if (contentType === 'image/svg+xml') {
      headers['content-security-policy'] = "default-src 'none'; style-src 'unsafe-inline'; sandbox";
    } else if (!trusted) {
      headers['content-security-policy'] = 'sandbox';
    }

    // Conditional 304 Not Modified.
    const inm = req.headers['if-none-match'];
    if (inm) {
      if (etagMatches(inm, etag)) {
        const h304 = { ...headers };
        delete h304['content-type'];
        delete h304['accept-ranges'];
        res.writeHead(304, h304);
        return res.end();
      }
    } else if (req.headers['if-modified-since'] && mtimeMs > 0) {
      const imsMs = Date.parse(req.headers['if-modified-since']);
      if (Number.isFinite(imsMs) && Math.floor(mtimeMs / 1000) <= Math.floor(imsMs / 1000)) {
        const h304 = { ...headers };
        delete h304['content-type'];
        delete h304['accept-ranges'];
        res.writeHead(304, h304);
        return res.end();
      }
    }

    const total = entry.size;
    let start = 0;
    let end = total - 1;
    let status = 200;

    let rangeHeader = req.headers.range;
    if (rangeHeader && req.headers['if-range']) {
      const ifRange = String(req.headers['if-range']).trim();
      let rangeValid = false;
      if (ifRange.startsWith('"')) {
        // Strong ETag comparison per RFC 9110: weak ETags never match If-Range.
        rangeValid = ifRange === etag;
      } else if (!ifRange.startsWith('W/') && lastModified) {
        const irMs = Date.parse(ifRange);
        if (Number.isFinite(irMs) && Math.floor(mtimeMs / 1000) === Math.floor(irMs / 1000)) {
          rangeValid = true;
        }
      }
      if (!rangeValid) rangeHeader = null;
    }

    if (rangeHeader) {
      const m = /^bytes=(\d*)-(\d*)$/.exec(String(rangeHeader).trim());
      if (m && (m[1] !== '' || m[2] !== '')) {
        if (total === 0) {
          res.writeHead(416, {
            'content-range': 'bytes */0',
            'x-content-type-options': 'nosniff',
          });
          return res.end();
        }
        if (m[1] === '') {
          const suffix = parseInt(m[2], 10);
          if (!Number.isFinite(suffix) || suffix <= 0) {
            res.writeHead(416, { 'content-range': `bytes */${total}`, 'x-content-type-options': 'nosniff' });
            return res.end();
          }
          start = Math.max(0, total - suffix);
          end = total - 1;
        } else {
          start = parseInt(m[1], 10);
          end = m[2] === '' ? total - 1 : Math.min(parseInt(m[2], 10), total - 1);
        }
        if (!Number.isFinite(start) || !Number.isFinite(end) || start > end || start >= total) {
          res.writeHead(416, { 'content-range': `bytes */${total}`, 'x-content-type-options': 'nosniff' });
          return res.end();
        }
        status = 206;
        headers['content-range'] = `bytes ${start}-${end}/${total}`;
      }
    }

    headers['content-length'] = String(total === 0 ? 0 : (end - start + 1));
    res.writeHead(status, headers);
    if (method === 'HEAD' || total === 0) return res.end();

    const rs = fs.createReadStream(entry.diskPath, { start, end });
    rs.on('error', () => { try { res.destroy(); } catch {} });
    res.on('close', () => rs.destroy());
    rs.pipe(res);
  }
}
