// src/file_cache.js - instant zero-price static file engine over cesh rpc.
//
// Enforces hard pricePerKb === 0 gating (both on STAT and atomic
// max_price_per_kb: 0 on file_get), inline singleflight cold fetches, bounded
// RAM+disk LRU with immutable versioned blobs and synchronous fd open/fstat
// before writeHead, untrusted single-file size caps, disk budget reservation,
// concurrent bulk fetch limiting, conditional 304/Range serving, and static
// XSS + clickjacking defense headers.

import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import { contentTypeFor } from './mime.js';
import { etagMatches } from './service_proxy.js';

const TMP_SWEEP_INTERVAL_MS = 10 * 60 * 1000;
const TMP_STALE_AGE_MS = 10 * 60 * 1000;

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

class Semaphore {
  constructor(limit) {
    this.limit = Math.max(1, limit);
    this.active = 0;
    this.queue = [];
  }

  acquire() {
    if (this.active < this.limit) {
      this.active++;
      return Promise.resolve(() => this._release());
    }
    return new Promise((resolve) => {
      this.queue.push(() => {
        this.active++;
        resolve(() => this._release());
      });
    });
  }

  _release() {
    this.active = Math.max(0, this.active - 1);
    if (this.active < this.limit && this.queue.length > 0) {
      const next = this.queue.shift();
      next();
    }
  }
}

export class FileCache {
  constructor(opts = {}) {
    this.cacheDir = opts.cacheDir;
    this.blobsDir = path.join(this.cacheDir, 'blobs');
    this.maxBytes = (opts.cacheMb ?? 256) * 1024 * 1024;
    // An entry is two files, a blob and its meta.json, so it takes 8 KB of disk also
    // when its content is one byte.
    this.maxEntries = Math.floor(this.maxBytes / 8192);
    this.untrustedMaxFileBytes = opts.untrustedMaxFileBytes ??
      Math.min(32 * 1024 * 1024, Math.floor(this.maxBytes / 4));
    this.pageCsp = `sandbox ${opts.pageSandbox ?? ''}`.trim();
    this.resolver = opts.resolver;
    this.rpc = opts.rpc;
    this.now = opts.now || (() => Date.now());
    this.log = opts.log || (() => {});
    this.revalidateTtlMs = opts.revalidateTtlMs ?? 60000;
    // How much older a copy may be while the server is asked. The Cache-Control
    // header of serveEntry has the same two times.
    this.maxStaleMs = opts.maxStaleMs ?? 300000;
    this.revalidateTimeoutMs = opts.revalidateTimeoutMs ?? 10000;
    this.fetchTimeoutMs = opts.fetchTimeoutMs ?? 60000;
    this.fetchSem = new Semaphore(opts.maxConcurrentFetches ?? 4);
    // A page can have hundreds of old copies. A new file must not wait for all their updates.
    this.revalidateSem = new Semaphore(4);

    this.entries = new Map(); // cesPath -> entry (insertion order = LRU)
    this.totalBytes = 0;
    this.reservedBytes = 0;
    this.blobGen = 1;
    this.inflight = new Map();
    this.revalidating = new Map(); // cesPath -> the promise of the check
    this.noAnswerMs = -Infinity;   // the time of the last check that the server did not answer

    fs.mkdirSync(this.blobsDir, { recursive: true });
    this._loadExisting();

    this.sweepTimer = setInterval(() => this.sweepStaleTmp(), TMP_SWEEP_INTERVAL_MS);
    if (this.sweepTimer.unref) this.sweepTimer.unref();
  }

  close() {
    if (this.sweepTimer) {
      clearInterval(this.sweepTimer);
      this.sweepTimer = null;
    }
  }

  hasCached(cesPath) {
    return this.entries.has(cesPath);
  }

  _metaPath(cesPath) {
    return path.join(this.blobsDir, `${hashKey(cesPath)}.meta.json`);
  }

  _nextBlobPath(cesPath) {
    const gen = this.blobGen++;
    const blobFile = `${hashKey(cesPath)}-${gen}`;
    return {
      blobFile,
      diskPath: path.join(this.blobsDir, blobFile),
    };
  }

  sweepStaleTmp(maxAgeMs = TMP_STALE_AGE_MS) {
    let names;
    try {
      names = fs.readdirSync(this.blobsDir);
    } catch {
      return;
    }
    const nowMs = Date.now();
    for (const name of names) {
      if (!name.includes('.tmp.')) continue;
      const p = path.join(this.blobsDir, name);
      try {
        const st = fs.statSync(p);
        if (nowMs - st.mtimeMs >= maxAgeMs) fs.unlinkSync(p);
      } catch {}
    }
  }

  _loadExisting() {
    let names;
    try {
      names = fs.readdirSync(this.blobsDir);
    } catch {
      return;
    }
    const referencedBlobs = new Set();
    const loaded = [];

    for (const name of names) {
      if (name.includes('.tmp.')) {
        try { fs.unlinkSync(path.join(this.blobsDir, name)); } catch {}
        continue;
      }
      if (!name.endsWith('.meta.json')) continue;
      const metaPath = path.join(this.blobsDir, name);
      const baseId = name.slice(0, -'.meta.json'.length);
      try {
        const meta = JSON.parse(fs.readFileSync(metaPath, 'utf8'));
        const blobFile = (meta && typeof meta.blobFile === 'string' && meta.blobFile && !meta.blobFile.includes('/'))
          ? meta.blobFile
          : baseId;
        const diskPath = path.join(this.blobsDir, blobFile);
        const st = fs.statSync(diskPath);
        if (!meta || typeof meta.path !== 'string' || !st.isFile() || st.size !== meta.size) {
          try { fs.unlinkSync(metaPath); } catch {}
          try { fs.unlinkSync(diskPath); } catch {}
          continue;
        }
        const mGen = blobFile.match(/-(\d+)$/);
        if (mGen) {
          const g = parseInt(mGen[1], 10);
          if (g >= this.blobGen) this.blobGen = g + 1;
        }
        referencedBlobs.add(blobFile);
        loaded.push({
          path: meta.path,
          node: meta.node || '',
          size: meta.size,
          modifiedUs: meta.modifiedUs || 0,
          fetchedMs: meta.fetchedMs || 0,
          lastUsedMs: meta.lastUsedMs || meta.fetchedMs || 0,
          blobFile,
          diskPath,
          metaPath,
        });
      } catch {
        try { fs.unlinkSync(metaPath); } catch {}
      }
    }

    // Clean any unreferenced orphan blobs left over from crashes.
    for (const name of names) {
      if (name.endsWith('.meta.json') || name.includes('.tmp.')) continue;
      if (!referencedBlobs.has(name)) {
        try { fs.unlinkSync(path.join(this.blobsDir, name)); } catch {}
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

  _overLimit() {
    return this.totalBytes + this.reservedBytes > this.maxBytes ||
      this.entries.size > this.maxEntries;
  }

  _evictIfNeeded(protectedPath) {
    if (!this._overLimit()) return;
    for (const key of [...this.entries.keys()]) {
      if (!this._overLimit()) break;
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
    // Safe on POSIX: unlinking old versioned blob leaves any open read stream fd intact.
    if (prev && prev.diskPath !== entry.diskPath) {
      try { fs.unlinkSync(prev.diskPath); } catch {}
    }
    this._evictIfNeeded(entry.path);
  }

  async _fetchIntoCache(cesPath, node, stat, timeoutMs, { trusted = false } = {}) {
    const size = Number(stat.size) || 0;
    const pricePerKb = Number(stat.pricePerKb) || 0;
    const modifiedUs = Number(stat.modifiedUs) || 0;
    const effectiveMaxBytes = trusted ? this.maxBytes : Math.min(this.maxBytes, this.untrustedMaxFileBytes);

    if (pricePerKb > 0) {
      return { ok: false, status: 402, kind: 'paid_file', pricePerKb };
    }
    if (size > effectiveMaxBytes) {
      return { ok: false, status: 413, kind: 'too_large', size };
    }

    const releaseSem = await this.fetchSem.acquire();
    const { blobFile, diskPath } = this._nextBlobPath(cesPath);
    const metaPath = this._metaPath(cesPath);
    const tmpPath = `${diskPath}.tmp.${process.pid}.${Math.random().toString(16).slice(2)}`;
    const metaTmp = `${metaPath}.tmp.${process.pid}.${Math.random().toString(16).slice(2)}`;

    // Reserve disk budget before downloading so concurrent bulk fetches cannot overshoot cache_mb.
    let reserved = size;
    this.reservedBytes += reserved;
    this._evictIfNeeded(cesPath);

    try {
      const got = await this.rpc.fileGet(
        node,
        {
          path: cesPath,
          out_path: tmpPath,
          max_bytes: effectiveMaxBytes,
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

      if (finalSize > effectiveMaxBytes) {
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
        blobFile,
        diskPath,
        metaPath,
      };
      fs.writeFileSync(metaTmp, JSON.stringify({
        path: entry.path,
        node: entry.node,
        size: entry.size,
        modifiedUs: entry.modifiedUs,
        fetchedMs: entry.fetchedMs,
        lastUsedMs: entry.lastUsedMs,
        blobFile: entry.blobFile,
      }));
      fs.renameSync(metaTmp, metaPath);

      // Release this fetch's reservation before committing into totalBytes so it is never double-counted.
      this.reservedBytes = Math.max(0, this.reservedBytes - reserved);
      reserved = 0;
      this._putEntry(entry);
      return { ok: true, entry };
    } catch (err) {
      try { fs.unlinkSync(tmpPath); } catch {}
      try { fs.unlinkSync(metaTmp); } catch {}
      const code = err && err.code ? err.code : 'RPC_ERROR';
      if (code === 'RPC_BUSY') {
        return { ok: false, status: 503, kind: 'busy' };
      }
      if (code === 'PRICE_TOO_HIGH') {
        return { ok: false, status: 402, kind: 'paid_file' };
      }
      if (code === 'TOO_BIG') {
        return { ok: false, status: 413, kind: 'too_large' };
      }
      if (code === 'FILE_NOT_FOUND' || code === 'QUARANTINED') {
        return { ok: false, status: 404, kind: 'not_found' };
      }
      if (code === 'INSUFFICIENT_BALANCE') {
        return { ok: false, status: 402, kind: 'gateway_poor' };
      }
      if (code === 'TIMEOUT' || code === 'RPC_TIMEOUT' || code === 'REVALIDATE_TIMEOUT') {
        return { ok: false, status: 504, kind: 'timeout', detail: err.message };
      }
      return { ok: false, status: 502, kind: 'upstream_error', detail: err.message || code };
    } finally {
      if (reserved > 0) this.reservedBytes = Math.max(0, this.reservedBytes - reserved);
      releaseSem();
    }
  }

  _scheduleRevalidate(entry, trusted) {
    const cesPath = entry.path;
    const running = this.revalidating.get(cesPath);
    if (running) return running;

    const run = async () => {
      const release = await this.revalidateSem.acquire();
      const probe = await withTimeout(
        this.resolver.resolveFile(cesPath, { bypassNegCache: true }),
        this.revalidateTimeoutMs, `revalidate ${cesPath}`).finally(release);
      if (probe.nodeDown || probe.busy) {
        this.noAnswerMs = this.now();
        return;
      }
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
      // A changed file needs as long as a new one.
      const got = await this._fetchIntoCache(cesPath, probe.node, stat, this.fetchTimeoutMs, { trusted });
      // The old copy stays while the server has a problem, and goes when the file is one
      // that a new visitor would not get either.
      if (!got.ok && (got.kind === 'too_large' || got.kind === 'paid_file' || got.kind === 'not_found')) {
        this._removeEntry(cesPath);
      }
    };

    const check = run()
      .catch((err) => {
        this.noAnswerMs = this.now();
        this.log(`[cache] revalidate failed for ${cesPath}: ${err.message}`);
      })
      .finally(() => {
        this.revalidating.delete(cesPath);
      });
    this.revalidating.set(cesPath, check);
    return check;
  }

  async get(cesPath, { trusted = false } = {}) {
    let existing = this.entries.get(cesPath);
    if (existing && fs.existsSync(existing.diskPath)) {
      this._touch(existing);
      const ageMs = this.now() - existing.fetchedMs;
      if (ageMs >= this.revalidateTtlMs) {
        const check = this._scheduleRevalidate(existing, trusted);
        // Each visitor of a page with many files does not wait again for a server that is down.
        if (ageMs >= this.revalidateTtlMs + this.maxStaleMs &&
            this.now() - this.noAnswerMs >= this.revalidateTtlMs) {
          await check;
          // The check can replace the copy or remove it. With no answer the old one stays.
          existing = this.entries.get(cesPath);
        }
      }
      if (existing) return { ok: true, entry: existing, cacheHit: true };
    } else if (existing) {
      this._removeEntry(cesPath);
    }

    const inFlight = this.inflight.get(cesPath);
    if (inFlight) return inFlight;

    const p = (async () => {
      const probe = await this.resolver.resolveFile(cesPath);
      if (probe.busy) {
        return { ok: false, status: 503, kind: 'busy' };
      }
      if (probe.nodeDown) {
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
        // /c/ and /k/ have no directories.
        const lastSeg = cesPath.slice(cesPath.lastIndexOf('/') + 1);
        const hasDirs = !cesPath.startsWith('/c/') && !cesPath.startsWith('/k/');
        if (hasDirs && lastSeg && !lastSeg.includes('.') && !cesPath.endsWith('/index.html')) {
          const dirProbe = await this.resolver.resolveFile(`${cesPath}/index.html`);
          if (dirProbe.found) {
            return { ok: false, status: 301, kind: 'is_dir' };
          }
        }
        return { ok: false, status: 404, kind: 'not_found' };
      }
      return this._fetchIntoCache(cesPath, probe.node, probe.stat, this.fetchTimeoutMs, { trusted });
    })().finally(() => {
      if (this.inflight.get(cesPath) === p) this.inflight.delete(cesPath);
    });

    this.inflight.set(cesPath, p);
    return p;
  }

  // Returns true if response was sent, or false if the blob vanished/changed
  // before writeHead (allowing caller to re-fetch cleanly before sending headers).
  serveEntry(req, res, entry, { trusted = false } = {}) {
    // The visitor can leave while the file comes from the server. `close` was then
    // emitted already, so nothing would close the fd below.
    if (res.destroyed) return true;
    const method = (req.method || 'GET').toUpperCase();

    // Open and fstat synchronously BEFORE writeHead so revalidation or eviction
    // can never corrupt Content-Length/ETag or cause post-header ENOENT.
    let fd;
    let st;
    try {
      fd = fs.openSync(entry.diskPath, 'r');
      st = fs.fstatSync(fd);
    } catch {
      if (fd !== undefined) { try { fs.closeSync(fd); } catch {} }
      if (this.entries.get(entry.path) === entry) this._removeEntry(entry.path);
      return false;
    }

    if (!st.isFile() || st.size !== entry.size) {
      try { fs.closeSync(fd); } catch {}
      if (this.entries.get(entry.path) === entry) this._removeEntry(entry.path);
      return false;
    }

    const closeFd = () => {
      if (fd !== undefined) {
        const toClose = fd;
        fd = undefined;
        try { fs.closeSync(toClose); } catch {}
      }
    };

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
      'x-frame-options': 'SAMEORIGIN',
    };
    if (lastModified) headers['last-modified'] = lastModified;

    // Static XSS neutralization:
    // - SVG everywhere gets a strict non-script sandbox CSP.
    // - Untrusted zones (all but /s/) get CSP: sandbox, with the words of `page_sandbox`
    //   in the config.
    // - Operator /s/ non-SVG content stays trusted.
    if (contentType === 'image/svg+xml') {
      headers['content-security-policy'] = "default-src 'none'; style-src 'unsafe-inline'; sandbox";
    } else if (!trusted) {
      headers['content-security-policy'] = this.pageCsp;
    }
    // A page in the sandbox has the origin "null", so each font and each sealed file is one
    // of another site for it. A browser gives it such a file only with this header. The files
    // are public.
    if (contentType.startsWith('font/') || entry.path.startsWith('/c/')) {
      headers['access-control-allow-origin'] = '*';
    }

    // Conditional 304 Not Modified.
    const inm = req.headers['if-none-match'];
    if (inm) {
      if (etagMatches(inm, etag)) {
        closeFd();
        const h304 = { ...headers };
        delete h304['content-type'];
        delete h304['accept-ranges'];
        res.writeHead(304, h304);
        res.end();
        return true;
      }
    } else if (req.headers['if-modified-since'] && mtimeMs > 0) {
      const imsMs = Date.parse(req.headers['if-modified-since']);
      if (Number.isFinite(imsMs) && Math.floor(mtimeMs / 1000) <= Math.floor(imsMs / 1000)) {
        closeFd();
        const h304 = { ...headers };
        delete h304['content-type'];
        delete h304['accept-ranges'];
        res.writeHead(304, h304);
        res.end();
        return true;
      }
    }

    const total = st.size;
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
          closeFd();
          res.writeHead(416, {
            'content-range': 'bytes */0',
            'x-content-type-options': 'nosniff',
            'x-frame-options': 'SAMEORIGIN',
          });
          res.end();
          return true;
        }
        if (m[1] === '') {
          const suffix = parseInt(m[2], 10);
          if (!Number.isFinite(suffix) || suffix <= 0) {
            closeFd();
            res.writeHead(416, { 'content-range': `bytes */${total}`, 'x-content-type-options': 'nosniff' });
            res.end();
            return true;
          }
          start = Math.max(0, total - suffix);
          end = total - 1;
        } else {
          start = parseInt(m[1], 10);
          end = m[2] === '' ? total - 1 : Math.min(parseInt(m[2], 10), total - 1);
        }
        if (!Number.isFinite(start) || !Number.isFinite(end) || start > end || start >= total) {
          closeFd();
          res.writeHead(416, { 'content-range': `bytes */${total}`, 'x-content-type-options': 'nosniff' });
          res.end();
          return true;
        }
        status = 206;
        headers['content-range'] = `bytes ${start}-${end}/${total}`;
      }
    }

    headers['content-length'] = String(total === 0 ? 0 : (end - start + 1));
    res.writeHead(status, headers);
    if (method === 'HEAD' || total === 0) {
      closeFd();
      res.end();
      return true;
    }

    const streamFd = fd;
    fd = undefined; // ownership handed to ReadStream (autoClose: true)
    const rs = fs.createReadStream(null, { fd: streamFd, start, end, autoClose: true });
    rs.on('error', () => { try { res.destroy(); } catch {} });
    res.on('close', () => rs.destroy());
    rs.pipe(res);
    return true;
  }
}
