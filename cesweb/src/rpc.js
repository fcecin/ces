// src/rpc.js - persistent cesh rpc process pool.
//
// Maintains isolated persistent `cesh rpc` workers, each capped strictly
// below cesh rpc's kMaxOpenRequests (256) so stdin can never deadlock:
//   1. lookupWorker: fast control RPCs (ping, service_resolve, service_list,
//      keyname_resolve, file_stat, compute_stat)
//   2. httpWorkers:  parallel lua_http lanes. One `cesh rpc` runs 8 lua_http
//      of one key at a time, so one worker would let one slow service take all.
//      service_start goes here too. It can take seconds, and would stop the lookups.
//   3. bulkWorker:   dedicated file_get transfers to out_path

import { spawn } from 'node:child_process';
import { ServiceConcurrencyGate } from './service_proxy.js';

const DEFAULT_MAX_LINE_BYTES = 24 * 1024 * 1024;
// 4 workers have 32 lanes. A service holds at most 8 (service_proxy.js).
const HTTP_WORKERS = 4;

export class RpcError extends Error {
  constructor(code, message, preExec = true) {
    super(message || code);
    this.name = 'RpcError';
    this.code = String(code || 'RPC_ERROR');
    this.preExec = Boolean(preExec);
  }
}

export class RpcWorker {
  constructor(opts = {}) {
    this.name = opts.name || 'rpc';
    this.cesh = opts.cesh || 'cesh';
    this.args = opts.args || ['rpc'];
    this.log = opts.log || (() => {});
    this.defaultTimeoutMs = opts.defaultTimeoutMs || 15000;
    this.shutdownGraceMs = opts.shutdownGraceMs || 1500;
    this.backoffBaseMs = opts.backoffBaseMs || 200;
    this.backoffMaxMs = opts.backoffMaxMs || 5000;
    this.maxPending = opts.maxPending ?? 96;
    this.maxLineBytes = opts.maxLineBytes ?? DEFAULT_MAX_LINE_BYTES;

    this.child = null;
    this.startedAt = 0;
    this.closing = false;
    this.nextId = 1;
    this.pending = new Map();
    this.stdoutChunks = [];
    this.stdoutBytes = 0;
    this.stderrBuf = '';
    this.failures = 0;
    this.nextStartAt = 0;
  }

  _ensureChild() {
    if (this.closing) throw new RpcError('RPC_CLOSED', `${this.name} worker is closed`, true);
    if (this.child && this.child.exitCode === null && this.child.signalCode === null) {
      return this.child;
    }

    const child = spawn(this.cesh, this.args, {
      stdio: ['pipe', 'pipe', 'pipe'],
    });
    this.child = child;
    this.startedAt = Date.now();
    this.stdoutChunks = [];
    this.stdoutBytes = 0;
    this.stderrBuf = '';

    child.stdin.on('error', () => {
      // Handled by exit/close path.
    });
    child.stdout.on('data', (chunk) => this._onStdout(child, chunk));
    child.stderr.on('data', (chunk) => this._onStderr(chunk));
    child.on('error', (err) => {
      this._onChildDown(child, `spawn error: ${err.message}`);
    });
    child.on('exit', (code, sig) => {
      this._onChildDown(child, `exited (code=${code}, sig=${sig})`);
    });
    return child;
  }

  _abortOversizeLine(child) {
    this.log(`[${this.name}] stdout line exceeded ${this.maxLineBytes} bytes; restarting worker`);
    try { child.kill('SIGKILL'); } catch {}
    this._onChildDown(child, 'oversize stdout line');
  }

  // O(N) chunk accumulation: Buffer.concat runs only when '\n' arrives, and
  // trailing bytes are detached so large chunks are never pinned in memory.
  _onStdout(child, chunk) {
    if (child !== this.child || !chunk.length) return;
    let pos = 0;

    while (pos < chunk.length) {
      const nl = chunk.indexOf(0x0a, pos);
      if (nl < 0) {
        const remLen = chunk.length - pos;
        if (this.stdoutBytes + remLen > this.maxLineBytes) {
          this._abortOversizeLine(child);
          return;
        }
        const tail = pos === 0 ? chunk : Buffer.from(chunk.subarray(pos));
        this.stdoutChunks.push(tail);
        this.stdoutBytes += tail.length;
        return;
      }

      const partLen = nl - pos;
      if (this.stdoutBytes + partLen > this.maxLineBytes) {
        this._abortOversizeLine(child);
        return;
      }

      let lineBuf;
      if (this.stdoutChunks.length === 0) {
        lineBuf = chunk.subarray(pos, nl);
      } else {
        if (partLen > 0) this.stdoutChunks.push(chunk.subarray(pos, nl));
        lineBuf = Buffer.concat(this.stdoutChunks, this.stdoutBytes + partLen);
        this.stdoutChunks = [];
        this.stdoutBytes = 0;
      }

      const line = lineBuf.toString('utf8').trim();
      pos = nl + 1;
      if (line) this._handleLine(line);
      if (child !== this.child) return;
    }
  }

  _onStderr(chunk) {
    this.stderrBuf += chunk.toString('utf8');
    const lines = this.stderrBuf.split(/\r?\n/);
    this.stderrBuf = lines.pop() || '';
    for (const line of lines) {
      const s = line.trim();
      if (s) this.log(`[${this.name}] ${s}`);
    }
    if (this.stderrBuf.length > 4096) {
      this.log(`[${this.name}] ${this.stderrBuf.slice(0, 512)}`);
      this.stderrBuf = '';
    }
  }

  _handleLine(line) {
    let msg;
    try {
      msg = JSON.parse(line);
    } catch {
      this.log(`[${this.name}] malformed stdout line: ${line.slice(0, 120)}`);
      return;
    }
    const id = msg.id;
    const entry = this.pending.get(id);
    if (!entry) return;
    this.pending.delete(id);
    clearTimeout(entry.timer);

    // Child replied cleanly; reset crash backoff.
    this.failures = 0;
    this.nextStartAt = 0;

    if (msg.ok) {
      entry.resolve(msg.result);
    } else {
      const err = msg.error || {};
      entry.reject(new RpcError(err.code || 'RPC_ERROR', err.message || 'rpc error', err.pre_exec));
    }
  }

  _onChildDown(child, reason) {
    if (child !== this.child) return;
    this.child = null;
    this.stdoutChunks = [];
    this.stdoutBytes = 0;

    const aliveMs = Date.now() - this.startedAt;
    if (!this.closing) {
      if (aliveMs > 5000) this.failures = 1;
      else this.failures++;
      const delay = Math.min(this.backoffMaxMs, this.backoffBaseMs * (2 ** (this.failures - 1)));
      this.nextStartAt = Date.now() + delay;
      this.log(`[${this.name}] ${reason}; restart backoff ${delay}ms`);
    }

    const err = new RpcError(
      this.closing ? 'RPC_CLOSED' : 'RPC_CRASHED',
      `${this.name} worker ${reason}`,
      false,
    );
    for (const [id, entry] of this.pending) {
      clearTimeout(entry.timer);
      entry.reject(err);
      this.pending.delete(id);
    }
  }

  async call(method, params = {}, opts = {}) {
    if (this.closing) {
      throw new RpcError('RPC_CLOSED', `${this.name} worker is closed`, true);
    }
    if (this.pending.size >= this.maxPending) {
      throw new RpcError('RPC_BUSY', `${this.name} worker queue full (${this.maxPending})`, true);
    }

    const now = Date.now();
    if (!this.child && this.nextStartAt > now) {
      const waitMs = this.nextStartAt - now;
      await new Promise((r) => setTimeout(r, waitMs));
      if (this.closing) {
        throw new RpcError('RPC_CLOSED', `${this.name} worker is closed`, true);
      }
      if (this.pending.size >= this.maxPending) {
        throw new RpcError('RPC_BUSY', `${this.name} worker queue full (${this.maxPending})`, true);
      }
    }

    const timeoutMs = opts.timeoutMs || this.defaultTimeoutMs;
    const child = this._ensureChild();
    const id = this.nextId++;

    const wireParams = { ...params };
    const isMeta = method === 'shutdown' || method === 'version' ||
      method === 'wallet_info' || method === 'close_sessions';
    if (!isMeta && wireParams.timeout_ms == null) {
      wireParams.timeout_ms = timeoutMs;
    }
    const payload = JSON.stringify({ id, method, params: wireParams }) + '\n';

    return new Promise((resolve, reject) => {
      const localDeadline = isMeta ? timeoutMs : Math.max(timeoutMs + 3000, Math.floor(timeoutMs * 1.25));
      const timer = setTimeout(() => {
        if (!this.pending.has(id)) return;
        this.pending.delete(id);
        reject(new RpcError('RPC_TIMEOUT', `${method} timed out after ${timeoutMs}ms`, false));
      }, localDeadline);
      if (timer.unref) timer.unref();

      this.pending.set(id, { resolve, reject, timer });
      try {
        child.stdin.write(payload);
      } catch (err) {
        this.pending.delete(id);
        clearTimeout(timer);
        reject(new RpcError('RPC_WRITE', err.message, true));
      }
    });
  }

  async close() {
    this.closing = true;
    const child = this.child;
    if (!child) return;

    const exited = new Promise((resolve) => {
      if (child.exitCode !== null || child.signalCode !== null) return resolve();
      child.once('exit', () => resolve());
    });

    try {
      const id = this.nextId++;
      child.stdin.write(JSON.stringify({ id, method: 'shutdown', params: {} }) + '\n');
      child.stdin.end();
    } catch {
      // Fall through to signal escalation.
    }

    const waitWithTimer = (ms) => new Promise((resolve) => {
      let done = false;
      const t = setTimeout(() => {
        if (!done) { done = true; resolve(false); }
      }, ms);
      if (t.unref) t.unref();
      exited.then(() => {
        if (!done) { done = true; clearTimeout(t); resolve(true); }
      });
    });

    if (await waitWithTimer(this.shutdownGraceMs)) return;
    try { child.kill('SIGTERM'); } catch {}
    if (await waitWithTimer(this.shutdownGraceMs)) return;
    try { child.kill('SIGKILL'); } catch {}
    await waitWithTimer(500);
  }
}

export class RpcPool {
  constructor(opts = {}) {
    this.cesh = opts.cesh || 'cesh';
    this.wallet = opts.wallet || '';
    this.log = opts.log || (() => {});
    this.lookup = opts.lookupWorker || new RpcWorker({
      name: 'rpc-lookup',
      cesh: this.cesh,
      log: this.log,
      defaultTimeoutMs: opts.lookupTimeoutMs || 15000,
      maxPending: opts.maxLookupPending ?? 96,
    });
    this.http = opts.httpWorkers || Array.from({ length: HTTP_WORKERS }, (_, i) => new RpcWorker({
      name: `rpc-http-${i}`,
      cesh: this.cesh,
      log: this.log,
      defaultTimeoutMs: opts.httpTimeoutMs || 15000,
      maxPending: opts.maxHttpPending ?? 24,
    }));
    this.bulk = opts.bulkWorker || new RpcWorker({
      name: 'rpc-bulk',
      cesh: this.cesh,
      log: this.log,
      defaultTimeoutMs: opts.bulkTimeoutMs || 60000,
      maxPending: opts.maxBulkPending ?? 16,
    });
    // `cesh rpc` does one lookup at a time, and the worker refuses a request when 96 wait in
    // it. A page can have more new files, so they wait here and leave room for services.
    this.fileLookups = new ServiceConcurrencyGate({ maxConcurrent: 16, maxQueue: 3000, queueTimeoutMs: 60000 });
  }

  _withWallet(server, extra = {}) {
    const p = { server, ...extra };
    if (this.wallet) p.wallet = this.wallet;
    return p;
  }

  ping(server, opts) {
    return this.lookup.call('ping', { server }, opts);
  }

  peerInfo(server, index = 0, opts) {
    return this.lookup.call('peer_info', { server, index }, opts);
  }

  keynameResolve(server, name, opts) {
    return this.lookup.call('keyname_resolve', { server, name }, opts);
  }

  aliasGet(server, params, opts) {
    return this.lookup.call('alias_get', { server, ...params }, opts);
  }

  serviceResolve(server, target, opts) {
    return this.lookup.call('service_resolve', this._withWallet(server, { target }), opts);
  }

  serviceStart(server, target, opts) {
    return this._freeHttpWorker().call('service_start', this._withWallet(server, { target }), opts);
  }

  serviceList(server, opts) {
    return this.lookup.call('service_list', this._withWallet(server), opts);
  }

  computeStat(server, pid, opts) {
    return this.lookup.call('compute_stat', this._withWallet(server, { pid }), opts);
  }

  async fileStat(server, filePath, opts) {
    const release = await this.fileLookups.acquire('file_stat');
    if (!release) throw new RpcError('RPC_BUSY', 'too many files wait for a lookup', true);
    try {
      return await this.lookup.call('file_stat', this._withWallet(server, { path: filePath }), opts);
    } finally {
      release();
    }
  }

  fileGet(server, params, opts) {
    return this.bulk.call('file_get', this._withWallet(server, params), opts);
  }

  luaHttp(server, params, opts) {
    return this._freeHttpWorker().call('lua_http', this._withWallet(server, params), opts);
  }

  _freeHttpWorker() {
    return this.http.reduce((a, b) => (b.pending.size < a.pending.size ? b : a));
  }

  async close() {
    await Promise.all([this.lookup, ...this.http, this.bulk].map((w) => w.close()));
  }
}
