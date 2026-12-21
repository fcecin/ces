// src/rpc.js - persistent cesh rpc process pool.
//
// Maintains two persistent `cesh rpc` child processes:
//   1. mainWorker: control RPCs (ping, service_resolve, service_start,
//      service_list, keyname_resolve, file_stat) + parallel lua_http lanes.
//   2. bulkWorker: dedicated file_get transfers to out_path so large downloads
//      never block control or lua_http traffic.

import { spawn } from 'node:child_process';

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

    this.child = null;
    this.startedAt = 0;
    this.closing = false;
    this.nextId = 1;
    this.pending = new Map();
    this.stdoutBuf = Buffer.alloc(0);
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
    this.stdoutBuf = Buffer.alloc(0);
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

  _onStdout(child, chunk) {
    if (child !== this.child) return;
    this.stdoutBuf = this.stdoutBuf.length ? Buffer.concat([this.stdoutBuf, chunk]) : chunk;
    for (;;) {
      const nl = this.stdoutBuf.indexOf(0x0a);
      if (nl < 0) break;
      const line = this.stdoutBuf.subarray(0, nl).toString('utf8').trim();
      this.stdoutBuf = this.stdoutBuf.subarray(nl + 1);
      if (!line) continue;
      this._handleLine(line);
    }
    if (this.stdoutBuf.length === 0) this.stdoutBuf = Buffer.alloc(0);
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
    this.stdoutBuf = Buffer.alloc(0);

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
    const now = Date.now();
    if (!this.child && this.nextStartAt > now) {
      const waitMs = this.nextStartAt - now;
      await new Promise((r) => setTimeout(r, waitMs));
      if (this.closing) {
        throw new RpcError('RPC_CLOSED', `${this.name} worker is closed`, true);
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
    this.main = opts.mainWorker || new RpcWorker({
      name: 'rpc-main',
      cesh: this.cesh,
      log: this.log,
      defaultTimeoutMs: opts.mainTimeoutMs || 15000,
    });
    this.bulk = opts.bulkWorker || new RpcWorker({
      name: 'rpc-bulk',
      cesh: this.cesh,
      log: this.log,
      defaultTimeoutMs: opts.bulkTimeoutMs || 60000,
    });
  }

  _withWallet(server, extra = {}) {
    const p = { server, ...extra };
    if (this.wallet) p.wallet = this.wallet;
    return p;
  }

  ping(server, opts) {
    return this.main.call('ping', { server }, opts);
  }

  peerInfo(server, index = 0, opts) {
    return this.main.call('peer_info', { server, index }, opts);
  }

  keynameResolve(server, name, opts) {
    return this.main.call('keyname_resolve', { server, name }, opts);
  }

  aliasGet(server, params, opts) {
    return this.main.call('alias_get', { server, ...params }, opts);
  }

  serviceResolve(server, target, opts) {
    return this.main.call('service_resolve', this._withWallet(server, { target }), opts);
  }

  serviceStart(server, target, opts) {
    return this.main.call('service_start', this._withWallet(server, { target }), opts);
  }

  serviceList(server, opts) {
    return this.main.call('service_list', this._withWallet(server), opts);
  }

  fileStat(server, filePath, opts) {
    return this.main.call('file_stat', this._withWallet(server, { path: filePath }), opts);
  }

  fileGet(server, params, opts) {
    return this.bulk.call('file_get', this._withWallet(server, params), opts);
  }

  luaHttp(server, params, opts) {
    return this.main.call('lua_http', this._withWallet(server, params), opts);
  }

  async close() {
    await Promise.all([this.main.close(), this.bulk.close()]);
  }
}
