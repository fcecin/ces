// src/ratelimit.js - bounded global + per-IP token-bucket rate limiter
// for cache-miss RPC paths and cold fetches.

export class TokenBucketPool {
  constructor(opts = {}) {
    this.globalRps = opts.globalRps ?? 100;
    this.globalBurst = opts.globalBurst ?? 300;
    this.perIpRps = opts.perIpRps ?? 20;
    this.perIpBurst = opts.perIpBurst ?? 60;
    this.maxTrackedIps = opts.maxTrackedIps ?? 8192;
    this.now = opts.now || (() => Date.now());

    this.globalTokens = this.globalBurst;
    this.globalLastMs = this.now();
    this.ips = new Map(); // ip -> { tokens, lastMs } (insertion order = LRU)
  }

  _refill(bucket, rate, burst, nowMs) {
    const elapsedSec = Math.max(0, (nowMs - bucket.lastMs) / 1000);
    bucket.tokens = Math.min(burst, bucket.tokens + elapsedSec * rate);
    bucket.lastMs = nowMs;
  }

  take(ip, cost = 1) {
    if (this.globalRps <= 0 || this.perIpRps <= 0) return { allowed: true };
    const nowMs = this.now();

    // Refill global bucket.
    const gElapsed = Math.max(0, (nowMs - this.globalLastMs) / 1000);
    this.globalTokens = Math.min(this.globalBurst, this.globalTokens + gElapsed * this.globalRps);
    this.globalLastMs = nowMs;

    const key = String(ip || 'unknown');
    let ipBucket = this.ips.get(key);
    if (!ipBucket) {
      while (this.ips.size >= this.maxTrackedIps) {
        const oldest = this.ips.keys().next().value;
        this.ips.delete(oldest);
      }
      ipBucket = { tokens: this.perIpBurst, lastMs: nowMs };
      this.ips.set(key, ipBucket);
    } else {
      this._refill(ipBucket, this.perIpRps, this.perIpBurst, nowMs);
      this.ips.delete(key);
      this.ips.set(key, ipBucket);
    }

    if (ipBucket.tokens < cost) {
      const waitSec = Math.ceil((cost - ipBucket.tokens) / this.perIpRps);
      return { allowed: false, scope: 'ip', retryAfterSec: Math.max(1, waitSec) };
    }
    if (this.globalTokens < cost) {
      const waitSec = Math.ceil((cost - this.globalTokens) / this.globalRps);
      return { allowed: false, scope: 'global', retryAfterSec: Math.max(1, waitSec) };
    }

    ipBucket.tokens -= cost;
    this.globalTokens -= cost;
    return { allowed: true };
  }
}
