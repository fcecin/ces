// src/open_answers.js - the answers that their visitors did not read to the end yet.
//
// A visitor can ask for many and read none. Each one keeps a connection, and an open file or
// a page in memory. So over a limit, the one that is open for the longest time ends.

export class OpenAnswers {
  // 0 = no limit.
  constructor({ maxOpen = 0, maxBytes = 0 } = {}) {
    this.maxOpen = maxOpen;
    this.maxBytes = maxBytes;
    this.bytes = 0;
    this.open = new Map(); // response -> bytes of its page in memory, oldest first
  }

  add(res) {
    this.open.set(res, 0);
    res.once('close', () => this._drop(res));
    this._trim(res);
  }

  // `res` got a page of `bytes`, which stays in memory until the visitor read it.
  hold(res, bytes) {
    if (!this.open.has(res)) return; // the visitor left
    this.open.set(res, bytes);
    this.bytes += bytes;
    this._trim(res);
  }

  _drop(res) {
    this.bytes -= this.open.get(res) ?? 0;
    this.open.delete(res);
  }

  _trim(newest) {
    for (const [res, bytes] of this.open) {
      const tooMany = this.maxOpen > 0 && this.open.size > this.maxOpen;
      const tooLarge = this.maxBytes > 0 && this.bytes > this.maxBytes;
      if (!tooMany && !tooLarge) return;
      if (res === newest || (!tooMany && bytes === 0)) continue;
      this._drop(res);
      res.destroy();
    }
  }
}
