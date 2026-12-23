import { test } from 'node:test';
import assert from 'node:assert/strict';
import { EventEmitter } from 'node:events';
import fs from 'node:fs';
import http from 'node:http';
import os from 'node:os';
import path from 'node:path';
import { validateConfig } from '../src/config.js';
import { OpenAnswers } from '../src/open_answers.js';
import { createGateway } from '../src/server.js';

function fakeRes() {
  const res = new EventEmitter();
  res.cut = false;
  res.destroy = () => { res.cut = true; res.emit('close'); };
  return res;
}

test('over a limit, the answer that is open for the longest time ends', () => {
  const answers = new OpenAnswers({ maxOpen: 3, maxBytes: 100 });
  const [file, a, b] = [fakeRes(), fakeRes(), fakeRes()];
  for (const r of [file, a, b]) answers.add(r);
  answers.hold(a, 60);
  answers.hold(b, 60);
  assert.deepEqual([file.cut, a.cut, b.cut], [false, true, false], 'the oldest page goes, and not a file');
  assert.equal(answers.bytes, 60);

  const c = fakeRes();
  answers.add(c);
  answers.add(fakeRes());
  assert.equal(file.cut, true, 'the fourth open answer ends the oldest one');

  b.emit('close');                           // read to the end
  assert.equal(answers.bytes, 0);
  answers.hold(b, 60);                       // a page that comes after the visitor left
  assert.equal(answers.bytes, 0);
});

test('the gateway ends the oldest open request over max_open_requests', async () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'cesweb-oa-'));
  const cfg = validateConfig({ listen: '127.0.0.1:0', cache_dir: dir, max_open_requests: 2 });
  let release;
  const gate = new Promise((r) => { release = r; });
  const rpc = {
    async fileStat(_n, p) { await gate; return { remote: p, size: 1, pricePerKb: 0, modifiedUs: 1000000 }; },
    async fileGet(_n, params) {
      fs.writeFileSync(params.out_path, 'x');
      return { remote: params.path, size: 1, pricePerKb: 0, modifiedUs: 1000000 };
    },
    async close() {},
  };
  const gw = createGateway(cfg, { rpc, log: () => {} });
  const { port } = await gw.listen();
  const get = (p) => new Promise((resolve) => {
    http.get({ host: '127.0.0.1', port, path: p, agent: false }, (res) => { res.resume(); resolve(res.statusCode); })
      .on('error', () => resolve('cut'));
  });
  const came = () => new Promise((resolve) => gw.server.once('request', resolve));
  try {
    const answers = [];
    for (const p of ['/p/1', '/p/2', '/p/3']) {
      const here = came();
      answers.push(get(p));
      await here;
    }
    assert.equal(await answers[0], 'cut');
    release();
    assert.deepEqual(await Promise.all(answers.slice(1)), [200, 200]);
  } finally {
    await gw.close();
    fs.rmSync(dir, { recursive: true, force: true });
  }
});
