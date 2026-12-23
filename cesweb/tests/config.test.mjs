// tests/config.test.mjs - TOML parser, validation, defaults, caps, and CLI flags.

import { test } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import {
  DEFAULT_CONFIG,
  generateConfigToml,
  loadConfig,
  MAX_BODY_BYTES_CAP,
  MAX_RESPONSE_BYTES_CAP,
  parseToml,
  validateConfig,
} from '../src/config.js';

test('generateConfigToml round-trips through parseToml and validateConfig', () => {
  const toml = generateConfigToml();
  const parsed = parseToml(toml);
  const cfg = validateConfig(parsed);
  assert.equal(cfg.listen, DEFAULT_CONFIG.listen);
  assert.equal(cfg.bind, '127.0.0.1');
  assert.equal(cfg.port, 8088);
  assert.equal(cfg.domain, DEFAULT_CONFIG.domain);
  assert.equal(cfg.title, DEFAULT_CONFIG.title);
  assert.equal(cfg.tagline, DEFAULT_CONFIG.tagline);
  assert.equal(cfg.cesh, DEFAULT_CONFIG.cesh);
  assert.equal(cfg.wallet, DEFAULT_CONFIG.wallet);
  assert.equal(cfg.cache_dir, DEFAULT_CONFIG.cache_dir);
  assert.equal(cfg.cache_mb, 256);
  assert.equal(cfg.mem_cache_mb, 64);
  assert.equal(parsed.page_sandbox, 'allow-downloads allow-popups allow-popups-to-escape-sandbox');
  assert.equal(cfg.max_body_bytes, 4194304);
  assert.equal(cfg.max_response_bytes, 8388608);
  assert.equal(cfg.max_response_seconds, 60);
  assert.equal(cfg.max_requests_per_visitor, 8);
  assert.equal(parsed.max_body_seconds, 180);
  assert.equal(cfg.legacy_pid, false);
  assert.equal(cfg.service_domain, '');
  assert.equal(cfg.node, '127.0.0.1:53830');
  assert.equal(cfg.nodes, undefined);
  assert.deepEqual(parsed, DEFAULT_CONFIG, 'the generated file names each setting with its default');

  // deploy/cesweb.toml template must also round-trip cleanly.
  const deployToml = fs.readFileSync(new URL('../deploy/cesweb.toml', import.meta.url), 'utf8');
  const deployCfg = validateConfig(parseToml(deployToml));
  assert.equal(deployCfg.node, '127.0.0.1:53830');
  assert.deepEqual(parseToml(deployToml), DEFAULT_CONFIG, 'the template names each setting with its default');
});

test('parseToml handles comments, escapes, literal strings, underscores, IPv6 node, and strict array commas', () => {
  const raw = `
# Leading comment
listen = "127.0.0.1:9000" # inline comment
title = "Node #1 \\"alpha\\""
tagline = 'literal # not a comment'
cache_mb = 1_024
legacy_pid = true
service_domain = "SVC.Example.ORG."
node = "[::1]:53850" # IPv6 CES server
`;
  const cfg = validateConfig(parseToml(raw));
  assert.equal(cfg.bind, '127.0.0.1');
  assert.equal(cfg.port, 9000);
  assert.equal(cfg.title, 'Node #1 "alpha"');
  assert.equal(cfg.tagline, 'literal # not a comment');
  assert.equal(cfg.cache_mb, 1024);
  assert.equal(cfg.legacy_pid, true);
  assert.equal(cfg.service_domain, 'svc.example.org');
  assert.equal(cfg.node, '[::1]:53850');

  // Legacy nodes = [...] parses cleanly in TOML and is rejected as an unknown key by validateConfig.
  assert.throws(
    () => validateConfig(parseToml('nodes = [\n  "127.0.0.1:53830",\n]')),
    /unknown config key 'nodes'/,
  );

  // Strict comma state rejects leading or double commas while allowing trailing comma.
  assert.throws(() => parseToml('arr = [, "127.0.0.1:53830"]'), /quoted strings/);
  assert.throws(() => parseToml('arr = ["127.0.0.1:53830",, "127.0.0.1:53840"]'), /quoted strings/);
});

test('validateConfig enforces cesh rpc body/response caps, non-empty paths, single node, and rejects bad inputs', () => {
  assert.equal(MAX_BODY_BYTES_CAP, 8 * 1024 * 1024 - 65536);
  assert.equal(MAX_RESPONSE_BYTES_CAP, 12 * 1024 * 1024 - 4096);

  assert.equal(validateConfig({ max_body_bytes: MAX_BODY_BYTES_CAP }).max_body_bytes, MAX_BODY_BYTES_CAP);
  assert.equal(validateConfig({ max_response_bytes: MAX_RESPONSE_BYTES_CAP }).max_response_bytes, MAX_RESPONSE_BYTES_CAP);
  assert.throws(() => validateConfig({ max_body_bytes: MAX_BODY_BYTES_CAP + 1 }), /max_body_bytes/);
  assert.throws(() => validateConfig({ max_response_bytes: MAX_RESPONSE_BYTES_CAP + 1 }), /max_response_bytes/);
  assert.equal(validateConfig({ max_body_seconds: 0 }).max_body_seconds, 0);
  assert.throws(() => validateConfig({ max_body_seconds: -1 }), /max_body_seconds/);

  assert.throws(() => validateConfig({ bogus_key: 1 }), /unknown config key/);
  assert.throws(() => validateConfig({ nodes: ['127.0.0.1:53830'] }), /unknown config key 'nodes'/);
  assert.throws(() => validateConfig({ node: '' }), /invalid host:port/);
  assert.throws(() => validateConfig({ node: ['127.0.0.1:53830'] }), /must be a string/);
  assert.throws(() => validateConfig({ node: '127.0.0.1:0' }), /port out of range/);
  assert.throws(() => validateConfig({ listen: '127.0.0.1:99999' }), /port out of range/);
  assert.throws(() => validateConfig({ cache_mb: 0 }), /cache_mb/);
  assert.equal(validateConfig({ visitor_lookup_burst: 0 }).visitor_lookup_burst, 0);
  assert.throws(() => validateConfig({ total_lookup_rate: -1 }), /total_lookup_rate/);
  assert.throws(() => validateConfig({ legacy_pid: 'yes' }), /boolean/);
  assert.throws(() => validateConfig({ cesh: '   ' }), /non-empty path/);
  assert.throws(() => validateConfig({ wallet: '' }), /non-empty path/);
  assert.throws(() => validateConfig({ cache_dir: '' }), /non-empty path/);
  assert.throws(() => validateConfig({ domain: 'bad\r\nhost' }), /control characters/);
  assert.throws(() => validateConfig({ domain: 'bad host' }), /without whitespace/);
  assert.equal(validateConfig({ page_sandbox: '' }).page_sandbox, '');
  for (const bad of ['allow-forms; script-src *', 'allow-forms,allow-popups', 'downloads']) {
    assert.throws(() => validateConfig({ page_sandbox: bad }), /page_sandbox/, bad);
  }
  assert.throws(() => parseToml('a = 1\na = 2'), /duplicate key/);
});

test('loadConfig merges TOML file with CLI overrides and supports --generate-config', () => {
  const gen = loadConfig(['--generate-config']);
  assert.equal(gen.generateConfig, true);
  assert.equal(gen.config, null);

  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'cesweb-cfg-'));
  try {
    const cfgPath = path.join(dir, 'cesweb.toml');
    fs.writeFileSync(cfgPath, 'listen = "127.0.0.1:8088"\ncache_mb = 128\nnode = "127.0.0.1:53830"\n');
    const loaded = loadConfig([
      '--config', cfgPath,
      '--listen', '127.0.0.1:0',
      '--cesh', '/tmp/cesh',
      '--wallet', '/tmp/w.txt',
      '--cache-dir', dir,
      '--node', '127.0.0.1:53840',
      '--legacy-pid', 'true',
    ]);
    assert.equal(loaded.generateConfig, false);
    assert.equal(loaded.config.port, 0);
    assert.equal(loaded.config.cache_mb, 128);
    assert.equal(loaded.config.cesh, '/tmp/cesh');
    assert.equal(loaded.config.wallet, '/tmp/w.txt');
    assert.equal(loaded.config.cache_dir, dir);
    assert.equal(loaded.config.node, '127.0.0.1:53840');
    assert.equal(loaded.config.legacy_pid, true);
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }

  assert.throws(() => loadConfig(['--nodes', '127.0.0.1:53830']), /unknown option '--nodes'/);
  assert.throws(() => loadConfig(['--unknown-flag']), /unknown option/);
});

test('the Caddyfile has no upload limit of its own, so max_body_bytes is the one that acts', () => {
  const caddyfile = fs.readFileSync(new URL('../deploy/Caddyfile', import.meta.url), 'utf8');
  assert.match(caddyfile, /reverse_proxy 127\.0\.0\.1:8088/);
  assert.doesNotMatch(caddyfile, /request_body|max_size/);
});
