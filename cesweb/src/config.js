// src/config.js - single-file TOML config parser, defaults, validation, and CLI flags.

import fs from 'node:fs';

// Aligned with cesh rpc limits (kMaxLuaHttpRequest = 8 MiB, kMaxLuaHttpMaxResponse = 12 MiB - 4 KiB).
export const MAX_BODY_BYTES_CAP = 8 * 1024 * 1024 - 65536;
export const MAX_RESPONSE_BYTES_CAP = 12 * 1024 * 1024 - 4096;

export const DEFAULT_CONFIG = Object.freeze({
  listen: '127.0.0.1:8088',
  domain: 'ces.pubcom.org',
  title: 'ces.pubcom.org',
  tagline: 'HTTP gateway for CES services and static files.',
  cesh: '/opt/cesweb/cesh',
  wallet: '/opt/cesweb/wallet.txt',
  cache_dir: '/opt/cesweb/cache',
  cache_mb: 256,
  mem_cache_mb: 64,
  page_sandbox: 'allow-downloads allow-popups allow-popups-to-escape-sandbox',
  max_body_bytes: 4194304,
  max_response_bytes: 8388608,
  max_response_seconds: 60,
  max_requests_per_visitor: 8,
  max_unread_mb: 128,
  max_open_requests: 2000,
  max_body_seconds: 180,
  legacy_pid: false,
  service_domain: '',
  node: '127.0.0.1:53830',
  visitor_lookup_burst: 1000,
  visitor_lookup_rate: 20,
  total_lookup_burst: 3000,
  total_lookup_rate: 100,
});

const KNOWN_KEYS = new Set(Object.keys(DEFAULT_CONFIG));
const CTL_RE = /[\x00-\x1f\x7f]/;
const CTL_OR_WS_RE = /[\s\x00-\x1f\x7f]/;

// Strip '#' comment outside quoted strings.
function stripComment(line) {
  let inDouble = false;
  let inSingle = false;
  let esc = false;
  for (let i = 0; i < line.length; i++) {
    const ch = line[i];
    if (inDouble) {
      if (esc) { esc = false; continue; }
      if (ch === '\\') { esc = true; continue; }
      if (ch === '"') inDouble = false;
    } else if (inSingle) {
      if (ch === "'") inSingle = false;
    } else {
      if (ch === '"') inDouble = true;
      else if (ch === "'") inSingle = true;
      else if (ch === '#') return line.slice(0, i);
    }
  }
  return line;
}

function parseQuotedString(raw, lineNo) {
  const quote = raw[0];
  if (quote === "'") {
    if (raw.length < 2 || raw[raw.length - 1] !== "'") {
      throw new Error(`config line ${lineNo}: unterminated literal string`);
    }
    const inner = raw.slice(1, -1);
    if (inner.includes("'")) {
      throw new Error(`config line ${lineNo}: unexpected single quote inside literal string`);
    }
    return inner;
  }
  if (quote !== '"' || raw.length < 2 || raw[raw.length - 1] !== '"') {
    throw new Error(`config line ${lineNo}: unterminated string`);
  }
  let out = '';
  for (let i = 1; i < raw.length - 1; i++) {
    const ch = raw[i];
    if (ch === '"') {
      throw new Error(`config line ${lineNo}: unescaped quote in string`);
    }
    if (ch === '\\') {
      i++;
      if (i >= raw.length - 1) throw new Error(`config line ${lineNo}: trailing escape in string`);
      const next = raw[i];
      if (next === '"') out += '"';
      else if (next === '\\') out += '\\';
      else if (next === 'n') out += '\n';
      else if (next === 'r') out += '\r';
      else if (next === 't') out += '\t';
      else throw new Error(`config line ${lineNo}: unsupported escape \\${next}`);
    } else {
      out += ch;
    }
  }
  return out;
}

function parseStringArray(raw, lineNo) {
  const inner = raw.slice(1, -1).trim();
  if (inner === '') return [];
  const items = [];
  let i = 0;
  let expectValue = true;

  while (i < inner.length) {
    while (i < inner.length && /\s/.test(inner[i])) i++;
    if (i >= inner.length) break;

    if (!expectValue) {
      if (inner[i] !== ',') {
        throw new Error(`config line ${lineNo}: expected ',' between array elements`);
      }
      i++;
      expectValue = true;
      continue;
    }

    const q = inner[i];
    if (q !== '"' && q !== "'") {
      throw new Error(`config line ${lineNo}: array elements must be quoted strings`);
    }
    let j = i + 1;
    let esc = false;
    while (j < inner.length) {
      const c = inner[j];
      if (q === '"' && esc) { esc = false; j++; continue; }
      if (q === '"' && c === '\\') { esc = true; j++; continue; }
      if (c === q) break;
      j++;
    }
    if (j >= inner.length) {
      throw new Error(`config line ${lineNo}: unterminated string in array`);
    }
    items.push(parseQuotedString(inner.slice(i, j + 1), lineNo));
    i = j + 1;
    expectValue = false;
  }
  return items;
}

function parseValue(raw, lineNo) {
  if (raw === 'true') return true;
  if (raw === 'false') return false;
  if (raw.startsWith('"') || raw.startsWith("'")) return parseQuotedString(raw, lineNo);
  if (raw.startsWith('[')) {
    if (!raw.endsWith(']')) throw new Error(`config line ${lineNo}: unterminated array`);
    return parseStringArray(raw, lineNo);
  }
  if (/^[+-]?\d[\d_]*$/.test(raw)) {
    const n = Number(raw.replace(/_/g, ''));
    if (!Number.isSafeInteger(n)) {
      throw new Error(`config line ${lineNo}: integer out of safe range`);
    }
    return n;
  }
  throw new Error(`config line ${lineNo}: invalid value '${raw}'`);
}

function bracketBalance(str) {
  let depth = 0;
  let inDouble = false;
  let inSingle = false;
  let esc = false;
  for (let i = 0; i < str.length; i++) {
    const ch = str[i];
    if (inDouble) {
      if (esc) { esc = false; continue; }
      if (ch === '\\') { esc = true; continue; }
      if (ch === '"') inDouble = false;
    } else if (inSingle) {
      if (ch === "'") inSingle = false;
    } else {
      if (ch === '"') inDouble = true;
      else if (ch === "'") inSingle = true;
      else if (ch === '[') depth++;
      else if (ch === ']') depth--;
    }
  }
  return depth;
}

export function parseToml(text) {
  const out = {};
  const lines = String(text).split(/\r?\n/);
  for (let i = 0; i < lines.length; i++) {
    const lineNo = i + 1;
    const cleaned = stripComment(lines[i]).trim();
    if (!cleaned) continue;
    if (cleaned.startsWith('[')) {
      throw new Error(`config line ${lineNo}: TOML sections are not used; place keys at top level`);
    }
    const eq = cleaned.indexOf('=');
    if (eq <= 0) throw new Error(`config line ${lineNo}: expected 'key = value'`);
    const key = cleaned.slice(0, eq).trim();
    if (!/^[a-z][a-z0-9_]*$/.test(key)) {
      throw new Error(`config line ${lineNo}: invalid key '${key}'`);
    }
    if (Object.prototype.hasOwnProperty.call(out, key)) {
      throw new Error(`config line ${lineNo}: duplicate key '${key}'`);
    }
    let valRaw = cleaned.slice(eq + 1).trim();
    if (valRaw.startsWith('[') && bracketBalance(valRaw) > 0) {
      while (bracketBalance(valRaw) > 0) {
        i++;
        if (i >= lines.length) {
          throw new Error(`config line ${lineNo}: unterminated multiline array for '${key}'`);
        }
        const part = stripComment(lines[i]).trim();
        if (part) valRaw += ' ' + part;
      }
    }
    out[key] = parseValue(valRaw, lineNo);
  }
  return out;
}

export function parseHostPort(spec, { allowZeroPort = false } = {}) {
  if (typeof spec !== 'string' || !spec.trim()) {
    throw new Error(`invalid host:port '${spec}'`);
  }
  const s = spec.trim();
  if (CTL_OR_WS_RE.test(s)) {
    throw new Error(`invalid host:port '${spec}'`);
  }
  let host;
  let portStr;
  if (s.startsWith('[')) {
    const close = s.indexOf(']');
    if (close < 0 || s[close + 1] !== ':') {
      throw new Error(`invalid IPv6 host:port '${spec}'`);
    }
    host = s.slice(1, close);
    portStr = s.slice(close + 2);
  } else {
    const colon = s.lastIndexOf(':');
    if (colon <= 0) throw new Error(`invalid host:port '${spec}'`);
    host = s.slice(0, colon);
    portStr = s.slice(colon + 1);
  }
  if (!host || !/^\d{1,5}$/.test(portStr)) {
    throw new Error(`invalid host:port '${spec}'`);
  }
  const port = parseInt(portStr, 10);
  const minPort = allowZeroPort ? 0 : 1;
  if (port < minPort || port > 65535) {
    throw new Error(`port out of range in '${spec}'`);
  }
  return { host, port };
}

export function validateConfig(raw) {
  for (const key of Object.keys(raw)) {
    if (!KNOWN_KEYS.has(key)) {
      throw new Error(`unknown config key '${key}'`);
    }
  }
  const cfg = { ...DEFAULT_CONFIG, ...raw };

  for (const k of ['listen', 'domain', 'title', 'tagline', 'cesh', 'wallet', 'cache_dir', 'page_sandbox', 'service_domain', 'node']) {
    if (typeof cfg[k] !== 'string') {
      throw new Error(`config '${k}' must be a string`);
    }
    if (CTL_RE.test(cfg[k])) {
      throw new Error(`config '${k}' contains invalid control characters`);
    }
  }
  for (const k of ['cesh', 'wallet', 'cache_dir']) {
    if (!cfg[k].trim()) {
      throw new Error(`config '${k}' must be a non-empty path`);
    }
  }
  if (!cfg.domain.trim() || CTL_OR_WS_RE.test(cfg.domain)) {
    throw new Error(`config 'domain' must be a non-empty hostname without whitespace`);
  }
  if (typeof cfg.legacy_pid !== 'boolean') {
    throw new Error(`config 'legacy_pid' must be a boolean`);
  }
  for (const [k, min, max] of [
    ['cache_mb', 1, 1024 * 1024],
    ['mem_cache_mb', 0, 65536],
    ['max_body_bytes', 0, MAX_BODY_BYTES_CAP],
    ['max_body_seconds', 0, 86400],
    ['max_response_bytes', 1024, MAX_RESPONSE_BYTES_CAP],
    ['max_response_seconds', 0, 3600],
    ['max_requests_per_visitor', 0, 1000],
    ['max_unread_mb', 0, 65536],
    ['max_open_requests', 0, 1000000],
    ['visitor_lookup_burst', 0, 1000000],
    ['visitor_lookup_rate', 0, 1000000],
    ['total_lookup_burst', 0, 1000000],
    ['total_lookup_rate', 0, 1000000],
  ]) {
    if (!Number.isInteger(cfg[k]) || cfg[k] < min || cfg[k] > max) {
      throw new Error(`config '${k}' must be an integer between ${min} and ${max}`);
    }
  }
  const nodeParsed = parseHostPort(cfg.node, { allowZeroPort: false });
  cfg.node = nodeParsed.host.includes(':')
    ? `[${nodeParsed.host}]:${nodeParsed.port}`
    : `${nodeParsed.host}:${nodeParsed.port}`;

  const listenParsed = parseHostPort(cfg.listen, { allowZeroPort: true });
  cfg.bind = listenParsed.host;
  cfg.port = listenParsed.port;

  cfg.service_domain = cfg.service_domain.trim().toLowerCase().replace(/^\.+|\.+$/g, '');
  if (cfg.service_domain && !/^[a-z0-9.-]+$/.test(cfg.service_domain)) {
    throw new Error(`config 'service_domain' contains invalid characters`);
  }

  const words = cfg.page_sandbox.split(' ').filter(Boolean);
  if (words.some((w) => !/^allow-[a-z-]+$/.test(w))) {
    throw new Error(`config 'page_sandbox' must have only words such as allow-downloads, with spaces between them`);
  }
  cfg.page_sandbox = words.join(' ');

  return cfg;
}

export function generateConfigToml() {
  return `# cesweb v2 configuration
# Start with: cesweb --config /opt/cesweb/cesweb.toml

# Local HTTP listen address (fronted by Caddy on :443).
listen = "127.0.0.1:8088"

# Public hostname and portal metadata.
domain = "ces.pubcom.org"
title = "ces.pubcom.org"
tagline = "HTTP gateway for CES services and static files."

# Path to the cesh binary and gateway wallet file.
cesh = "/opt/cesweb/cesh"
wallet = "/opt/cesweb/wallet.txt"

# Static file disk cache directory and byte limits.
cache_dir = "/opt/cesweb/cache"
cache_mb = 256
mem_cache_mb = 64

# What a page in /p/, /h/, /f/ or /@user/files/ may do in the browser: the words of the
# CSP directive "sandbox". An empty text is the strictest. All these pages share one address,
# so with allow-scripts and allow-same-origin, a page can act as the page of another person.
page_sandbox = "allow-downloads allow-popups allow-popups-to-escape-sandbox"

# Request/response payload caps for Compute Services.
# Hard ceilings: max_body_bytes <= 8323072, max_response_bytes <= 12578816.
max_body_bytes = 4194304
max_response_bytes = 8388608

# The time that a service has for a page. A page that asks a language model can need more than
# a minute. 0 = no limit (one hour).
max_response_seconds = 60

# The gateway runs 32 requests to services at a time. One visitor can have this many of
# them open. The next ones wait for up to 5 s. 0 = no limit.
max_requests_per_visitor = 8

# A visitor can ask for pages and not read them. Each one keeps a connection, and an open file
# or the page in memory. Over one of these limits, the answer that is open for the longest time
# ends. 0 = no limit.
max_unread_mb = 128
max_open_requests = 2000

# The time for a whole upload to a Compute Service, in seconds. 0 is no limit. With 180, a
# line that sends 190 kbit/s can upload 4 MB.
max_body_seconds = 180

# Legacy /i/<pid>/ routes are disabled by default; enable only if required.
legacy_pid = false

# Recommended for multi-tenant browser origin isolation: wildcard subdomain base
# for per-service origins (e.g. "svc.ces.pubcom.org"). Empty disables subdomain mode.
service_domain = ""

# CES server address (host:port) fronted by this gateway.
node = "127.0.0.1:53830"

# Limits on lookups. The gateway wallet pays for each lookup of a file or a service
# that is not in the cache. One visitor can do visitor_lookup_burst of them at once,
# and then visitor_lookup_rate per second. The total limits count all visitors
# together. A request over a limit gets a 429. 0 is no limit.
visitor_lookup_burst = 1000
visitor_lookup_rate = 20
total_lookup_burst = 3000
total_lookup_rate = 100
`;
}

export function usageText() {
  return `Usage: cesweb [options]

Options:
  --config, -c <path>      Load TOML configuration file
  --generate-config        Print default cesweb.toml to stdout and exit
  --listen <host:port>     Override listen address
  --cesh <path>            Override path to cesh binary
  --wallet <path>          Override path to wallet file
  --cache-dir <path>       Override static cache directory
  --node <host:port>       Override CES server address
  --domain <host>          Override public domain name
  --service-domain <host>  Override wildcard service domain
  --legacy-pid <bool>      Enable or disable /i/<pid>/ routes (true|false)
  --help, -h               Show this help text
`;
}

export function parseCli(argv) {
  const opts = {
    configPath: null,
    generateConfig: false,
    help: false,
    overrides: {},
  };

  const needVal = (flag, i) => {
    if (i + 1 >= argv.length) throw new Error(`missing value for ${flag}`);
    return argv[i + 1];
  };

  for (let i = 0; i < argv.length; i++) {
    const arg = argv[i];
    if (arg === '--generate-config') {
      opts.generateConfig = true;
    } else if (arg === '--help' || arg === '-h') {
      opts.help = true;
    } else if (arg === '--config' || arg === '-c') {
      opts.configPath = needVal(arg, i++);
    } else if (arg === '--listen') {
      opts.overrides.listen = needVal(arg, i++);
    } else if (arg === '--cesh') {
      opts.overrides.cesh = needVal(arg, i++);
    } else if (arg === '--wallet') {
      opts.overrides.wallet = needVal(arg, i++);
    } else if (arg === '--cache-dir') {
      opts.overrides.cache_dir = needVal(arg, i++);
    } else if (arg === '--domain') {
      opts.overrides.domain = needVal(arg, i++);
    } else if (arg === '--service-domain') {
      opts.overrides.service_domain = needVal(arg, i++);
    } else if (arg === '--legacy-pid') {
      const v = needVal(arg, i++);
      if (v === 'true' || v === '1') opts.overrides.legacy_pid = true;
      else if (v === 'false' || v === '0') opts.overrides.legacy_pid = false;
      else throw new Error(`invalid boolean for --legacy-pid: '${v}'`);
    } else if (arg === '--node') {
      opts.overrides.node = needVal(arg, i++);
    } else {
      throw new Error(`unknown option '${arg}'`);
    }
  }
  return opts;
}

export function loadConfig(argv = []) {
  const cli = parseCli(argv);
  if (cli.generateConfig || cli.help) {
    return { config: null, generateConfig: cli.generateConfig, help: cli.help };
  }
  let fileCfg = {};
  if (cli.configPath) {
    const text = fs.readFileSync(cli.configPath, 'utf8');
    fileCfg = parseToml(text);
  }
  const config = validateConfig({ ...fileCfg, ...cli.overrides });
  return { config, generateConfig: false, help: false };
}
