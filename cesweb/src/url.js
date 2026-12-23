// src/url.js - clean URL grammar for cesweb v2.
//
// Zero <host>-<port> parsing. All routes target the configured CES server
// exclusively.

const NAME_BAD = /[\x00-\x20\x7f/\\:*?"<>|#%&{}[\]^~;@=+,`'()$!]/;
const APP_RE = /^[a-z0-9][a-z0-9-]{0,31}$/;
const HEX64_RE = /^[0-9a-fA-F]{64}$/;
const SEALED_RE = /^\/c\/([0-9a-fA-F]{64})$/;
const HEAD_RE = /^\/k\/([0-9a-fA-F]{64})(\/[a-z0-9](?:[a-z0-9_-]{0,30}[a-z0-9])?)$/;
const PID_RE = /^[1-9]\d{0,18}$/;
const MAX_SAFE_PID_BIGINT = BigInt(Number.MAX_SAFE_INTEGER);
const SUBDOMAIN_LABEL_RE = /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/;
const RAW_BAD = /[\s\x00-\x1f\x7f\\]/;
const CTL_OR_NUL = /[\x00-\x1f\x7f]/;
const CTL_OR_WS_OR_BS = /[\s\x00-\x1f\x7f\\]/;
const ZONES = new Set(['s', 'p', 'h', 'f', 'c', 'k']);

function stripHostPort(hostHeader) {
  if (!hostHeader || typeof hostHeader !== 'string') return '';
  const h = hostHeader.trim().toLowerCase();
  if (!h) return '';
  let host;
  if (h.startsWith('[')) {
    const close = h.indexOf(']');
    host = close > 0 ? h.slice(1, close) : '';
  } else {
    const colon = h.indexOf(':');
    host = colon >= 0 ? h.slice(0, colon) : h;
  }
  return host.replace(/\.+$/, '');
}

function decodeStrict(str) {
  try {
    return decodeURIComponent(str);
  } catch {
    return null;
  }
}

// A key name in one URL segment, or null. The rule is KeyNames::validName of the server.
function parseName(rawSeg) {
  const name = decodeStrict(rawSeg);
  if (!name || Buffer.byteLength(name) > 32) return null;
  if (/^[._-]/.test(name) || NAME_BAD.test(name)) return null;
  return name;
}

// Validate a percent-encoded HTTP subpath forwarded to a Compute Service.
// Rejects raw whitespace/control/backslash, malformed percent escapes, encoded
// slashes/backslashes (%2F/%5C), decoded control chars, and dot-traversal segments.
function validateSubpath(rawSubpath) {
  if (!rawSubpath.startsWith('/')) return null;
  if (RAW_BAD.test(rawSubpath)) return null;
  const segs = rawSubpath.slice(1).split('/');
  for (const seg of segs) {
    const dec = decodeStrict(seg);
    if (dec === null) return null;
    if (CTL_OR_NUL.test(dec) || dec.includes('/') || dec.includes('\\')) return null;
    if (dec === '..' || dec === '.') return null;
  }
  return rawSubpath;
}

// Validate a static relative path (after zone prefix), decoding percent
// escapes and rejecting traversal, control characters, backslashes, and empty
// interior segments. Appends index.html when empty or trailing slash.
function parseStaticRel(rawRel) {
  if (RAW_BAD.test(rawRel)) return null;
  const trailingSlash = rawRel === '' || rawRel.endsWith('/');
  const trimmed = trailingSlash ? rawRel.slice(0, -1) : rawRel;
  if (trimmed === '') return 'index.html';
  const rawSegs = trimmed.split('/');
  const decSegs = [];
  for (const seg of rawSegs) {
    if (seg === '') return null; // rejects '//'
    const dec = decodeStrict(seg);
    if (dec === null || dec === '' || dec === '.' || dec === '..') return null;
    if (CTL_OR_NUL.test(dec) || dec.includes('/') || dec.includes('\\')) return null;
    decSegs.push(dec);
  }
  if (trailingSlash) decSegs.push('index.html');
  return decSegs.join('/');
}

function validateServiceTarget(target) {
  if (typeof target !== 'string' || target.length === 0 || target.length > 512) return false;
  if (target.startsWith('-')) return false;
  if (CTL_OR_WS_OR_BS.test(target)) return false;
  if (target.startsWith('/')) {
    if (!/^\/(h|f|p|s)\//.test(target)) return false;
    const parts = target.slice(1).split('/');
    for (const p of parts) {
      if (p === '' || p === '.' || p === '..') return false;
    }
    return true;
  }
  const parts = target.split('/');
  for (const p of parts) {
    if (p === '' || p === '.' || p === '..') return false;
  }
  return true;
}

export function parseUrl(rawUrl, hostHeader = '', config = {}) {
  if (typeof rawUrl !== 'string' || !rawUrl.startsWith('/') || rawUrl.startsWith('//')) {
    return { kind: 'bad_request', reason: 'malformed_url' };
  }
  const qIdx = rawUrl.indexOf('?');
  const rawPath = qIdx >= 0 ? rawUrl.slice(0, qIdx) : rawUrl;
  const search = qIdx >= 0 ? rawUrl.slice(qIdx) : '';

  if (RAW_BAD.test(rawPath) || /[\s\x00-\x1f\x7f]/.test(search)) {
    return { kind: 'bad_request', reason: 'invalid_chars' };
  }

  // Optional wildcard subdomain mode: <alias>.<service_domain>
  const svcDomain = (config.service_domain || '').toLowerCase().replace(/^\.+|\.+$/g, '');
  if (svcDomain) {
    const host = stripHostPort(hostHeader);
    const suffix = '.' + svcDomain;
    if (host === svcDomain) {
      return { kind: 'not_found', reason: 'invalid_subdomain' };
    }
    if (host.endsWith(suffix)) {
      const alias = host.slice(0, -suffix.length);
      if (!SUBDOMAIN_LABEL_RE.test(alias)) {
        return { kind: 'bad_request', reason: 'invalid_subdomain' };
      }
      const sub = validateSubpath(rawPath);
      if (sub === null) return { kind: 'bad_request', reason: 'invalid_subpath' };
      return {
        kind: 'service',
        target: alias,
        subpath: sub,
        search,
        mountPrefix: '',
        subdomain: true,
      };
    }
  }

  if (rawPath === '/') return { kind: 'portal' };
  if (rawPath === '/healthz') return { kind: 'healthz' };
  if (rawPath === '/favicon.ico') return { kind: 'favicon' };
  if (rawPath === '/dev' || rawPath.startsWith('/dev/')) return { kind: 'gone' };

  // /@<user>/<app>[/<subpath>] and /@<user>/files/<path>
  if (rawPath === '/@' || rawPath.startsWith('/@')) {
    const rest = rawPath.slice(2);
    const s1 = rest.indexOf('/');
    const rawUser = s1 < 0 ? rest : rest.slice(0, s1);
    if (!rawUser) return { kind: 'not_found', reason: 'user_usage' };
    const user = parseName(rawUser);
    if (user === null) return { kind: 'bad_request', reason: 'invalid_user' };
    if (s1 < 0) return { kind: 'not_found', reason: 'user_usage' };

    const afterUser = rest.slice(s1 + 1);
    if (afterUser === '') return { kind: 'not_found', reason: 'user_usage' };
    const s2 = afterUser.indexOf('/');
    const seg2 = s2 < 0 ? afterUser : afterUser.slice(0, s2);

    if (seg2 === 'files') {
      if (s2 < 0) {
        return { kind: 'redirect', location: `/@${rawUser}/files/${search}` };
      }
      const rel = parseStaticRel(afterUser.slice(s2 + 1));
      if (rel === null) return { kind: 'bad_request', reason: 'invalid_path' };
      return { kind: 'user_file', user, relPath: rel, trusted: false };
    }

    if (!APP_RE.test(seg2)) return { kind: 'bad_request', reason: 'invalid_app' };
    if (s2 < 0) {
      return { kind: 'redirect', location: `/@${rawUser}/${seg2}/${search}` };
    }
    const sub = validateSubpath('/' + afterUser.slice(s2 + 1));
    if (sub === null) return { kind: 'bad_request', reason: 'invalid_subpath' };
    return {
      kind: 'user_service',
      user,
      app: seg2,
      subpath: sub,
      search,
      mountPrefix: `/@${rawUser}/${seg2}`,
      subdomain: false,
    };
  }

  // /service/<target>[/<subpath>]
  if (rawPath === '/service' || rawPath === '/service/') {
    return { kind: 'not_found', reason: 'service_usage' };
  }
  if (rawPath.startsWith('/service/')) {
    const after = rawPath.slice('/service/'.length);
    const slash = after.indexOf('/');
    const rawTarget = slash < 0 ? after : after.slice(0, slash);
    if (!rawTarget) return { kind: 'not_found', reason: 'service_usage' };
    const target = decodeStrict(rawTarget);
    if (target === null || !validateServiceTarget(target)) {
      return { kind: 'bad_request', reason: 'invalid_target' };
    }
    if (slash < 0) {
      return { kind: 'redirect', location: `/service/${rawTarget}/${search}` };
    }
    const sub = validateSubpath('/' + after.slice(slash + 1));
    if (sub === null) return { kind: 'bad_request', reason: 'invalid_subpath' };
    return {
      kind: 'service',
      target,
      subpath: sub,
      search,
      mountPrefix: `/service/${rawTarget}`,
      subdomain: false,
    };
  }

  // Legacy PID route: /i/<pid>[/<subpath>] (opt-in via legacy_pid = true).
  if (config.legacy_pid === true && (rawPath === '/i' || rawPath.startsWith('/i/'))) {
    if (rawPath === '/i' || rawPath === '/i/') {
      return { kind: 'not_found', reason: 'pid_usage' };
    }
    const after = rawPath.slice('/i/'.length);
    const slash = after.indexOf('/');
    const pidStr = slash < 0 ? after : after.slice(0, slash);
    if (!PID_RE.test(pidStr) || BigInt(pidStr) > MAX_SAFE_PID_BIGINT) {
      return { kind: 'bad_request', reason: 'invalid_pid' };
    }
    if (slash < 0) {
      return { kind: 'redirect', location: `/i/${pidStr}/${search}` };
    }
    const sub = validateSubpath('/' + after.slice(slash + 1));
    if (sub === null) return { kind: 'bad_request', reason: 'invalid_subpath' };
    return {
      kind: 'pid',
      pid: Number(pidStr),
      pidStr,
      subpath: sub,
      search,
      mountPrefix: `/i/${pidStr}`,
      subdomain: false,
    };
  }

  // Static zones: /s/, /p/, /h/<owner>/, /f/<name>/, /c/<sha256>, /k/<owner>/<label>
  const firstSlash = rawPath.indexOf('/', 1);
  const firstSeg = firstSlash < 0 ? rawPath.slice(1) : rawPath.slice(1, firstSlash);
  if (ZONES.has(firstSeg)) {
    const zone = firstSeg;
    if (zone === 's' || zone === 'p') {
      if (firstSlash < 0) {
        return { kind: 'redirect', location: `/${zone}/${search}` };
      }
      const rel = parseStaticRel(rawPath.slice(firstSlash + 1));
      if (rel === null) return { kind: 'bad_request', reason: 'invalid_path' };
      return {
        kind: 'static',
        zone,
        cesPath: `/${zone}/${rel}`,
        trusted: zone === 's',
      };
    }

    // A sealed file and a signed head have one form each, with no directories.
    if (zone === 'c' || zone === 'k') {
      const m = (zone === 'c' ? SEALED_RE : HEAD_RE).exec(rawPath);
      if (!m) return { kind: 'bad_request', reason: 'invalid_path' };
      return {
        kind: 'static',
        zone,
        cesPath: `/${zone}/${m[1].toLowerCase()}${m[2] ?? ''}`,
        trusted: false,
      };
    }

    // /h/<owner>/<path> or /f/<name>/<path>
    if (firstSlash < 0) return { kind: 'bad_request', reason: 'invalid_path' };
    const afterZone = rawPath.slice(firstSlash + 1);
    if (!afterZone) return { kind: 'bad_request', reason: 'invalid_path' };
    const secondSlash = afterZone.indexOf('/');
    const ns = secondSlash < 0 ? afterZone : afterZone.slice(0, secondSlash);
    if (zone === 'h') {
      if (!HEX64_RE.test(ns)) return { kind: 'bad_request', reason: 'invalid_owner' };
      const owner = ns.toLowerCase();
      if (secondSlash < 0) {
        return { kind: 'redirect', location: `/h/${owner}/${search}` };
      }
      const rel = parseStaticRel(afterZone.slice(secondSlash + 1));
      if (rel === null) return { kind: 'bad_request', reason: 'invalid_path' };
      return {
        kind: 'static',
        zone: 'h',
        cesPath: `/h/${owner}/${rel}`,
        trusted: false,
      };
    }

    // zone === 'f'
    const name = parseName(ns);
    if (name === null) return { kind: 'bad_request', reason: 'invalid_namespace' };
    if (secondSlash < 0) {
      return { kind: 'redirect', location: `/f/${ns}/${search}` };
    }
    const rel = parseStaticRel(afterZone.slice(secondSlash + 1));
    if (rel === null) return { kind: 'bad_request', reason: 'invalid_path' };
    return {
      kind: 'static',
      zone: 'f',
      cesPath: `/f/${name}/${rel}`,
      trusted: false,
    };
  }

  return { kind: 'not_found' };
}
