// Parse a gateway URL path into a CES target.
//
//   /<host>[-<ces-port>]/<ces-zone-path>
//
// The URL always anchors on the server's PRIMARY (CES) port — its identity.
// The gateway later resolves that to the rpc/CesPlex port for free via a MINX
// GetInfo (cesh ping). The first path segment is the selector; its trailing
// "-<digits>" (if any) is the CES port (omittable -> default). Everything after
// is the CES file path, verbatim — the CES zone namespace IS the URL namespace,
// no translation.
//
// Example: /ces.example.org-53830/p/site/index.html
//          selector="ces.example.org-53830" -> host=ces.example.org port=53830
//          cesPath="/p/site/index.html"

const HOST_LIKE = /^(localhost|[^@]+\.[^@]+|[^@]+-\d{1,5})$/i;
const SAFE_HOST = /^[a-z0-9.-]+$/i;
const CTL_OR_WS = /[\s\x00-\x1f\x7f]/;
const CTL_ONLY = /[\x00-\x1f\x7f]/;

function isValidHostPort(host, port) {
  return typeof host === 'string' && host.length > 0 && host.length <= 253 &&
    SAFE_HOST.test(host) && Number.isInteger(port) && port >= 1 && port <= 65535;
}

function isSafeServiceTarget(t) {
  return typeof t === 'string' && t.length > 0 && t.length <= 512 &&
    !t.startsWith('-') && !CTL_OR_WS.test(t);
}

function splitHostPort(selector, defaultCesPort) {
  let host = selector, cesPort = defaultCesPort;
  const m = selector.match(/^(.+)-(\d{1,5})$/);
  if (m) { host = m[1]; cesPort = parseInt(m[2], 10); }
  try { host = decodeURIComponent(host); } catch { /* keep raw */ }
  return { host, cesPort };
}

// Parse the OPTIONAL prefill in a dev-terminal path:
//   /dev/dial/<host>[-<ces-port>]/<pid-or-target>
//   or /dev/dial/<pid-or-target>  (default host).
// Accepts either a numeric pid or a service target (e.g. lobby@alice, coolchat,
// @alice/lobby). Preserves all legacy numeric /dev/dial/<pid> paths.
export function parseDialPath(pathname, defaultCesPort, defaultHost) {
  if (!pathname.startsWith('/dev/dial/')) return null;
  const rest = pathname.slice('/dev/dial/'.length).replace(/\/+$/, '');
  const parts = rest.split('/').filter(Boolean);
  if (parts.length === 0) return null;

  // /dev/dial/<pid-or-target> against the default host.
  if (parts.length === 1) {
    if (!defaultHost) return null;
    let tok = parts[0];
    try { tok = decodeURIComponent(tok); } catch { /* keep raw */ }
    if (!isSafeServiceTarget(tok)) return null;
    return { host: defaultHost, cesPort: defaultCesPort, pid: tok };
  }
  // /dev/dial/@<user>/<rel> against the default host.
  if (parts.length === 2 && parts[0].startsWith('@') && defaultHost) {
    let u = parts[0], r = parts[1];
    try { u = decodeURIComponent(u); r = decodeURIComponent(r); } catch { /* keep raw */ }
    const target = `${u}/${r}`;
    if (!isSafeServiceTarget(target)) return null;
    return { host: defaultHost, cesPort: defaultCesPort, pid: target };
  }
  // /dev/dial/<selector>/<pid-or-target...>
  const { host, cesPort } = splitHostPort(parts[0], defaultCesPort);
  if (!isValidHostPort(host, cesPort)) return null;
  let target = parts.slice(1).join('/');
  try { target = decodeURIComponent(target); } catch { /* keep raw */ }
  if (!isSafeServiceTarget(target)) return null;
  return { host, cesPort, pid: target };
}

export function parseRequestPath(pathname, defaultCesPort, defaultHost) {
  if (pathname === '/favicon.ico') return { kind: 'favicon' };

  // Default-host shortcut (single-box deploys): a path that begins with a CES
  // zone (/h//f//p//s/) carries no host selector — use the configured default
  // host. Lets a dedicated gateway serve clean URLs like /p/site/index.html.
  // The explicit /<host>/... form still works whenever the first segment is
  // not a bare zone letter.
  if (defaultHost && /^\/(h|f|p|s)\//.test(pathname)) {
    let cesPath = pathname;
    try { cesPath = decodeURIComponent(cesPath); } catch { /* keep raw */ }
    if (cesPath.endsWith('/')) cesPath += 'index.html';
    return { kind: 'file', host: defaultHost, cesPort: defaultCesPort, cesPath };
  }

  const p = pathname.replace(/^\/+/, '');
  if (p === '') return { kind: 'root' };

  const slash = p.indexOf('/');
  const selector = slash < 0 ? p : p.slice(0, slash);
  let cesPath = slash < 0 ? '' : p.slice(slash); // keeps leading '/'
  try { cesPath = decodeURIComponent(cesPath); } catch { /* keep raw */ }

  // selector -> host[-port]. Host may contain dashes (domain names do), so the
  // port is only the LAST "-<digits>" group; greedy host eats the rest.
  let host = selector;
  let cesPort = defaultCesPort;
  const m = selector.match(/^(.+)-(\d{1,5})$/);
  if (m) { host = m[1]; cesPort = parseInt(m[2], 10); }
  try { host = decodeURIComponent(host); } catch { /* keep raw */ }

  // Directory request -> index.html (a gateway nicety; CES has no directories).
  if (cesPath === '' || cesPath.endsWith('/')) cesPath += 'index.html';

  return { kind: 'file', host, cesPort, cesPath };
}

// Parse a program-browse path:
//   /i/<host>[-<ces-port>]/<pid>[/<subpath...>]   or   /i/<pid>[/<subpath...>]
// The second (host-less) form needs CESWEB_DEFAULT_HOST and a numeric first
// segment. The gateway proxies an HTTP request into the running compute instance
// <pid> on <host> over /ces/lua/1 (the Lua program speaks HTTP itself). The host
// lives in the path so the route knows which server hosts the pid - this is the
// gateway-paid scope (like files), not the user-key /dev scope. A numeric first
// segment reads as the pid because CES hosts are DNS names, never bare numbers.
// Returns { host, cesPort, pid, subPath } or null if it is not a prog path.
// `pid` is a digit string; `subPath` keeps its leading '/' (default '/'), query
// excluded (the caller appends it).
export function parseProgPath(pathname, defaultCesPort, defaultHost) {
  if (pathname !== '/i' && !pathname.startsWith('/i/')) return null;
  const parts = pathname.slice('/i/'.length).split('/');

  let host, cesPort = defaultCesPort, pid, subParts;
  if (defaultHost && parts.length >= 1 && /^\d+$/.test(parts[0])) {
    host = defaultHost; pid = parts[0]; subParts = parts.slice(1);
  } else if (parts.length >= 2 && /^\d+$/.test(parts[1])) {
    let selector = parts[0];
    const m = selector.match(/^(.+)-(\d{1,5})$/);
    if (m) { selector = m[1]; cesPort = parseInt(m[2], 10); }
    try { host = decodeURIComponent(selector); } catch { host = selector; }
    pid = parts[1]; subParts = parts.slice(2);
  } else {
    return null;
  }

  if (!isValidHostPort(host, cesPort)) return null;
  const rawSub = '/' + subParts.join('/');
  if (CTL_OR_WS.test(rawSub)) return null;
  let decSub = rawSub;
  try { decSub = decodeURIComponent(rawSub); } catch { return null; }
  if (CTL_ONLY.test(decSub)) return null;
  return { host, cesPort, pid, subPath: rawSub };
}

// Parse a whole-word Compute Service browse path (HTTP + WebSocket):
//   /service/<target-token>/[<subpath...>]                     (default host)
//   /service/<host>[-<ces-port>]/<target-token>/[<subpath...>] (explicit host)
//
// Principle of least astonishment redirects:
//   /service/lobby@alice              -> 301 /service/lobby@alice/
//   /service/@alice/lobby             -> 301 /service/lobby@alice/
//   /service/@alice/lobby/sub         -> 301 /service/lobby@alice/sub
//   /service/@coolchat                -> 301 /service/coolchat/
//   /service/coolchat                 -> 301 /service/coolchat/
//   /service/<host>[-port]/@alice/app -> 301 /service/<host>[-port]/app@alice/
//   /service/<host>[-port]/app@alice  -> 301 /service/<host>[-port]/app@alice/
//
// Returns:
//   - { redirect: '/service/...' } when canonicalization / trailing slash is needed
//   - { host, cesPort, target, subPath } when ready to proxy
//   - null when malformed (404 usage)
export function parseServicePath(pathname, defaultCesPort, defaultHost) {
  if (pathname !== '/service' && !pathname.startsWith('/service/')) return null;
  if (pathname === '/service' || pathname === '/service/') return null;

  const rawRest = pathname.slice('/service/'.length);
  const trailingSlash = rawRest.endsWith('/');
  const segs = rawRest.split('/');
  // Keep empty trailing element only to distinguish "/service/foo" vs "/service/foo/".
  const parts = segs.filter((s, idx) => s !== '' || idx === segs.length - 1);
  if (parts.length === 0 || parts[0] === '') return null;

  const dec = (s) => { try { return decodeURIComponent(s); } catch { return s; } };

  let host = defaultHost;
  let cesPort = defaultCesPort;
  let hostPrefix = '';
  let idx = 0;

  // Detect explicit <host>[-<port>] selector: hostnames never contain '@', and
  // either contain '.', equal 'localhost', or carry '-<port>' (or no defaultHost).
  const firstDec = dec(parts[0]);
  const isHostSeg = !firstDec.includes('@') && (
    HOST_LIKE.test(firstDec) || !defaultHost
  );
  if (isHostSeg) {
    const hp = splitHostPort(parts[0], defaultCesPort);
    host = hp.host;
    cesPort = hp.cesPort;
    hostPrefix = '/' + parts[0];
    idx = 1;
  }
  if (!isValidHostPort(host, cesPort) || idx >= parts.length || parts[idx] === '') return null;

  const tokRaw = dec(parts[idx]);
  if (!isSafeServiceTarget(tokRaw)) return null;

  // Canonicalize @user/rel -> rel@user, and @name -> name via 301 redirect so
  // relative links inside the proxied app always anchor at /service/<token>/.
  if (tokRaw.startsWith('@')) {
    const user = tokRaw.slice(1);
    if (!isSafeServiceTarget(user)) return null;
    // /service/@user/rel[/sub...] -> /service/rel@user/[sub...]
    const nextSeg = (idx + 1 < parts.length) ? dec(parts[idx + 1]) : '';
    if (nextSeg !== '') {
      if (!isSafeServiceTarget(nextSeg)) return null;
      const tailParts = parts.slice(idx + 2);
      const restTail = tailParts.join('/');
      if (CTL_OR_WS.test(restTail)) return null;
      try { if (CTL_ONLY.test(decodeURIComponent(restTail))) return null; } catch { return null; }
      const canonical = `/service${hostPrefix}/${encodeURIComponent(nextSeg)}@${encodeURIComponent(user)}/${restTail}`;
      return { redirect: canonical };
    }
    // /service/@name[/] -> /service/name/
    const canonical = `/service${hostPrefix}/${encodeURIComponent(user)}/`;
    return { redirect: canonical };
  }

  // Bare /service/<token> (without trailing slash) -> 301 /service/<token>/
  if (idx === parts.length - 1 && !trailingSlash) {
    const safeTok = encodeURIComponent(tokRaw).replace(/%40/g, '@');
    return { redirect: `/service${hostPrefix}/${safeTok}/` };
  }

  const target = tokRaw;
  const subParts = parts.slice(idx + 1);
  // Keep subPath percent-encoded for HTTP/1.1 request-target safety, and
  // reject any control chars (raw or percent-encoded, e.g. %0d%0a) or spaces.
  const subPath = '/' + subParts.join('/');
  if (CTL_OR_WS.test(subPath)) return null;
  let decSub = subPath;
  try { decSub = decodeURIComponent(subPath); } catch { return null; }
  if (CTL_ONLY.test(decSub)) return null;
  return { host, cesPort, target, subPath };
}
