// src/pages.js - editorial HTML5 portal and semantic error pages.
// Zero external dependencies, light/dark color-scheme, plain ASCII.

export function esc(s) {
  return String(s ?? '').replace(/[&<>"']/g, (c) => ({
    '&': '&amp;',
    '<': '&lt;',
    '>': '&gt;',
    '"': '&quot;',
    "'": '&#39;',
  }[c]));
}

const PORTAL_CSP = "default-src 'none'; style-src 'unsafe-inline'; img-src 'self' data:; frame-ancestors 'none'";

const CSS = `
:root {
  --bg: #fafaf8;
  --fg: #18181b;
  --muted: #63636a;
  --card: #f1f1ed;
  --border: #dfdfd8;
  --accent: #0f6b3e;
  --ok: #0f6b3e;
  --warn: #9a5b00;
  --off: #76767e;
}
@media (prefers-color-scheme: dark) {
  :root {
    --bg: #111214;
    --fg: #e7e7e2;
    --muted: #9a9aa2;
    --card: #1a1b1f;
    --border: #2a2c32;
    --accent: #4ec483;
    --ok: #4ec483;
    --warn: #e0a03a;
    --off: #8a8a93;
  }
}
* { box-sizing: border-box; }
body {
  margin: 0;
  background: var(--bg);
  color: var(--fg);
  font: 16px/1.6 system-ui, -apple-system, BlinkMacSystemFont, "Segoe UI", sans-serif;
}
main {
  max-width: 40rem;
  margin: 3rem auto;
  padding: 0 1.25rem;
}
h1 {
  font-family: ui-serif, Georgia, Cambria, serif;
  font-size: 2rem;
  font-weight: 600;
  letter-spacing: -0.02em;
  margin: 0 0 0.35rem;
}
h2 {
  font-size: 0.85rem;
  text-transform: uppercase;
  letter-spacing: 0.08em;
  color: var(--muted);
  margin: 2.2rem 0 0.75rem;
}
p { margin: 0.6rem 0; }
.tagline { color: var(--muted); font-size: 1.02rem; margin-top: 0; }
.muted { color: var(--muted); }
.pulse {
  display: flex;
  flex-wrap: wrap;
  gap: 0.75rem 1.5rem;
  margin: 1.5rem 0;
  padding: 0.85rem 1rem;
  background: var(--card);
  border: 1px solid var(--border);
  border-radius: 6px;
  font-size: 0.92rem;
}
.pulse strong { font-weight: 600; }
.dot {
  display: inline-block;
  width: 0.55rem;
  height: 0.55rem;
  border-radius: 50%;
  margin-right: 0.4rem;
  vertical-align: middle;
}
.dot.ok { background: var(--ok); }
.dot.warn { background: var(--warn); }
.dot.off { background: var(--off); }
.list {
  list-style: none;
  padding: 0;
  margin: 0;
  border-top: 1px solid var(--border);
}
.list li {
  display: flex;
  align-items: baseline;
  justify-content: space-between;
  gap: 1rem;
  padding: 0.65rem 0;
  border-bottom: 1px solid var(--border);
}
.svc-name { font-weight: 600; }
.svc-meta {
  font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace;
  font-size: 0.82rem;
  color: var(--muted);
  white-space: nowrap;
}
.badge {
  display: inline-block;
  padding: 0.1rem 0.45rem;
  border-radius: 4px;
  border: 1px solid var(--border);
  font-size: 0.76rem;
  margin-left: 0.4rem;
}
.badge.online { color: var(--ok); border-color: var(--ok); }
.badge.hibernated { color: var(--warn); border-color: var(--warn); }
.badge.offline { color: var(--off); }
a { color: var(--accent); text-decoration: none; }
a:hover { text-decoration: underline; }
code, pre {
  font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace;
  font-size: 0.88em;
  background: var(--card);
  border: 1px solid var(--border);
  border-radius: 4px;
}
code { padding: 0.04em 0.18em; }
pre { padding: 0.75rem 1rem; overflow-x: auto; line-height: 1.45; }
.code-num {
  font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace;
  font-size: 0.9rem;
  color: var(--muted);
  margin-bottom: 0.25rem;
}
.guide {
  list-style: none;
  padding: 0;
  margin: 0;
}
.guide li { padding: 0.3rem 0; }
footer {
  margin-top: 3rem;
  padding-top: 1rem;
  border-top: 1px solid var(--border);
  font-size: 0.85rem;
  color: var(--muted);
}
`;

function layout(title, body) {
  return `<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>${esc(title)}</title>
<style>${CSS}</style>
</head>
<body>
<main>
${body}
</main>
</body>
</html>
`;
}

export function renderPortal(config, pulse) {
  const nodesUp = pulse ? pulse.nodes_up : 0;
  const nodesTotal = pulse ? pulse.nodes_total : config.nodes.length;
  const onlineCount = pulse ? pulse.online_services : 0;
  const hibCount = pulse ? pulse.hibernated_services : 0;
  const services = pulse && Array.isArray(pulse.services) ? pulse.services : [];
  const dotCls = nodesUp === nodesTotal && nodesTotal > 0 ? 'ok' : (nodesUp > 0 ? 'warn' : 'off');

  const onlineLabel = onlineCount === 1 ? 'service online' : 'services online';
  const hibLabel = hibCount === 1 ? 'service hibernated' : 'services hibernated';
  const taglineText = String(config.tagline || '').trim();
  const taglineHtml = taglineText ? `\n<p class="tagline">${esc(taglineText)}</p>` : '';

  let dirHtml;
  if (services.length > 0) {
    const rows = services.map((s) => {
      const stateCls = s.state === 'online' ? 'online' : (s.state === 'hibernated' ? 'hibernated' : 'offline');
      const tier = s.tier ? `<span>${esc(s.tier)}</span>` : '';
      return `<li>
  <span class="svc-name"><a href="${esc(s.url)}">${esc(s.name)}</a></span>
  <span class="svc-meta">${tier}<span class="badge ${stateCls}">${esc(s.state)}</span></span>
</li>`;
    }).join('\n');
    dirHtml = `<h2>Services</h2>\n<ul class="list">\n${rows}\n</ul>`;
  } else {
    dirHtml = `<h2>Services</h2>
<p class="muted">No public services are listed on this gateway. Services can still be opened directly by handle or alias.</p>`;
  }

  const body = `<h1>${esc(config.title)}</h1>${taglineHtml}
<div class="pulse">
  <span><span class="dot ${dotCls}"></span><strong>${nodesUp}/${nodesTotal}</strong> nodes online</span>
  <span><strong>${onlineCount}</strong> ${onlineLabel}</span>
  <span><strong>${hibCount}</strong> ${hibLabel}</span>
</div>
${dirHtml}
<h2>Routes</h2>
<ul class="guide">
  <li><code>/@&lt;user&gt;/&lt;app&gt;/</code> - service owned by a user handle</li>
  <li><code>/@&lt;user&gt;/files/&lt;path&gt;</code> - static files in a user home directory</li>
  <li><code>/service/&lt;name&gt;/</code> - service by alias or CES zone path</li>
</ul>
<footer>
  <span>${esc(config.domain)}</span> &middot; <a href="/healthz">/healthz</a>
</footer>`;

  return layout(config.title, body);
}

export function renderError(status, heading, detail, { hint, target } = {}) {
  const targetLine = target ? `<p>Target: <code>${esc(target)}</code></p>` : '';
  const hintBlock = hint ? `<pre><code>${esc(hint)}</code></pre>` : '';
  const body = `<div class="code-num">HTTP ${status}</div>
<h1>${esc(heading)}</h1>
<p>${esc(detail)}</p>
${targetLine}
${hintBlock}
<footer><a href="/">Home</a></footer>`;
  return layout(`${status} ${heading}`, body);
}

export function sendHtml(res, status, html, extraHeaders = {}, method = 'GET') {
  const buf = Buffer.from(html, 'utf8');
  const headers = {
    'content-type': 'text/html; charset=utf-8',
    'content-length': String(buf.length),
    'x-content-type-options': 'nosniff',
    'referrer-policy': 'no-referrer',
    'x-frame-options': 'DENY',
    'content-security-policy': PORTAL_CSP,
    ...extraHeaders,
  };
  res.writeHead(status, headers);
  if (method === 'HEAD') return res.end();
  res.end(buf);
}

export function sendJson(res, status, obj, extraHeaders = {}, method = 'GET') {
  const buf = Buffer.from(JSON.stringify(obj, null, 2) + '\n', 'utf8');
  const headers = {
    'content-type': 'application/json; charset=utf-8',
    'content-length': String(buf.length),
    'x-content-type-options': 'nosniff',
    'x-frame-options': 'DENY',
    'cache-control': 'no-store',
    ...extraHeaders,
  };
  res.writeHead(status, headers);
  if (method === 'HEAD') return res.end();
  res.end(buf);
}
