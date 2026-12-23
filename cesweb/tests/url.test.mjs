// tests/url.test.mjs - clean URL grammar tests (zero <host>-<port> parsing).

import { test } from 'node:test';
import assert from 'node:assert/strict';
import { parseUrl } from '../src/url.js';

const CFG = { legacy_pid: true, service_domain: '' };
const HEX64 = 'a'.repeat(64);

test('core routes: portal, healthz, favicon, and /dev 410 Gone', () => {
  assert.deepEqual(parseUrl('/', 'ces.pubcom.org', CFG), { kind: 'portal' });
  assert.deepEqual(parseUrl('/healthz', 'ces.pubcom.org', CFG), { kind: 'healthz' });
  assert.deepEqual(parseUrl('/favicon.ico', 'ces.pubcom.org', CFG), { kind: 'favicon' });
  assert.deepEqual(parseUrl('/dev', 'ces.pubcom.org', CFG), { kind: 'gone' });
  assert.deepEqual(parseUrl('/dev/dial', 'ces.pubcom.org', CFG), { kind: 'gone' });
  assert.deepEqual(parseUrl('/dev/dial/123', 'ces.pubcom.org', CFG), { kind: 'gone' });
});

test('/@<user>/<app> and /@<user>/files/<path> clean user routes', () => {
  assert.deepEqual(parseUrl('/@alice/blog', 'ces.pubcom.org', CFG), {
    kind: 'redirect',
    location: '/@alice/blog/',
  });
  assert.deepEqual(parseUrl('/@alice/blog?x=1', 'ces.pubcom.org', CFG), {
    kind: 'redirect',
    location: '/@alice/blog/?x=1',
  });
  assert.deepEqual(parseUrl('/@alice/blog/', 'ces.pubcom.org', CFG), {
    kind: 'user_service',
    user: 'alice',
    app: 'blog',
    subpath: '/',
    search: '',
    mountPrefix: '/@alice/blog',
    subdomain: false,
  });
  assert.deepEqual(parseUrl('/@Alice_1/my-app/posts/42?sort=new', 'ces.pubcom.org', CFG), {
    kind: 'user_service',
    user: 'Alice_1',
    app: 'my-app',
    subpath: '/posts/42',
    search: '?sort=new',
    mountPrefix: '/@Alice_1/my-app',
    subdomain: false,
  });

  // Static files under /@<user>/files/
  assert.deepEqual(parseUrl('/@alice/files', 'ces.pubcom.org', CFG), {
    kind: 'redirect',
    location: '/@alice/files/',
  });
  assert.deepEqual(parseUrl('/@alice/files/', 'ces.pubcom.org', CFG), {
    kind: 'user_file',
    user: 'alice',
    relPath: 'index.html',
    trusted: false,
  });
  assert.deepEqual(parseUrl('/@alice/files/img/logo.png', 'ces.pubcom.org', CFG), {
    kind: 'user_file',
    user: 'alice',
    relPath: 'img/logo.png',
    trusted: false,
  });

  assert.equal(parseUrl('/@alice', 'ces.pubcom.org', CFG).kind, 'not_found');
  assert.equal(parseUrl('/@alice/', 'ces.pubcom.org', CFG).kind, 'not_found');
  assert.equal(parseUrl('/@-bad/blog/', 'ces.pubcom.org', CFG).kind, 'bad_request');
  assert.equal(parseUrl('/@alice/BadUpper/', 'ces.pubcom.org', CFG).kind, 'bad_request');
});

test('/service/<target> kills <host>-<port> ambiguity (blog-2026, app-1, encoded paths)', () => {
  assert.equal(parseUrl('/service', 'ces.pubcom.org', CFG).kind, 'not_found');
  assert.equal(parseUrl('/service/', 'ces.pubcom.org', CFG).kind, 'not_found');

  assert.deepEqual(parseUrl('/service/blog-2026', 'ces.pubcom.org', CFG), {
    kind: 'redirect',
    location: '/service/blog-2026/',
  });
  assert.deepEqual(parseUrl('/service/blog-2026/post/1?v=2', 'ces.pubcom.org', CFG), {
    kind: 'service',
    target: 'blog-2026',
    subpath: '/post/1',
    search: '?v=2',
    mountPrefix: '/service/blog-2026',
    subdomain: false,
  });
  assert.deepEqual(parseUrl('/service/app-1/', 'ces.pubcom.org', CFG), {
    kind: 'service',
    target: 'app-1',
    subpath: '/',
    search: '',
    mountPrefix: '/service/app-1',
    subdomain: false,
  });
  assert.deepEqual(parseUrl('/service/blog@fabio/rss.xml', 'ces.pubcom.org', CFG), {
    kind: 'service',
    target: 'blog@fabio',
    subpath: '/rss.xml',
    search: '',
    mountPrefix: '/service/blog@fabio',
    subdomain: false,
  });

  const encHome = encodeURIComponent(`/h/${HEX64}/blog`);
  assert.deepEqual(parseUrl(`/service/${encHome}/about`, 'ces.pubcom.org', CFG), {
    kind: 'service',
    target: `/h/${HEX64}/blog`,
    subpath: '/about',
    search: '',
    mountPrefix: `/service/${encHome}`,
    subdomain: false,
  });
  const encPub = encodeURIComponent('/p/wiki');
  assert.deepEqual(parseUrl(`/service/${encPub}/`, 'ces.pubcom.org', CFG), {
    kind: 'service',
    target: '/p/wiki',
    subpath: '/',
    search: '',
    mountPrefix: `/service/${encPub}`,
    subdomain: false,
  });
});

test('static zones (/s/, /p/, /h/, /f/) and trailing-slash / index.html rules', () => {
  assert.deepEqual(parseUrl('/s', 'ces.pubcom.org', CFG), { kind: 'redirect', location: '/s/' });
  assert.deepEqual(parseUrl('/s/', 'ces.pubcom.org', CFG), {
    kind: 'static',
    zone: 's',
    cesPath: '/s/index.html',
    trusted: true,
  });
  assert.deepEqual(parseUrl('/s/welcome/app.js', 'ces.pubcom.org', CFG), {
    kind: 'static',
    zone: 's',
    cesPath: '/s/welcome/app.js',
    trusted: true,
  });
  assert.deepEqual(parseUrl('/p/site/', 'ces.pubcom.org', CFG), {
    kind: 'static',
    zone: 'p',
    cesPath: '/p/site/index.html',
    trusted: false,
  });
  assert.deepEqual(parseUrl(`/h/${HEX64}`, 'ces.pubcom.org', CFG), {
    kind: 'redirect',
    location: `/h/${HEX64}/`,
  });
  assert.deepEqual(parseUrl(`/h/${HEX64.toUpperCase()}/a/b.txt`, 'ces.pubcom.org', CFG), {
    kind: 'static',
    zone: 'h',
    cesPath: `/h/${HEX64}/a/b.txt`,
    trusted: false,
  });
  assert.deepEqual(parseUrl('/f/alice', 'ces.pubcom.org', CFG), {
    kind: 'redirect',
    location: '/f/alice/',
  });
  assert.deepEqual(parseUrl('/f/alice/docs/', 'ces.pubcom.org', CFG), {
    kind: 'static',
    zone: 'f',
    cesPath: '/f/alice/docs/index.html',
    trusted: false,
  });
});

test('a sealed file (/c/) and a signed head (/k/) have one form each, with no directories', () => {
  for (const hex of [HEX64, HEX64.toUpperCase()]) {
    assert.deepEqual(parseUrl(`/c/${hex}?v=1`, 'ces.pubcom.org', CFG), {
      kind: 'static',
      zone: 'c',
      cesPath: `/c/${HEX64}`,
      trusted: false,
    });
    assert.deepEqual(parseUrl(`/k/${hex}/my-site_2`, 'ces.pubcom.org', CFG), {
      kind: 'static',
      zone: 'k',
      cesPath: `/k/${HEX64}/my-site_2`,
      trusted: false,
    });
  }
  for (const bad of [
    '/c', '/c/', `/c/${HEX64}/`, `/c/${HEX64}/index.html`, `/c/${HEX64}0`, `/c/${HEX64.slice(1)}`,
    `/c/%61${HEX64.slice(1)}`, `/c/${HEX64}.js`,
    '/k', '/k/', `/k/${HEX64}`, `/k/${HEX64}/`, `/k/${HEX64}/site/`, `/k/${HEX64}/a/b`,
    `/k/${HEX64}/Site`, `/k/${HEX64}/-site`, `/k/${HEX64}/site.json`, `/k/${HEX64}/${'x'.repeat(33)}`,
    `/k/${HEX64.slice(1)}/site`,
  ]) {
    assert.deepEqual(parseUrl(bad, 'ces.pubcom.org', CFG), { kind: 'bad_request', reason: 'invalid_path' }, bad);
  }
  // In /p/ each name is a plain file name.
  assert.equal(parseUrl('/p/cas/x', 'ces.pubcom.org', CFG).cesPath, '/p/cas/x');
});

test('legacy /i/<pid>/ honors legacy_pid toggle and rejects PIDs > MAX_SAFE_INTEGER', () => {
  assert.deepEqual(parseUrl('/i/42', 'ces.pubcom.org', CFG), {
    kind: 'redirect',
    location: '/i/42/',
  });
  assert.deepEqual(parseUrl('/i/42/api?k=1', 'ces.pubcom.org', CFG), {
    kind: 'pid',
    pid: 42,
    pidStr: '42',
    subpath: '/api',
    search: '?k=1',
    mountPrefix: '/i/42',
    subdomain: false,
  });
  assert.equal(parseUrl('/i/42/', 'ces.pubcom.org', {}).kind, 'not_found', 'disabled by default');
  assert.equal(parseUrl('/i/42/', 'ces.pubcom.org', { legacy_pid: false }).kind, 'not_found');
  assert.equal(parseUrl('/i/abc/', 'ces.pubcom.org', CFG).kind, 'bad_request');
  assert.equal(parseUrl('/i/9007199254740992/', 'ces.pubcom.org', CFG).kind, 'bad_request');
});

test('subdomain mode handles trailing DNS dot and rejects invalid/multi-label hosts instead of falling through to portal', () => {
  const subCfg = { legacy_pid: true, service_domain: 'svc.ces.pubcom.org' };
  assert.deepEqual(parseUrl('/posts/1?p=2', 'blog-2026.svc.ces.pubcom.org:443', subCfg), {
    kind: 'service',
    target: 'blog-2026',
    subpath: '/posts/1',
    search: '?p=2',
    mountPrefix: '',
    subdomain: true,
  });
  // Trailing DNS root dot normalized cleanly.
  assert.deepEqual(parseUrl('/', 'blog.svc.ces.pubcom.org.:443', subCfg), {
    kind: 'service',
    target: 'blog',
    subpath: '/',
    search: '',
    mountPrefix: '',
    subdomain: true,
  });
  // Main gateway domain is unaffected.
  assert.deepEqual(parseUrl('/', 'ces.pubcom.org', subCfg), { kind: 'portal' });
  // Multi-label or invalid labels under service_domain NEVER fall through to portal.
  assert.equal(parseUrl('/', 'a.b.svc.ces.pubcom.org', subCfg).kind, 'bad_request');
  assert.equal(parseUrl('/', '-bad.svc.ces.pubcom.org', subCfg).kind, 'bad_request');
  assert.equal(parseUrl('/', 'svc.ces.pubcom.org', subCfg).kind, 'not_found');
});

test('rejects traversal, encoded %2F/.., //, NUL, CRLF injection, backslashes, and malformed percent escapes', () => {
  const badUrls = [
    '//evil.example/foo',
    '/s/../etc/passwd',
    '/s/%2e%2e/secret',
    '/p/a//b',
    '/p/a\\b',
    '/@alice/files/../../secret',
    '/@alice/files/a%00b',
    '/service/%2e%2e/',
    '/service/-flag/',
    '/service/%2Fm%2Fprivate/',
    '/service/blog/x%0d%0aEvil:1',
    '/service/blog/a%00b',
    '/service/blog/%zz',
    '/service/blog/../other',
    '/service/blog/%2e%2e/other',
    '/service/blog/a%2Fb',
    '/h/not-64-hex/a.txt',
    '/f/bad!name/a.txt',
  ];
  for (const u of badUrls) {
    assert.equal(parseUrl(u, 'ces.pubcom.org', CFG).kind, 'bad_request', `expected bad_request for ${u}`);
  }
});

test('a key name with an accent or a dot has a web address, as on the server', () => {
  assert.deepEqual(parseUrl('/@Jos%C3%A9/blog/x', 'ces.pubcom.org', CFG), {
    kind: 'user_service',
    user: 'José',
    app: 'blog',
    subpath: '/x',
    search: '',
    mountPrefix: '/@Jos%C3%A9/blog',
    subdomain: false,
  });
  assert.equal(parseUrl('/@Jos%C3%A9/blog', 'ces.pubcom.org', CFG).location, '/@Jos%C3%A9/blog/');
  assert.equal(parseUrl('/f/ada.lovelace/a.txt', 'ces.pubcom.org', CFG).cesPath, '/f/ada.lovelace/a.txt');
  assert.equal(parseUrl('/f/Jos%C3%A9/', 'ces.pubcom.org', CFG).cesPath, '/f/José/index.html');
  for (const bad of ['/f/a%2Fb/x', '/f/%2e%2e/x', '/f/.x/y', '/@a%00b/files/x', `/f/${'a'.repeat(33)}/x`]) {
    assert.equal(parseUrl(bad, 'ces.pubcom.org', CFG).kind, 'bad_request', bad);
  }
});
