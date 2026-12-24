import test from 'node:test';
import assert from 'node:assert/strict';
import http from 'node:http';
import crypto from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { createProxy } from './trapwall.mjs';
import { createUpstream } from './demo/upstream.mjs';

const UA = 'Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36';

function listen(server) {
  return new Promise((resolve) => server.listen(0, '127.0.0.1', () => resolve(server.address().port)));
}

async function get(port, p, { ua = UA, cookie = '', headers = {}, redirect = 'manual' } = {}) {
  const res = await fetch(`http://127.0.0.1:${port}${p}`, {
    headers: { 'user-agent': ua, accept: 'text/html', 'accept-language': 'en-US,en;q=0.9', ...(cookie ? { cookie } : {}), ...headers },
    redirect
  });
  const body = await res.text();
  return { status: res.status, headers: res.headers, body, cookies: res.headers.getSetCookie() };
}

function tmpConfig(extra = {}) {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'trapwall-test-'));
  return {
    listen: '127.0.0.1:0',
    secret: 'unit-test-secret-0123456789abcdef',
    adminToken: 'test-admin-token',
    stateFile: path.join(dir, 'state.sqlite'),
    eventsFile: path.join(dir, 'events.jsonl'),
    pow: { enabled: false },
    ...extra
  };
}

function cookieValue(cookies, name) {
  for (const c of cookies) {
    const first = c.split(';')[0];
    if (first.startsWith(name + '=')) return first;
  }
  return '';
}

test('honeypot -> decoy, sticky trap, canary use -> 403, UA rotation stays trapped', async () => {
  const upstream = createUpstream();
  const upPort = await listen(upstream);
  const proxy = await createProxy(tmpConfig({ upstream: `http://127.0.0.1:${upPort}` }));
  try {
    const base = { port: proxy.port };
    const first = await get(base.port, '/');
    assert.equal(first.status, 200);
    assert.match(first.body, /Calm scheduling for busy dental practices/);
    let cookie = cookieValue(first.cookies, 'sid');
    assert.ok(cookie.startsWith('sid='), 'sid cookie issued');

    const honey = await get(base.port, '/.env', { cookie });
    assert.equal(honey.status, 200);
    assert.match(honey.body, /Dentiva — /, 'decoy uses mirrored site name');
    assert.match(honey.body, /\/internal\//);
    assert.doesNotMatch(honey.body, /Calm scheduling/);

    const trappedAgain = await get(base.port, '/', { cookie });
    assert.equal(trappedAgain.status, 200);
    assert.match(trappedAgain.body, /window\.__APP_CONFIG__=.*sk_live_/, 'trapped homepage is cloned with canary config');
    assert.match(trappedAgain.body, /\/admin\/console/);

    const lab = await get(base.port, '/about', { cookie });
    assert.equal(lab.status, 200);
    assert.doesNotMatch(lab.body, /We build calm software/, 'non-home paths become labyrinth');
    assert.match(lab.body, /\/internal\//);

    const api = await get(base.port, '/api/v1/config', { cookie, headers: { accept: 'application/json' } });
    assert.equal(api.status, 200);
    const data = JSON.parse(api.body);
    const token = data.diagnostics.service_token;
    assert.match(token, /^sk_live_[0-9a-f]{12}_[0-9a-f]{16}$/);

    const rotated = await get(base.port, '/', { ua: 'FreshAgent/1.0', cookie: '' });
    assert.equal(rotated.status, 200);
    assert.match(rotated.body, /window\.__APP_CONFIG__=.*sk_live_/, 'IP bucket mirror keeps new identity trapped');
    assert.match(rotated.body, /aria-hidden|left:-9999px/);

    const used = await get(base.port, '/api/v1/internal/sync', { cookie, headers: { 'x-api-key': token } });
    assert.equal(used.status, 403);

    const afterBan = await get(base.port, '/', { ua: 'BrandNewUA/2.0', cookie: '' });
    assert.equal(afterBan.status, 403, 'canary ban spreads across identities via IP bucket');

    const health = await get(base.port, '/healthz');
    assert.equal(health.status, 200);
    assert.equal(health.body, 'ok');

    const metrics = await fetch(`http://127.0.0.1:${proxy.port}/__tw/metrics`, { headers: { authorization: 'Bearer test-admin-token' } });
    assert.equal(metrics.status, 200);
    const m = await metrics.json();
    assert.ok(m.canariesIssued >= 1 && m.canariesUsed >= 1 && m.blocked >= 1);
  } finally {
    await proxy.close();
    upstream.close();
  }
});

test('pow gate: challenge served, solved answer yields cookie, then real site', async () => {
  const upstream = createUpstream();
  const upPort = await listen(upstream);
  const proxy = await createProxy(tmpConfig({
    upstream: `http://127.0.0.1:${upPort}`,
    pow: { enabled: true, difficultyBits: 8, skipPrefixes: ['/api/'] }
  }));
  try {
    const chal = await get(proxy.port, '/');
    assert.equal(chal.status, 200);
    assert.match(chal.body, /Security check/);
    assert.doesNotMatch(chal.body, /Calm scheduling/);
    const nonce = /nonce="([0-9a-f.]+)"/.exec(chal.body)?.[1] ?? /const nonce=("([0-9a-f.]+)")/.exec(chal.body)?.[1]?.slice(1, -1);
    assert.ok(nonce, 'nonce in challenge');
    let counter = 0;
    while (true) {
      const d = crypto.createHash('sha256').update(nonce + ':' + counter).digest();
      let z = 0;
      for (const b of d) { if (b === 0) { z += 8; continue; } z += Math.clz32(b) - 24; break; }
      if (z >= 8) break;
      counter++;
    }
    const sid = cookieValue(chal.cookies, 'sid');
    const solved = await get(proxy.port, `/__tw/pow?n=${encodeURIComponent(nonce)}&c=${counter}&to=%2F`, { cookie: sid });
    assert.equal(solved.status, 302);
    const powCookie = cookieValue(solved.cookies, 'tw_pow');
    assert.ok(powCookie.startsWith('tw_pow='), 'pow cookie set');
    const page = await get(proxy.port, '/', { cookie: `${sid}; ${powCookie}` });
    assert.equal(page.status, 200);
    assert.match(page.body, /Calm scheduling for busy dental practices/);
  } finally {
    await proxy.close();
    upstream.close();
  }
});

function solvePow(nonce, bits) {
  let c = 0;
  while (true) {
    const d = crypto.createHash('sha256').update(nonce + ':' + c).digest();
    let z = 0;
    for (const b of d) { if (b === 0) { z += 8; continue; } z += Math.clz32(b) - 24; break; }
    if (z >= bits) return c;
    c++;
  }
}

function rawGet(port, rawPath, headers = {}) {
  return new Promise((resolve, reject) => {
    const req = http.request({
      host: '127.0.0.1', port, path: rawPath, method: 'GET',
      headers: { 'user-agent': UA, accept: 'text/html', 'accept-language': 'en-US,en;q=0.9', ...headers }
    }, (res) => {
      const chunks = [];
      res.on('data', (c) => chunks.push(c));
      res.on('end', () => resolve({
        status: res.statusCode,
        headers: res.headers,
        body: Buffer.concat(chunks).toString('utf8'),
        cookies: res.headers['set-cookie'] || []
      }));
    });
    req.on('error', reject);
    req.end();
  });
}

function extractNonce(html) {
  return /nonce="([0-9a-f.]+)"/.exec(html)?.[1] || '';
}

function createAssetUpstream() {
  return http.createServer((req, res) => {
    const p = req.url.split('?')[0];
    if (p === '/style.css') {
      res.writeHead(200, { 'content-type': 'text/css' });
      return res.end('body{color:#0f172a}');
    }
    if (p === '/robots.txt') {
      res.writeHead(200, { 'content-type': 'text/plain' });
      return res.end('User-agent: *\nAllow: /\n');
    }
    if (p === '/api/v1/items') {
      res.writeHead(200, { 'content-type': 'application/json' });
      return res.end(JSON.stringify({ items: [{ id: 1, name: 'widget' }] }));
    }
    const pages = {
      '/': '<!doctype html><html><head><title>Clinic — Care</title><link rel="stylesheet" href="/style.css"></head><body><header><nav><a href="/about">About</a><a href="/pricing">Pricing</a><a href="/faq">FAQ</a><a href="/contact">Contact</a></nav></header><main><h1>Clinic care</h1></main><footer>Clinic</footer></body></html>',
      '/about': '<!doctype html><html><head><title>About</title><link rel="stylesheet" href="/style.css"></head><body><main><h1>About Clinic</h1><p>Serving 400+ patients weekly.</p></main></body></html>',
      '/pricing': '<!doctype html><html><head><title>Pricing</title><link rel="stylesheet" href="/style.css"></head><body><main><h1>Pricing</h1><p>Basic $59/mo</p></main></body></html>',
      '/faq': '<!doctype html><html><head><title>FAQ</title><link rel="stylesheet" href="/style.css"></head><body><main><h1>FAQ</h1></main></body></html>',
      '/contact': '<!doctype html><html><head><title>Contact</title><link rel="stylesheet" href="/style.css"></head><body><main><h1>Contact</h1></main></body></html>'
    };
    if (pages[p]) {
      res.writeHead(200, { 'content-type': 'text/html; charset=utf-8' });
      return res.end(pages[p]);
    }
    res.writeHead(404, { 'content-type': 'text/plain' });
    res.end('Not found');
  });
}

test('pow hardens against 0-hash bypass, replay, cross-sid reuse, and backslash redirect', async () => {
  const upstream = createUpstream();
  const upPort = await listen(upstream);
  const proxy = await createProxy(tmpConfig({
    upstream: `http://127.0.0.1:${upPort}`,
    pow: { enabled: true, difficultyBits: 6, skipPrefixes: ['/api/'] }
  }));
  try {
    const chal = await get(proxy.port, '/');
    const sid = cookieValue(chal.cookies, 'sid');
    const nonce = extractNonce(chal.body);
    assert.ok(nonce);

    // 0-hash bypass: raw nonce directly in tw_pow must fail
    const bypass = await get(proxy.port, '/', { cookie: `${sid}; tw_pow=${nonce}` });
    assert.equal(bypass.status, 200);
    assert.match(bypass.body, /Security check/);
    assert.doesNotMatch(bypass.body, /Calm scheduling/);

    // Solve properly via GET with backslash open-redirect payload
    const c = solvePow(nonce, 6);
    const solved = await get(proxy.port, `/__tw/pow?n=${encodeURIComponent(nonce)}&c=${c}&to=${encodeURIComponent('/\\evil.com')}`, { cookie: sid });
    assert.equal(solved.status, 302);
    assert.equal(solved.headers.get('location'), '/', 'backslash redirect neutralized');
    const powCookie = cookieValue(solved.cookies, 'tw_pow');
    assert.ok(powCookie.startsWith('tw_pow='));

    // Nonce replay must be rejected (returns challenge HTML 200 instead of 302)
    const replay = await get(proxy.port, `/__tw/pow?n=${encodeURIComponent(nonce)}&c=${c}&to=%2F`, { cookie: sid });
    assert.equal(replay.status, 200);
    assert.match(replay.body, /Security check/);

    // Cross-sid reuse of tw_pow must be rejected
    const otherChal = await get(proxy.port, '/');
    const otherSid = cookieValue(otherChal.cookies, 'sid');
    const cross = await get(proxy.port, '/', { cookie: `${otherSid}; ${powCookie}` });
    assert.equal(cross.status, 200);
    assert.match(cross.body, /Security check/);

    // Legit sid + tw_pow passes
    const ok = await get(proxy.port, '/', { cookie: `${sid}; ${powCookie}` });
    assert.equal(ok.status, 200);
    assert.match(ok.body, /Calm scheduling/);
  } finally {
    await proxy.close();
    upstream.close();
  }
});

test('canonical path normalization traps /%2eenv, /%252eenv, and //wp-admin', async () => {
  for (const p of ['/%2eenv', '/%252eenv', '//wp-admin']) {
    const upstream = createUpstream();
    const upPort = await listen(upstream);
    const proxy = await createProxy(tmpConfig({ upstream: `http://127.0.0.1:${upPort}` }));
    try {
      const r = await rawGet(proxy.port, p);
      assert.equal(r.status, 200, p);
      assert.match(r.body, /\/internal\//, `expected decoy for ${p}`);
      assert.doesNotMatch(r.body, /Calm scheduling/, p);
    } finally {
      await proxy.close();
      upstream.close();
    }
  }
});

test('XFF right-to-left parsing and IPv6 /64 NAT-safe heat', async () => {
  const upstream = createUpstream();
  const upPort = await listen(upstream);
  const proxy = await createProxy(tmpConfig({
    upstream: `http://127.0.0.1:${upPort}`,
    trustForwardedFor: true,
    trustedProxyHops: 1
  }));
  try {
    // Spoofed leftmost XFF ignored; rightmost IP is trapped
    await get(proxy.port, '/.env', { headers: { 'x-forwarded-for': '9.9.9.9, 198.51.100.7' } });
    const afterReal = await get(proxy.port, '/', { headers: { 'x-forwarded-for': '198.51.100.7' } });
    assert.match(afterReal.body, /window\.__APP_CONFIG__/);
    const spoofedOther = await get(proxy.port, '/', { headers: { 'x-forwarded-for': '9.9.9.9' } });
    assert.match(spoofedOther.body, /Calm scheduling/, 'spoofed IP must not inherit trap');

    // IPv6 /64 compression shares subnet heat but does not trap/403 a single neighbor
    await get(proxy.port, '/.env', { headers: { 'x-forwarded-for': '2001:db8::1' } });
    const neighbor = await get(proxy.port, '/', { headers: { 'x-forwarded-for': '2001:0db8:0000:0000::2' } });
    assert.equal(neighbor.status, 200);
    assert.match(neighbor.body, /Calm scheduling/, 'single IP neighbor in /64 not trapped');
    const netKey = 'net:' + crypto.createHash('sha256').update('net|2001:0db8:0000:0000::/64').digest('hex').slice(0, 32);
    const netRec = proxy.store.get(netKey, Date.now());
    assert.ok(netRec.events.reduce((s, e) => s + e.points, 0) > 0, 'IPv6 /64 heat mirrored');
  } finally {
    await proxy.close();
    upstream.close();
  }
});

test('monitor mode canary use does not mutate owner blockedUntil', async () => {
  const upstream = createUpstream();
  const upPort = await listen(upstream);
  const proxy = await createProxy(tmpConfig({
    upstream: `http://127.0.0.1:${upPort}`,
    mode: 'monitor'
  }));
  try {
    const ownerKey = 'id:owner-test';
    const tag = crypto.createHmac('sha256', proxy.cfg.secret).update('tag:' + ownerKey + '|/x').digest('hex').slice(0, 12);
    const sig = crypto.createHmac('sha256', proxy.cfg.secret).update('sig:' + tag).digest('hex').slice(0, 16);
    const token = `sk_live_${tag}_${sig}`;
    proxy.store.recordCanary(tag, ownerKey, 'ip:owner-ip', 'net:owner-net', 'sk_live', Date.now());

    const res = await get(proxy.port, '/', { headers: { 'x-api-key': token } });
    assert.equal(res.status, 200);
    assert.match(res.body, /Calm scheduling/);
    assert.equal(proxy.store.get(ownerKey, Date.now()).blockedUntil, 0);
    assert.equal(proxy.store.get('ip:owner-ip', Date.now()).blockedUntil, 0);
  } finally {
    await proxy.close();
    upstream.close();
  }
});

test('passive tripwires: robots bait, comment bait, hidden link & cross-IP correlation', async () => {
  const upstream = createAssetUpstream();
  const upPort = await listen(upstream);
  const proxy = await createProxy(tmpConfig({
    upstream: `http://127.0.0.1:${upPort}`,
    trustForwardedFor: true,
    trustedProxyHops: 1
  }));
  try {
    const robots = await get(proxy.port, '/robots.txt', { headers: { 'x-forwarded-for': '198.51.100.10' } });
    assert.equal(robots.status, 200);
    const dis = /Disallow: (\/archive\/export-[0-9a-f]{8})/.exec(robots.body)?.[1];
    assert.ok(dis, 'robots bait injected');
    const hitRobots = await get(proxy.port, dis, { headers: { 'x-forwarded-for': '198.51.100.10' } });
    assert.equal(hitRobots.status, 200);
    assert.match(hitRobots.body, /\/internal\//, 'robots bait traps immediately');

    // HTML comment + hidden link from IP A, fetched from IP B -> correlates & blocks IP A
    const home = await get(proxy.port, '/', { headers: { 'x-forwarded-for': '198.51.100.20' } });
    const commentPath = /<!-- Diagnostics export manifest: (\/api\/v2\/export\/snapshot-[0-9a-f]{8}) -->/.exec(home.body)?.[1];
    const hiddenPath = /href="(\/reports\/index-[0-9a-f]{8})"/.exec(home.body)?.[1];
    assert.ok(commentPath && hiddenPath, 'comment & hidden DOM tripwires injected');

    const hitComment = await get(proxy.port, commentPath, { headers: { 'x-forwarded-for': '198.51.100.21' } });
    assert.equal(hitComment.status, 200);
    assert.match(hitComment.body, /diagnostics/i, 'comment bait returns decoy');

    const issuerAfter = await get(proxy.port, '/', { headers: { 'x-forwarded-for': '198.51.100.20' } });
    assert.equal(issuerAfter.status, 403, 'cross-IP tripwire blocks issuer');

    // Hidden DOM bait traps a fresh IP
    const hitHidden = await get(proxy.port, hiddenPath, { headers: { 'x-forwarded-for': '198.51.100.22' } });
    assert.equal(hitHidden.status, 200);
    assert.match(hitHidden.body, /\/internal\//, 'hidden DOM bait traps immediately');
  } finally {
    await proxy.close();
    upstream.close();
  }
});

test('sec-ch-ua HeadlessChrome scores even with normal Chrome UA', async () => {
  const upstream = createUpstream();
  const upPort = await listen(upstream);
  const proxy = await createProxy(tmpConfig({
    upstream: `http://127.0.0.1:${upPort}`,
    scoring: { tarpitBaseMs: 5, tarpitMaxMs: 10 }
  }));
  try {
    const r = await get(proxy.port, '/', { headers: { 'sec-ch-ua': '"HeadlessChrome";v="120"' } });
    assert.equal(r.status, 200);
    assert.ok(proxy.metrics.tarpitted >= 1, 'sec_ch_ua_headless (+45) triggers tarpit');
  } finally {
    await proxy.close();
    upstream.close();
  }
});

test('adaptive decoy: cross-IP coherence, jwt canary, no password logged, unknown 404', async () => {
  const upstream = createAssetUpstream();
  const upPort = await listen(upstream);
  const cfg = tmpConfig({
    upstream: `http://127.0.0.1:${upPort}`,
    trustForwardedFor: true,
    trustedProxyHops: 1,
    canary: { format: 'jwt_hs256' },
    decoy: { profile: 'adaptive', watermarkDomain: 'example.invalid', canaryAction: 'block' }
  });
  const proxy = await createProxy(cfg);
  try {
    // Trap two distinct IPs
    await get(proxy.port, '/.env', { headers: { 'x-forwarded-for': '203.0.113.1' } });
    await get(proxy.port, '/.env', { headers: { 'x-forwarded-for': '203.0.113.2' } });

    const a = JSON.parse((await get(proxy.port, '/api/v1/pricing', { headers: { 'x-forwarded-for': '203.0.113.1', accept: 'application/json' } })).body);
    const b = JSON.parse((await get(proxy.port, '/api/v1/pricing', { headers: { 'x-forwarded-for': '203.0.113.2', accept: 'application/json' } })).body);
    assert.deepEqual(a.pricing, b.pricing, 'structural JSON identical across IPs');
    assert.equal(a.meta.cursor, b.meta.cursor);
    assert.notEqual(a.auth.service_token, b.auth.service_token, 'canary JWT distinct per key');
    assert.match(a.auth.service_token, /^eyJ[A-Za-z0-9_-]+\.eyJ[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+$/);
    assert.match(a.meta.contact, /@example\.invalid$/);

    // Unknown path returns cloned 404
    const nf = await get(proxy.port, '/asdf-nonexistent-999', { headers: { 'x-forwarded-for': '203.0.113.1' } });
    assert.equal(nf.status, 404);
    assert.match(nf.body, /Page not found/);

    // Login POST redirects to ?err=1 and never logs password
    const secretPw = 'SuperSecretTestPass!123';
    const lp = await fetch(`http://127.0.0.1:${proxy.port}/login`, {
      method: 'POST',
      redirect: 'manual',
      headers: { 'user-agent': UA, 'content-type': 'application/x-www-form-urlencoded', 'x-forwarded-for': '203.0.113.1' },
      body: `email=user@example.com&password=${encodeURIComponent(secretPw)}`
    });
    assert.equal(lp.status, 302);
    assert.equal(lp.headers.get('location'), '/login?err=1');

    await proxy.close();
    upstream.close();
    const events = fs.readFileSync(cfg.eventsFile, 'utf8');
    assert.ok(!events.includes(secretPw), 'password must never appear in events log');
    assert.match(events, /decoy_login_post/);
  } finally {
    try { await proxy.close(); } catch {}
    try { upstream.close(); } catch {}
  }
});

test('resource-graph rule fires only when site has external subresources', async () => {
  const assetUp = createAssetUpstream();
  const assetPort = await listen(assetUp);
  const proxy = await createProxy(tmpConfig({ upstream: `http://127.0.0.1:${assetPort}` }));
  try {
    const r1 = await get(proxy.port, '/');
    const sid = cookieValue(r1.cookies, 'sid');
    for (const p of ['/about', '/pricing', '/faq', '/contact']) await get(proxy.port, p, { cookie: sid });
    const sidId = sid.split('=')[1].split('.')[0];
    const key = 'ck:' + crypto.createHash('sha256').update(sidId).digest('hex').slice(0, 32);
    const rules = proxy.store.get(key, Date.now()).events.map((e) => e.rule);
    assert.ok(rules.includes('no_subresource_browser_claim'), 'expected no_subresource_browser_claim');
  } finally {
    await proxy.close();
    assetUp.close();
  }

  const dentivaUp = createUpstream();
  const dentivaPort = await listen(dentivaUp);
  const proxy2 = await createProxy(tmpConfig({ upstream: `http://127.0.0.1:${dentivaPort}` }));
  try {
    const r1 = await get(proxy2.port, '/');
    const sid = cookieValue(r1.cookies, 'sid');
    for (const p of ['/', '/about', '/pricing', '/login']) await get(proxy2.port, p, { cookie: sid });
    const sidId = sid.split('=')[1].split('.')[0];
    const key = 'ck:' + crypto.createHash('sha256').update(sidId).digest('hex').slice(0, 32);
    const rules = proxy2.store.get(key, Date.now()).events.map((e) => e.rule);
    assert.ok(!rules.includes('no_subresource_browser_claim'), 'inline-CSS site must not trigger no_subresource_browser_claim');
  } finally {
    await proxy2.close();
    dentivaUp.close();
  }
});

test('tarpit requires PoW before forwarding content', async () => {
  const upstream = createUpstream();
  const upPort = await listen(upstream);
  const proxy = await createProxy(tmpConfig({
    upstream: `http://127.0.0.1:${upPort}`,
    assumeSecureContext: true,
    pow: { enabled: true, difficultyBits: 6, skipPrefixes: ['/api/'] }
  }));
  try {
    const chal = await get(proxy.port, '/', { ua: 'curl/8.5.0' });
    assert.equal(chal.status, 200);
    assert.match(chal.body, /Security check/);
    assert.doesNotMatch(chal.body, /Calm scheduling/);
    const nonce = extractNonce(chal.body);
    const bits = Number(/const bits=(\d+)/.exec(chal.body)?.[1] || 6);
    const sid = cookieValue(chal.cookies, 'sid');
    const solved = await get(proxy.port, `/__tw/pow?n=${encodeURIComponent(nonce)}&c=${solvePow(nonce, bits)}&to=%2F`, { cookie: sid });
    assert.equal(solved.status, 302);
    const powCookie = cookieValue(solved.cookies, 'tw_pow');
    assert.ok(powCookie.startsWith('tw_pow='));
    const page = await get(proxy.port, '/', { ua: 'curl/8.5.0', cookie: `${sid}; ${powCookie}` });
    assert.equal(page.status, 200);
    assert.match(page.body, /Calm scheduling/);
  } finally {
    await proxy.close();
    upstream.close();
  }
});

test('tarpit concurrency cap returns 429 on overflow', async () => {
  const upstream = createUpstream();
  const upPort = await listen(upstream);
  const proxy = await createProxy(tmpConfig({
    upstream: `http://127.0.0.1:${upPort}`,
    scoring: { tarpitBaseMs: 250, tarpitMaxMs: 300, tarpitJitter: 0, maxTarpitsPerIp: 2, maxConcurrentTarpits: 10 }
  }));
  try {
    const reqs = Array.from({ length: 4 }, () =>
      get(proxy.port, '/', { headers: { 'sec-ch-ua': '"HeadlessChrome";v="120"' } })
    );
    const results = await Promise.all(reqs);
    const statuses = results.map((r) => r.status);
    assert.ok(statuses.includes(429), `expected 429 overflow, got ${statuses.join(',')}`);
  } finally {
    await proxy.close();
    upstream.close();
  }
});
