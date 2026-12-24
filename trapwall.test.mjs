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
