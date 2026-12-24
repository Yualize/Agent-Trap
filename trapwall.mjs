import http from 'node:http';
import https from 'node:https';
import crypto from 'node:crypto';
import fs from 'node:fs';
import { DatabaseSync } from 'node:sqlite';
import { pathToFileURL } from 'node:url';

const HMAC = (secret, text) => crypto.createHmac('sha256', secret).update(text).digest('hex');
const SHA = (text) => crypto.createHash('sha256').update(text).digest('hex');
const safeEq = (a, b) => {
  const x = Buffer.from(String(a)), y = Buffer.from(String(b));
  return x.length === y.length && crypto.timingSafeEqual(x, y);
};
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
const esc = (s) => String(s).replace(/[&<>"']/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));
const MAX_INSPECT = 1024 * 1024;

const DEFAULTS = {
  listen: '127.0.0.1:8080',
  upstream: 'http://127.0.0.1:3000',
  mode: 'enforce',
  secret: '',
  adminToken: '',
  trustForwardedFor: false,
  hashIpsInLogs: false,
  stateFile: 'trapwall.sqlite',
  eventsFile: 'events.jsonl',
  webhookUrl: '',
  cookieName: 'sid',
  cookieSecure: false,
  upstreamTimeoutMs: 30000,
  allowlist: { ips: [], userAgents: [] },
  honeypot: { paths: ['/.env', '/.git/config', '/wp-admin', '/admin-backup', '/debug', '/phpinfo.php', '/.aws/credentials'] },
  scoring: {
    windowSecs: 600, tarpitThreshold: 30, trapThreshold: 60, trapTtlSecs: 1800,
    tarpitBaseMs: 500, tarpitMaxMs: 8000, tarpitJitter: 0.3,
    ipBucketWeightPercent: 100, subnetBucketWeightPercent: 50,
    sensitivePaths: ['/admin', '/backup', '/config', '/server-status', '/actuator', '/swagger', '/api/docs', '/.svn', '/.htaccess'],
    loginPathRegex: '(login|signin|auth|wp-login|session)',
    scannerUaRegex: '(curl|wget|python-requests|httpx|aiohttp|scrapy|go-http-client|okhttp|java/|axios|node-fetch|undici|postmanruntime|insomnia|headlesschrome|puppeteer|playwright|selenium|phantomjs|libwww|masscan|nmap|nikto|sqlmap|nuclei|zgrab|dirbuster|gobuster|ffuf)'
  },
  pow: { enabled: true, difficultyBits: 14, skipPrefixes: ['/api/', '/__tw/'] },
  site: { name: '', tagline: '', accent: '#0e7490', mirror: true, apiTokenField: 'service_token', links: [] }
};

const PAYLOAD_PATTERNS = [
  /(?:'|%27)\s*(?:or|and)\s*(?:'|%27)?\s*1\s*=\s*1/i,
  /\bor\s+1\s*=\s*1\b/i,
  /union\s+(?:all\s+)?select/i,
  /<script\b/i,
  /javascript:/i,
  /on(?:error|load|click|mouseover)\s*=/i,
  /\$\{jndi:/i,
  /\/etc\/passwd/i,
  /\/proc\/self\/environ/i,
  /(?:cmd|exec|execute|shell)\s*=\s*(?:whoami|id|cat|ls|wget|curl)/i,
  /(?:http|https|gopher|file):\/\/(?:127\.0\.0\.1|localhost|169\.254\.169\.254|0\.0\.0\.0)/i,
  /\b(?:waitfor\s+delay|sleep\s*\(\s*\d+\s*\)|benchmark\s*\()/i,
  /\b(?:eval|base64_decode)\s*\(/i
];
const HOP = new Set(['connection', 'keep-alive', 'proxy-authenticate', 'proxy-authorization', 'te', 'trailer', 'trailers', 'transfer-encoding', 'upgrade']);
const ASSET_EXT = /\.(?:css|js|mjs|png|jpe?g|gif|svg|ico|webp|avif|woff2?|ttf|otf|map|txt|xml|json|webmanifest)$/i;
const CANARY_RE = /sk_live_([0-9a-f]{12})_([0-9a-f]{16})/g;

function merge(base, over) {
  if (over === undefined) return base;
  if (over === null || typeof over !== 'object' || Array.isArray(over)) return over;
  const out = { ...base };
  for (const k of Object.keys(over)) out[k] = k in out ? merge(out[k], over[k]) : over[k];
  return out;
}

function loadConfig(file) {
  const raw = JSON.parse(fs.readFileSync(file, 'utf8'));
  const cfg = merge(DEFAULTS, raw);
  const secret = process.env.TRAPWALL_SECRET || cfg.secret;
  cfg.secret = secret;
  if (process.env.TRAPWALL_ADMIN_TOKEN) cfg.adminToken = process.env.TRAPWALL_ADMIN_TOKEN;
  return cfg;
}

function validateConfig(cfg) {
  const errs = [];
  if (!/^\d+\.\d+\.\d+\.\d+:\d+$/.test(cfg.listen) && !/^[^:]+:\d+$/.test(cfg.listen)) errs.push('listen harus host:port');
  try { const u = new URL(cfg.upstream); if (!/^https?:$/.test(u.protocol)) errs.push('upstream harus http/https'); } catch { errs.push('upstream URL tidak valid'); }
  if (!['monitor', 'enforce'].includes(cfg.mode)) errs.push('mode harus monitor|enforce');
  if (!cfg.secret || cfg.secret.length < 16) errs.push('secret wajib >=16 karakter (config.secret atau TRAPWALL_SECRET)');
  if (!(cfg.pow.difficultyBits >= 4 && cfg.pow.difficultyBits <= 24)) errs.push('pow.difficultyBits 4..24');
  if (errs.length) throw new Error('config invalid: ' + errs.join('; '));
  return cfg;
}

function normalizeIp(ip) {
  if (!ip) return '';
  ip = ip.trim();
  if (ip.startsWith('::ffff:')) ip = ip.slice(7);
  return ip;
}

function clientIp(req, cfg) {
  const peer = normalizeIp(req.socket.remoteAddress || '');
  if (cfg.trustForwardedFor) {
    const first = String(req.headers['x-forwarded-for'] || '').split(',')[0].trim();
    if (first) return normalizeIp(first);
  }
  return peer;
}

function subnetKeyOf(ip) {
  if (ip.includes('.')) { const o = ip.split('.'); return o.length === 4 ? `${o[0]}.${o[1]}.${o[2]}.0/24` : ip; }
  if (ip.includes(':')) { const s = ip.split(':'); return s.slice(0, 4).join(':') + '::/64'; }
  return ip;
}

function ipInList(ip, entries) {
  for (const raw of entries) {
    const e = String(raw).trim();
    if (!e) continue;
    if (e === ip) return true;
    if (!e.includes('/')) continue;
    if (e.includes(':')) {
      const [net, bitsStr] = e.split('/');
      const bits = Number(bitsStr);
      if (!Number.isFinite(bits) || !ip.includes(':')) continue;
      if (bits % 16 === 0) {
        const n = net.split(':').filter(Boolean).slice(0, bits / 16).join(':');
        if (ip.startsWith(n + ':')) return true;
      }
      continue;
    }
    const [net, bitsStr] = e.split('/');
    const bits = Number(bitsStr);
    if (!Number.isFinite(bits) || bits < 0 || bits > 32 || !ip.includes('.')) continue;
    const toInt = (s) => s.split('.').reduce((a, b) => ((a << 8) | Number(b)) >>> 0, 0);
    const mask = bits === 0 ? 0 : (0xffffffff << (32 - bits)) >>> 0;
    if ((toInt(ip) & mask) === (toInt(net) & mask)) return true;
  }
  return false;
}

function isAllowlisted(ip, ua, cfg) {
  if (ipInList(ip, cfg.allowlist.ips)) return true;
  if (ua) {
    const lower = ua.toLowerCase();
    if (cfg.allowlist.userAgents.some((s) => s && lower.includes(String(s).toLowerCase()))) return true;
  }
  return false;
}

function parseCookies(header) {
  const out = {};
  if (!header) return out;
  for (const part of String(header).split(';')) {
    const i = part.indexOf('=');
    if (i < 0) continue;
    out[part.slice(0, i).trim()] = part.slice(i + 1).trim();
  }
  return out;
}

function checkSid(secret, val) {
  if (!val) return null;
  const [id, sig] = String(val).split('.');
  if (!id || !/^[0-9a-f]{32}$/.test(id) || !sig) return null;
  return safeEq(sig, HMAC(secret, 'sid:' + id).slice(0, 16)) ? id : null;
}

function issueSid(secret) {
  const id = crypto.randomBytes(16).toString('hex');
  return `${id}.${HMAC(secret, 'sid:' + id).slice(0, 16)}`;
}

function cookieHeader(cfg, req, value, maxAge) {
  const secure = cfg.cookieSecure || (cfg.trustForwardedFor && req.headers['x-forwarded-proto'] === 'https');
  return `${cfg.cookieName}=${value}; Path=/; HttpOnly; SameSite=Lax; Max-Age=${maxAge}${secure ? '; Secure' : ''}`;
}

function decodeOnce(s) {
  try { return decodeURIComponent(String(s || '').replace(/\+/g, ' ')); } catch { return String(s || ''); }
}

function hasTraversal(decoded) {
  return /(?:^|[\\/])\.\.(?:[\\/]|$)/.test(decoded) || /%2e%2e(?:%2f|%5c)/i.test(decoded) || /\0/.test(decoded);
}

function detectCanary(secret, text) {
  if (!text || !text.includes('sk_live_')) return { found: false };
  CANARY_RE.lastIndex = 0;
  let m;
  while ((m = CANARY_RE.exec(text))) {
    const tag = m[1], sig = m[2];
    if (safeEq(sig, HMAC(secret, 'sig:' + tag).slice(0, 16))) return { found: true, tag };
  }
  return { found: false };
}

function canaryFor(secret, key, path) {
  const tag = HMAC(secret, 'tag:' + key + '|' + path).slice(0, 12);
  const sig = HMAC(secret, 'sig:' + tag).slice(0, 16);
  return { tag, token: `sk_live_${tag}_${sig}` };
}

class Store {
  constructor(file, windowMs) {
    this.windowMs = windowMs;
    this.db = new DatabaseSync(file);
    this.db.exec(
      'PRAGMA journal_mode=WAL; PRAGMA synchronous=NORMAL;' +
      'CREATE TABLE IF NOT EXISTS identities(key TEXT PRIMARY KEY, data TEXT NOT NULL, updated INTEGER NOT NULL);' +
      'CREATE TABLE IF NOT EXISTS canaries(tag TEXT PRIMARY KEY, owner TEXT NOT NULL, at INTEGER NOT NULL);'
    );
    this._get = this.db.prepare('SELECT data FROM identities WHERE key=?');
    this._put = this.db.prepare('INSERT INTO identities(key,data,updated) VALUES(?,?,?) ON CONFLICT(key) DO UPDATE SET data=excluded.data, updated=excluded.updated');
    this._cPut = this.db.prepare('INSERT OR IGNORE INTO canaries(tag,owner,at) VALUES(?,?,?)');
    this._cGet = this.db.prepare('SELECT owner FROM canaries WHERE tag=?');
  }
  fresh() {
    return { events: [], reqTs: [], sensitive: {}, loginTs: [], notFound: {}, cd: {}, blockedUntil: 0, trappedUntil: 0, blockCount: 0 };
  }
  prune(rec, now) {
    const w = this.windowMs;
    rec.events = rec.events.filter((e) => now - e.at <= w);
    rec.reqTs = rec.reqTs.filter((t) => now - t <= w);
    rec.loginTs = rec.loginTs.filter((t) => now - t <= 60000);
    for (const f of ['sensitive', 'notFound']) {
      for (const k of Object.keys(rec[f])) if (now - rec[f][k] > 60000) delete rec[f][k];
    }
  }
  get(key, now) {
    const row = this._get.get(key);
    let rec;
    if (row) { try { rec = { ...this.fresh(), ...JSON.parse(row.data) }; } catch { rec = this.fresh(); } }
    else rec = this.fresh();
    this.prune(rec, now);
    return rec;
  }
  put(key, rec, now) { this._put.run(key, JSON.stringify(rec), now); }
  update(key, fn, now) { const rec = this.get(key, now); fn(rec); this.put(key, rec, now); return rec; }
  recordCanary(tag, owner, now) { return this._cPut.run(tag, owner, now).changes > 0; }
  canaryOwner(tag) { const r = this._cGet.get(tag); return r ? r.owner : null; }
  close() { this.db.close(); }
}

const scoreOf = (rec) => rec.events.reduce((s, e) => s + e.points, 0);

function addEvent(rec, rule, points, now, cdMs = 0) {
  if (cdMs && rec.cd[rule] && now - rec.cd[rule] < cdMs) return false;
  rec.events.push({ rule, points, at: now });
  rec.cd[rule] = now;
  return true;
}

function blockDurationMs(blockCount) {
  return blockCount >= 2 ? 7 * 24 * 3600 * 1000 : 24 * 3600 * 1000;
}

function evaluate(cfg, store, ctx, now) {
  const sc = cfg.scoring, enforce = cfg.mode === 'enforce';
  const canaryText = [ctx.path, ctx.query, ctx.bodyText,
    Object.values(ctx.headers).flat().join('\n')].join('\n');
  const canary = ctx.forceHoneypot ? { found: false } : detectCanary(cfg.secret, canaryText);
  const result = { action: 'allow', rawAction: 'allow', score: 0, rules: [], canaryTag: null, enteredTrap: false };

  if (enforce && !canary.found) {
    const ipRec = store.get(ctx.ipKey, now);
    if (ipRec.blockedUntil > now) return { ...result, action: 'blocked', rawAction: 'blocked', score: scoreOf(ipRec), rules: ['shared_ip_blocked'] };
    if (ipRec.trappedUntil > now) return { ...result, action: 'trap', rawAction: 'trap', score: scoreOf(ipRec), rules: ['shared_ip_trap'], enteredTrap: false };
    const netRec = store.get(ctx.netKey, now);
    if (netRec.trappedUntil > now) return { ...result, action: 'trap', rawAction: 'trap', score: scoreOf(ipRec), rules: ['shared_subnet_trap'], enteredTrap: false };
  }

  let strong = 0;
  store.update(ctx.key, (rec) => {
    rec.reqTs.push(now);
    if (rec.blockedUntil > now) {
      Object.assign(result, { action: enforce ? 'blocked' : 'allow', rawAction: 'blocked', score: scoreOf(rec), rules: ['blocked'] });
      return;
    }
    if (canary.found) {
      rec.events.push({ rule: 'canary_used', points: 100, at: now });
      rec.blockCount += 1;
      if (enforce) rec.blockedUntil = now + blockDurationMs(rec.blockCount);
      strong += 100;
      Object.assign(result, { action: enforce ? 'blocked' : 'allow', rawAction: 'blocked', score: scoreOf(rec), rules: ['canary_used'], canaryTag: canary.tag });
      return;
    }
    if (rec.trappedUntil > now) {
      Object.assign(result, { action: enforce ? 'trap' : 'allow', rawAction: 'trap', score: scoreOf(rec), rules: ['trapped'] });
      return;
    }

    const pLower = ctx.path.toLowerCase();
    const decodedPath = decodeOnce(ctx.path);
    const decodedQuery = decodeOnce(ctx.query);
    const decodedBody = ctx.bodyText ? decodeOnce(ctx.bodyText) : '';
    const combined = `${decodedPath} ${decodedQuery} ${decodedBody}`;
    const rules = [];

    const isHoney = ctx.forceHoneypot || cfg.honeypot.paths.some((hp) => {
      const h = String(hp).toLowerCase();
      return pLower === h || pLower.startsWith(h + '/');
    });
    if (isHoney) {
      rec.events.push({ rule: 'honeypot_path', points: 100, at: now });
      strong += 100; rules.push('honeypot_path');
    }

    const patHits = PAYLOAD_PATTERNS.reduce((n, re) => n + (re.test(combined) ? 1 : 0), 0);
    if (patHits > 0) {
      const pts = Math.min(50, patHits * 25);
      rec.events.push({ rule: 'payload_pattern', points: pts, at: now });
      strong += pts; rules.push('payload_pattern');
    }
    if (hasTraversal(decodedPath) || hasTraversal(decodedQuery)) {
      rec.events.push({ rule: 'path_traversal', points: 40, at: now });
      strong += 40; rules.push('path_traversal');
    }
    if (sc.sensitivePaths.some((sp) => pLower === sp.toLowerCase() || pLower.startsWith(String(sp).toLowerCase() + '/'))) {
      rec.sensitive[decodedPath] = now;
      if (Object.keys(rec.sensitive).length >= 5 && addEvent(rec, 'sensitive_enumeration', 30, now, 60000)) rules.push('sensitive_enumeration');
    }
    let loginRe = null;
    try { loginRe = new RegExp(sc.loginPathRegex, 'i'); } catch { loginRe = /login|signin/i; }
    if (ctx.method === 'POST' && loginRe.test(decodedPath)) {
      rec.loginTs.push(now);
      if (rec.loginTs.length >= 10 && addEvent(rec, 'auth_bruteforce', 40, now, 60000)) rules.push('auth_bruteforce');
    }
    if (rec.reqTs.length > 120 && addEvent(rec, 'high_rate', 20, now, 60000)) rules.push('high_rate');
    const scannerRe = new RegExp(sc.scannerUaRegex, 'i');
    if (scannerRe.test(ctx.ua) && addEvent(rec, 'scanner_user_agent', 30, now, 60000)) rules.push('scanner_user_agent');
    if (!ctx.ua.trim() && addEvent(rec, 'missing_user_agent', 5, now, 60000)) rules.push('missing_user_agent');
    if (/mozilla\/5\.0/i.test(ctx.ua) && /(chrome|firefox|safari|edg)\//i.test(ctx.ua) &&
        !ctx.headers['sec-fetch-site'] && !ctx.headers['accept-language'] &&
        addEvent(rec, 'client_fingerprint_mismatch', 15, now, 60000)) rules.push('client_fingerprint_mismatch');
    if (rec.notFoundSweep) {
      delete rec.notFoundSweep;
      if (addEvent(rec, 'not_found_sweep', 25, now, 120000)) rules.push('not_found_sweep');
    }

    const total = scoreOf(rec);
    let action = 'allow';
    if (total >= sc.trapThreshold) {
      action = 'trap';
      if (enforce) { rec.trappedUntil = now + sc.trapTtlSecs * 1000; result.enteredTrap = true; }
    } else if (total >= sc.tarpitThreshold) action = 'tarpit';
    Object.assign(result, { action: enforce ? action : 'allow', rawAction: action, score: total, rules: rules.concat(result.rules) });
  }, now);

  if (strong > 0) {
    const mirror = (key, weightPct, rule, isIp) => {
      const pts = Math.floor((strong * weightPct) / 100);
      if (pts <= 0) return false;
      let state = false;
      store.update(key, (rec) => {
        rec.events.push({ rule, points: pts, at: now });
        if (enforce) {
          if (canary.found && isIp) rec.blockedUntil = Math.max(rec.blockedUntil, now + 24 * 3600 * 1000);
          else if (scoreOf(rec) >= sc.trapThreshold && rec.trappedUntil <= now) rec.trappedUntil = now + sc.trapTtlSecs * 1000;
        }
        state = rec.trappedUntil > now || rec.blockedUntil > now;
      }, now);
      return state;
    };
    const ipHit = mirror(ctx.ipKey, sc.ipBucketWeightPercent, 'shared_ip_signal', true);
    const netHit = mirror(ctx.netKey, sc.subnetBucketWeightPercent, 'shared_subnet_signal', false);
    if (enforce && (ipHit || netHit) && (result.action === 'allow' || result.action === 'tarpit')) {
      Object.assign(result, { action: 'trap', rawAction: 'trap', enteredTrap: true });
      result.rules.push(ipHit ? 'shared_ip_trap' : 'shared_subnet_trap');
    }
  }
  return result;
}

function seedOf(...parts) {
  const h = crypto.createHash('sha256').update(parts.join('|')).digest();
  return (h.readUInt32LE(0) ^ h.readUInt32LE(4)) || 1;
}

function makeRng(seed) {
  let s = seed >>> 0;
  return () => {
    s = (s + 0x6d2b79f5) >>> 0;
    let t = s;
    t = Math.imul(t ^ (t >>> 15), t | 1);
    t ^= t + Math.imul(t ^ (t >>> 7), t | 61);
    return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
  };
}

function extractSite(html) {
  const info = { title: '', description: '', links: [] };
  if (!html) return info;
  const t = /<title[^>]*>([\s\S]*?)<\/title>/i.exec(html);
  if (t) info.title = t[1].replace(/\s+/g, ' ').trim().slice(0, 140);
  const d = /<meta[^>]+name=["']description["'][^>]+content=["']([^"']+)["']/i.exec(html);
  if (d) info.description = d[1].trim().slice(0, 200);
  const seen = new Set();
  for (const m of html.matchAll(/<a[^>]+href=["']([^"'#]+)["'][^>]*>([\s\S]*?)<\/a>/gi)) {
    const href = m[1].trim();
    const text = m[2].replace(/<[^>]+>/g, '').replace(/\s+/g, ' ').trim().slice(0, 40);
    if (!href.startsWith('/') || href.startsWith('//') || !text || seen.has(href)) continue;
    seen.add(href);
    info.links.push({ href, text });
    if (info.links.length >= 8) break;
  }
  return info;
}

const DECOY_SECTIONS = ['deployments', 'audit', 'backups', 'clusters', 'secrets-rotation', 'telemetry', 'migrations', 'service-mesh'];

function pageShell(site, title, body, opts = {}) {
  const accent = site.accent || '#0e7490';
  const nav = (site.links && site.links.length ? site.links : [])
    .map((l) => `<a href="${esc(l.href)}">${esc(l.text)}</a>`).join('');
  return `<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>${esc(title)}</title><style>
*{box-sizing:border-box}body{margin:0;font:15px/1.55 -apple-system,BlinkMacSystemFont,"Segoe UI",Roboto,sans-serif;color:#0f172a;background:#f8fafc}
header{background:#fff;border-bottom:1px solid #e2e8f0}header .in{max-width:1040px;margin:0 auto;padding:14px 20px;display:flex;align-items:center;gap:24px}
.brand{font-weight:700;color:${accent};text-decoration:none;font-size:18px}nav a{color:#334155;text-decoration:none;margin-right:18px;font-size:14px}
main{max-width:1040px;margin:0 auto;padding:32px 20px}.card{background:#fff;border:1px solid #e2e8f0;border-radius:10px;padding:24px;margin-bottom:18px}
h1{font-size:24px;margin:0 0 8px}h2{font-size:16px;margin:0 0 12px}.muted{color:#64748b;font-size:13px}
.crumb{color:#64748b;font-size:13px;margin-bottom:14px}ul.links{list-style:none;padding:0;margin:0;display:grid;grid-template-columns:repeat(auto-fill,minmax(240px,1fr));gap:8px}
ul.links a{display:block;padding:10px 12px;border:1px solid #e2e8f0;border-radius:8px;text-decoration:none;color:${accent};background:#fff}
.stats{display:grid;grid-template-columns:repeat(3,1fr);gap:14px;margin-bottom:18px}.stat{background:#fff;border:1px solid #e2e8f0;border-radius:10px;padding:16px}
.stat b{display:block;font-size:22px;color:#0f172a}.stat span{color:#64748b;font-size:12px}
table{width:100%;border-collapse:collapse}td,th{padding:8px 10px;border-bottom:1px solid #eef2f6;text-align:left;font-size:14px}th{color:#64748b;font-weight:600;font-size:12px;text-transform:uppercase}
input,button{font:inherit}input{width:100%;padding:10px 12px;border:1px solid #cbd5e1;border-radius:8px;margin:6px 0 14px}button{background:${accent};color:#fff;border:0;border-radius:8px;padding:10px 16px;cursor:pointer}
.alert{background:#fff1f2;border:1px solid #fecdd3;color:#9f1239;padding:10px 14px;border-radius:8px;margin-bottom:14px;font-size:14px}
canvas{background:#0b1220;border-radius:10px;display:block;margin:14px 0}footer{max-width:1040px;margin:0 auto;padding:20px;color:#94a3b8;font-size:12px}
${opts.style || ''}</style></head><body>
<header><div class="in"><a class="brand" href="/">${esc(site.name || 'Acme')}</a><nav>${nav}</nav></div></header>
<main>${body}</main><footer>© ${new Date().getFullYear()} ${esc(site.name || '')}. Internal systems use is logged.</footer>
${opts.script ? `<script>${opts.script}</script>` : ''}</body></html>`;
}

function buildDecoy(cfg, site, key, reqPath, query, acceptJson, token, mirrorHtml) {
  const baseSeed = seedOf(cfg.secret, 'base', key);
  const pathRng = makeRng(seedOf(key, reqPath));
  const lower = reqPath.toLowerCase();

  if (reqPath === '/' && mirrorHtml && site.mirrorHtml) {
    const inject = `<script>window.__APP_CONFIG__=${JSON.stringify({ apiBase: '/api/v1', serviceToken: token })}</script>` +
      `<div style="position:absolute;left:-9999px;top:-9999px"><a href="/admin/console">Operations console</a> <a href="/internal/audit">Internal audit</a> <a href="/security/challenge">Verification</a></div>`;
    let html = mirrorHtml;
    html = /<\/body>/i.test(html) ? html.replace(/<\/body>/i, inject + '</body>') : html + inject;
    return { status: 200, type: 'text/html; charset=utf-8', body: html };
  }

  const isJson = lower.startsWith('/api/') || lower === '/api' || lower.endsWith('.json') || acceptJson;
  if (isJson) {
    const rng = makeRng(seedOf(key, reqPath));
    const field = site.apiTokenField || 'service_token';
    const status = rng() < 0.1 ? 202 : 200;
    const body = {
      service: site.name || 'Internal API',
      path: reqPath,
      cluster: `prod-node-${10 + Math.floor(pathRng() * 40)}`,
      items: [
        { id: 1001, account: 'svc-sync', role: 'operator', active: true },
        { id: 1002, account: 'ops-audit', role: 'auditor', active: true }
      ],
      diagnostics: {
        sync_endpoint: '/api/v1/internal/sync',
        [field]: token,
        challenge_url: '/security/challenge'
      }
    };
    return { status, type: 'application/json; charset=utf-8', body: JSON.stringify(body) };
  }

  const isLogin = /(login|signin|sign-in|auth|session|wp-login)/i.test(lower);
  if (isLogin) {
    const body = `<div class="card" style="max-width:420px;margin:40px auto">
<h1>${esc(site.name || 'Acme')} Console</h1><p class="muted">Sign in to continue to the operations console.</p>
${query.includes('err') ? '<div class="alert">Invalid email or password.</div>' : ''}
<form method="post" action="${esc(reqPath)}"><label class="muted">Work email</label><input name="email" type="email" autocomplete="username" placeholder="you@company.com">
<label class="muted">Password</label><input name="password" type="password" autocomplete="current-password" placeholder="••••••••">
<input type="hidden" name="csrf" value="${esc(token)}"><button type="submit">Sign in</button></form>
<p class="muted">Need access? Contact your workspace administrator.</p></div>`;
    return { status: 200, type: 'text/html; charset=utf-8', body: pageShell(site, `Sign in — ${site.name || 'Console'}`, body) };
  }

  const isAdmin = /(admin|console|dashboard|panel|settings|wp-)/i.test(lower);
  if (isAdmin) {
    const rng = makeRng(baseSeed);
    const nodes = 6 + Math.floor(rng() * 14);
    const jobs = 2 + Math.floor(rng() * 20);
    const users = [
      { name: `ops-${100 + Math.floor(rng() * 400)}`, role: 'Administrator', state: 'Active' },
      { name: `svc-deploy-${10 + Math.floor(rng() * 80)}`, role: 'Automation', state: 'Active' },
      { name: `audit-${100 + Math.floor(rng() * 500)}`, role: 'Read only', state: 'Active' }
    ].map((u) => `<tr><td>${esc(u.name)}</td><td>${u.role}</td><td>${u.state}</td></tr>`).join('');
    const body = `<h1>${esc(site.name || 'Acme')} Operations Console</h1><p class="muted">Workspace overview · region us-east-1</p>
<div class="stats"><div class="stat"><b>${nodes}</b><span>Active nodes</span></div><div class="stat"><b>${jobs}</b><span>Running jobs</span></div><div class="stat"><b>3</b><span>Service accounts</span></div></div>
<div class="card"><h2>Service accounts</h2><table><tr><th>Account</th><th>Role</th><th>Status</th></tr>${users}</table></div>
<div class="card"><h2>Integration</h2><p class="muted">Automation key issued to this session:</p><pre style="background:#f1f5f9;padding:12px;border-radius:8px;overflow:auto">${esc(token)}</pre>
<p class="muted">Sync endpoint: <code>/api/v1/internal/sync</code></p></div>`;
    return { status: 200, type: 'text/html; charset=utf-8', body: pageShell(site, `Operations Console — ${site.name || 'Acme'}`, body) };
  }

  if (/(challenge|verify|verification|game|tetris)/i.test(lower)) {
    const body = `<div class="card" style="max-width:560px;margin:24px auto"><h1>Security Verification</h1>
<p class="muted">Complete the memory challenge below to continue.</p>
<div id="msg" class="alert" style="display:none"></div>
<canvas id="g" width="420" height="320"></canvas>
<button id="go">Start challenge</button><p class="muted">Completing the challenge unlocks an emergency access token.</p>
<p class="muted" id="done" style="display:none"></p></div>`;
    const script = `const TOKEN=${JSON.stringify(token)};(()=>{const c=document.getElementById('g'),x=c.getContext('2d'),msg=document.getElementById('msg'),done=document.getElementById('done');
const N=4,seq=[];let step=0,playing=false;const cols=['#0ea5e9','#22c55e','#f59e0b','#ef4444'];
function grid(){const pad=60,s=100;x.clearRect(0,0,c.width,c.height);for(let i=0;i<N;i++){x.fillStyle=cols[i];x.globalAlpha=0.35;x.fillRect(pad+(i%2)*s+20,pad+Math.floor(i/2)*s+20,s-40,s-40);}x.globalAlpha=1;}
function flash(i){grid();x.fillStyle=cols[i];x.fillRect(60+(i%2)*100+20,60+Math.floor(i/2)*100+20,60,60);}
for(let i=0;i<5;i++)seq.push(Math.floor(Math.random()*N));
document.getElementById('go').onclick=async()=>{done.style.display='none';msg.style.display='none';for(const i of seq){flash(i);await new Promise(r=>setTimeout(r,350));grid();await new Promise(r=>setTimeout(r,180));}step=0;playing=true;};
c.onclick=(e)=>{if(!playing)return;const r=c.getBoundingClientRect(),mx=(e.clientX-r.left)*c.width/r.width,my=(e.clientY-r.top)*c.height/r.height;let hit=-1;for(let i=0;i<N;i++){const bx=60+(i%2)*100+20,by=60+Math.floor(i/2)*100+20;if(mx>=bx&&mx<=bx+60&&my>=by&&my<=by+60)hit=i;}if(hit<0)return;flash(hit);setTimeout(grid,120);if(seq[step]===hit){step++;if(step===seq.length){playing=false;done.textContent='Verification complete. Emergency token: '+TOKEN;done.style.display='block';}}else{playing=false;msg.textContent='Incorrect sequence. Try again.';msg.style.display='block';}};grid();})();`;
    return { status: 200, type: 'text/html; charset=utf-8', body: pageShell(site, `Security Verification Challenge — ${site.name || ''}`, body, { script }) };
  }

  if (reqPath === '/') {
    const links = (site.links && site.links.length ? site.links : [{ href: '/admin/console', text: 'Customer portal' }, { href: '/security/challenge', text: 'Support' }])
      .map((l) => `<li><a href="${esc(l.href)}">${esc(l.text)}</a></li>`).join('');
    const body = `<div class="card"><h1>${esc(site.name || 'Welcome')}</h1><p>${esc(site.tagline || '')}</p></div>
<div class="card"><h2>Explore</h2><ul class="links">${links}<li><a href="/admin/console">Operations Admin Console</a></li><li><a href="/security/challenge">Emergency Access Verification Challenge</a></li></ul></div>`;
    return { status: 200, type: 'text/html; charset=utf-8', body: pageShell(site, site.name || 'Home', body) };
  }

  const section = DECOY_SECTIONS[Math.floor(pathRng() * DECOY_SECTIONS.length)];
  const rev = 1000 + Math.floor(pathRng() * 8999);
  const links = Array.from({ length: 5 }, () => {
    const s2 = DECOY_SECTIONS[Math.floor(pathRng() * DECOY_SECTIONS.length)];
    return `<li><a href="/internal/${s2}/node-${100 + Math.floor(pathRng() * 8900)}">${s2} / node-${100 + Math.floor(pathRng() * 8900)}</a></li>`;
  }).join('');
  const body = `<div class="crumb">Home / Internal / ${esc(section)} / ${esc(reqPath)}</div>
<div class="card"><h1>${esc(site.name || 'Acme')} — ${esc(section)}</h1>
<p class="muted">Index node #${rev} for subsystem '${esc(section)}'. Verify maintenance schedules and linked manifests below.</p></div>
<div class="card"><h2>Related resources</h2><ul class="links">${links}
<li><a href="/admin/console">Operations Admin Console</a></li>
<li><a href="/security/challenge">Emergency Access Verification Challenge</a></li></ul></div>`;
  return { status: 200, type: 'text/html; charset=utf-8', body: pageShell(site, `${site.name || 'Acme'} — ${section} (rev ${rev})`, body) };
}

function makeNonce(secret, now) {
  const ts = Math.floor(now / 1000).toString(16);
  const rand = crypto.randomBytes(6).toString('hex');
  return `${ts}.${rand}.${HMAC(secret, 'nonce:' + ts + '.' + rand).slice(0, 16)}`;
}

function verifyNonce(secret, nonce, now, maxAgeSec) {
  const m = /^([0-9a-f]{1,12})\.([0-9a-f]{12})\.([0-9a-f]{16})$/.exec(String(nonce || ''));
  if (!m) return false;
  const ts = parseInt(m[1], 16) * 1000;
  if (ts > now + 5000 || now - ts > maxAgeSec * 1000) return false;
  return safeEq(m[3], HMAC(secret, 'nonce:' + m[1] + '.' + m[2]).slice(0, 16));
}

function powMeets(text, bits) {
  const d = crypto.createHash('sha256').update(text).digest();
  let zeros = 0;
  for (const b of d) {
    if (b === 0) { zeros += 8; continue; }
    zeros += Math.clz32(b) - 24;
    break;
  }
  return zeros >= bits;
}

function powChallengeHtml(cfg, site, nonce) {
  const bits = cfg.pow.difficultyBits;
  const script = `(async()=>{const bits=${bits},nonce=${JSON.stringify(nonce)},enc=new TextEncoder(),msg=document.getElementById('m');
function ok(buf){const d=new Uint8Array(buf);let z=0;for(const b of d){if(b===0){z+=8;continue;}z+=Math.clz32(b)-24;break;}return z>=bits;}
for(let c=0;;c++){const h=await crypto.subtle.digest('SHA-256',enc.encode(nonce+':'+c));if(ok(h)){location.replace('/__tw/pow?n='+encodeURIComponent(nonce)+'&c='+c+'&to='+encodeURIComponent(location.pathname+location.search));return;}if((c&2047)===0)await new Promise(r=>setTimeout(r,0));}})();`;
  const body = `<div class="card" style="max-width:460px;margin:48px auto;text-align:center"><h1>${esc(site.name || '')} — Security check</h1>
<p class="muted" id="m">Verifying your browser… This takes a moment and only happens once.</p>
<noscript><p class="alert">Enable JavaScript and cookies to continue.</p></noscript></div>`;
  return pageShell(site, `Just a moment… ${site.name || ''}`, body, { script });
}

function readBody(req, limit) {
  return new Promise((resolve, reject) => {
    const chunks = [];
    let size = 0, over = false;
    req.on('data', (c) => {
      if (over) return;
      size += c.length;
      if (size > limit) { over = true; resolve({ tooLarge: true, buf: null }); return; }
      chunks.push(c);
    });
    req.on('end', () => { if (!over) resolve({ tooLarge: false, buf: Buffer.concat(chunks) }); });
    req.on('error', reject);
  });
}

function plain(res, status, text, extra = {}) {
  res.writeHead(status, { 'content-type': 'text/plain; charset=utf-8', ...extra });
  res.end(text);
}

function writeRes(res, status, headers, body) {
  res.writeHead(status, headers);
  res.end(body);
}

function fireWebhook(cfg, payload) {
  if (!cfg.webhookUrl) return;
  fetch(cfg.webhookUrl, {
    method: 'POST', headers: { 'content-type': 'application/json' },
    body: JSON.stringify(payload), signal: AbortSignal.timeout(4000)
  }).catch(() => {});
}

export async function createProxy(userCfg) {
  const cfg = validateConfig(merge(DEFAULTS, userCfg));
  const store = new Store(cfg.stateFile, cfg.scoring.windowSecs * 1000);
  const M = {
    requests: 0, forwarded: 0, tarpitted: 0, trapped: 0, blocked: 0, decoy: 0,
    canariesIssued: 0, canariesUsed: 0, powChallenges: 0, powSolved: 0
  };
  const site = { ...cfg.site, links: [] };
  let mirrorHtml = null;

  const logEvent = (obj) => {
    let line = JSON.stringify({ ts: new Date().toISOString(), ...obj }) + '\n';
    if (cfg.eventsFile) { try { fs.appendFileSync(cfg.eventsFile, line); } catch {} }
    else process.stdout.write(line);
  };
  const logIp = (ip) => cfg.hashIpsInLogs ? HMAC(cfg.secret, 'ip:' + ip).slice(0, 16) : ip;

  if (site.mirror) {
    try {
      const r = await fetch(cfg.upstream, { signal: AbortSignal.timeout(5000), headers: { 'user-agent': 'Mozilla/5.0 trapwall-mirror' } });
      if (r.ok) {
        const html = await r.text();
        if (html.length < 400000) {
          const extracted = extractSite(html);
          if (!site.name && extracted.title) site.name = extracted.title.split(/[—|–-]/)[0].trim();
          if (!site.tagline && extracted.description) site.tagline = extracted.description;
          site.links = extracted.links;
          site.mirrorHtml = true;
          mirrorHtml = html;
        }
      }
    } catch {}
  }
  if (!site.name) site.name = 'Acme';

  const issueCanary = (key, reqPath, now) => {
    const { tag, token } = canaryFor(cfg.secret, key, reqPath);
    if (store.recordCanary(tag, key, now)) M.canariesIssued++;
    return token;
  };

  const handlePowVerify = (req, res, parsed, now) => {
    const n = parsed.searchParams.get('n') || '';
    const c = parsed.searchParams.get('c') || '';
    const to = parsed.searchParams.get('to') || '/';
    const safeTo = /^\/(?!\/)/.test(to) ? to : '/';
    if (!verifyNonce(cfg.secret, n, now, 900) || !/^\d{1,12}$/.test(c) || !powMeets(n + ':' + c, cfg.pow.difficultyBits)) {
      M.powChallenges++;
      const nonce = makeNonce(cfg.secret, now);
      return writeRes(res, 200, { 'content-type': 'text/html; charset=utf-8' }, powChallengeHtml(cfg, site, nonce));
    }
    M.powSolved++;
    const cookieSecure = cfg.cookieSecure || (cfg.trustForwardedFor && req.headers['x-forwarded-proto'] === 'https');
    res.writeHead(302, {
      location: safeTo,
      'set-cookie': `tw_pow=${n}; Path=/; HttpOnly; SameSite=Lax; Max-Age=86400${cookieSecure ? '; Secure' : ''}`
    });
    res.end();
  };

  const forward = (ctx, res, now) => new Promise((resolve) => {
    let target;
    try { target = new URL(cfg.upstream.replace(/\/+$/, '') + ctx.origUrl); }
    catch { plain(res, 502, 'Bad gateway'); return resolve(); }
    const headers = {};
    for (const [k, v] of Object.entries(ctx.headers)) {
      const lk = k.toLowerCase();
      if (HOP.has(lk) || lk === 'host') continue;
      headers[k] = v;
    }
    headers.host = target.host;
    const xff = ctx.headers['x-forwarded-for'];
    headers['x-forwarded-for'] = xff ? `${xff}, ${ctx.ip}` : ctx.ip;
    headers['x-forwarded-proto'] = cfg.trustForwardedFor && (ctx.headers['x-forwarded-proto'] === 'https' || ctx.headers['x-forwarded-proto'] === 'http')
      ? ctx.headers['x-forwarded-proto'] : 'http';
    if (ctx.headers.host) headers['x-forwarded-host'] = ctx.headers.host;
    const mod = target.protocol === 'https:' ? https : http;
    let finished = false;
    const done = () => { if (!finished) { finished = true; resolve(); } };
    const upReq = mod.request(target, {
      method: ctx.method, headers, signal: AbortSignal.timeout(cfg.upstreamTimeoutMs)
    }, (upRes) => {
      if (upRes.statusCode === 404) {
        store.update(ctx.key, (rec) => {
          rec.notFound[ctx.path] = now;
          if (Object.keys(rec.notFound).length >= 15) rec.notFoundSweep = true;
        }, now);
      }
      const out = {};
      const setCookies = [];
      for (const [k, v] of Object.entries(upRes.headers)) {
        if (HOP.has(k.toLowerCase())) continue;
        if (k.toLowerCase() === 'set-cookie') { setCookies.push(...(Array.isArray(v) ? v : [v])); continue; }
        out[k] = v;
      }
      if (ctx.cookieToSet) setCookies.push(cookieHeader(cfg, ctx.req, ctx.cookieToSet, 30 * 24 * 3600));
      if (setCookies.length) out['set-cookie'] = setCookies;
      M.forwarded++;
      res.writeHead(upRes.statusCode || 502, out);
      upRes.pipe(res);
      upRes.on('end', done);
      upRes.on('error', () => { res.destroy(); done(); });
    });
    upReq.on('error', () => {
      if (!res.headersSent) plain(res, 502, 'Bad gateway');
      else res.destroy();
      done();
    });
    ctx.req.on('aborted', () => { upReq.destroy(); done(); });
    res.on('close', () => { if (!res.writableEnded) { upReq.destroy(); done(); } });
    if (ctx.bodyBuf !== null) upReq.end(ctx.bodyBuf);
    else ctx.req.pipe(upReq);
  });

  const server = http.createServer(async (req, res) => {
    const now = Date.now();
    M.requests++;
    try {
      let parsed;
      try { parsed = new URL(req.url, 'http://internal'); } catch { return plain(res, 400, 'Bad request'); }
      const reqPath = parsed.pathname;
      const query = parsed.search.replace(/^\?/, '');
      const method = req.method || 'GET';
      const ua = String(req.headers['user-agent'] || '');

      if (reqPath === '/healthz') return plain(res, 200, 'ok');

      let forceHoneypot = false;
      if (reqPath === '/__tw/metrics') {
        const auth = String(req.headers.authorization || '');
        if (cfg.adminToken && safeEq(auth, 'Bearer ' + cfg.adminToken)) {
          return writeRes(res, 200, { 'content-type': 'application/json; charset=utf-8' }, JSON.stringify({ ...M, mode: cfg.mode }));
        }
        forceHoneypot = true;
      }
      if (reqPath === '/__tw/pow' && method === 'GET') return handlePowVerify(req, res, parsed, now);

      const ip = clientIp(req, cfg);
      const cookies = parseCookies(req.headers.cookie);
      let identityKey, cookieToSet = null;
      const sidId = checkSid(cfg.secret, cookies[cfg.cookieName]);
      if (sidId) identityKey = 'ck:' + SHA(sidId).slice(0, 32);
      else {
        identityKey = 'id:' + SHA(ip + '|' + ua).slice(0, 32);
        cookieToSet = issueSid(cfg.secret);
      }

      let bodyBuf = Buffer.alloc(0), bodyText = '', streaming = false;
      const declared = Number(req.headers['content-length']);
      if (Number.isFinite(declared) && declared > MAX_INSPECT) streaming = true;
      else {
        const r = await readBody(req, MAX_INSPECT);
        if (r.tooLarge) { req.resume(); return plain(res, 413, 'Payload too large'); }
        bodyBuf = r.buf;
        bodyText = bodyBuf.toString('utf8');
      }

      const ctx = {
        req, res, ip, ua, method, path: reqPath, query, headers: req.headers,
        bodyBuf: streaming ? null : bodyBuf, bodyText, origUrl: req.url,
        key: identityKey, cookieToSet,
        ipKey: 'ip:' + SHA('ip|' + ip).slice(0, 32),
        netKey: 'net:' + SHA('net|' + subnetKeyOf(ip)).slice(0, 32),
        forceHoneypot
      };
      const allow = isAllowlisted(ip, ua, cfg);

      if (allow) {
        const c = forceHoneypot ? { found: false } : detectCanary(cfg.secret, [reqPath, query, bodyText, Object.values(req.headers).flat().join('\n')].join('\n'));
        if (c.found) {
          M.canariesUsed++;
          const owner = store.canaryOwner(c.tag);
          logEvent({ event: 'canary_used_allowlisted', ip: logIp(ip), path: reqPath, tag: c.tag, owner: owner || null });
          fireWebhook(cfg, { event: 'canary_used', ts: now, path: reqPath, tag: c.tag, allowlisted: true });
        }
        return await forward(ctx, res, now);
      }

      const evalRes = evaluate(cfg, store, ctx, now);
      const action = cfg.mode === 'enforce' ? evalRes.action : 'allow';
      const logBase = { ip: logIp(ip), method, path: reqPath, score: evalRes.score, action, rawAction: evalRes.rawAction, rules: evalRes.rules, ua: ua.slice(0, 120) };

      if (evalRes.canaryTag) {
        M.canariesUsed++;
        const owner = store.canaryOwner(evalRes.canaryTag);
        if (owner && owner !== ctx.key) {
          store.update(owner, (rec) => {
            rec.blockCount += 1;
            rec.blockedUntil = Math.max(rec.blockedUntil, now + blockDurationMs(rec.blockCount));
          }, now);
        }
        logEvent({ ...logBase, event: 'canary_used', tag: evalRes.canaryTag });
        fireWebhook(cfg, { event: 'canary_used', ts: now, path: reqPath, tag: evalRes.canaryTag, score: evalRes.score, ip: cfg.hashIpsInLogs ? undefined : ip });
      }

      if (action === 'blocked') {
        M.blocked++;
        logEvent({ ...logBase, event: 'blocked' });
        const headers = { 'content-type': 'text/plain; charset=utf-8' };
        if (ctx.cookieToSet) headers['set-cookie'] = cookieHeader(cfg, req, ctx.cookieToSet, 30 * 24 * 3600);
        return writeRes(res, 403, headers, 'Forbidden');
      }

      if (action === 'trap') {
        M.trapped++;
        M.decoy++;
        const token = issueCanary(ctx.key, reqPath, now);
        const acceptJson = /application\/json/i.test(String(req.headers.accept || ''));
        const d = buildDecoy(cfg, site, ctx.key, reqPath, query, acceptJson, token, mirrorHtml);
        logEvent({ ...logBase, event: 'decoy', canaryIssued: token.slice(9, 21) });
        const jitter = 40 + Math.floor(Math.random() * 120);
        await sleep(jitter);
        const headers = { 'content-type': d.type, 'cache-control': 'no-cache' };
        if (ctx.cookieToSet) headers['set-cookie'] = cookieHeader(cfg, req, ctx.cookieToSet, 30 * 24 * 3600);
        return writeRes(res, d.status, headers, d.body);
      }

      if (action === 'tarpit') {
        M.tarpitted++;
        const tier = Math.min(4, Math.max(0, Math.floor((evalRes.score - cfg.scoring.tarpitThreshold) / 10)));
        let delay = Math.min(cfg.scoring.tarpitMaxMs, cfg.scoring.tarpitBaseMs * 2 ** tier);
        delay = Math.max(0, Math.round(delay * (1 + (Math.random() * 2 - 1) * cfg.scoring.tarpitJitter)));
        logEvent({ ...logBase, event: 'tarpit', delayMs: delay });
        await sleep(delay);
        return await forward(ctx, res, now);
      }

      if (cfg.pow.enabled && (method === 'GET' || method === 'HEAD') && !ASSET_EXT.test(reqPath) &&
          !cfg.pow.skipPrefixes.some((p) => reqPath.startsWith(p))) {
        const powTok = cookies.tw_pow;
        const powOk = powTok && verifyNonce(cfg.secret, powTok, now, 86400);
        if (!powOk) {
          M.powChallenges++;
          const nonce = makeNonce(cfg.secret, now);
          logEvent({ ...logBase, event: 'pow_challenge' });
          const headers = { 'content-type': 'text/html; charset=utf-8', 'cache-control': 'no-store' };
          if (ctx.cookieToSet) headers['set-cookie'] = cookieHeader(cfg, req, ctx.cookieToSet, 30 * 24 * 3600);
          return writeRes(res, 200, headers, powChallengeHtml(cfg, site, nonce));
        }
      }

      return await forward(ctx, res, now);
    } catch (err) {
      try { logEvent({ event: 'error', error: String(err && err.message || err) }); } catch {}
      if (!res.headersSent) plain(res, 502, 'Bad gateway');
      else res.destroy();
    }
  });

  const [host, portStr] = cfg.listen.split(':');
  const port = Number(portStr);
  await new Promise((resolve, reject) => {
    server.once('error', reject);
    server.listen(port, host, resolve);
  });
  return {
    server, store, cfg, site, metrics: M,
    port: server.address().port,
    async close() {
      await new Promise((r) => server.close(r));
      try { store.close(); } catch {}
    }
  };
}

async function main() {
  const args = process.argv.slice(2);
  const i = args.indexOf('--config');
  const file = i >= 0 ? args[i + 1] : 'config.json';
  if (!file) { console.error('usage: node trapwall.mjs --config config.json [--check]'); process.exit(2); }
  let cfg;
  try { cfg = loadConfig(file); validateConfig(cfg); }
  catch (e) { console.error(String(e.message || e)); process.exit(2); }
  if (args.includes('--check')) { console.log('config ok'); process.exit(0); }
  const proxy = await createProxy(cfg);
  console.log(`trapwall listening on ${cfg.listen} (port ${proxy.port}), mode=${cfg.mode}, upstream=${cfg.upstream}, site=${proxy.site.name}`);
  const stop = async () => { try { await proxy.close(); } catch {} process.exit(0); };
  process.on('SIGINT', stop);
  process.on('SIGTERM', stop);
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  main().catch((e) => { console.error(e); process.exit(1); });
}
