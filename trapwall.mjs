import http from 'node:http';
import https from 'node:https';
import crypto from 'node:crypto';
import fs from 'node:fs';
import zlib from 'node:zlib';
import dns from 'node:dns/promises';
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
const b64url = (buf) => Buffer.from(buf).toString('base64url');
const MAX_INSPECT = 1024 * 1024;
const TRIP_MAX_HTML = 512 * 1024;
const POW_BODY_LIMIT = 8192;

const DEFAULTS = {
  listen: '127.0.0.1:8080',
  upstream: 'http://127.0.0.1:3000',
  mode: 'enforce',
  secret: '',
  adminToken: '',
  internalPrefix: '/__tw',
  trustForwardedFor: false,
  trustedProxyHops: 1,
  assumeSecureContext: false,
  hashIpsInLogs: false,
  stateFile: 'trapwall.sqlite',
  eventsFile: 'events.jsonl',
  eventsMaxBytes: 52428800,
  maxIdentities: 100000,
  webhookUrl: '',
  cookieName: 'sid',
  cookieSecure: false,
  upstreamTimeoutMs: 30000,
  allowlist: { ips: [], userAgents: [], crawlerDnsSuffixes: [] },
  honeypot: { paths: ['/.env', '/.git/config', '/wp-admin', '/admin-backup', '/debug', '/phpinfo.php', '/.aws/credentials'] },
  scoring: {
    windowSecs: 600, tarpitThreshold: 30, trapThreshold: 60, trapTtlSecs: 1800,
    tarpitBaseMs: 500, tarpitMaxMs: 8000, tarpitJitter: 0.3,
    maxConcurrentTarpits: 64, maxTarpitsPerIp: 4,
    ipBucketWeightPercent: 100, subnetBucketWeightPercent: 50,
    noSubresourceHtmlCount: 4, cookielessNavThreshold: 5, ipUaChurnThreshold: 8,
    sidSubnetChurnThreshold: 3, apiEnum404Threshold: 6, shapeTaintMinIps: 2,
    sensitivePaths: ['/admin', '/backup', '/config', '/server-status', '/actuator', '/swagger', '/api/docs', '/.svn', '/.htaccess'],
    loginPathRegex: '(login|signin|auth|wp-login|session)',
    scannerUaRegex: '(curl|wget|python-requests|httpx|aiohttp|scrapy|go-http-client|okhttp|java/|axios|node-fetch|undici|postmanruntime|insomnia|headlesschrome|puppeteer|playwright|selenium|phantomjs|libwww|masscan|nmap|nikto|sqlmap|nuclei|zgrab|dirbuster|gobuster|ffuf)'
  },
  pow: { enabled: true, difficultyBits: 14, maxDifficultyBits: 18, challengeTtlSecs: 120, passTtlSecs: 86400, attestMode: 'score', skipPrefixes: ['/api/', '/__tw/'] },
  tripwire: { enabled: true, robotsBait: true, commentBait: true, hiddenLink: true },
  canary: { format: 'sk_live', prefix: '' },
  decoy: { profile: 'compat', mirrorMaxPages: 8, mirrorRefreshSecs: 900, entities: [], watermarkDomain: 'example.invalid', canaryAction: 'block' },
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
const VOLATILE_HEADERS = new Set(['cookie', 'authorization', 'x-forwarded-for', 'x-real-ip', 'x-forwarded-proto', 'x-forwarded-host', 'x-request-id', 'x-amzn-trace-id', 'cf-connecting-ip', 'cf-ray', 'content-length', 'if-none-match', 'if-modified-since', 'referer', 'traceparent', 'tracestate', 'host']);
const ASSET_EXT = /\.(?:css|js|mjs|png|jpe?g|gif|svg|ico|webp|avif|woff2?|ttf|otf|map|txt|xml|json|webmanifest)$/i;
const SUBRES_EXT = /\.(?:css|png|jpe?g|gif|svg|ico|webp|avif|woff2?|ttf|otf)$/i;
const JS_EXT = /\.(?:js|mjs)$/i;
const API_ENUM_RE = /^\/(?:api\/|graphql|openapi|\.well-known\/|v1\/|v2\/)/i;
const CANARY_SK_RE = /sk_live_([0-9a-f]{12})_([0-9a-f]{16})/g;
const CANARY_PFX_RE = /\b([a-z0-9]{2,8})_ak_([0-9a-f]{12})_([0-9a-f]{16})\b/g;
const CANARY_JWT_RE = /eyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{12,}\.[A-Za-z0-9_-]{16,32}/g;
const TRIP_COMMENT_RE = /^\/api\/v2\/export\/snapshot-([0-9a-f]{8})$/;
const TRIP_HIDDEN_RE = /^\/reports\/index-([0-9a-f]{8})$/;
const CRAWLER_UA_RE = /(bot|crawler|spider|slurp|bingpreview|duckduck)/i;
const STOPWORDS = new Set(['the','and','for','with','that','this','from','your','you','are','our','all','not','but','has','have','was','were','will','can','one','two','more','into','out','about','get','use','set','new','see','how','who','its','than','been','per','also','over','just','they','them','their','what','when','where','which','while','simple','easy','best','home','page','sign','log','login','inc','ltd','llc','com','www','http','https','body','main','div','class','href','style','text','font','color']);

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
  cfg.secret = process.env.TRAPWALL_SECRET || cfg.secret;
  if (process.env.TRAPWALL_ADMIN_TOKEN) cfg.adminToken = process.env.TRAPWALL_ADMIN_TOKEN;
  return cfg;
}

function validateConfig(cfg) {
  const errs = [];
  if (!/^\d+\.\d+\.\d+\.\d+:\d+$/.test(cfg.listen) && !/^[^:]+:\d+$/.test(cfg.listen)) errs.push('listen must be host:port');
  try { const u = new URL(cfg.upstream); if (!/^https?:$/.test(u.protocol)) errs.push('upstream must be http/https'); } catch { errs.push('invalid upstream URL'); }
  if (!['monitor', 'enforce'].includes(cfg.mode)) errs.push('mode must be monitor|enforce');
  if (!cfg.secret || cfg.secret.length < 16) errs.push('secret required (>=16 chars via config.secret or TRAPWALL_SECRET)');
  if (!(cfg.pow.difficultyBits >= 4 && cfg.pow.difficultyBits <= 24)) errs.push('pow.difficultyBits must be 4..24');
  if (!(cfg.pow.maxDifficultyBits >= 4 && cfg.pow.maxDifficultyBits <= 24)) errs.push('pow.maxDifficultyBits must be 4..24');
  if (!['score', 'enforce'].includes(cfg.pow.attestMode)) errs.push('pow.attestMode must be score|enforce');
  if (!['sk_live', 'prefixed', 'jwt_hs256'].includes(cfg.canary.format)) errs.push('canary.format must be sk_live|prefixed|jwt_hs256');
  if (!['compat', 'adaptive'].includes(cfg.decoy.profile)) errs.push('decoy.profile must be compat|adaptive');
  if (!['block', 'decoy_poison'].includes(cfg.decoy.canaryAction)) errs.push('decoy.canaryAction must be block|decoy_poison');
  if (errs.length) throw new Error('config invalid: ' + errs.join('; '));
  return cfg;
}

function normalizeIp(ip) {
  if (!ip) return '';
  ip = ip.trim();
  if (ip.startsWith('::ffff:')) ip = ip.slice(7);
  return ip;
}

function expandIpv6(ip) {
  if (!ip.includes(':')) return null;
  const parts = ip.split('::');
  if (parts.length > 2) return null;
  const left = parts[0] ? parts[0].split(':').filter(Boolean) : [];
  const right = parts[1] ? parts[1].split(':').filter(Boolean) : [];
  if (parts.length === 1 && left.length !== 8) return null;
  const fill = 8 - left.length - right.length;
  if (fill < 0) return null;
  const full = [...left, ...Array(fill).fill('0'), ...right];
  if (full.length !== 8 || full.some((h) => !/^[0-9a-f]{1,4}$/i.test(h))) return null;
  return full.map((h) => h.toLowerCase().padStart(4, '0'));
}

const ipv6Bits = (arr) => arr.map((h) => parseInt(h, 16).toString(2).padStart(16, '0')).join('');

function clientIp(req, cfg) {
  const peer = normalizeIp(req.socket.remoteAddress || '');
  if (cfg.trustForwardedFor) {
    const hops = Math.max(1, Number(cfg.trustedProxyHops || 1));
    const list = String(req.headers['x-forwarded-for'] || '').split(',').map((s) => normalizeIp(s.trim())).filter(Boolean);
    if (list.length) return list[Math.max(0, list.length - hops)];
  }
  return peer;
}

function subnetKeyOf(ip) {
  if (ip.includes('.')) { const o = ip.split('.'); return o.length === 4 ? `${o[0]}.${o[1]}.${o[2]}.0/24` : ip; }
  const v6 = expandIpv6(ip);
  if (v6) return v6.slice(0, 4).join(':') + '::/64';
  return ip;
}

function ipInList(ip, entries) {
  const ip6 = ip.includes(':') ? expandIpv6(ip) : null;
  for (const raw of entries) {
    const e = String(raw).trim();
    if (!e) continue;
    if (e === ip) return true;
    if (!e.includes('/')) {
      if (ip6 && e.includes(':')) {
        const e6 = expandIpv6(e);
        if (e6 && e6.join(':') === ip6.join(':')) return true;
      }
      continue;
    }
    if (e.includes(':')) {
      const [net, bitsStr] = e.split('/');
      const bits = Number(bitsStr);
      if (!Number.isFinite(bits) || bits < 0 || bits > 128 || !ip6) continue;
      const b = expandIpv6(net);
      if (!b) continue;
      if (ipv6Bits(ip6).slice(0, bits) === ipv6Bits(b).slice(0, bits)) return true;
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

async function isAllowlisted(ip, ua, cfg, dnsCache) {
  if (ipInList(ip, cfg.allowlist.ips)) return true;
  if (!ua) return false;
  const suffixes = cfg.allowlist.crawlerDnsSuffixes || [];
  if (suffixes.length > 0 && CRAWLER_UA_RE.test(ua)) {
    const now = Date.now();
    const cached = dnsCache.get(ip);
    if (cached && cached.exp > now) return cached.ok;
    let ok = false;
    try {
      const hosts = await dns.reverse(ip);
      const ip6 = ip.includes(':') ? expandIpv6(ip) : null;
      for (const h of hosts) {
        const hl = h.toLowerCase().replace(/\.$/, '');
        if (!suffixes.some((s) => hl.endsWith(String(s).toLowerCase().replace(/\.$/, '')))) continue;
        const addrs = [];
        try { addrs.push(...(await dns.resolve4(h))); } catch {}
        try { addrs.push(...(await dns.resolve6(h))); } catch {}
        const match = addrs.some((a) => {
          const na = normalizeIp(a);
          if (na === ip) return true;
          if (ip6 && na.includes(':')) {
            const a6 = expandIpv6(na);
            return a6 && a6.join(':') === ip6.join(':');
          }
          return false;
        });
        if (match) { ok = true; break; }
      }
    } catch { ok = false; }
    dnsCache.set(ip, { ok, exp: now + (ok ? 24 : 1) * 3600 * 1000 });
    if (dnsCache.size > 10000) dnsCache.delete(dnsCache.keys().next().value);
    return ok;
  }
  const lower = ua.toLowerCase();
  return cfg.allowlist.userAgents.some((s) => s && lower.includes(String(s).toLowerCase()));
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

function decodeMulti(s, maxPasses = 2) {
  let cur = String(s || '');
  for (let i = 0; i < maxPasses; i++) {
    const next = decodeOnce(cur);
    if (next === cur) break;
    cur = next;
  }
  return cur;
}

function canonicalPath(rawPath) {
  const p = decodeMulti(rawPath, 2).replace(/\\/g, '/').replace(/\/{2,}/g, '/');
  const out = [];
  for (const seg of p.split('/')) {
    if (!seg || seg === '.') continue;
    if (seg === '..') out.pop();
    else out.push(seg);
  }
  return ('/' + out.join('/')).toLowerCase();
}

function hasTraversal(decoded) {
  return /(?:^|[\\/])\.\.(?:[\\/]|$)/.test(decoded) || /%2e%2e(?:%2f|%5c)/i.test(decoded) || /\0/.test(decoded);
}

function isPrefetch(headers) {
  const sp = String(headers['sec-purpose'] || headers.purpose || headers['x-moz'] || '').toLowerCase();
  return sp.includes('prefetch') || sp.includes('prerender');
}

function uaSignature(ua) {
  const s = String(ua || '');
  const br = /(chrome|firefox|safari|edg)\/(\d+)/i.exec(s);
  const os = /windows/i.test(s) ? 'win' : /macintosh|mac os/i.test(s) ? 'mac' : /android/i.test(s) ? 'and' : /iphone|ipad/i.test(s) ? 'ios' : /linux/i.test(s) ? 'lin' : 'oth';
  return `${br ? br[1].toLowerCase() + ':' + br[2] : 'unk'}|${os}`;
}

function headerShapeHash(rawHeaders) {
  const names = [];
  let ae = '', al = '';
  for (let i = 0; i < (rawHeaders || []).length; i += 2) {
    const k = String(rawHeaders[i] || '').toLowerCase();
    if (!k || VOLATILE_HEADERS.has(k)) continue;
    names.push(k);
    if (k === 'accept-encoding') ae = String(rawHeaders[i + 1] || '').toLowerCase().slice(0, 40);
    if (k === 'accept-language') al = String(rawHeaders[i + 1] || '').toLowerCase().split(',')[0].trim().slice(0, 16);
  }
  return SHA(names.join(',') + '|' + ae + '|' + al).slice(0, 16);
}

function tripwirePaths(secret, key) {
  const hSite = HMAC(secret, 'trip:site').slice(0, 8);
  const hKey = HMAC(secret, 'trip:key:' + key).slice(0, 8);
  return {
    siteTag: hSite,
    keyTag: hKey,
    robots: `/archive/export-${hSite}`,
    commentApi: `/api/v2/export/snapshot-${hKey}`,
    hiddenDom: `/reports/index-${hKey}`
  };
}

function canaryPrefixOf(cfg, site) {
  if (cfg.canary && cfg.canary.prefix) return String(cfg.canary.prefix).toLowerCase().replace(/[^a-z0-9]/g, '').slice(0, 6) || 'app';
  const slug = String(site.name || 'app').toLowerCase().replace(/[^a-z0-9]/g, '').slice(0, 3);
  return slug.length >= 2 ? slug : 'app';
}

function canaryFor(secret, key, reqPath, cfg, site, now) {
  const fmt = (cfg && cfg.canary && cfg.canary.format) || 'sk_live';
  const tag = HMAC(secret, 'tag:' + key + '|' + reqPath).slice(0, 12);
  const sig = HMAC(secret, 'sig:' + tag).slice(0, 16);
  if (fmt === 'prefixed') {
    const pfx = canaryPrefixOf(cfg, site);
    return { tag, fmt, token: `${pfx}_ak_${tag}_${sig}` };
  }
  if (fmt === 'jwt_hs256') {
    const iss = site.host || String(site.name || 'app').toLowerCase().replace(/[^a-z0-9]+/g, '') + '.invalid';
    const hdr = b64url(JSON.stringify({ alg: 'HS256', typ: 'JWT' }));
    const iat = Math.floor((now || Date.now()) / 86400000) * 86400;
    const pay = b64url(JSON.stringify({ iss, sub: 'sync', jti: tag, iat, exp: iat + 7 * 86400 }));
    const jsig = HMAC(secret, 'jwt:' + hdr + '.' + pay + '|' + tag).slice(0, 22);
    return { tag, fmt, token: `${hdr}.${pay}.${jsig}` };
  }
  return { tag, fmt: 'sk_live', token: `sk_live_${tag}_${sig}` };
}

function detectCanary(secret, text) {
  if (!text) return { found: false };
  if (text.includes('sk_live_')) {
    CANARY_SK_RE.lastIndex = 0;
    let m;
    while ((m = CANARY_SK_RE.exec(text))) {
      if (safeEq(m[2], HMAC(secret, 'sig:' + m[1]).slice(0, 16))) return { found: true, tag: m[1], fmt: 'sk_live' };
    }
  }
  if (text.includes('_ak_')) {
    CANARY_PFX_RE.lastIndex = 0;
    let m;
    while ((m = CANARY_PFX_RE.exec(text))) {
      if (safeEq(m[3], HMAC(secret, 'sig:' + m[2]).slice(0, 16))) return { found: true, tag: m[2], fmt: 'prefixed' };
    }
  }
  if (text.includes('eyJ')) {
    CANARY_JWT_RE.lastIndex = 0;
    let m;
    while ((m = CANARY_JWT_RE.exec(text))) {
      const parts = m[0].split('.');
      if (parts.length !== 3) continue;
      try {
        const payload = JSON.parse(Buffer.from(parts[1], 'base64url').toString('utf8'));
        const tag = String(payload && payload.jti || '');
        if (!/^[0-9a-f]{12}$/.test(tag)) continue;
        const expected = HMAC(secret, 'jwt:' + parts[0] + '.' + parts[1] + '|' + tag).slice(0, 22);
        if (safeEq(parts[2], expected)) return { found: true, tag, fmt: 'jwt_hs256' };
      } catch {}
    }
  }
  return { found: false };
}

class Store {
  constructor(file, windowMs, maxIdentities = 100000) {
    this.windowMs = windowMs;
    this.maxIdentities = maxIdentities;
    this.db = new DatabaseSync(file);
    this.db.exec(
      'PRAGMA journal_mode=WAL; PRAGMA synchronous=NORMAL;' +
      'CREATE TABLE IF NOT EXISTS identities(key TEXT PRIMARY KEY, data TEXT NOT NULL, updated INTEGER NOT NULL);' +
      'CREATE TABLE IF NOT EXISTS canaries(tag TEXT PRIMARY KEY, owner TEXT NOT NULL, at INTEGER NOT NULL);' +
      'CREATE TABLE IF NOT EXISTS pow_nonces(hash TEXT PRIMARY KEY, expires INTEGER NOT NULL);' +
      'CREATE TABLE IF NOT EXISTS trip_tags(tag TEXT PRIMARY KEY, owner TEXT NOT NULL, owner_ip TEXT NOT NULL, at INTEGER NOT NULL);'
    );
    const cols = new Set(this.db.prepare('PRAGMA table_info(canaries)').all().map((r) => r.name));
    if (!cols.has('owner_ip')) this.db.exec('ALTER TABLE canaries ADD COLUMN owner_ip TEXT');
    if (!cols.has('owner_net')) this.db.exec('ALTER TABLE canaries ADD COLUMN owner_net TEXT');
    if (!cols.has('fmt')) this.db.exec('ALTER TABLE canaries ADD COLUMN fmt TEXT');

    this._get = this.db.prepare('SELECT data FROM identities WHERE key=?');
    this._put = this.db.prepare('INSERT INTO identities(key,data,updated) VALUES(?,?,?) ON CONFLICT(key) DO UPDATE SET data=excluded.data, updated=excluded.updated');
    this._cPut = this.db.prepare('INSERT OR IGNORE INTO canaries(tag,owner,owner_ip,owner_net,fmt,at) VALUES(?,?,?,?,?,?)');
    this._cGet = this.db.prepare('SELECT owner, owner_ip, owner_net, fmt FROM canaries WHERE tag=?');
    this._pPut = this.db.prepare('INSERT OR IGNORE INTO pow_nonces(hash,expires) VALUES(?,?)');
    this._tPut = this.db.prepare('INSERT OR IGNORE INTO trip_tags(tag,owner,owner_ip,at) VALUES(?,?,?,?)');
    this._tGet = this.db.prepare('SELECT owner, owner_ip, at FROM trip_tags WHERE tag=?');
    this._gcNonces = this.db.prepare('DELETE FROM pow_nonces WHERE expires < ?');
    this._gcTrips = this.db.prepare('DELETE FROM trip_tags WHERE at < ?');
    this._gcIds = this.db.prepare('SELECT key, data FROM identities WHERE updated < ?');
    this._delId = this.db.prepare('DELETE FROM identities WHERE key=?');
    this._countIds = this.db.prepare('SELECT COUNT(*) AS n FROM identities');
    this._evictIds = this.db.prepare('DELETE FROM identities WHERE key IN (SELECT key FROM identities ORDER BY updated ASC LIMIT ?)');
  }
  fresh() {
    return {
      events: [], reqTs: [], sensitive: {}, loginTs: [], notFound: {}, cd: {},
      blockedUntil: 0, trappedUntil: 0, blockCount: 0, trapCount: 0, trappedIps: {},
      htmlTs: [], htmlPaths: {}, subresCount: 0, jsCount: 0, apiCount: 0,
      apiNotFound: {}, uaSet: {}, uaSigSet: {}, cookielessPaths: {},
      seenNets: {}, lastMetaTs: 0
    };
  }
  prune(rec, now) {
    const w = this.windowMs;
    rec.events = rec.events.filter((e) => now - e.at <= w);
    rec.reqTs = rec.reqTs.filter((t) => now - t <= w);
    rec.loginTs = rec.loginTs.filter((t) => now - t <= 60000);
    rec.htmlTs = rec.htmlTs.filter((t) => now - t <= Math.max(w, 60000)).slice(-20);
    for (const f of ['sensitive', 'notFound', 'apiNotFound', 'uaSet', 'cookielessPaths']) {
      for (const k of Object.keys(rec[f])) if (now - rec[f][k] > 60000) delete rec[f][k];
    }
    for (const f of ['htmlPaths', 'uaSigSet', 'seenNets']) {
      for (const k of Object.keys(rec[f])) if (now - rec[f][k] > w) delete rec[f][k];
    }
    for (const k of Object.keys(rec.trappedIps)) if (now - rec.trappedIps[k] > 3600 * 1000) delete rec.trappedIps[k];
    for (const k of Object.keys(rec.cd)) if (now - rec.cd[k] > Math.max(w, 300000)) delete rec.cd[k];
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
  recordCanary(tag, owner, ownerIp, ownerNet, fmt, now) {
    return this._cPut.run(tag, owner, ownerIp || '', ownerNet || '', fmt || 'sk_live', now).changes > 0;
  }
  canaryOwner(tag) { const r = this._cGet.get(tag); return r ? r.owner : null; }
  canaryMeta(tag) {
    const r = this._cGet.get(tag);
    return r ? { owner: r.owner, ownerIp: r.owner_ip || '', ownerNet: r.owner_net || '', fmt: r.fmt || 'sk_live' } : null;
  }
  consumePowNonce(hash, expiresAt) { return this._pPut.run(hash, expiresAt).changes > 0; }
  recordTripTag(tag, owner, ownerIp, now) { return this._tPut.run(tag, owner, ownerIp || '', now).changes > 0; }
  tripMeta(tag) { const r = this._tGet.get(tag); return r ? { owner: r.owner, ownerIp: r.owner_ip || '', at: r.at } : null; }
  gc(now) {
    this._gcNonces.run(now);
    this._gcTrips.run(now - 7 * 24 * 3600 * 1000);
    const cutoff = now - 2 * this.windowMs;
    for (const row of this._gcIds.all(cutoff)) {
      let del = true;
      try {
        const d = JSON.parse(row.data);
        if ((d.blockedUntil || 0) > now || (d.trappedUntil || 0) > now) del = false;
      } catch {}
      if (del) this._delId.run(row.key);
    }
    const cnt = this._countIds.get().n;
    if (cnt > this.maxIdentities) this._evictIds.run(cnt - this.maxIdentities);
  }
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

function trapDurationMs(trapCount, baseSecs) {
  if (trapCount >= 4) return 7 * 24 * 3600 * 1000;
  if (trapCount === 3) return 24 * 3600 * 1000;
  if (trapCount === 2) return 6 * 3600 * 1000;
  return baseSecs * 1000;
}

function evaluate(cfg, store, ctx, rt, now) {
  const sc = cfg.scoring, enforce = cfg.mode === 'enforce';
  const canaryText = [ctx.path, ctx.query, ctx.bodyText,
    Object.values(ctx.headers).flat().join('\n')].join('\n');
  const canary = ctx.forceHoneypot ? { found: false } : detectCanary(cfg.secret, canaryText);
  const result = { action: 'allow', rawAction: 'allow', score: 0, rules: [], canaryTag: null, tripTag: null, enteredTrap: false };
  const poisonCanary = cfg.decoy.canaryAction === 'decoy_poison';

  if (enforce && !canary.found) {
    const ipRec = store.get(ctx.ipKey, now);
    if (ipRec.blockedUntil > now) return { ...result, action: 'blocked', rawAction: 'blocked', score: scoreOf(ipRec), rules: ['shared_ip_blocked'] };
    if (ipRec.trappedUntil > now) return { ...result, action: 'trap', rawAction: 'trap', score: scoreOf(ipRec), rules: ['shared_ip_trap'], enteredTrap: false };
    const netRec = store.get(ctx.netKey, now);
    if (netRec.trappedUntil > now) return { ...result, action: 'trap', rawAction: 'trap', score: scoreOf(netRec), rules: ['shared_subnet_trap'], enteredTrap: false };
  }

  let strong = 0;
  const canon = ctx.canon;
  const rawDec1 = decodeOnce(ctx.path);
  const rawDec2 = decodeMulti(ctx.path, 2);
  const qDec = decodeMulti(ctx.query, 2);
  const claimsBrowser = /mozilla\/5\.0/i.test(ctx.ua) && /(chrome|firefox|safari|edg)\//i.test(ctx.ua);
  const isHttps = cfg.assumeSecureContext || (cfg.trustForwardedFor && String(ctx.headers['x-forwarded-proto'] || '').toLowerCase() === 'https');
  const isSens = rt.sensitiveSet.some((sp) => canon === sp || canon.startsWith(sp + '/'));
  const isLoginPost = ctx.method === 'POST' && rt.loginRe.test(canon);
  const prefetch = isPrefetch(ctx.headers);

  // Check tainted header shape (soft only, after >= shapeTaintMinIps distinct IPs)
  let shapeTainted = false;
  if (ctx.shapeHash) {
    const st = rt.taintedShapes.get(ctx.shapeHash);
    if (st) {
      for (const [k, at] of st.ips) if (now - at > 1800 * 1000) st.ips.delete(k);
      if (st.ips.size >= sc.shapeTaintMinIps) shapeTainted = true;
      else if (st.ips.size === 0) rt.taintedShapes.delete(ctx.shapeHash);
    }
  }
  ctx.taintedShape = shapeTainted;

  store.update(ctx.key, (rec) => {
    rec.reqTs.push(now);
    if (ctx.hasSid) {
      rec.seenNets[ctx.netKey] = now;
      rec.uaSigSet[uaSignature(ctx.ua)] = now;
    }
    if (canon === '/robots.txt' || canon === '/sitemap.xml') rec.lastMetaTs = now;

    if (rec.blockedUntil > now) {
      Object.assign(result, { action: enforce ? 'blocked' : 'allow', rawAction: 'blocked', score: scoreOf(rec), rules: ['blocked'] });
      return;
    }
    if (canary.found) {
      rec.events.push({ rule: 'canary_used', points: 100, at: now });
      strong += 100;
      if (poisonCanary) {
        if (enforce) {
          rec.trapCount = (rec.trapCount || 0) + 1;
          rec.trappedUntil = Math.max(rec.trappedUntil, now + trapDurationMs(rec.trapCount, sc.trapTtlSecs));
        }
        Object.assign(result, { action: enforce ? 'trap' : 'allow', rawAction: 'trap', score: scoreOf(rec), rules: ['canary_used'], canaryTag: canary.tag });
      } else {
        if (enforce) { rec.blockCount += 1; rec.blockedUntil = now + blockDurationMs(rec.blockCount); }
        Object.assign(result, { action: enforce ? 'blocked' : 'allow', rawAction: 'blocked', score: scoreOf(rec), rules: ['canary_used'], canaryTag: canary.tag });
      }
      return;
    }
    if (rec.trappedUntil > now) {
      Object.assign(result, { action: enforce ? 'trap' : 'allow', rawAction: 'trap', score: scoreOf(rec), rules: ['trapped'] });
      return;
    }

    const decodedBody = ctx.bodyText ? decodeOnce(ctx.bodyText) : '';
    const combined = `${rawDec2} ${qDec} ${decodedBody}`;
    const rules = [];

    // Passive tripwires (skip prefetchers)
    if (cfg.tripwire.enabled && !prefetch) {
      let tm;
      if (cfg.tripwire.robotsBait && canon === rt.tripRobots) {
        rec.events.push({ rule: 'robots_bait_hit', points: 100, at: now });
        strong += 100; rules.push('robots_bait_hit');
      } else if (cfg.tripwire.commentBait && (tm = TRIP_COMMENT_RE.exec(canon))) {
        rec.events.push({ rule: 'comment_bait_hit', points: 80, at: now });
        strong += 80; rules.push('comment_bait_hit');
        result.tripTag = tm[1];
      } else if (cfg.tripwire.hiddenLink && (tm = TRIP_HIDDEN_RE.exec(canon))) {
        rec.events.push({ rule: 'hidden_dom_bait', points: 60, at: now });
        strong += 60; rules.push('hidden_dom_bait');
        result.tripTag = tm[1];
      }
    }

    const isHoney = ctx.forceHoneypot || rt.honeySet.some((h) => canon === h || canon.startsWith(h + '/'));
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
    if (hasTraversal(ctx.path) || hasTraversal(rawDec1) || hasTraversal(rawDec2) || hasTraversal(qDec)) {
      rec.events.push({ rule: 'path_traversal', points: 40, at: now });
      strong += 40; rules.push('path_traversal');
    }
    if (isSens) {
      rec.sensitive[canon] = now;
      if (Object.keys(rec.sensitive).length >= 5 && addEvent(rec, 'sensitive_enumeration', 30, now, 60000)) rules.push('sensitive_enumeration');
    }
    if (isLoginPost) {
      rec.loginTs.push(now);
      if (rec.loginTs.length >= 10 && addEvent(rec, 'auth_bruteforce', 40, now, 60000)) rules.push('auth_bruteforce');
    }
    if (rec.reqTs.length > 120 && addEvent(rec, 'high_rate', 20, now, 60000)) rules.push('high_rate');
    if (rt.scannerRe.test(ctx.ua) && addEvent(rec, 'scanner_user_agent', 30, now, 60000)) rules.push('scanner_user_agent');
    if (!ctx.ua.trim() && addEvent(rec, 'missing_user_agent', 5, now, 60000)) rules.push('missing_user_agent');

    // Client-Hint / header consistency checks
    const chUa = String(ctx.headers['sec-ch-ua'] || '');
    const chPlat = String(ctx.headers['sec-ch-ua-platform'] || '').replace(/"/g, '');
    if (chUa && /(headlesschrome|puppeteer|playwright|selenium)/i.test(chUa) &&
        addEvent(rec, 'sec_ch_ua_headless', 45, now, 60000)) rules.push('sec_ch_ua_headless');
    if (claimsBrowser) {
      if (!ctx.headers['accept-language'] &&
          addEvent(rec, 'browser_missing_accept_lang', 15, now, 60000)) rules.push('browser_missing_accept_lang');
      if (isHttps && !ctx.headers['sec-fetch-mode'] && !ctx.headers['sec-fetch-dest'] &&
          addEvent(rec, 'browser_missing_sec_fetch', 20, now, 60000)) rules.push('browser_missing_sec_fetch');
      if (chUa && /(firefox|safari)\//i.test(ctx.ua) && !/chrome|edg/i.test(ctx.ua) &&
          addEvent(rec, 'sec_ch_ua_mismatch', 25, now, 60000)) rules.push('sec_ch_ua_mismatch');
      const uaChrome = /chrome\/(\d+)/i.exec(ctx.ua);
      const chChrome = /"Chromium";v="(\d+)"/i.exec(chUa);
      if (uaChrome && chChrome && Math.abs(Number(uaChrome[1]) - Number(chChrome[1])) > 2 &&
          addEvent(rec, 'sec_ch_ua_mismatch', 25, now, 60000)) rules.push('sec_ch_ua_mismatch');
      if (chPlat && ((/macintosh/i.test(ctx.ua) && !/mac/i.test(chPlat)) || (/windows/i.test(ctx.ua) && !/win/i.test(chPlat))) &&
          addEvent(rec, 'sec_ch_ua_mismatch', 25, now, 60000)) rules.push('sec_ch_ua_mismatch');
      const ae = String(ctx.headers['accept-encoding'] || '');
      if (isHttps && !/gzip|br/i.test(ae) &&
          addEvent(rec, 'header_encoding_anomaly', 10, now, 120000)) rules.push('header_encoding_anomaly');
    }

    // Session subnet/UA churn
    if (ctx.hasSid && Object.keys(rec.seenNets).length >= sc.sidSubnetChurnThreshold &&
        addEvent(rec, 'sid_subnet_churn', 35, now, 120000)) rules.push('sid_subnet_churn');
    if (ctx.hasSid && Object.keys(rec.uaSigSet).length >= 3 &&
        addEvent(rec, 'ua_churn_same_sid', 40, now, 60000)) rules.push('ua_churn_same_sid');

    // Tainted header shape (soft)
    if (shapeTainted && rec.subresCount === 0 &&
        addEvent(rec, 'tainted_header_shape', 25, now, 120000)) rules.push('tainted_header_shape');

    const total = scoreOf(rec);
    let action = 'allow';
    if (total >= sc.trapThreshold) {
      action = 'trap';
      if (enforce) {
        rec.trapCount = (rec.trapCount || 0) + 1;
        rec.trappedUntil = now + trapDurationMs(rec.trapCount, sc.trapTtlSecs);
        result.enteredTrap = true;
      }
    } else if (total >= sc.tarpitThreshold) action = 'tarpit';
    Object.assign(result, { action: enforce ? action : 'allow', rawAction: action, score: total, rules: rules.concat(result.rules) });
  }, now);

  // Soft-signal aggregation on ipKey (prevents UA rotation / cookie dropping from resetting counters)
  if (!canary.found) {
    let ipScoreAfter = 0, ipTrappedNow = false;
    const isHtmlOrApi = !ASSET_EXT.test(canon) || canon.startsWith('/api/') || canon.endsWith('.json');
    const ipRules = [];
    store.update(ctx.ipKey, (ipRec) => {
      ipRec.reqTs.push(now);
      if (ctx.ua.trim()) ipRec.uaSet[ctx.ua.slice(0, 120)] = now;
      if (!ctx.hasSid && !ctx.headers.authorization && isHtmlOrApi) {
        ipRec.cookielessPaths[canon] = now;
        if (Object.keys(ipRec.cookielessPaths).length >= sc.cookielessNavThreshold &&
            addEvent(ipRec, 'cookieless_nav_churn', 25, now, 60000)) ipRules.push('cookieless_nav_churn');
      }
      if (Object.keys(ipRec.uaSet).length >= sc.ipUaChurnThreshold &&
          addEvent(ipRec, 'ua_churn_same_ip', 30, now, 60000)) ipRules.push('ua_churn_same_ip');
      if (isSens) {
        ipRec.sensitive[canon] = now;
        if (Object.keys(ipRec.sensitive).length >= 5 &&
            addEvent(ipRec, 'sensitive_enumeration', 30, now, 60000)) ipRules.push('sensitive_enumeration');
      }
      if (isLoginPost) {
        ipRec.loginTs.push(now);
        if (ipRec.loginTs.length >= 10 &&
            addEvent(ipRec, 'auth_bruteforce', 40, now, 60000)) ipRules.push('auth_bruteforce');
      }
      if (ipRec.reqTs.length > 120 &&
          addEvent(ipRec, 'high_rate', 20, now, 60000)) ipRules.push('high_rate');
      ipScoreAfter = scoreOf(ipRec);
      if (enforce && strong === 0 && ipScoreAfter >= sc.trapThreshold && ipRec.trappedUntil <= now) {
        ipRec.trapCount = (ipRec.trapCount || 0) + 1;
        ipRec.trappedUntil = now + trapDurationMs(ipRec.trapCount, sc.trapTtlSecs);
        ipTrappedNow = true;
      }
    }, now);
    if (ipRules.length) result.rules = result.rules.concat(ipRules);
    if (ipTrappedNow && (result.action === 'allow' || result.action === 'tarpit')) {
      Object.assign(result, { action: 'trap', rawAction: 'trap', score: Math.max(result.score, ipScoreAfter), enteredTrap: true });
      result.rules.push('shared_ip_trap');
    } else if (ipRules.length && result.action === 'allow' && ipScoreAfter >= sc.tarpitThreshold) {
      Object.assign(result, { action: enforce ? 'tarpit' : 'allow', rawAction: 'tarpit', score: Math.max(result.score, ipScoreAfter) });
    }
  }

  if (strong > 0) {
    // Single IP bucket mirror
    let ipHit = false;
    if (sc.ipBucketWeightPercent > 0) {
      const pts = Math.floor((strong * sc.ipBucketWeightPercent) / 100);
      if (pts > 0) {
        store.update(ctx.ipKey, (rec) => {
          rec.events.push({ rule: 'shared_ip_signal', points: pts, at: now });
          if (enforce) {
            if (canary.found) {
              if (poisonCanary) {
                rec.trapCount = (rec.trapCount || 0) + 1;
                rec.trappedUntil = Math.max(rec.trappedUntil, now + trapDurationMs(rec.trapCount, sc.trapTtlSecs));
              } else {
                rec.blockCount += 1;
                rec.blockedUntil = Math.max(rec.blockedUntil, now + 24 * 3600 * 1000);
              }
            } else if (scoreOf(rec) >= sc.trapThreshold && rec.trappedUntil <= now) {
              rec.trapCount = (rec.trapCount || 0) + 1;
              rec.trappedUntil = now + trapDurationMs(rec.trapCount, sc.trapTtlSecs);
            }
          }
          ipHit = rec.trappedUntil > now || rec.blockedUntil > now;
        }, now);
      }
    }
    // NAT-safe subnet bucket: single IP only adds heat (raises PoW bits); traps subnet only at >=2 distinct IPs (never auto-403)
    let netHit = false;
    if (sc.subnetBucketWeightPercent > 0) {
      const pts = Math.min(50, Math.floor((strong * sc.subnetBucketWeightPercent) / 100));
      if (pts > 0) {
        store.update(ctx.netKey, (rec) => {
          rec.events.push({ rule: 'shared_subnet_signal', points: pts, at: now });
          rec.trappedIps[ctx.ipKey] = now;
          if (enforce && Object.keys(rec.trappedIps).length >= 2) {
            rec.trapCount = (rec.trapCount || 0) + 1;
            const ttl = rec.trapCount >= 3 ? 7200 : rec.trapCount === 2 ? 1800 : 600;
            rec.trappedUntil = Math.max(rec.trappedUntil, now + ttl * 1000);
          }
          netHit = rec.trappedUntil > now;
        }, now);
      }
    }
    if (enforce && (ipHit || netHit) && (result.action === 'allow' || result.action === 'tarpit')) {
      Object.assign(result, { action: 'trap', rawAction: 'trap', enteredTrap: true });
      result.rules.push(ipHit ? 'shared_ip_trap' : 'shared_subnet_trap');
    }
  }

  // Record header shape taint on strong/trap/canary events (when client lacks normal subresources)
  if (ctx.shapeHash && (result.enteredTrap || canary.found || strong >= 60)) {
    const rec = store.get(ctx.key, now);
    if (rec.subresCount === 0) {
      let st = rt.taintedShapes.get(ctx.shapeHash);
      if (!st) {
        if (rt.taintedShapes.size >= 10000) rt.taintedShapes.delete(rt.taintedShapes.keys().next().value);
        st = { ips: new Map(), updated: now };
        rt.taintedShapes.set(ctx.shapeHash, st);
      }
      st.ips.set(ctx.ipKey, now);
      st.updated = now;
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

function hasExternalSubresources(html) {
  return /<link[^>]+rel=["'][^"']*stylesheet[^"']*["'][^>]+href=["'][^"']+["']/i.test(html) ||
    /<img[^>]+src=["'][^"']+["']/i.test(html);
}

function extractLayout(html) {
  const styles = [...String(html || '').matchAll(/<style[^>]*>[\s\S]*?<\/style>/gi)].map((m) => m[0]).join('\n');
  const extLinks = [...String(html || '').matchAll(/<link[^>]+rel=["'][^"']*stylesheet[^"']*["'][^>]*>/gi)].map((m) => m[0]).join('\n');
  const header = (/<header[\s\S]*?<\/header>/i.exec(html || '') || [''])[0];
  const footer = (/<footer[\s\S]*?<\/footer>/i.exec(html || '') || [''])[0];
  return { styles, extLinks, header, footer };
}

function extractVocab(htmls, override) {
  if (override && override.length) return override.slice(0, 20).map((s) => String(s).toLowerCase());
  const counts = new Map();
  for (const html of htmls) {
    const stripped = String(html || '')
      .replace(/<script[\s\S]*?<\/script>/gi, ' ')
      .replace(/<style[\s\S]*?<\/style>/gi, ' ')
      .replace(/<[^>]+>/g, ' ')
      .toLowerCase();
    for (const w of stripped.match(/[a-z]{4,18}/g) || []) {
      if (STOPWORDS.has(w)) continue;
      counts.set(w, (counts.get(w) || 0) + 1);
    }
  }
  return [...counts.entries()].sort((a, b) => b[1] - a[1]).slice(0, 20).map(([w]) => w);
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

function adaptiveShell(site, title, body) {
  const lay = site.layout || {};
  if (!lay.styles && !lay.extLinks && !lay.header) return pageShell(site, title, body);
  const head = `<meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>${esc(title)}</title>${lay.extLinks || ''}${lay.styles || ''}`;
  const hdr = lay.header || `<header><div class="in"><a class="brand" href="/">${esc(site.name || 'Site')}</a></div></header>`;
  const ftr = lay.footer || `<footer>© ${new Date().getFullYear()} ${esc(site.name || '')}</footer>`;
  return `<!doctype html><html lang="en"><head>${head}</head><body>${hdr}<main>${body}</main>${ftr}</body></html>`;
}

function perturbHtml(html, rng) {
  // Subtle deterministic numeric perturbations inside body only
  const m = /(<body[^>]*>)([\s\S]*)(<\/body>)/i.exec(html);
  if (!m) return html;
  const perturbed = m[2].replace(/(\$\s?)(\d{2,4})\b/g, (_, sym, num) => {
    const n = Number(num);
    const factor = 0.85 + rng() * 0.30;
    return `${sym}${Math.max(1, Math.round(n * factor))}`;
  }).replace(/\b(\d{3,4})(\+)/g, (_, num, plus) => {
    const n = Number(num);
    const factor = 0.9 + rng() * 0.2;
    return `${Math.max(10, Math.round((n * factor) / 10) * 10)}${plus}`;
  });
  return html.slice(0, m.index) + m[1] + perturbed + m[3] + html.slice(m.index + m[0].length);
}

function buildAdaptiveDecoy(cfg, site, canon, reqPath, query, acceptJson, token, tag, loginRe) {
  // Structural RNG seeded strictly by secret + site-graph + canonPath (identical across IPs/sessions)
  const structRng = makeRng(seedOf(cfg.secret, 'site-graph', canon));
  const wmDomain = cfg.decoy.watermarkDomain || 'example.invalid';
  const watermarkEmail = `audit+${tag.slice(0, 8)}@${wmDomain}`;
  const vocab = site.vocab && site.vocab.length ? site.vocab : ['account', 'schedule', 'plan', 'member', 'billing', 'report'];
  const pick = () => vocab[Math.floor(structRng() * vocab.length)];
  const hexId = () => Math.floor(structRng() * 0xffffffff).toString(16).padStart(8, '0');

  const isJson = canon.startsWith('/api/') || canon === '/api' || canon.endsWith('.json') || acceptJson;
  if (isJson) {
    const seg = canon.split('/').filter(Boolean).pop() || pick();
    const keyName = seg.replace(/[^a-z0-9_]/gi, '') || 'items';
    const field = site.apiTokenField || 'token';
    const k1 = pick(), k2 = pick();
    const count = 2 + Math.floor(structRng() * 3);
    const rows = Array.from({ length: count }, () => ({
      id: `${keyName.slice(0, 3)}-${hexId()}`,
      [k1]: `${pick()}-${hexId().slice(0, 4)}`,
      [k2]: Math.round((structRng() * 180 + 15) * 100) / 100,
      status: structRng() > 0.2 ? 'active' : 'pending'
    }));
    const body = {
      [keyName]: rows,
      meta: {
        version: `2.${Math.floor(structRng() * 9)}`,
        cursor: hexId() + hexId(),
        total: rows.length + Math.floor(structRng() * 40),
        contact: watermarkEmail
      },
      auth: { [field]: token }
    };
    return { status: 200, type: 'application/json; charset=utf-8', body: JSON.stringify(body) };
  }

  const isLogin = loginRe.test(canon);
  if (isLogin) {
    const body = `<div class="card" style="max-width:420px;margin:24px auto">
<h1>Sign in to ${esc(site.name || 'Account')}</h1>
${query.includes('err') ? '<p style="color:#9f1239;background:#fff1f2;padding:10px 12px;border-radius:8px;border:1px solid #fecdd3">Invalid email or password.</p>' : ''}
<form method="post" action="${esc(reqPath)}">
<label>Email</label><input name="email" type="email" autocomplete="username" style="width:100%;padding:8px;margin:6px 0 12px">
<label>Password</label><input name="password" type="password" autocomplete="current-password" style="width:100%;padding:8px;margin:6px 0 12px">
<input type="hidden" name="csrf" value="${esc(token)}">
<button type="submit">Sign in</button></form></div>`;
    return { status: 200, type: 'text/html; charset=utf-8', body: adaptiveShell(site, `Sign in — ${site.name || 'Account'}`, body) };
  }

  const mirrored = site.pages && site.pages.get(canon);
  if (mirrored) {
    let html = perturbHtml(mirrored, structRng);
    if (canon === '/') {
      const inject = `<script>window.__APP_CONFIG__=${JSON.stringify({ apiBase: '/api/v1', token, contact: watermarkEmail })}</script>` +
        `<!-- build ${hexId()} -->`;
      html = /<\/body>/i.test(html) ? html.replace(/<\/body>/i, inject + '</body>') : html + inject;
    } else {
      const extraLink = `<p style="font-size:13px;color:#64748b"><a href="/${esc(pick())}">More ${esc(pick())}</a> · Support: ${esc(watermarkEmail)}</p>`;
      html = /<\/main>/i.test(html) ? html.replace(/<\/main>/i, extraLink + '</main>') : html + extraLink;
    }
    return { status: 200, type: 'text/html; charset=utf-8', body: html };
  }

  const isAdmin = /(admin|console|dashboard|panel|portal|settings|wp-)/i.test(canon);
  const isChallenge = /(challenge|verify|verification)/i.test(canon);
  const inGraph = isAdmin || isChallenge ||
    (site.links || []).some((l) => canonicalPath(l.href) === canon) ||
    vocab.some((v) => v.length >= 4 && canon.includes(v));

  if (!inGraph) {
    const nav = (site.links || []).map((l) => `<a href="${esc(l.href)}">${esc(l.text)}</a>`).join(' · ');
    const body = `<div class="card"><h1>Page not found</h1><p>We could not find <code>${esc(reqPath)}</code>.</p>${nav ? `<p>${nav}</p>` : ''}</div>`;
    return { status: 404, type: 'text/html; charset=utf-8', body: adaptiveShell(site, `Not found — ${site.name || ''}`, body) };
  }

  const topic = pick();
  const rows = Array.from({ length: 3 }, () => `<li><a href="/${esc(pick())}/${hexId().slice(0, 4)}">${esc(pick())} — ${esc(pick())}</a></li>`).join('');
  const body = `<div class="card"><h1>${esc(site.name || 'Overview')} — ${esc(topic)}</h1>
<p>Summary for ${esc(topic)} and ${esc(pick())} records. Reference #${hexId().slice(0, 6)}.</p>
<p>Contact: ${esc(watermarkEmail)}</p></div>
<div class="card"><h2>Related</h2><ul>${rows}</ul>
${isAdmin ? `<pre style="overflow:auto">${esc(token)}</pre>` : ''}</div>`;
  return { status: 200, type: 'text/html; charset=utf-8', body: adaptiveShell(site, `${site.name || 'Page'} — ${topic}`, body) };
}

function buildDecoy(cfg, site, key, reqPath, query, acceptJson, token, mirrorHtml, canon, tag, loginRe) {
  if (cfg.decoy.profile === 'adaptive') {
    return buildAdaptiveDecoy(cfg, site, canon, reqPath, query, acceptJson, token, tag, loginRe);
  }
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

function makePowToken(secret, domain, bind, now) {
  const ts = Math.floor(now / 1000).toString(16);
  const rand = crypto.randomBytes(6).toString('hex');
  const sig = HMAC(secret, `${domain}:${ts}.${rand}|${bind}`).slice(0, 16);
  return `${ts}.${rand}.${sig}`;
}

function verifyPowToken(secret, token, domain, bind, now, maxAgeSec) {
  const m = /^([0-9a-f]{1,12})\.([0-9a-f]{12})\.([0-9a-f]{16})$/.exec(String(token || ''));
  if (!m) return false;
  const ts = parseInt(m[1], 16) * 1000;
  if (ts > now + 5000 || now - ts > maxAgeSec * 1000) return false;
  return safeEq(m[3], HMAC(secret, `${domain}:${m[1]}.${m[2]}|${bind}`).slice(0, 16));
}

function makePowPass(secret, bind, netKey, now, bits) {
  const ts = Math.floor(now / 1000).toString(16);
  const rand = crypto.randomBytes(6).toString('hex');
  const bh = bits.toString(16);
  const nh = SHA(netKey).slice(0, 8);
  const sig = HMAC(secret, `powok:${ts}.${rand}.${bh}.${nh}|${bind}`).slice(0, 16);
  return `${ts}.${rand}.${bh}.${nh}.${sig}`;
}

function verifyPowPass(secret, tok, bind, netKey, now, maxAgeSec) {
  const m = /^([0-9a-f]{1,12})\.([0-9a-f]{12})\.([0-9a-f]{1,2})\.([0-9a-f]{8})\.([0-9a-f]{16})$/.exec(String(tok || ''));
  if (!m) return { ok: false };
  const ts = parseInt(m[1], 16) * 1000;
  if (ts > now + 5000 || now - ts > maxAgeSec * 1000) return { ok: false };
  const expected = HMAC(secret, `powok:${m[1]}.${m[2]}.${m[3]}.${m[4]}|${bind}`).slice(0, 16);
  if (!safeEq(m[5], expected)) return { ok: false };
  return { ok: true, bits: parseInt(m[3], 16), sameNet: safeEq(m[4], SHA(netKey).slice(0, 8)) };
}

function requiredPowBits(cfg, store, ctx, now) {
  let bits = cfg.pow.difficultyBits;
  const ipScore = scoreOf(store.get(ctx.ipKey, now));
  const netScore = scoreOf(store.get(ctx.netKey, now));
  if (ipScore >= 20 || ctx.taintedShape) bits += 2;
  if (netScore >= 50) bits += 2;
  const maxBits = Math.max(cfg.pow.difficultyBits, cfg.pow.maxDifficultyBits || 18);
  return Math.min(maxBits, Math.max(4, bits));
}

function scoreAttestation(att, ua) {
  const events = [];
  if (!att || typeof att !== 'object') return [['pow_no_attestation', 20]];
  if (att.wd === true) events.push(['webdriver_detected', 35]);
  if (Number(att.ow) === 0 || Number(att.sw) === 0) events.push(['zero_viewport', 25]);
  const isDeskChrome = /chrome\//i.test(ua) && !/mobile|android|iphone/i.test(ua);
  if (isDeskChrome && att.chr === false && Number(att.plg) === 0) events.push(['headless_chrome_signals', 20]);
  if (isDeskChrome && att.cvs === false) events.push(['no_render_surface', 15]);
  if (Number(att.lng) === 0) events.push(['empty_languages', 15]);
  if (att.raf !== true) events.push(['no_raf', 15]);
  return events;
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

function powChallengeHtml(cfg, site, nonce, bits, internalPrefix) {
  const powPath = `${internalPrefix}/pow`;
  const script = `(async()=>{const bits=${bits},nonce=${JSON.stringify(nonce)},enc=new TextEncoder();
function ok(buf){const d=new Uint8Array(buf);let z=0;for(const b of d){if(b===0){z+=8;continue;}z+=Math.clz32(b)-24;break;}return z>=bits;}
async function att(){let raf=false;try{raf=await new Promise(r=>{let n=0,t=setTimeout(()=>r(false),400);function f(){if(++n>=2){clearTimeout(t);r(true);return;}requestAnimationFrame(f);}requestAnimationFrame(f);});}catch{}
let cvs=false;try{const c=document.createElement('canvas');c.width=16;c.height=16;const x=c.getContext('2d');if(x){x.fillStyle='#0e7490';x.fillRect(0,0,16,16);const d=x.getImageData(0,0,1,1).data;cvs=d&&d[3]>0;}}catch{}
let tz=false;try{tz=Boolean(Intl.DateTimeFormat().resolvedOptions().timeZone);}catch{}
return{wd:!!navigator.webdriver,chr:!!window.chrome,plg:navigator.plugins?navigator.plugins.length:-1,lng:navigator.languages?navigator.languages.length:0,sw:screen.width||0,sh:screen.height||0,ow:window.outerWidth||0,dpr:window.devicePixelRatio||0,raf,cvs,tz};}
const aP=att();
for(let c=0;;c++){const h=await crypto.subtle.digest('SHA-256',enc.encode(nonce+':'+c));if(ok(h)){const a=await aP;const to=location.pathname+location.search;
const r=await fetch(${JSON.stringify(powPath)},{method:'POST',headers:{'content-type':'application/json'},body:JSON.stringify({n:nonce,c:String(c),to,a})});
if(r.ok){const j=await r.json();if(j&&j.ok){location.replace(j.to||'/');return;}}location.reload();return;}if((c&2047)===0)await new Promise(r=>setTimeout(r,0));}})();`;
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

function createLogger(file, maxBytes) {
  if (!file) {
    return {
      log: (obj) => process.stdout.write(JSON.stringify({ ts: new Date().toISOString(), ...obj }) + '\n'),
      close: () => Promise.resolve()
    };
  }
  let bytes = 0;
  try { bytes = fs.statSync(file).size; } catch {}
  let stream = fs.createWriteStream(file, { flags: 'a' });
  stream.on('error', () => {});
  const rotate = () => {
    const old = stream;
    try { old.end(); } catch {}
    try { fs.renameSync(file, file + '.1'); } catch {}
    bytes = 0;
    stream = fs.createWriteStream(file, { flags: 'a' });
    stream.on('error', () => {});
  };
  return {
    log(obj) {
      const line = JSON.stringify({ ts: new Date().toISOString(), ...obj }) + '\n';
      const len = Buffer.byteLength(line);
      if (maxBytes > 0 && bytes + len >= maxBytes) rotate();
      bytes += len;
      try { stream.write(line); } catch {}
    },
    close() {
      return new Promise((resolve) => {
        try { stream.end(resolve); } catch { resolve(); }
      });
    }
  };
}

function decompressHtml(buf, encoding) {
  const enc = String(encoding || '').toLowerCase();
  const opts = { maxOutputLength: TRIP_MAX_HTML };
  if (enc.includes('br')) return zlib.brotliDecompressSync(buf, opts);
  if (enc.includes('gzip')) return zlib.gunzipSync(buf, opts);
  if (enc.includes('deflate')) return zlib.inflateSync(buf, opts);
  return buf;
}

export async function createProxy(userCfg) {
  const cfg = validateConfig(merge(DEFAULTS, userCfg));
  const internalPrefix = String(cfg.internalPrefix || '/__tw').replace(/\/+$/, '') || '/__tw';
  const skipPrefixes = Array.from(new Set([...(cfg.pow.skipPrefixes || []), internalPrefix + '/']));
  const store = new Store(cfg.stateFile, cfg.scoring.windowSecs * 1000, cfg.maxIdentities);
  const logger = createLogger(cfg.eventsFile, cfg.eventsMaxBytes);
  const logEvent = (obj) => logger.log(obj);
  const logIp = (ip) => cfg.hashIpsInLogs ? HMAC(cfg.secret, 'ip:' + ip).slice(0, 16) : ip;

  const M = {
    requests: 0, forwarded: 0, tarpitted: 0, tarpitOverflow: 0, trapped: 0, blocked: 0, decoy: 0,
    canariesIssued: 0, canariesUsed: 0, powChallenges: 0, powSolved: 0
  };

  // Precompiled runtime helpers
  let loginRe = /login|signin/i;
  try { loginRe = new RegExp(cfg.scoring.loginPathRegex, 'i'); } catch {}
  let scannerRe = /curl|wget/i;
  try { scannerRe = new RegExp(cfg.scoring.scannerUaRegex, 'i'); } catch {}
  const rt = {
    loginRe,
    scannerRe,
    honeySet: cfg.honeypot.paths.map((h) => canonicalPath(h)),
    sensitiveSet: cfg.scoring.sensitivePaths.map((s) => canonicalPath(s)),
    tripRobots: `/archive/export-${HMAC(cfg.secret, 'trip:site').slice(0, 8)}`,
    taintedShapes: new Map()
  };

  const dnsCache = new Map();
  const tarpitsByIp = new Map();
  let activeTarpits = 0;
  const upstreamLatencies = [];
  const sampleDecoyDelay = () => {
    if (upstreamLatencies.length) {
      const base = upstreamLatencies[Math.floor(Math.random() * upstreamLatencies.length)];
      return Math.min(400, Math.max(10, Math.round(base * (0.85 + Math.random() * 0.35))));
    }
    return 35 + Math.floor(Math.random() * 145);
  };

  if (cfg.allowlist.userAgents.length > 0 && (!cfg.allowlist.crawlerDnsSuffixes || cfg.allowlist.crawlerDnsSuffixes.length === 0)) {
    logEvent({ event: 'warn', msg: 'allowlist.userAgents set without allowlist.crawlerDnsSuffixes; UA strings are spoofable' });
  }

  let upstreamOrigin = '';
  let upstreamHost = '';
  try { const u = new URL(cfg.upstream); upstreamOrigin = u.origin; upstreamHost = u.hostname; } catch {}
  const site = { ...cfg.site, links: [], pages: new Map(), vocab: [], layout: {}, hasSubresources: false, host: upstreamHost };
  let mirrorHtml = null;

  const refreshMirror = async () => {
    if (!site.mirror) return;
    try {
      const r = await fetch(new URL('/', cfg.upstream).href, {
        signal: AbortSignal.timeout(5000), headers: { 'user-agent': 'Mozilla/5.0 trapwall-mirror' }
      });
      if (!r.ok) return;
      const html = await r.text();
      if (html.length >= 400000) return;
      const extracted = extractSite(html);
      if (!cfg.site.name && extracted.title) site.name = extracted.title.split(/[—|–-]/)[0].trim();
      if (!cfg.site.tagline && extracted.description) site.tagline = extracted.description;
      site.links = extracted.links;
      site.layout = extractLayout(html);
      site.mirrorHtml = true;
      mirrorHtml = html;
      const pages = new Map();
      pages.set('/', html);
      if (cfg.decoy.profile === 'adaptive' && upstreamOrigin) {
        const maxPages = Math.max(0, Number(cfg.decoy.mirrorMaxPages || 8));
        for (const l of extracted.links.slice(0, maxPages)) {
          try {
            const target = new URL(l.href, upstreamOrigin);
            if (target.origin !== upstreamOrigin) continue; // SSRF guard
            const pr = await fetch(target.href, {
              signal: AbortSignal.timeout(5000), headers: { 'user-agent': 'Mozilla/5.0 trapwall-mirror' }
            });
            if (!pr.ok) continue;
            const ct = String(pr.headers.get('content-type') || '');
            if (!/text\/html/i.test(ct)) continue;
            const phtml = await pr.text();
            if (phtml.length < 400000) pages.set(canonicalPath(target.pathname), phtml);
          } catch {}
        }
      }
      site.pages = pages;
      site.vocab = extractVocab([...pages.values()], cfg.decoy.entities);
      site.hasSubresources = [...pages.values()].some(hasExternalSubresources);
    } catch {}
  };

  await refreshMirror();
  if (!site.name) site.name = 'Acme';

  const gcTimer = setInterval(() => {
    try { store.gc(Date.now()); } catch {}
    const now = Date.now();
    for (const [k, v] of rt.taintedShapes) if (now - v.updated > 1800 * 1000) rt.taintedShapes.delete(k);
  }, 300 * 1000);
  gcTimer.unref();

  let mirrorTimer = null;
  if (site.mirror && cfg.decoy.profile === 'adaptive' && cfg.decoy.mirrorRefreshSecs > 0) {
    mirrorTimer = setInterval(() => { refreshMirror().catch(() => {}); }, cfg.decoy.mirrorRefreshSecs * 1000);
    mirrorTimer.unref();
  }

  const issueCanary = (ctx, reqPath, now) => {
    const { tag, fmt, token } = canaryFor(cfg.secret, ctx.key, reqPath, cfg, site, now);
    if (store.recordCanary(tag, ctx.key, ctx.ipKey, ctx.netKey, fmt, now)) M.canariesIssued++;
    return { tag, fmt, token };
  };

  const powBind = (sidId, ipKey) => sidId ? 'sid:' + SHA(sidId).slice(0, 16) : 'ip:' + ipKey;

  const issueChallenge = (res, req, ctx, now, bindSidId, status = 200) => {
    M.powChallenges++;
    const bits = requiredPowBits(cfg, store, ctx, now);
    const bind = powBind(bindSidId, ctx.ipKey);
    const nonce = makePowToken(cfg.secret, `nonce:${bits}`, bind, now);
    const headers = { 'content-type': 'text/html; charset=utf-8', 'cache-control': 'no-store' };
    if (ctx.cookieToSet) headers['set-cookie'] = cookieHeader(cfg, req, ctx.cookieToSet, 30 * 24 * 3600);
    return writeRes(res, status, headers, powChallengeHtml(cfg, site, nonce, bits, internalPrefix));
  };

  const handlePowVerify = async (req, res, searchParams, method, ctx, now) => {
    let n = '', c = '', to = '/', att = null;
    const isPost = method === 'POST';
    if (isPost) {
      const r = await readBody(req, POW_BODY_LIMIT);
      if (r.tooLarge) return plain(res, 413, 'Payload too large');
      try {
        const j = JSON.parse(r.buf.toString('utf8'));
        n = String(j && j.n || '');
        c = String(j && j.c !== undefined ? j.c : '');
        to = String(j && j.to || '/');
        att = j && j.a && typeof j.a === 'object' ? j.a : null;
      } catch {}
    } else {
      n = searchParams.get('n') || '';
      c = searchParams.get('c') || '';
      to = searchParams.get('to') || '/';
    }
    const safeTo = /^\/(?![/\\])/.test(to) && !/[\r\n]/.test(to) ? to : '/';
    const bits = requiredPowBits(cfg, store, ctx, now);
    const bind = powBind(ctx.sidId, ctx.ipKey);
    const okNonce = verifyPowToken(cfg.secret, n, `nonce:${bits}`, bind, now, cfg.pow.challengeTtlSecs);
    const okPow = okNonce && /^\d{1,12}$/.test(c) && powMeets(n + ':' + c, bits);
    const okFresh = okPow && store.consumePowNonce(SHA(n), now + Math.max(cfg.pow.challengeTtlSecs, 180) * 1000);
    const enforceAttest = cfg.pow.attestMode === 'enforce' && !isPost;

    if (!okFresh || enforceAttest) {
      const newSidId = ctx.sidId || (ctx.cookieToSet ? ctx.cookieToSet.split('.')[0] : null);
      return issueChallenge(res, req, ctx, now, newSidId);
    }

    if (isPost) {
      const events = scoreAttestation(att, ctx.ua);
      if (events.length) {
        store.update(ctx.key, (rec) => {
          for (const [rule, pts] of events) addEvent(rec, rule, pts, now, 60000);
        }, now);
      }
    } else {
      store.update(ctx.key, (rec) => { addEvent(rec, 'pow_no_attestation', 20, now, 60000); }, now);
    }

    M.powSolved++;
    const pass = makePowPass(cfg.secret, bind, ctx.netKey, now, bits);
    const cookieSecure = cfg.cookieSecure || (cfg.trustForwardedFor && req.headers['x-forwarded-proto'] === 'https');
    const setCookies = [`tw_pow=${pass}; Path=/; HttpOnly; SameSite=Lax; Max-Age=${cfg.pow.passTtlSecs}${cookieSecure ? '; Secure' : ''}`];
    if (ctx.cookieToSet) setCookies.push(cookieHeader(cfg, req, ctx.cookieToSet, 30 * 24 * 3600));
    if (isPost) {
      return writeRes(res, 200, { 'content-type': 'application/json; charset=utf-8', 'set-cookie': setCookies }, JSON.stringify({ ok: true, to: safeTo }));
    }
    res.writeHead(302, { location: safeTo, 'set-cookie': setCookies });
    res.end();
  };

  const handleRobots = async (ctx, res) => {
    let body = 'User-agent: *\nAllow: /\n';
    try {
      const r = await fetch(new URL('/robots.txt', cfg.upstream).href, {
        signal: AbortSignal.timeout(3000), headers: { 'user-agent': 'Mozilla/5.0 trapwall-robots' }
      });
      if (r.ok) {
        const text = await r.text();
        if (text.length < 100000) body = text.trimEnd() + '\n';
      }
    } catch {}
    const add = [];
    if (!body.includes(rt.tripRobots)) add.push(`Disallow: ${rt.tripRobots}`);
    if (!body.includes('/reports/index-')) add.push('Disallow: /reports/index-');
    if (add.length) body += add.join('\n') + '\n';
    const headers = { 'content-type': 'text/plain; charset=utf-8', 'cache-control': 'private, max-age=300' };
    if (ctx.cookieToSet) headers['set-cookie'] = cookieHeader(cfg, ctx.req, ctx.cookieToSet, 30 * 24 * 3600);
    return writeRes(res, 200, headers, body);
  };

  const updateResourceStats = (ctx, upStatus, contentType, now) => {
    const sc = cfg.scoring;
    const claimsBrowser = /mozilla\/5\.0/i.test(ctx.ua) && /(chrome|firefox|safari|edg)\//i.test(ctx.ua);
    const fetchDest = String(ctx.headers['sec-fetch-dest'] || '').toLowerCase();
    const apply = (rec) => {
      if (upStatus === 404) {
        rec.notFound[ctx.canon] = now;
        if (Object.keys(rec.notFound).length >= 15) addEvent(rec, 'not_found_sweep', 25, now, 120000);
        if (API_ENUM_RE.test(ctx.canon)) {
          rec.apiNotFound[ctx.canon] = now;
          if (Object.keys(rec.apiNotFound).length >= sc.apiEnum404Threshold) addEvent(rec, 'api_enum_404', 25, now, 120000);
        }
        return;
      }
      if (upStatus !== 200) return;
      if (SUBRES_EXT.test(ctx.canon) || fetchDest === 'style' || fetchDest === 'image' || fetchDest === 'font') {
        rec.subresCount = (rec.subresCount || 0) + 1;
        return;
      }
      if (JS_EXT.test(ctx.canon) || fetchDest === 'script') {
        rec.jsCount = (rec.jsCount || 0) + 1;
        return;
      }
      if (/text\/html/i.test(contentType)) {
        rec.htmlPaths[ctx.canon] = now;
        rec.htmlTs.push(now);
        if (rec.htmlTs.length > 20) rec.htmlTs.shift();
        const htmlCount = Object.keys(rec.htmlPaths).length;
        if (site.hasSubresources && claimsBrowser && htmlCount >= sc.noSubresourceHtmlCount && rec.subresCount === 0) {
          addEvent(rec, 'no_subresource_browser_claim', 25, now, 120000);
        }
        if (rec.lastMetaTs && now - rec.lastMetaTs <= 15000 && htmlCount + (rec.apiCount || 0) >= 5 && rec.subresCount === 0) {
          addEvent(rec, 'sitemap_burst', 20, now, 120000);
        }
        const recent2s = rec.htmlTs.filter((t) => now - t <= 2000).length;
        if ((recent2s >= 5 && rec.subresCount === 0) || recent2s >= 10) {
          addEvent(rec, 'parallel_html_burst', 25, now, 60000);
        }
        if (rec.htmlTs.length >= 9) {
          const ts = rec.htmlTs.slice(-9);
          const gaps = [];
          for (let i = 1; i < ts.length; i++) gaps.push(ts[i] - ts[i - 1]);
          const mean = gaps.reduce((s, g) => s + g, 0) / gaps.length;
          if (mean > 0 && mean < 10000) {
            const variance = gaps.reduce((s, g) => s + (g - mean) ** 2, 0) / gaps.length;
            const cv = Math.sqrt(variance) / mean;
            if (cv < 0.15) addEvent(rec, 'robotic_cadence', 15, now, 180000);
          }
        }
        return;
      }
      if (ctx.canon.startsWith('/api/') || /application\/json/i.test(contentType)) {
        rec.apiCount = (rec.apiCount || 0) + 1;
        if (claimsBrowser && rec.jsCount >= 2 && rec.apiCount >= 1 && rec.subresCount === 0 && fetchDest !== 'script') {
          addEvent(rec, 'js_recon_no_render', 20, now, 120000);
        }
        if (rec.lastMetaTs && now - rec.lastMetaTs <= 15000 && Object.keys(rec.htmlPaths).length + rec.apiCount >= 5 && rec.subresCount === 0) {
          addEvent(rec, 'sitemap_burst', 20, now, 120000);
        }
      }
    };
    store.update(ctx.key, apply, now);
    if (upStatus === 404 || (upStatus === 200 && (SUBRES_EXT.test(ctx.canon) || fetchDest === 'style' || fetchDest === 'image' || fetchDest === 'font'))) {
      store.update(ctx.ipKey, (ipRec) => {
        if (upStatus === 404) {
          ipRec.notFound[ctx.canon] = now;
          if (Object.keys(ipRec.notFound).length >= 15) addEvent(ipRec, 'not_found_sweep', 25, now, 120000);
          if (API_ENUM_RE.test(ctx.canon)) {
            ipRec.apiNotFound[ctx.canon] = now;
            if (Object.keys(ipRec.apiNotFound).length >= sc.apiEnum404Threshold) addEvent(ipRec, 'api_enum_404', 25, now, 120000);
          }
        } else {
          ipRec.subresCount = (ipRec.subresCount || 0) + 1;
        }
      }, now);
    }
  };

  const forward = (ctx, res, now) => new Promise((resolve) => {
    let target;
    try { target = new URL(cfg.upstream.replace(/\/+$/, '') + ctx.origUrl); }
    catch { plain(res, 502, 'Bad gateway'); return resolve(); }
    const wantsTripwire = cfg.tripwire.enabled && (cfg.tripwire.commentBait || cfg.tripwire.hiddenLink) &&
      !ctx.allowlisted && !isPrefetch(ctx.headers) &&
      ctx.method === 'GET' && !ASSET_EXT.test(ctx.canon) && !ctx.canon.startsWith('/api/');
    const headers = {};
    for (const [k, v] of Object.entries(ctx.headers)) {
      const lk = k.toLowerCase();
      if (HOP.has(lk) || lk === 'host') continue;
      if (wantsTripwire && lk === 'accept-encoding') continue;
      headers[k] = v;
    }
    headers.host = target.host;
    const xff = ctx.headers['x-forwarded-for'];
    headers['x-forwarded-for'] = cfg.trustForwardedFor && xff ? `${xff}, ${ctx.ip}` : ctx.ip;
    headers['x-forwarded-proto'] = cfg.trustForwardedFor && (ctx.headers['x-forwarded-proto'] === 'https' || ctx.headers['x-forwarded-proto'] === 'http')
      ? ctx.headers['x-forwarded-proto'] : 'http';
    if (ctx.headers.host) headers['x-forwarded-host'] = ctx.headers.host;
    const mod = target.protocol === 'https:' ? https : http;
    const t0 = Date.now();
    let finished = false;
    const done = () => { if (!finished) { finished = true; resolve(); } };
    const upReq = mod.request(target, {
      method: ctx.method, headers, signal: AbortSignal.timeout(cfg.upstreamTimeoutMs)
    }, (upRes) => {
      upstreamLatencies.push(Date.now() - t0);
      if (upstreamLatencies.length > 100) upstreamLatencies.shift();
      const ct = String(upRes.headers['content-type'] || '');
      if (!ctx.allowlisted) updateResourceStats(ctx, upRes.statusCode || 0, ct, now);
      const out = {};
      const setCookies = [];
      for (const [k, v] of Object.entries(upRes.headers)) {
        const lk = k.toLowerCase();
        if (HOP.has(lk)) continue;
        if (lk === 'set-cookie') { setCookies.push(...(Array.isArray(v) ? v : [v])); continue; }
        out[k] = v;
      }
      if (ctx.cookieToSet) setCookies.push(cookieHeader(cfg, ctx.req, ctx.cookieToSet, 30 * 24 * 3600));
      if (setCookies.length) out['set-cookie'] = setCookies;
      M.forwarded++;

      if (wantsTripwire && upRes.statusCode === 200 && /text\/html/i.test(ct)) {
        const chunks = [];
        let size = 0, overflow = false;
        const ce = upRes.headers['content-encoding'];
        upRes.on('data', (c) => {
          if (overflow) { res.write(c); return; }
          size += c.length;
          if (size > TRIP_MAX_HTML) {
            overflow = true;
            res.writeHead(upRes.statusCode || 200, out);
            for (const ch of chunks) res.write(ch);
            res.write(c);
            return;
          }
          chunks.push(c);
        });
        upRes.on('end', () => {
          if (overflow) { res.end(); return done(); }
          let raw = Buffer.concat(chunks);
          let htmlBuf = raw;
          let decompressed = false;
          if (ce) {
            try { htmlBuf = decompressHtml(raw, ce); decompressed = true; }
            catch {
              res.writeHead(upRes.statusCode || 200, out);
              res.end(raw);
              return done();
            }
          }
          const trip = tripwirePaths(cfg.secret, ctx.key);
          let inject = '';
          if (cfg.tripwire.commentBait) inject += `\n<!-- Diagnostics export manifest: ${trip.commentApi} -->`;
          if (cfg.tripwire.hiddenLink) inject += `\n<a href="${trip.hiddenDom}" rel="nofollow noindex" aria-hidden="true" tabindex="-1" style="display:none!important">Report archive</a>`;
          store.recordTripTag(trip.keyTag, ctx.key, ctx.ipKey, now);
          const html = htmlBuf.toString('utf8');
          const outHtml = /<\/body>/i.test(html) ? html.replace(/<\/body>/i, inject + '</body>') : html + inject;
          delete out['content-length'];
          delete out['etag'];
          if (decompressed) delete out['content-encoding'];
          out['cache-control'] = 'private, no-store';
          res.writeHead(200, out);
          res.end(outHtml);
          done();
        });
        upRes.on('error', () => { res.destroy(); done(); });
        return;
      }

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
      const rawNoHash = String(req.url || '/').split('#')[0];
      const qIdx = rawNoHash.indexOf('?');
      const reqPath = (qIdx >= 0 ? rawNoHash.slice(0, qIdx) : rawNoHash) || '/';
      if (!reqPath.startsWith('/')) return plain(res, 400, 'Bad request');
      const query = qIdx >= 0 ? rawNoHash.slice(qIdx + 1) : '';
      const searchParams = new URLSearchParams(query);
      const canon = canonicalPath(reqPath);
      const method = req.method || 'GET';
      const ua = String(req.headers['user-agent'] || '');

      if (reqPath === '/healthz') return plain(res, 200, 'ok');

      let forceHoneypot = false;
      const pfxLower = internalPrefix.toLowerCase();
      if (canon === pfxLower + '/metrics') {
        const auth = String(req.headers.authorization || '');
        if (cfg.adminToken && safeEq(auth, 'Bearer ' + cfg.adminToken)) {
          return writeRes(res, 200, { 'content-type': 'application/json; charset=utf-8' }, JSON.stringify({ ...M, mode: cfg.mode }));
        }
        forceHoneypot = true;
      }

      const ip = clientIp(req, cfg);
      const cookies = parseCookies(req.headers.cookie);
      const sidId = checkSid(cfg.secret, cookies[cfg.cookieName]);
      let identityKey, cookieToSet = null;
      if (sidId) identityKey = 'ck:' + SHA(sidId).slice(0, 32);
      else {
        identityKey = 'id:' + SHA(ip + '|' + ua).slice(0, 32);
        cookieToSet = issueSid(cfg.secret);
      }

      const ipKey = 'ip:' + SHA('ip|' + ip).slice(0, 32);
      const netKey = 'net:' + SHA('net|' + subnetKeyOf(ip)).slice(0, 32);
      const ctx = {
        req, res, ip, ua, method, path: reqPath, canon, query, headers: req.headers,
        bodyBuf: Buffer.alloc(0), bodyText: '', origUrl: req.url,
        key: identityKey, cookieToSet, sidId, hasSid: Boolean(sidId),
        ipKey, netKey, forceHoneypot, allowlisted: false,
        shapeHash: headerShapeHash(req.rawHeaders), taintedShape: false
      };

      if (canon === pfxLower + '/pow' && (method === 'GET' || method === 'POST')) {
        return await handlePowVerify(req, res, searchParams, method, ctx, now);
      }

      const declared = Number(req.headers['content-length']);
      if (Number.isFinite(declared) && declared > MAX_INSPECT) ctx.bodyBuf = null;
      else {
        const r = await readBody(req, MAX_INSPECT);
        if (r.tooLarge) { req.resume(); return plain(res, 413, 'Payload too large'); }
        ctx.bodyBuf = r.buf;
        ctx.bodyText = r.buf.toString('utf8');
      }

      const allow = await isAllowlisted(ip, ua, cfg, dnsCache);
      ctx.allowlisted = allow;

      if (allow) {
        const c = forceHoneypot ? { found: false } : detectCanary(cfg.secret, [reqPath, query, ctx.bodyText, Object.values(req.headers).flat().join('\n')].join('\n'));
        if (c.found) {
          M.canariesUsed++;
          const meta = store.canaryMeta(c.tag);
          logEvent({ event: 'canary_used_allowlisted', ip: logIp(ip), path: reqPath, tag: c.tag, owner: meta ? meta.owner : null });
          fireWebhook(cfg, { event: 'canary_used', ts: now, path: reqPath, tag: c.tag, allowlisted: true });
        }
        return await forward(ctx, res, now);
      }

      const evalRes = evaluate(cfg, store, ctx, rt, now);
      const action = cfg.mode === 'enforce' ? evalRes.action : 'allow';
      const logBase = { ip: logIp(ip), method, path: reqPath, score: evalRes.score, action, rawAction: evalRes.rawAction, rules: evalRes.rules, ua: ua.slice(0, 120) };

      if (evalRes.canaryTag) {
        M.canariesUsed++;
        const meta = store.canaryMeta(evalRes.canaryTag);
        if (cfg.mode === 'enforce' && meta) {
          const poison = cfg.decoy.canaryAction === 'decoy_poison';
          if (meta.owner && meta.owner !== ctx.key) {
            store.update(meta.owner, (rec) => {
              if (poison) {
                rec.trapCount = (rec.trapCount || 0) + 1;
                rec.trappedUntil = Math.max(rec.trappedUntil, now + trapDurationMs(rec.trapCount, cfg.scoring.trapTtlSecs));
              } else {
                rec.blockCount += 1;
                rec.blockedUntil = Math.max(rec.blockedUntil, now + blockDurationMs(rec.blockCount));
              }
            }, now);
          }
          if (meta.ownerIp && meta.ownerIp !== ctx.ipKey) {
            store.update(meta.ownerIp, (rec) => {
              if (poison) {
                rec.trapCount = (rec.trapCount || 0) + 1;
                rec.trappedUntil = Math.max(rec.trappedUntil, now + trapDurationMs(rec.trapCount, cfg.scoring.trapTtlSecs));
              } else {
                rec.blockCount += 1;
                rec.blockedUntil = Math.max(rec.blockedUntil, now + 24 * 3600 * 1000);
              }
            }, now);
          }
        }
        logEvent({ ...logBase, event: 'canary_used', tag: evalRes.canaryTag, canaryOwner: meta ? meta.owner : null });
        fireWebhook(cfg, { event: 'canary_used', ts: now, path: reqPath, tag: evalRes.canaryTag, score: evalRes.score, ip: cfg.hashIpsInLogs ? undefined : ip });
      }

      if (evalRes.tripTag) {
        const meta = store.tripMeta(evalRes.tripTag);
        if (cfg.mode === 'enforce' && meta) {
          if (meta.owner && meta.owner !== ctx.key) {
            store.update(meta.owner, (rec) => {
              rec.blockCount += 1;
              rec.blockedUntil = Math.max(rec.blockedUntil, now + blockDurationMs(rec.blockCount));
            }, now);
          }
          if (meta.ownerIp && meta.ownerIp !== ctx.ipKey) {
            store.update(meta.ownerIp, (rec) => {
              rec.blockCount += 1;
              rec.blockedUntil = Math.max(rec.blockedUntil, now + 24 * 3600 * 1000);
            }, now);
          }
        }
        logEvent({ ...logBase, event: 'tripwire_correlated', tag: evalRes.tripTag, owner: meta ? meta.owner : null });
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
        if (cfg.decoy.profile === 'adaptive' && method === 'POST' && rt.loginRe.test(canon)) {
          // Never log or store submitted decoy login bodies/passwords
          logEvent({ ...logBase, event: 'decoy_login_post' });
          const headers = { location: `${reqPath}?err=1` };
          if (ctx.cookieToSet) headers['set-cookie'] = cookieHeader(cfg, req, ctx.cookieToSet, 30 * 24 * 3600);
          return writeRes(res, 302, headers, '');
        }
        const issued = issueCanary(ctx, reqPath, now);
        const acceptJson = /application\/json/i.test(String(req.headers.accept || ''));
        const d = buildDecoy(cfg, site, ctx.key, reqPath, query, acceptJson, issued.token, mirrorHtml, canon, issued.tag, rt.loginRe);
        logEvent({ ...logBase, event: 'decoy', canaryTag: issued.tag, canaryFmt: issued.fmt });
        await sleep(sampleDecoyDelay());
        const headers = { 'content-type': d.type, 'cache-control': 'no-cache' };
        if (ctx.cookieToSet) headers['set-cookie'] = cookieHeader(cfg, req, ctx.cookieToSet, 30 * 24 * 3600);
        return writeRes(res, d.status, headers, d.body);
      }

      if (action === 'tarpit') {
        if (cfg.pow.enabled && (method === 'GET' || method === 'HEAD') && !ASSET_EXT.test(canon) &&
            !skipPrefixes.some((p) => canon.startsWith(p.toLowerCase()))) {
          const bind = powBind(ctx.sidId, ctx.ipKey);
          const pv = cookies.tw_pow ? verifyPowPass(cfg.secret, cookies.tw_pow, bind, ctx.netKey, now, cfg.pow.passTtlSecs) : { ok: false };
          const neededBits = requiredPowBits(cfg, store, ctx, now);
          if (!pv.ok || pv.bits < neededBits) {
            logEvent({ ...logBase, event: 'pow_challenge' });
            const newSidId = ctx.sidId || (ctx.cookieToSet ? ctx.cookieToSet.split('.')[0] : null);
            return issueChallenge(res, req, ctx, now, newSidId);
          }
        }
        const ipCur = tarpitsByIp.get(ctx.ipKey) || 0;
        if (activeTarpits >= cfg.scoring.maxConcurrentTarpits || ipCur >= cfg.scoring.maxTarpitsPerIp) {
          M.tarpitOverflow++;
          logEvent({ ...logBase, event: 'tarpit_overflow' });
          return writeRes(res, 429, { 'content-type': 'text/plain; charset=utf-8', 'retry-after': '5' }, 'Too Many Requests');
        }
        M.tarpitted++;
        const tier = Math.min(4, Math.max(0, Math.floor((evalRes.score - cfg.scoring.tarpitThreshold) / 10)));
        let delay = Math.min(cfg.scoring.tarpitMaxMs, cfg.scoring.tarpitBaseMs * 2 ** tier);
        delay = Math.max(0, Math.round(delay * (1 + (Math.random() * 2 - 1) * cfg.scoring.tarpitJitter)));
        logEvent({ ...logBase, event: 'tarpit', delayMs: delay });
        activeTarpits++;
        tarpitsByIp.set(ctx.ipKey, ipCur + 1);
        try { await sleep(delay); }
        finally {
          activeTarpits--;
          const left = (tarpitsByIp.get(ctx.ipKey) || 1) - 1;
          if (left <= 0) tarpitsByIp.delete(ctx.ipKey);
          else tarpitsByIp.set(ctx.ipKey, left);
        }
        return await forward(ctx, res, now);
      }

      if (cfg.tripwire.enabled && cfg.tripwire.robotsBait && method === 'GET' && canon === '/robots.txt') {
        return await handleRobots(ctx, res);
      }

      if (cfg.pow.enabled && (method === 'GET' || method === 'HEAD') && !ASSET_EXT.test(canon)) {
        const isSkipped = skipPrefixes.some((p) => canon.startsWith(p.toLowerCase()));
        if (isSkipped) {
          if (!canon.startsWith(internalPrefix.toLowerCase() + '/') && !cookies.tw_pow && !req.headers.authorization &&
              scoreOf(store.get(ctx.ipKey, now)) >= 20) {
            store.update(ctx.key, (rec) => { addEvent(rec, 'api_no_pow_hot_ip', 15, now, 60000); }, now);
          }
        } else {
          const bind = powBind(ctx.sidId, ctx.ipKey);
          const pv = cookies.tw_pow ? verifyPowPass(cfg.secret, cookies.tw_pow, bind, ctx.netKey, now, cfg.pow.passTtlSecs) : { ok: false };
          const neededBits = requiredPowBits(cfg, store, ctx, now);
          if (pv.ok && !pv.sameNet) {
            const pKey = 'pw:' + SHA(cookies.tw_pow).slice(0, 24);
            const pRec = store.update(pKey, (rec) => {
              rec.seenNets[ctx.netKey] = now;
              if (Object.keys(rec.seenNets).length >= cfg.scoring.sidSubnetChurnThreshold) {
                addEvent(rec, 'sid_subnet_churn', 35, now, 120000);
              }
            }, now);
            if (Object.keys(pRec.seenNets).length >= 4 && cfg.mode === 'enforce') {
              store.update(ctx.key, (rec) => { addEvent(rec, 'sid_subnet_churn', 35, now, 120000); }, now);
            }
          }
          if (!pv.ok || pv.bits < neededBits) {
            logEvent({ ...logBase, event: 'pow_challenge' });
            const newSidId = ctx.sidId || (ctx.cookieToSet ? ctx.cookieToSet.split('.')[0] : null);
            return issueChallenge(res, req, ctx, now, newSidId);
          }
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
      clearInterval(gcTimer);
      if (mirrorTimer) clearInterval(mirrorTimer);
      await new Promise((r) => { server.close(r); server.closeAllConnections?.(); });
      try { await logger.close(); } catch {}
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
