# trapwall

Reverse-proxy deception firewall untuk Node 26+ (stdlib saja, tanpa npm install). Di depan situs: visitor normal diteruskan, scanner/AI agent dinilai, diperlambat, lalu dijebak ke decoy yang menyamar sebagai situs asli. Versi ini menutup kelemahan utama agent-trap-firewall:

- decoy mencerminkan homepage asli (title, meta, nav, HTML) + canary disamarkan `sk_live_<12hex>_<16hex>` (HMAC-SHA256), bukan prefix telltale;
- state SQLite WAL (persisten lintas restart; blok, trap, canary tidak hilang);
- bucket IP + subnet `/24` `/64` (rotasi UA/cookie/IP tetap terjebak);
- anti-fingerprint rules (UA browser tanpa `accept-language`/`sec-fetch-*`, scanner UA, 404 sweep);
- PoW gate (`/__tw/pow`) untuk request GET baru: browser lolos otomatis, curl/scraper mentok;
- tarpit bertingkat (delay eksponensial + jitter), ladder trap → blok 24 jam → 7 hari (canary dipakai);
- cache-safe: decoy/jebakan tidak boleh lewat cache CDN (lihat catatan deploy).

## Menjalankan demo

```bash
node demo/upstream.mjs 3000 &          # situs asli dummy di :3000
node trapwall.mjs --config config.json # firewall di :8080
curl -s http://127.0.0.1:8080/healthz
curl -s -A "Mozilla/5.0 Chrome/120" http://127.0.0.1:8080/.env   # honeypot -> decoy
```

Ubah `secret`, `adminToken`, dan `upstream` di `config.json` sebelum dipakai nyata. Secret bisa lewat env `TRAPWALL_SECRET`; admin token lewat `TRAPWALL_ADMIN_TOKEN`.

Cek cepat: `node --test trapwall.test.mjs` (2 test: trap + canary + bucket, dan PoW).

## Deploy di belakang Nginx/Caddy

```
# nginx: TLS terminate di sini, teruskan ke trapwall
location / {
  proxy_pass http://127.0.0.1:8080;
  proxy_set_header Host $host;
  proxy_set_header X-Forwarded-For $remote_addr;
  proxy_set_header X-Forwarded-Proto $scheme;
}
```

- Set `trustForwardedFor: true` hanya jika di belakang reverse proxy tepercaya; set `cookieSecure: true` bila publik lewat HTTPS.
- **Jangan** masukkan `127.0.0.1` ke `allowlist.ips` (semua visitor akan terlihat localhost dan firewall bypass total).
- Matikan cache CDN/edge untuk halaman dinamis, atau masukkan cookie identitas (`sid`) ke cache key. Cache HIT bisa melewati worker dan meloloskan attacker (temuan dari demo agent-trap).
- `mode: "monitor"` dulu kalau ingin lihat skor tanpa blokir; pindah ke `"enforce"` setelah yakin.

## Config penting (`config.json`)

- `internalPrefix`: prefix endpoint internal (default kode `'/__tw'`, override produksi di `config.json`: `'/_edge'`). Prefix ini otomatis masuk ke `pow.skipPrefixes`.
- `trustedProxyHops` (1): parsing `X-Forwarded-For` kanan-ke-kiri saat `trustForwardedFor: true`.
- `assumeSecureContext` (false): aktifkan cek header khusus HTTPS bila TLS diterminasi sebelum proxy.
- `scoring.tarpitThreshold` (30), `scoring.trapThreshold` (60), `scoring.trapTtlSecs` (1800, eskalasi 6h → 24h → 7d), `scoring.windowSecs` (600).
- `scoring.ipBucketWeightPercent` (100), `scoring.subnetBucketWeightPercent` (50). Subnet `/24` / `/64` (ekspansi IPv6 kanonik) hanya masuk trap setelah ≥2 IP berbeda memicu sinyal kuat dan tidak pernah auto-403.
- `scoring.maxConcurrentTarpits` (64), `scoring.maxTarpitsPerIp` (4) — overflow mengembalikan `429 Retry-After: 5`.
- `pow.enabled`, `pow.difficultyBits` (14), `pow.maxDifficultyBits` (18), `pow.challengeTtlSecs` (120), `pow.passTtlSecs` (86400), `pow.attestMode` (`'score'` | `'enforce'`), `pow.skipPrefixes` (`["/api/"]`). Cookie `tw_pow` adalah token ter-HMAC terpisah (`powok:`) yang terikat ke `sid`/IP; nonce single-use di SQLite `pow_nonces`.
- `tripwire`: `{ enabled, robotsBait, commentBait, hiddenLink }` — menyuntikkan bait HMAC di `/robots.txt`, komentar HTML, dan link tersembunyi `display:none`/`aria-hidden` (mengecualikan prefetch/aset/`/api/`). Korelasi lintas-IP disimpan di SQLite `trip_tags`.
- `canary`: `{ format: 'sk_live' | 'prefixed' | 'jwt_hs256', prefix: '' }`. `detectCanary` memeriksa semua format aktif agar rotasi tidak memutus tag lama.
- `decoy`: `{ profile: 'compat' | 'adaptive', mirrorMaxPages: 8, mirrorRefreshSecs: 900, entities: [], watermarkDomain: 'example.invalid', canaryAction: 'block' | 'decoy_poison' }`. Profil `'adaptive'` meng-crawl beberapa halaman upstream, memakai layout/kosakata situs asli, seed deterministik lintas-IP (`site-graph`), 404 konsisten untuk path tak dikenal, dan redirect `302 ?err=1` pada POST login tanpa mencatat password.
- `site.mirror` true → snapshot upstream untuk decoy; `site.apiTokenField` nama field canary di JSON palsu.
- `allowlist.ips` (IP/CIDR v4 & v6 kanonik), `allowlist.userAgents`, `allowlist.crawlerDnsSuffixes` (verifikasi FCrDNS via `node:dns/promises` + cache).
- `adminToken` → `GET <internalPrefix>/metrics` (Bearer); tanpa token valid, path itu jadi honeypot.
- `eventsFile` (async rotating JSONL, `eventsMaxBytes` default 50 MB); `maxIdentities` (100000) + GC SQLite tiap 5 menit; `webhookUrl`; `hashIpsInLogs`.

Endpoint: `GET /healthz`; `GET <internalPrefix>/metrics`; `GET|POST <internalPrefix>/pow` (verifikasi PoW + attestasi JS).

## Batas

Bukan WAF/pengganti patch: tetap butuh auth benar, rate limit infra, dan patch vuln. WebSocket/TLS termination tetap tugas Nginx/Caddy. Decoy bisa dikenali agent canggih yang membandingkan banyak ciri; firewall ini menaikkan biaya, bukan jaminan mutlak. Ganti `secret` default sebelum produksi.
