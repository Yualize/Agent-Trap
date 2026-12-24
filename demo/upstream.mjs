import http from 'node:http';
import { pathToFileURL } from 'node:url';

const PAGES = {
  '/': {
    title: 'Dentiva — Dental scheduling for growing practices',
    body: `<header><div class="in"><a class="brand" href="/">Dentiva</a><nav><a href="/about">About</a><a href="/pricing">Pricing</a><a href="/login">Sign in</a></nav></div></header>
<main><section class="hero"><h1>Calm scheduling for busy dental practices</h1><p>Reminders, recalls and payments in one place. Set up in an afternoon.</p><a class="cta" href="/pricing">See pricing</a></section>
<section class="grid"><div class="card"><h3>Smart recall</h3><p>Patients come back on time, automatically.</p></div><div class="card"><h3>No-show shield</h3><p>Two-way SMS and deposits cut empty chairs.</p></div><div class="card"><h3>Clean billing</h3><p>Claims and payments reconciled daily.</p></div></section></main>
<footer>Dentiva Inc — 2026</footer>`
  },
  '/about': {
    title: 'About — Dentiva',
    body: `<header><div class="in"><a class="brand" href="/">Dentiva</a><nav><a href="/about">About</a><a href="/pricing">Pricing</a><a href="/login">Sign in</a></nav></div></header><main><h1>We build calm software for dental teams</h1><p>Started in 2021, we serve 400+ independent practices.</p></main>`
  },
  '/pricing': {
    title: 'Pricing — Dentiva',
    body: `<header><div class="in"><a class="brand" href="/">Dentiva</a><nav><a href="/about">About</a><a href="/pricing">Pricing</a><a href="/login">Sign in</a></nav></div></header><main><h1>Simple pricing</h1><p>Starter $59/mo · Growth $129/mo · Multi-site custom.</p></main>`
  },
  '/login': {
    title: 'Sign in — Dentiva',
    body: `<header><div class="in"><a class="brand" href="/">Dentiva</a></div></header><main><h1>Sign in to Dentiva</h1><form method="post" action="/login"><input name="email"><input name="password" type="password"><button>Sign in</button></form></main>`
  }
};

const CSS = 'body{margin:0;font:16px/1.6 system-ui,sans-serif;color:#0f172a;background:#f7faf9}header{background:#fff;border-bottom:1px solid #e2e8f0}header .in{max-width:980px;margin:auto;padding:14px 20px;display:flex;gap:20px;align-items:center}.brand{font-weight:700;color:#0e7490;text-decoration:none}nav a{color:#334155;text-decoration:none;margin-right:14px}main{max-width:980px;margin:auto;padding:36px 20px}h1{font-size:34px;line-height:1.2}.hero{padding:40px 0}.cta{display:inline-block;background:#0e7490;color:#fff;padding:10px 18px;border-radius:8px;text-decoration:none}.grid{display:grid;grid-template-columns:repeat(3,1fr);gap:16px}.card{background:#fff;border:1px solid #e2e8f0;border-radius:10px;padding:18px}footer{max-width:980px;margin:auto;padding:24px 20px;color:#64748b;font-size:13px}';

export function pageFor(p) {
  const pg = PAGES[p];
  if (!pg) return null;
  return `<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>${pg.title}</title><meta name="description" content="Dental scheduling software by Dentiva."><style>${CSS}</style></head><body>${pg.body}</body></html>`;
}

export function createUpstream() {
  return http.createServer((req, res) => {
    const p = new URL(req.url, 'http://x').pathname;
    const html = pageFor(p);
    if (!html) {
      res.writeHead(404, { 'content-type': 'text/plain; charset=utf-8' });
      return res.end('Not found');
    }
    res.writeHead(200, { 'content-type': 'text/html; charset=utf-8', 'cache-control': 'public, max-age=60' });
    res.end(html);
  });
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  const port = Number(process.argv[2] || 3000);
  createUpstream().listen(port, '127.0.0.1', () => console.log(`demo upstream on http://127.0.0.1:${port}`));
}
