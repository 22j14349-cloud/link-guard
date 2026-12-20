// Link Guard scan server: serves the PWA and the /api endpoints. No dependencies beyond Node >= 20.12.
import http from 'node:http';
import { readFile, stat } from 'node:fs/promises';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { expandRedirects } from './safe-fetch.js';
import { PROVIDERS, runReputation, urlscan } from './providers/index.js';
import { normalizeUrl } from '../public/core/extract.js';
import { registrableDomain } from '../public/core/heuristics.js';
import { domainAgeDays } from './evidence.js';

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..', 'public');

const TYPES = {
  '.html': 'text/html; charset=utf-8', '.js': 'text/javascript; charset=utf-8', '.css': 'text/css; charset=utf-8',
  '.json': 'application/json', '.webmanifest': 'application/manifest+json', '.svg': 'image/svg+xml', '.png': 'image/png',
};

const CSP = [
  "default-src 'self'",
  "script-src 'self' https://cdn.jsdelivr.net 'wasm-unsafe-eval' blob:",
  "worker-src 'self' blob:",
  "connect-src 'self' https://cdn.jsdelivr.net https://tessdata.projectnaptha.com data: blob:",
  "img-src 'self' data: blob: https://urlscan.io",
  "style-src 'self' 'unsafe-inline'",
  "base-uri 'none'", "form-action 'self'", "frame-ancestors 'none'",
].join('; ');

// Tiny per-IP rate limit so a public deployment can't burn the API quotas.
const hits = new Map();
function rateLimited(ip, limit = 30, windowMs = 60_000) {
  const now = Date.now();
  const arr = (hits.get(ip) || []).filter((t) => now - t < windowMs);
  arr.push(now);
  hits.set(ip, arr);
  return arr.length > limit;
}

function send(res, status, body, headers = {}) {
  const isJson = typeof body === 'object' && !Buffer.isBuffer(body);
  res.writeHead(status, {
    'content-type': isJson ? 'application/json; charset=utf-8' : headers['content-type'] || 'text/plain',
    'x-content-type-options': 'nosniff',
    'referrer-policy': 'no-referrer',
    ...headers,
  });
  res.end(isJson ? JSON.stringify(body) : body);
}

async function readJson(req, max = 16_384) {
  let size = 0;
  const chunks = [];
  for await (const c of req) {
    size += c.length;
    if (size > max) throw Object.assign(new Error('too large'), { status: 413 });
    chunks.push(c);
  }
  try { return JSON.parse(Buffer.concat(chunks).toString('utf8') || '{}'); } catch { throw Object.assign(new Error('bad json'), { status: 400 }); }
}

export function createHandler({ env = process.env, fetchImpl = globalThis.fetch, expand = expandRedirects } = {}) {
  const providerStatus = () => Object.fromEntries([...PROVIDERS, urlscan].map((p) => [p.id, p.enabled(env)]));

  async function api(req, res, url) {
    if (url.pathname === '/api/health') return send(res, 200, { ok: true, providers: providerStatus() });

    if (url.pathname === '/api/scan' && req.method === 'POST') {
      const ip = req.socket.remoteAddress || '';
      if (rateLimited(ip)) return send(res, 429, { error: 'rate-limited' });
      const { url: input } = await readJson(req);
      const u = normalizeUrl(input || '');
      if (!u || !/^https?:$/.test(u.protocol)) return send(res, 400, { error: 'invalid-url' });

      const expanded = await expand(u.href);
      const targets = [...new Set([u.href, expanded.final])];
      const finalHost = new URL(expanded.final).hostname;
      const isIp = /^[\d.]+$|^\[/.test(finalHost);
      const domain = isIp ? null : registrableDomain(finalHost);
      const [reputation, ageDays] = await Promise.all([
        Promise.all(targets.map(async (t) =>
          (await runReputation(t, { env, fetch: fetchImpl })).map((r) => ({ ...r, url: t })))).then((r) => r.flat()),
        domain && env.RDAP_DISABLED !== '1' ? domainAgeDays(domain, { fetch: fetchImpl }) : null,
      ]);

      let sandbox = null;
      if (urlscan.enabled(env)) {
        try { sandbox = await urlscan.submit(expanded.final, { env, fetch: fetchImpl }); } catch (e) { sandbox = { error: e.message }; }
      }
      return send(res, 200, { url: u.href, expanded, reputation, domain: domain && { name: domain, ageDays }, sandbox, providers: providerStatus() });
    }

    const m = url.pathname.match(/^\/api\/sandbox\/([0-9a-f-]{36})$/i);
    if (m && req.method === 'GET') {
      if (!urlscan.enabled(env)) return send(res, 404, { error: 'sandbox-disabled' });
      try { return send(res, 200, await urlscan.result(m[1], { fetch: fetchImpl })); } catch (e) { return send(res, 502, { error: e.message }); }
    }
    return send(res, 404, { error: 'not-found' });
  }

  async function staticFile(req, res, url) {
    let p = decodeURIComponent(url.pathname);
    if (p.endsWith('/')) p += 'index.html';
    const file = path.resolve(ROOT, '.' + p);
    if (!file.startsWith(ROOT + path.sep)) return send(res, 403, 'forbidden');
    try {
      const s = await stat(file);
      if (!s.isFile()) throw new Error('nope');
      const body = await readFile(file);
      return send(res, 200, body, {
        'content-type': TYPES[path.extname(file)] || 'application/octet-stream',
        'content-security-policy': CSP,
        'cache-control': 'no-cache',
      });
    } catch {
      return send(res, 404, 'not found');
    }
  }

  return async (req, res) => {
    const url = new URL(req.url, 'http://local');
    try {
      if (url.pathname.startsWith('/api/')) return await api(req, res, url);
      if (req.method === 'POST' && url.pathname === '/share-target') {
        req.resume(); // the service worker normally handles this; without it we can only open the app
        return send(res, 303, '', { location: '/' });
      }
      if (req.method !== 'GET' && req.method !== 'HEAD') return send(res, 405, 'method not allowed');
      return await staticFile(req, res, url);
    } catch (e) {
      return send(res, e.status || 500, { error: e.status ? e.message : 'server-error' });
    }
  };
}

if (process.argv[1] && path.resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  try { process.loadEnvFile(path.resolve(ROOT, '..', '.env')); } catch { /* .env is optional */ }
  const port = Number(process.env.PORT) || 8080;
  http.createServer(createHandler()).listen(port, () => {
    console.log(`Link Guard running on http://localhost:${port}`);
  });
}
