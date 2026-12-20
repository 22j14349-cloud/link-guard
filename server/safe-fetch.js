// Follow a link's redirects from the server, never from the user's device.
// Only status codes and Location headers are read; the page body is discarded unread.
// Every hop's DNS answer is checked so a link can't make us call internal/private addresses (SSRF).
import http from 'node:http';
import https from 'node:https';
import dns from 'node:dns';
import net from 'node:net';

export function isPrivateAddress(ip) {
  if (net.isIPv4(ip)) {
    const [a, b] = ip.split('.').map(Number);
    return a === 0 || a === 10 || a === 127 || a >= 224 ||
      (a === 100 && b >= 64 && b <= 127) || (a === 169 && b === 254) ||
      (a === 172 && b >= 16 && b <= 31) || (a === 192 && b === 168) ||
      (a === 192 && b === 0) || (a === 198 && (b === 18 || b === 19));
  }
  if (net.isIPv6(ip)) {
    const v = ip.toLowerCase();
    const mapped = v.match(/^::ffff:(\d+\.\d+\.\d+\.\d+)$/);
    if (mapped) return isPrivateAddress(mapped[1]);
    return v === '::' || v === '::1' || /^f[cd]/.test(v) || /^fe[89ab]/.test(v) || /^ff/.test(v);
  }
  return true;
}

function guardedLookup(hostname, options, cb) {
  dns.lookup(hostname, { ...options, all: true }, (err, addrs) => {
    if (err) return cb(err);
    const bad = addrs.find((a) => isPrivateAddress(a.address));
    if (bad) return cb(Object.assign(new Error(`blocked private address ${bad.address}`), { code: 'EPRIVATE' }));
    if (options.all) return cb(null, addrs);
    cb(null, addrs[0].address, addrs[0].family);
  });
}

const UA = 'Mozilla/5.0 (Linux; Android 14) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0 Mobile Safari/537.36';

function oneHop(url, timeoutMs) {
  return new Promise((resolve, reject) => {
    const u = new URL(url);
    if (net.isIP(u.hostname.replace(/^\[|\]$/g, '')) && isPrivateAddress(u.hostname.replace(/^\[|\]$/g, ''))) {
      return reject(Object.assign(new Error('blocked private address'), { code: 'EPRIVATE' }));
    }
    const mod = u.protocol === 'https:' ? https : http;
    const req = mod.request(u, {
      method: 'GET',
      lookup: guardedLookup,
      timeout: timeoutMs,
      headers: { 'user-agent': UA, accept: 'text/html,*/*' },
    }, (res) => {
      const location = res.headers.location;
      res.destroy(); // never read the body
      resolve({ status: res.statusCode, location, contentType: res.headers['content-type'] || '' });
    });
    req.on('timeout', () => req.destroy(Object.assign(new Error('timeout'), { code: 'ETIMEDOUT' })));
    req.on('error', reject);
    req.end();
  });
}

/**
 * @returns {Promise<{ chain: Array<{url, status, contentType}>, final: string, error?: string }>}
 */
export async function expandRedirects(url, { maxHops = 8, timeoutMs = 6000, hop = oneHop } = {}) {
  const chain = [];
  let current = url;
  for (let i = 0; i <= maxHops; i++) {
    if (!/^https?:$/.test(new URL(current).protocol)) return { chain, final: current, error: 'unsupported-scheme' };
    let r;
    try {
      r = await hop(current, timeoutMs);
    } catch (e) {
      return { chain, final: current, error: e.code || e.message };
    }
    chain.push({ url: current, status: r.status, contentType: r.contentType });
    if (r.status >= 300 && r.status < 400 && r.location) {
      current = new URL(r.location, current).href;
      continue;
    }
    return { chain, final: current };
  }
  return { chain, final: current, error: 'too-many-redirects' };
}
