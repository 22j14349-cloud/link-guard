import { test } from 'node:test';
import assert from 'node:assert/strict';
import http from 'node:http';
import { isPrivateAddress, expandRedirects } from '../server/safe-fetch.js';
import { safeBrowsing, virusTotal, urlscan, webRisk, vtUrlId, runReputation } from '../server/providers/index.js';
import { extractEvidence, detectSensitiveFields, domainAgeDays } from '../server/evidence.js';
import { createHandler } from '../server/server.js';

const jsonRes = (status, body) => ({ ok: status >= 200 && status < 300, status, json: async () => body });

test('private address guard', () => {
  for (const ip of ['127.0.0.1', '10.1.2.3', '172.20.0.1', '192.168.0.5', '169.254.169.254', '::1', 'fd00::1', 'fe80::1', '::ffff:127.0.0.1', '0.0.0.0', '100.64.0.1']) {
    assert.ok(isPrivateAddress(ip), ip);
  }
  for (const ip of ['8.8.8.8', '1.1.1.1', '2606:4700::1111', '172.32.0.1']) assert.ok(!isPrivateAddress(ip), ip);
});

test('expandRedirects follows Location headers and stops at the final page', async () => {
  const map = {
    'https://bit.ly/x': { status: 301, location: 'https://mid.example/a' },
    'https://mid.example/a': { status: 302, location: '/b' },
    'https://mid.example/b': { status: 200 },
  };
  const r = await expandRedirects('https://bit.ly/x', { hop: async (u) => map[u] });
  assert.equal(r.final, 'https://mid.example/b');
  assert.deepEqual(r.chain.map((h) => h.status), [301, 302, 200]);
});

test('expandRedirects stops on loops and errors', async () => {
  const loop = await expandRedirects('https://a.example/', { maxHops: 3, hop: async () => ({ status: 302, location: 'https://a.example/' }) });
  assert.equal(loop.error, 'too-many-redirects');
  const err = await expandRedirects('https://a.example/', { hop: async () => { throw Object.assign(new Error('x'), { code: 'EPRIVATE' }); } });
  assert.equal(err.error, 'EPRIVATE');
});

test('real hop refuses loopback targets', async () => {
  const r = await expandRedirects('http://127.0.0.1:1/');
  assert.equal(r.error, 'EPRIVATE');
  const r2 = await expandRedirects('http://localhost:1/');
  assert.equal(r2.error, 'EPRIVATE');
});

test('Safe Browsing provider maps matches to dangerous', async () => {
  const env = { GSB_API_KEY: 'k' };
  let body;
  const fetch = async (url, init) => { body = JSON.parse(init.body); return jsonRes(200, { matches: [{ threatType: 'SOCIAL_ENGINEERING' }] }); };
  const r = await safeBrowsing.check('http://evil.test/', { env, fetch });
  assert.equal(r.verdict, 'dangerous');
  assert.equal(body.threatInfo.threatEntries[0].url, 'http://evil.test/');
  const clean = await safeBrowsing.check('https://ok.test/', { env, fetch: async () => jsonRes(200, {}) });
  assert.equal(clean.verdict, 'safe');
});

test('VirusTotal provider thresholds and URL id', async () => {
  assert.equal(vtUrlId('http://www.example.com/'), 'aHR0cDovL3d3dy5leGFtcGxlLmNvbS8');
  const env = { VT_API_KEY: 'k' };
  const stats = (malicious, suspicious = 0) => async () => jsonRes(200, { data: { attributes: { last_analysis_stats: { malicious, suspicious, harmless: 60, undetected: 20 } } } });
  assert.equal((await virusTotal.check('u', { env, fetch: stats(5) })).verdict, 'dangerous');
  assert.equal((await virusTotal.check('u', { env, fetch: stats(1) })).verdict, 'suspicious');
  assert.equal((await virusTotal.check('u', { env, fetch: stats(0) })).verdict, 'safe');
  let posted = false;
  const unknown = await virusTotal.check('u', { env, fetch: async (_u, init) => { if (init?.method === 'POST') { posted = true; return jsonRes(200, {}); } return jsonRes(404, {}); } });
  assert.equal(unknown.verdict, 'unknown');
  assert.ok(posted);
});

test('urlscan result parsing with DOM evidence', async () => {
  const uuid = '0e37e828-a9d9-45c0-ac50-1ca579b86c72';
  assert.equal((await urlscan.result(uuid, { fetch: async () => jsonRes(404, {}) })).status, 'pending');
  const fetch = async (u) => (u.includes('/dom/')
    ? { ok: true, status: 200, text: async () => '<form><input name="cardnumber"><input type="password" name="pw"></form>' }
    : jsonRes(200, { verdicts: { overall: { malicious: true, score: 100, categories: ['phishing'], brands: [{ name: 'PayPal' }] } }, page: { url: 'https://x', tlsAgeDays: 1 } }));
  const done = await urlscan.result(uuid, { fetch });
  assert.equal(done.verdict, 'dangerous');
  assert.ok(done.evidence.asks.card && done.evidence.asks.password);
  assert.deepEqual(done.evidence.brands, ['PayPal']);
  assert.match(done.screenshot, /screenshots\/0e37e828/);
  await assert.rejects(urlscan.result('../../etc', { fetch: async () => jsonRes(200, {}) }));
});

test('runReputation skips disabled providers and survives errors', async () => {
  assert.deepEqual(await runReputation('u', { env: {}, fetch: async () => { throw new Error('should not call'); } }), []);
  const r = await runReputation('u', { env: { GSB_API_KEY: 'k' }, fetch: async () => { throw new Error('boom'); } });
  assert.equal(r[0].verdict, 'unknown');
});

async function withServer(handler, fn) {
  const srv = http.createServer(handler);
  await new Promise((r) => srv.listen(0, '127.0.0.1', r));
  try { return await fn(`http://127.0.0.1:${srv.address().port}`); } finally { srv.close(); }
}

test('HTTP API: health, scan, validation and static files', async () => {
  const handler = createHandler({
    env: { VT_API_KEY: 'k', RDAP_DISABLED: '1' },
    fetchImpl: async () => jsonRes(200, { data: { attributes: { last_analysis_stats: { malicious: 3 } } } }),
    expand: async (u) => ({ chain: [{ url: u, status: 301 }, { url: 'https://paypa1.com/', status: 200 }], final: 'https://paypa1.com/' }),
  });
  await withServer(handler, async (base) => {
    const health = await (await fetch(base + '/api/health')).json();
    assert.deepEqual(health.providers, { webrisk: false, gsb: false, vt: true, urlscan: false });

    const scan = await (await fetch(base + '/api/scan', { method: 'POST', body: JSON.stringify({ url: 'bit.ly/x' }) })).json();
    assert.equal(scan.expanded.final, 'https://paypa1.com/');
    assert.equal(scan.reputation.length, 2); // original + final
    assert.ok(scan.reputation.every((r) => r.verdict === 'dangerous'));

    assert.equal((await fetch(base + '/api/scan', { method: 'POST', body: JSON.stringify({ url: 'javascript:alert(1)' }) })).status, 400);
    assert.equal((await fetch(base + '/api/scan', { method: 'POST', body: 'nope' })).status, 400);

    const page = await fetch(base + '/');
    assert.equal(page.status, 200);
    assert.match(page.headers.get('content-security-policy'), /default-src 'self'/);
    assert.equal((await fetch(base + '/core/heuristics.js')).status, 200);
    const raw = await new Promise((resolve) => http.get(base + '/..%2fpackage.json', (res) => { res.resume(); resolve(res.statusCode); }));
    assert.equal(raw, 403);
  });
});

test('Web Risk provider', async () => {
  let called;
  const r = await webRisk.check('http://evil.test/', { env: { WEBRISK_API_KEY: 'k' }, fetch: async (u) => { called = u; return jsonRes(200, { threat: { threatTypes: ['SOCIAL_ENGINEERING'] } }); } });
  assert.equal(r.verdict, 'dangerous');
  assert.match(called, /uris:search\?threatTypes=MALWARE&threatTypes=SOCIAL_ENGINEERING/);
  assert.match(called, /uri=http%3A%2F%2Fevil\.test%2F/);
  assert.equal((await webRisk.check('u', { env: { WEBRISK_API_KEY: 'k' }, fetch: async () => jsonRes(200, {}) })).verdict, 'safe');
});

test('sensitive field detection (English + Arabic forms)', () => {
  const f = detectSensitiveFields(`
    <label>رقم البطاقة</label><input id="c1">
    <input autocomplete="one-time-code" name="code">
    <label>رقم الهوية الوطنية</label><input name="nid">
    <input type="hidden" name="password_hint">`);
  assert.ok(f.card && f.otp && f.idNumber);
  assert.equal(f.password, false);
  assert.equal(detectSensitiveFields('<p>hello</p>').card, false);
});

test('extractEvidence reads downloads and TLS age', () => {
  const ev = extractEvidence({ page: { url: 'https://a.example/', tlsAgeDays: 2, title: 'Login' }, meta: { processors: { download: { data: [{ filename: 'update.apk', mimeType: 'application/vnd.android.package-archive' }] } } } }, '');
  assert.equal(ev.downloads[0].filename, 'update.apk');
  assert.equal(ev.tlsAgeDays, 2);
  assert.equal(ev.malicious, false);
});

test('RDAP domain age', async () => {
  const now = Date.parse('2026-12-20T00:00:00Z');
  const fetch = async () => jsonRes(200, { events: [{ eventAction: 'registration', eventDate: '2026-12-15T00:00:00Z' }] });
  assert.equal(await domainAgeDays('new.example', { fetch, now }), 5);
  assert.equal(await domainAgeDays('x.example', { fetch: async () => jsonRes(404, {}) }), null);
  assert.equal(await domainAgeDays('x.example', { fetch: async () => { throw new Error('net'); } }), null);
});
