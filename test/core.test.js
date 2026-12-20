import { test } from 'node:test';
import assert from 'node:assert/strict';
import { extractUrls, refang, normalizeUrl, defang, urlsFromOcr } from '../public/core/extract.js';
import { toUnicode, decodeLabel } from '../public/core/punycode.js';
import { analyzeUrl, registrableDomain, detectBrandAbuse } from '../public/core/heuristics.js';
import { skeleton, levenshtein } from '../public/core/brands.js';
import { analyzeMessage } from '../public/core/message.js';
import { combine, verdictFromScore, evidenceFindings } from '../public/core/verdict.js';
import { emergencyPlan, EXPOSURES } from '../public/core/emergency.js';
import { STRINGS, t } from '../public/core/i18n.js';

const keys = (r) => r.findings.map((f) => f.key);
const verdict = (u, opts) => combine(analyzeUrl(u), opts).verdict;

test('punycode decodes IDN labels', () => {
  assert.equal(decodeLabel('mnchen-3ya'), 'münchen');
  assert.equal(toUnicode('xn--pypal-4ve.com'), 'pаypal.com'); // Cyrillic а
  assert.equal(toUnicode('xn--mgbh0fb.xn--kgbechtv'), 'مثال.إختبار');
  assert.equal(toUnicode('example.com'), 'example.com');
});

test('extracts links from Arabic SMS text, defanged text and bare domains', () => {
  const sms = 'عزيزي العميل تم إيقاف حسابك، حدّث بياناتك عبر absher-sa.com/login خلال 24 ساعة.';
  assert.deepEqual(extractUrls(sms), ['absher-sa.com/login']);
  assert.deepEqual(extractUrls('see hxxps://evil[.]com/x and https://bit.ly/abc).'), ['https://evil.com/x', 'https://bit.ly/abc']);
  assert.deepEqual(extractUrls('mail me at a@b.com'), []);
  assert.deepEqual(extractUrls('no links here'), []);
  assert.equal(refang('evil(dot)com'), 'evil.com');
});

test('normalizes and defangs', () => {
  assert.equal(normalizeUrl('example.com/a').href, 'http://example.com/a');
  assert.equal(normalizeUrl('   '), null);
  assert.equal(defang('https://a.b.com'), 'hxxps://a[.]b[.]com');
});

test('registrable domain handles two-level suffixes', () => {
  assert.equal(registrableDomain('www.alrajhibank.com.sa'), 'alrajhibank.com.sa');
  assert.equal(registrableDomain('a.b.example.co.uk'), 'example.co.uk');
  assert.equal(registrableDomain('login.paypal.com'), 'paypal.com');
  assert.equal(registrableDomain('evil.github.io'), 'evil.github.io');
});

test('skeleton collapses homoglyphs', () => {
  assert.equal(skeleton('paypa1'), skeleton('paypal'));
  assert.equal(skeleton('rnicrosoft'), skeleton('microsoft'));
  assert.equal(skeleton('pаypal'), skeleton('paypal'));
  assert.equal(levenshtein('kitten', 'sitting'), 3);
});

test('official domains are safe', () => {
  for (const u of ['https://www.absher.sa/portal', 'https://alrajhibank.com.sa', 'https://www.google.com/search?q=x', 'https://accounts.google.com/signin', 'https://github.com']) {
    assert.equal(verdict(u), 'safe', u);
  }
});

test('brand impersonation is caught', () => {
  assert.ok(keys(analyzeUrl('http://paypa1.com/signin')).includes('brand_lookalike'));
  assert.ok(keys(analyzeUrl('https://xn--pypal-4ve.com')).includes('mixedScripts'));
  assert.ok(keys(analyzeUrl('absher-sa.com/login')).includes('brand_inDomain'));
  assert.ok(keys(analyzeUrl('https://paypal.com.secure-login.xyz/verify')).includes('brand_elsewhere'));
  assert.ok(keys(analyzeUrl('https://netflix.co/account')).includes('brand_wrongTld'));
  assert.equal(detectBrandAbuse('www.paypal.com'), null);
  for (const u of ['http://paypa1.com/signin', 'https://xn--pypal-4ve.com', 'https://paypal.com.secure-login.xyz/verify', 'https://stc-pay.top/gift']) {
    assert.equal(verdict(u), 'dangerous', u);
  }
});

test('structural red flags', () => {
  assert.ok(keys(analyzeUrl('http://192.168.1.10/bank/login.php')).includes('ipHost'));
  assert.ok(keys(analyzeUrl('https://apple.com@evil.com/')).includes('userinfo'));
  assert.ok(keys(analyzeUrl('https://bit.ly/3abc')).includes('shortener'));
  assert.ok(keys(analyzeUrl('https://a.b.c.d.example.com')).includes('manySubdomains'));
  assert.ok(keys(analyzeUrl('https://cdn.example.com/files/WhatsApp-Gold.apk')).includes('executableDownload'));
  assert.ok(keys(analyzeUrl('https://x.example.com:8443/')).includes('oddPort'));
  assert.ok(keys(analyzeUrl('https://site.example/r?url=https%3A%2F%2Fevil.com')).includes('openRedirect'));
  assert.ok(keys(analyzeUrl('https://my-shop.netlify.app/login')).includes('freeHosting'));
  assert.equal(verdict('javascript:alert(1)'), 'dangerous');
  assert.equal(verdict('https://apple.com@evil.com/'), 'suspicious');
});

test('message context raises an already-suspicious link but not a clean one', () => {
  const sms = 'عاجل: شحنتك متوقفة، ادفع رسوم التوصيل وأدخل رمز التحقق';
  const msg = analyzeMessage(sms);
  assert.ok(msg.score > 0);
  assert.ok(msg.findings.some((f) => f.key === 'msg_parcelFee'));
  assert.equal(combine(analyzeUrl('https://www.aramex.com/track'), { message: msg }).verdict, 'safe');
  const base = analyzeUrl('https://aramex-delivery.top/pay');
  assert.ok(combine(base, { message: msg }).score > base.score);
  assert.ok(analyzeMessage('Your package is held, pay the customs fee within 12 hours').findings.length >= 2);
});

test('reputation and redirects override heuristics upward', () => {
  const heur = analyzeUrl('https://bit.ly/3abc');
  assert.equal(combine(heur).verdict, 'suspicious'); // destination unknown
  assert.equal(combine(heur, { expanded: true, redirects: [analyzeUrl('https://github.com/')] }).verdict, 'safe');
  assert.equal(combine(heur, { reputation: [{ provider: 'VT', verdict: 'dangerous', detail: '9/90' }] }).verdict, 'dangerous');
  assert.equal(combine(heur, { redirects: [analyzeUrl('http://paypa1.com/signin')] }).verdict, 'dangerous');
  assert.equal(combine(analyzeUrl('not a url ::')).verdict, 'unknown');
  assert.equal(verdictFromScore(24), 'safe');
  assert.equal(verdictFromScore(25), 'suspicious');
  assert.equal(verdictFromScore(60), 'dangerous');
});

test('every finding key has Arabic and English text', () => {
  const samples = ['http://paypa1.com/signin', 'https://xn--pypal-4ve.com', 'absher-sa.com/login', 'https://paypal.com.secure-login.xyz/verify',
    'https://netflix.co/a', 'http://192.168.1.10/x', 'https://apple.com@evil.com/', 'https://bit.ly/a', 'https://a.b.c.d.example.com',
    'https://x.com/a.apk', 'https://x.com/a.zip', 'https://x.example.com:8443/', 'https://s.example/r?url=https%3A%2F%2Fe.com',
    'https://a.netlify.app', 'javascript:1', 'ftp://x.com', 'https://www.absher.sa', 'nope ::'];
  const all = new Set(['shortenerUnresolved', 'newDomain', 'youngDomain', 'oldDomain', 'ev_download', 'ev_card', 'ev_password', 'ev_otp', 'ev_id', 'ev_brand', 'ev_newCert',
    ...EXPOSURES.map((e) => 'exposure_' + e), ...emergencyPlan(EXPOSURES), 'redirectRisk', 'repDangerous', 'repSuspicious', 'noFindings']);
  for (const u of samples) for (const k of keys(analyzeUrl(u))) all.add(k);
  for (const k of keys(analyzeMessage('عاجل مبروك شحنتك رسوم التوصيل سداد مخالفة رمز التحقق إيقاف حسابك أبشر'))) all.add(k);
  for (const k of all) {
    assert.ok(STRINGS.ar[k], `missing ar: ${k}`);
    assert.ok(STRINGS.en[k], `missing en: ${k}`);
  }
  assert.equal(t('en', 'ipHost', { host: '1.2.3.4' }), 'Uses a raw IP address (1.2.3.4) instead of a name, which trusted sites rarely do.');
});

test('sandbox evidence and domain age drive the verdict', () => {
  const heur = analyzeUrl('https://bit.ly/abc');
  const ev = { asks: { card: true, otp: true }, downloads: [], brands: [], tlsAgeDays: 3 };
  assert.equal(combine(heur, { expanded: true, evidence: ev }).verdict, 'dangerous');
  assert.equal(combine(analyzeUrl('https://fresh-shop.example/'), { domainAge: 4 }).verdict, 'suspicious');
  assert.ok(combine(analyzeUrl('https://github.com/'), { domainAge: 6000 }).score === 0);
  // An official bank page legitimately asks for a password: no penalty.
  assert.deepEqual(evidenceFindings({ asks: { password: true }, downloads: [], brands: ['Al Rajhi'] }, { official: true }), []);
  assert.equal(combine(analyzeUrl('https://x.example/'), { expanded: true, evidence: { asks: {}, downloads: [{ filename: 'a.apk' }], brands: [] } }).verdict, 'suspicious');
});

test('emergency plan adapts to what the person did', () => {
  const card = emergencyPlan(['card']);
  assert.equal(card[0], 'em_close');
  assert.ok(card.indexOf('em_bankCall') < card.indexOf('em_reportSms'), 'bank call comes before reporting');
  assert.ok(card.includes('em_samaEscalate') && card.includes('em_reportPolice'));
  const nothing = emergencyPlan(['nothing']);
  assert.ok(nothing.includes('em_nothingOk'));
  assert.ok(!nothing.includes('em_bankCall') && !nothing.includes('em_reportPolice'));
  const dl = emergencyPlan(['download']);
  assert.ok(dl.includes('em_dlOffline') && dl.includes('em_pwChange'));
  assert.ok(emergencyPlan(['otp']).includes('em_otpService'));
});

test('Gulf dialect scam cues', () => {
  const m = analyzeMessage('حسابك بينقفل الحين، ارسل الرمز اللي وصلك');
  const k = m.findings.map((f) => f.key);
  assert.ok(k.includes('msg_accountThreat') && k.includes('msg_credentials') && k.includes('msg_urgency'));
});

test('OCR text repair finds links broken by spaces', () => {
  assert.deepEqual(urlsFromOcr('Your parcel is on hold. Pay here:\nhttps : // paypa1-secure . top / login'), ['https://paypa1-secure.top/login']);
  assert.deepEqual(urlsFromOcr('عزيزي العميل حدّث بياناتك عبر absher-sa . com/login خلال 24 ساعة'), ['absher-sa.com/login']);
  assert.deepEqual(urlsFromOcr('شكرا لك. مع السلامة'), []);
  assert.deepEqual(urlsFromOcr('عبر الرابط: https://absher-sa-update.top/login\u200f'), ['https://absher-sa-update.top/login']);
});
