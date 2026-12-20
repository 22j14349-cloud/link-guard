// Offline URL risk heuristics. Pure functions: run in the browser, in Node and in tests.
// Nothing here ever fetches or opens the link.
import { toUnicode } from './punycode.js';
import { BRANDS, skeleton, levenshtein, officialBrandFor } from './brands.js';
import { normalizeUrl } from './extract.js';

export const SHORTENERS = new Set([
  'bit.ly', 'tinyurl.com', 't.co', 'goo.gl', 'ow.ly', 'is.gd', 'buff.ly', 'rebrand.ly', 'cutt.ly', 'shorturl.at',
  'rb.gy', 't.ly', 'tiny.cc', 'bl.ink', 'lnkd.in', 'v.gd', 's.id', 'shorte.st', 'adf.ly', 'qrco.de', 'urlz.fr',
  'surl.li', 'bit.do', 'tr.im', 'clck.ru', 'u.to', 'x.co', 'short.io', 'linktr.ee', 'shrtco.de', 'tiny.one',
]);

// TLDs that are cheap/free and over-represented in phishing feeds (Spamhaus, Interisle reports).
export const SUSPICIOUS_TLDS = new Set([
  'zip', 'mov', 'xyz', 'top', 'tk', 'ml', 'ga', 'cf', 'gq', 'click', 'link', 'work', 'rest', 'cam', 'icu', 'buzz',
  'country', 'kim', 'support', 'fit', 'loan', 'win', 'bid', 'date', 'download', 'review', 'racing', 'party', 'cfd',
  'sbs', 'lol', 'monster', 'quest', 'bond', 'cyou', 'beauty', 'hair', 'skin', 'makeup', 'autos', 'boats', 'pw', 'live',
  'shop', 'online', 'site', 'store', 'vip', 'one', 'info', 'cc', 'su',
]);

// Two-level public suffixes we care about (no full PSL to keep the bundle tiny).
const MULTI_SUFFIXES = new Set([
  'com.om', 'co.om', 'net.om', 'org.om', 'gov.om', 'edu.om', 'med.om', 'pro.om', 'ac.om', 'museum.om',
  'com.sa', 'gov.sa',
  'co.ae', 'gov.ae', 'ac.ae', 'net.ae', 'org.ae',
  'com.eg', 'gov.eg', 'edu.eg', 'com.kw', 'gov.kw', 'com.qa', 'gov.qa', 'com.bh', 'gov.bh', 'com.om', 'gov.om',
  'com.jo', 'gov.jo', 'com.lb', 'com.iq', 'gov.iq', 'co.ma', 'gov.ma', 'com.tn', 'com.dz',
  'co.uk', 'org.uk', 'ac.uk', 'gov.uk', 'com.au', 'net.au', 'co.jp', 'co.in', 'co.za', 'com.br', 'com.tr', 'com.cn',
  'github.io', 'herokuapp.com', 'vercel.app', 'netlify.app', 'pages.dev', 'workers.dev', 'web.app', 'firebaseapp.com',
  'blogspot.com', 'azurewebsites.net', 'cloudfront.net', 'ngrok.io', 'ngrok-free.app', 'glitch.me', 'repl.co',
]);

// Free hosting where anyone can publish a page: often abused for phishing kits.
const FREE_HOSTING = new Set([
  'github.io', 'herokuapp.com', 'vercel.app', 'netlify.app', 'pages.dev', 'workers.dev', 'web.app', 'firebaseapp.com',
  'blogspot.com', 'azurewebsites.net', 'ngrok.io', 'ngrok-free.app', 'glitch.me', 'repl.co', 'weebly.com', 'wixsite.com',
  '000webhostapp.com', 'sites.google.com', 'forms.gle', 'r2.dev', 'ipfs.io', 'dweb.link', 'square.site',
]);

const RISKY_EXTENSIONS = /\.(exe|apk|scr|msi|bat|cmd|com|vbs|vbe|js|jse|wsf|ps1|jar|dmg|pkg|iso|img|hta|lnk|xapk|aab|ipa)(?:$|[?#])/i;
const ARCHIVE_EXTENSIONS = /\.(zip|rar|7z|gz|tgz|cab)(?:$|[?#])/i;

const PHISH_WORDS = [
  'login', 'log-in', 'signin', 'sign-in', 'verify', 'verification', 'update', 'secure', 'security', 'account', 'confirm',
  'unlock', 'suspend', 'wallet', 'banking', 'password', 'otp', 'billing', 'payment', 'invoice', 'refund', 'gift',
  'bonus', 'prize', 'reward', 'claim', 'free', 'airdrop', 'support', 'recover', 'webscr', 'auth', 'kyc', 'customs',
  'delivery', 'parcel', 'tracking', 'fee',
];

const IPV4 = /^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/;

export function registrableDomain(host) {
  const labels = host.toLowerCase().replace(/\.$/, '').split('.');
  if (labels.length <= 2) return labels.join('.');
  const last2 = labels.slice(-2).join('.');
  if (MULTI_SUFFIXES.has(last2)) return labels.slice(-3).join('.');
  return last2;
}

function publicSuffix(host) {
  const labels = host.toLowerCase().split('.');
  const last2 = labels.slice(-2).join('.');
  return MULTI_SUFFIXES.has(last2) ? last2 : labels[labels.length - 1];
}

function isIpHost(host) {
  if (host.startsWith('[')) return true; // IPv6 literal
  return IPV4.test(host);
}

function hasMixedScripts(label) {
  const scripts = new Set();
  for (const ch of label) {
    if (/[a-z]/i.test(ch)) scripts.add('latin');
    else if (/[\u0400-\u04FF]/.test(ch)) scripts.add('cyrillic');
    else if (/[\u0370-\u03FF]/.test(ch)) scripts.add('greek');
    else if (/[\u0600-\u06FF]/.test(ch)) scripts.add('arabic');
    else if (/[\u0530-\u058F]/.test(ch)) scripts.add('armenian');
  }
  return scripts.size > 1;
}

/** Look for brand impersonation: lookalike registrable domain, or brand name used outside its official domain. */
export function detectBrandAbuse(unicodeHost, pathAndQuery = '') {
  const reg = registrableDomain(unicodeHost);
  if (officialBrandFor(reg)) return null;
  const suffix = publicSuffix(unicodeHost);
  const mainLabel = reg.slice(0, reg.length - suffix.length - 1);
  const mainSkel = skeleton(mainLabel);
  const tokens = mainLabel.split(/[-_]/).map(skeleton);

  for (const brand of BRANDS) {
    const b = skeleton(brand.name);
    const looks = mainSkel === b && mainLabel !== brand.name;
    const near = b.length >= 5 && mainSkel !== b && levenshtein(mainSkel, b) === 1;
    if (looks || near) return { kind: 'lookalike', brand: brand.name, official: brand.domains[0] };
    if (mainLabel === brand.name) return { kind: 'wrongTld', brand: brand.name, official: brand.domains[0] };
    if (b.length >= 3 && (tokens.includes(b) || (b.length >= 5 && mainSkel.includes(b)))) {
      return { kind: 'inDomain', brand: brand.name, official: brand.domains[0] };
    }
  }
  // Brand name as a subdomain ("bankmuscat.tdgsc.shop", "paypal.com.secure-login.xyz"): the classic disguise.
  const sub = unicodeHost.slice(0, Math.max(0, unicodeHost.length - reg.length - 1)).toLowerCase();
  const subTokens = sub.split(/[.\-_]/).filter(Boolean).map(skeleton);
  for (const brand of BRANDS) {
    const b = skeleton(brand.name);
    const inSub = brand.domains.some((d) => sub.includes(d)) || subTokens.includes(b) ||
      (b.length >= 5 && subTokens.some((t) => t.includes(b) || (t.length >= 5 && levenshtein(t, b) === 1)));
    if (inSub) return { kind: 'subdomain', brand: brand.name, official: brand.domains[0], real: reg };
  }
  // Brand name in the path ("evil.site/bankmuscat/login").
  const path = pathAndQuery.toLowerCase();
  for (const brand of BRANDS) {
    if (brand.name.length < 4) continue;
    const re = new RegExp(`(^|[^a-z])${brand.name}([^a-z]|$)`);
    if (re.test(path)) return { kind: 'elsewhere', brand: brand.name, official: brand.domains[0] };
  }
  return null;
}

/**
 * Analyse a URL string offline.
 * @returns {{ input:string, url:string|null, host:string|null, unicodeHost:string|null,
 *   registrable:string|null, score:number, findings:Array<{key:string, weight:number, severity:string, params?:object}> }}
 */
export function analyzeUrl(input) {
  const findings = [];
  const add = (key, weight, params) => {
    const severity = weight >= 40 ? 'high' : weight >= 15 ? 'medium' : weight > 0 ? 'low' : 'info';
    findings.push({ key, weight, severity, ...(params ? { params } : {}) });
  };

  const u = normalizeUrl(input);
  if (!u) {
    return { input, url: null, host: null, unicodeHost: null, registrable: null, score: 0, findings: [{ key: 'invalid', weight: 0, severity: 'info' }] };
  }

  if (/^(javascript|data|vbscript):$/i.test(u.protocol)) {
    add('scriptScheme', 80, { scheme: u.protocol.slice(0, -1) });
    return finish(input, u, null, null, findings);
  }
  if (!/^https?:$/.test(u.protocol)) add('oddScheme', 20, { scheme: u.protocol.slice(0, -1) });

  const host = u.hostname.toLowerCase().replace(/\.$/, '');
  const unicodeHost = toUnicode(host);
  const reg = isIpHost(host) ? host : registrableDomain(unicodeHost);
  const official = !isIpHost(host) && officialBrandFor(reg);

  if (u.protocol === 'http:') add('noHttps', 10);
  if (u.username || u.password || /^[^/]*\/\/[^/]*@/.test(String(input))) add('userinfo', 40);
  if (isIpHost(host)) add('ipHost', 35, { host });
  else if (/^\d+$/.test(host) || /^0x[0-9a-f]+$/i.test(host)) add('ipHost', 35, { host });

  if (host.split('.').some((l) => l.startsWith('xn--'))) {
    add('punycode', 20, { unicode: unicodeHost });
    if (unicodeHost.split('.').some(hasMixedScripts)) add('mixedScripts', 35);
  }

  if (SHORTENERS.has(host) || SHORTENERS.has(reg)) add('shortener', 10, { host });

  if (!isIpHost(host)) {
    const tld = host.split('.').pop();
    if (SUSPICIOUS_TLDS.has(tld)) add('suspiciousTld', 15, { tld });

    const subLabels = host.split('.').length - reg.split('.').length;
    if (subLabels >= 3) add('manySubdomains', 15, { count: subLabels });

    const regMain = reg.split('.')[0];
    if ((regMain.match(/-/g) || []).length >= 2) add('manyHyphens', 10);
    if (host.length > 50) add('longHost', 10, { length: host.length });
    if (/\d{4,}/.test(regMain)) add('digitsInDomain', 5);

    const freeHost = [...FREE_HOSTING].find((d) => host === d || host.endsWith('.' + d));
    if (freeHost) add('freeHosting', 15, { provider: freeHost });

    const brand = detectBrandAbuse(unicodeHost, u.pathname + u.search);
    if (brand) {
      const w = { lookalike: 50, wrongTld: 40, inDomain: 45, subdomain: 45, elsewhere: 30 }[brand.kind];
      add('brand_' + brand.kind, w, brand);
    }
  }

  if (u.port && !['80', '443'].includes(u.port)) add('oddPort', 10, { port: u.port });

  if (RISKY_EXTENSIONS.test(u.pathname)) add('executableDownload', 45, { file: u.pathname.split('/').pop() });
  else if (ARCHIVE_EXTENSIONS.test(u.pathname)) add('archiveDownload', 20, { file: u.pathname.split('/').pop() });

  const haystack = (host + u.pathname + u.search).toLowerCase();
  const words = PHISH_WORDS.filter((w) => haystack.includes(w));
  if (words.length && !official) add('phishWords', Math.min(20, 7 * words.length), { words: words.slice(0, 4).join(', ') });

  if (/[?&][^=]*(?:url|redirect|next|goto|dest|target|continue|return)[^=]*=(?:https?%3A|https?:)/i.test(u.search)) add('openRedirect', 15);
  if (u.href.length > 150) add('longUrl', 5, { length: u.href.length });
  if ((u.href.match(/%[0-9a-f]{2}/gi) || []).length > 10) add('heavyEncoding', 10);
  if (u.pathname.includes('//')) add('doubleSlash', 5);

  if (official) add('officialDomain', -30, { brand: official.name, domain: reg });

  return finish(input, u, host, unicodeHost, findings, reg);
}

function finish(input, u, host, unicodeHost, findings, registrable = null) {
  const score = Math.max(0, Math.min(100, findings.reduce((s, f) => s + f.weight, 0)));
  findings.sort((a, b) => b.weight - a.weight);
  return { input, url: u.href, host, unicodeHost, registrable, score, findings };
}
