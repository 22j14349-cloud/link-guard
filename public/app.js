import { extractUrls, defang, refang, urlsFromOcr } from './core/extract.js';
import { analyzeUrl } from './core/heuristics.js';
import { analyzeMessage } from './core/message.js';
import { combine, evidenceFindings } from './core/verdict.js';
import { t, STRINGS } from './core/i18n.js';
import { emergencyPlan, EXPOSURES } from './core/emergency.js';

const $ = (s) => document.querySelector(s);
const input = $('#input');
const statusEl = $('#status');
const results = $('#results');

const store = { get: (k) => { try { return localStorage.getItem(k); } catch { return null; } }, set: (k, v) => { try { localStorage.setItem(k, v); } catch { /* storage unavailable */ } } };
let lang = store.get('lang') || (navigator.language?.startsWith('ar') ? 'ar' : 'en');
let server = null; // { providers } when the scan server is reachable
let lastRun = null;

// ---------- language ----------
function applyLang() {
  document.documentElement.lang = lang;
  document.documentElement.dir = lang === 'ar' ? 'rtl' : 'ltr';
  document.querySelectorAll('[data-i18n]').forEach((el) => { el.textContent = t(lang, el.dataset.i18n); });
  input.placeholder = t(lang, 'inputPlaceholder');
  $('#lang').textContent = t(lang, 'lang');
  document.title = `${t(lang, 'appName')} · ${lang === 'ar' ? STRINGS.en.appName : STRINGS.ar.appName}`;
  $('#mode').textContent = t(lang, server ? 'serverMode' : 'offlineMode');
  renderExposures();
  renderExamples();
  if (lastRun) render(lastRun);
}
$('#lang').addEventListener('click', () => {
  lang = lang === 'ar' ? 'en' : 'ar';
  store.set('lang', lang);
  applyLang();
});

// ---------- server detection ----------
async function detectServer() {
  try {
    const r = await fetch('api/health', { cache: 'no-store' });
    if (r.ok && /json/.test(r.headers.get('content-type') || '')) server = await r.json();
  } catch { server = null; }
  applyLang();
}

// ---------- scanning ----------
function setStatus(key, params) { statusEl.textContent = key ? t(lang, key, params) : ''; }

async function scanText(text, { urls: given, keepStatus = false } = {}) {
  const urls = (given || extractUrls(text)).slice(0, 10);
  if (!urls.length) { setStatus('noUrl'); results.replaceChildren(); return; }
  if (!keepStatus) setStatus('scanning');
  const message = analyzeMessage(text);
  const items = urls.map((u) => ({ heur: analyzeUrl(u), message, remote: null, sandbox: null }));
  lastRun = items;
  render(items);

  if (server) {
    await Promise.all(items.map(async (item) => {
      if (!item.heur.url || !/^https?:/.test(item.heur.url)) return;
      try {
        const r = await fetch('api/scan', {
          method: 'POST', headers: { 'content-type': 'application/json' },
          body: JSON.stringify({ url: item.heur.url }),
        });
        if (!r.ok) return;
        item.remote = await r.json();
        render(items);
        if (item.remote.sandbox?.uuid) pollSandbox(item, items);
      } catch { /* stay with offline verdict */ }
    }));
  }
  // Test page only (<meta name="lg-demo" content="./demo.js">): with no scan server, show what the sandbox view looks like.
  if (!server && DEMO) {
    const demo = await import(DEMO).catch(() => null);
    for (const item of items) {
      const d = demo?.match(item.heur.url || '');
      item.sandbox = d ? { status: 'done', demo: true, ...d } : { status: 'unavailable' };
    }
    render(items);
  }
  if (!keepStatus) setStatus('');
}

async function pollSandbox(item, items) {
  const uuid = item.remote.sandbox.uuid;
  item.sandbox = { status: 'pending' };
  render(items);
  // urlscan usually needs 10–30 s; check every 5 s for up to 90 s.
  for (let i = 0; i < 18; i++) {
    await new Promise((r) => setTimeout(r, 5000));
    try {
      const r = await fetch(`api/sandbox/${uuid}`);
      if (!r.ok) continue;
      const data = await r.json();
      if (data.status === 'done') { item.sandbox = data; render(items); return; }
    } catch { /* retry */ }
  }
  item.sandbox = { status: 'timeout' };
  render(items);
}

function evaluate(item) {
  const redirects = (item.remote?.expanded?.chain || []).slice(1).map((h) => analyzeUrl(h.url));
  const reputation = [...(item.remote?.reputation || [])];
  if (item.sandbox?.status === 'done' && !item.sandbox.demo) reputation.push({ provider: 'urlscan.io', verdict: item.sandbox.verdict, detail: item.sandbox.detail });
  const exp = item.remote?.expanded;
  const expanded = Boolean(exp && !exp.error && exp.chain.length);
  return combine(item.heur, {
    message: item.message, reputation, redirects, expanded,
    evidence: item.sandbox?.status === 'done' && !item.sandbox.demo ? item.sandbox.evidence : null,
    domainAge: item.remote?.domain?.ageDays ?? null,
  });
}

// ---------- rendering (textContent only: nothing from the link is ever turned into HTML) ----------
function render(items) {
  const tpl = $('#result-tpl');
  results.replaceChildren(...items.map((item) => {
    const node = tpl.content.firstElementChild.cloneNode(true);
    const v = evaluate(item);
    node.classList.add(v.verdict);
    node.querySelector('.badge').textContent = t(lang, 'verdict_' + v.verdict);
    node.querySelector('.meter span').style.width = v.score + '%';
    node.querySelector('.score').textContent = `${t(lang, 'score')}: ${v.score}/100`;
    node.querySelector('.defanged').textContent = defang(item.heur.url || item.heur.input);
    if (item.heur.unicodeHost && item.heur.unicodeHost !== item.heur.host) {
      node.querySelector('.real-host').textContent = `${item.heur.host}  →  ${item.heur.unicodeHost}`;
    }
    node.querySelector('.advice').textContent = t(lang, 'advice_' + v.verdict);
    node.querySelector('.reasons-title').textContent = t(lang, 'reasons');

    const shown = v.findings.filter((f) => f.weight !== 0 || f.key.startsWith('rep') || f.key === 'redirectRisk' || f.key === 'invalid');
    if (!shown.length) shown.push({ key: 'noFindings', severity: 'info' });
    const li = (f) => { const el = document.createElement('li'); el.className = f.weight < 0 ? 'good' : f.severity; el.textContent = t(lang, f.key, f.params); return el; };
    node.querySelector('.reasons').replaceChildren(...shown.slice(0, 3).map(li));
    if (shown.length > 3) {
      const more = node.querySelector('.more');
      more.hidden = false;
      more.querySelector('summary').textContent = t(lang, 'moreReasons', { count: shown.length });
      more.querySelector('.reasons-more').replaceChildren(...shown.slice(3).map(li));
    }

    const chain = item.remote?.expanded?.chain || [];
    if (chain.length > 1) {
      const box = node.querySelector('.chain');
      box.hidden = false;
      box.querySelector('h3').textContent = t(lang, 'redirectChain');
      box.querySelector('ol').replaceChildren(...chain.map((h) => {
        const li = document.createElement('li');
        li.textContent = `${h.status}  ${defang(h.url)}`;
        return li;
      }));
    }

    const rep = item.remote?.reputation || [];
    const prov = item.remote?.providers || {};
    if (item.remote) {
      const box = node.querySelector('.rep');
      box.hidden = false;
      box.querySelector('h3').textContent = t(lang, 'reputation');
      const lis = rep.map((r) => {
        const li = document.createElement('li');
        li.className = r.verdict;
        li.textContent = `${r.provider}: ${t(lang, 'verdict_' + r.verdict)}${r.detail ? ' · ' + r.detail : ''}`;
        return li;
      });
      for (const [id, name] of [['webrisk', 'Google Web Risk'], ['gsb', 'Google Safe Browsing'], ['vt', 'VirusTotal'], ['urlscan', 'urlscan.io']]) {
        if (!prov[id]) { const li = document.createElement('li'); li.className = 'off'; li.textContent = `${name}: ${t(lang, 'provider_off')}`; lis.push(li); }
      }
      box.querySelector('ul').replaceChildren(...lis);
    }

    if (item.sandbox) {
      const box = node.querySelector('.sandbox');
      box.hidden = false;
      box.querySelector('h3').textContent = t(lang, 'watchTitle');
      const watch = box.querySelector('.watch');
      if (item.sandbox.status === 'done') {
        box.querySelector('.sandbox-status').textContent = t(lang, item.sandbox.demo ? 'demoShot' : 'watchIntro');
        box.classList.toggle('demo', Boolean(item.sandbox.demo));
        const img = box.querySelector('img');
        img.src = item.sandbox.screenshot;
        img.alt = t(lang, 'finalPage');
        const ev = item.sandbox.evidence || {};
        const fin = ev.finalUrl ? defang(ev.finalUrl) : '';
        box.querySelector('.final-page').textContent = [ev.title, fin].filter(Boolean).join('  ·  ');
        const official = item.heur.findings.some((f) => f.key === 'officialDomain');
        const evKeys = evidenceFindings(ev, { official });
        box.querySelector('.evidence').replaceChildren(...evKeys.map((f) => {
          const el = document.createElement('li'); el.className = f.severity; el.textContent = t(lang, f.key, f.params); return el;
        }));
        const a = box.querySelector('a');
        if (item.sandbox.report) { a.href = item.sandbox.report; a.textContent = t(lang, 'sandboxReport'); } else a.remove();
      } else {
        const key = { timeout: 'advice_unknown', unavailable: 'sandboxNeedsServer' }[item.sandbox.status] || 'sandboxPending';
        box.querySelector('.sandbox-status').textContent = t(lang, key);
        watch.remove();
      }
    }

    if (v.verdict === 'suspicious' || v.verdict === 'dangerous') {
      const b = node.querySelector('.clicked');
      b.hidden = false;
      b.textContent = t(lang, 'clickedBtn');
      b.addEventListener('click', openEmergency);
    }

    const copy = node.querySelector('.copy');
    copy.textContent = t(lang, 'copySafe');
    copy.addEventListener('click', async () => {
      await navigator.clipboard?.writeText(defang(item.heur.url || item.heur.input));
      copy.textContent = t(lang, 'copied');
    });
    return node;
  }));
}

// ---------- "I already clicked" plan ----------
const exposuresEl = $('#exposures');
function renderExposures() {
  const checked = new Set([...exposuresEl.querySelectorAll('input:checked')].map((i) => i.value));
  exposuresEl.replaceChildren(...EXPOSURES.map((k) => {
    const label = document.createElement('label');
    const cb = document.createElement('input');
    cb.type = 'checkbox'; cb.value = k; cb.checked = checked.has(k);
    label.append(cb, ' ', t(lang, 'exposure_' + k));
    return label;
  }));
  if ($('#plan').childElementCount) showPlan();
}
function showPlan() {
  const done = [...exposuresEl.querySelectorAll('input:checked')].map((i) => i.value);
  $('#plan').replaceChildren(...emergencyPlan(done.length ? done : ['nothing']).map((k) => {
    const li = document.createElement('li'); li.textContent = t(lang, k); return li;
  }));
}
function openEmergency() {
  const sec = $('#emergency');
  sec.hidden = false;
  sec.scrollIntoView({ behavior: 'smooth', block: 'start' });
}
$('#clicked-open').addEventListener('click', openEmergency);
$('#plan-btn').addEventListener('click', showPlan);

// ---------- QR codes (decoded on the device) ----------
let jsqrPromise;
async function decodeQr(blob) {
  try {
    if ('BarcodeDetector' in window) {
      const det = new window.BarcodeDetector({ formats: ['qr_code'] });
      const codes = await det.detect(await createImageBitmap(blob));
      if (codes.length) return codes.map((c) => c.rawValue);
    }
  } catch { /* fall through to jsQR */ }
  try {
    jsqrPromise ??= new Promise((resolve, reject) => {
      const s = document.createElement('script');
      s.src = VENDOR ? vendorUrl('jsQR.js') : 'https://cdn.jsdelivr.net/npm/jsqr@1.4.0/dist/jsQR.js';
      s.onload = () => resolve(window.jsQR); s.onerror = reject;
      document.head.append(s);
    });
    const jsQR = await jsqrPromise;
    const bmp = await createImageBitmap(blob);
    const canvas = document.createElement('canvas');
    const scale = Math.min(1, 1600 / Math.max(bmp.width, bmp.height));
    canvas.width = Math.round(bmp.width * scale); canvas.height = Math.round(bmp.height * scale);
    const ctx = canvas.getContext('2d', { willReadFrequently: true });
    ctx.drawImage(bmp, 0, 0, canvas.width, canvas.height);
    const img = ctx.getImageData(0, 0, canvas.width, canvas.height);
    const code = jsQR(img.data, img.width, img.height);
    return code?.data ? [code.data] : [];
  } catch {
    return [];
  }
}

// ---------- screenshot OCR (runs on the device; the image never leaves it) ----------
// Self-hosted copies (see README, "Self-hosting the OCR files") are used when the page has <meta name="lg-vendor" content="vendor/">,
// so the app also works where only its own files can be fetched. Otherwise the libraries come from jsDelivr.
const VENDOR = document.querySelector('meta[name="lg-vendor"]')?.content || '';
const DEMO = document.querySelector('meta[name="lg-demo"]')?.content || '';
const vendorUrl = (p) => new URL(VENDOR + p, location.href).href;

let tesseractPromise;
function loadTesseract() {
  tesseractPromise ??= new Promise((resolve, reject) => {
    const s = document.createElement('script');
    s.src = VENDOR ? vendorUrl('tesseract/tesseract.min.js') : 'https://cdn.jsdelivr.net/npm/tesseract.js@5/dist/tesseract.min.js';
    s.onload = () => resolve(window.Tesseract);
    s.onerror = reject;
    document.head.append(s);
  });
  return tesseractPromise;
}

// Small screenshots OCR badly: upscale to ~2000px wide and convert to high-contrast greyscale first.
async function prepareForOcr(blob) {
  try {
    const bmp = await createImageBitmap(blob);
    const scale = Math.min(3, Math.max(1, 2000 / bmp.width));
    const canvas = document.createElement('canvas');
    canvas.width = Math.round(bmp.width * scale);
    canvas.height = Math.round(bmp.height * scale);
    const ctx = canvas.getContext('2d', { willReadFrequently: true });
    ctx.imageSmoothingQuality = 'high';
    ctx.drawImage(bmp, 0, 0, canvas.width, canvas.height);
    const img = ctx.getImageData(0, 0, canvas.width, canvas.height);
    const d = img.data;
    let sum = 0;
    for (let i = 0; i < d.length; i += 4) { const g = 0.299 * d[i] + 0.587 * d[i + 1] + 0.114 * d[i + 2]; d[i] = d[i + 1] = d[i + 2] = g; sum += g; }
    // Dark-mode screenshots (light text on dark background): invert so text is dark.
    if (sum / (d.length / 4) < 110) for (let i = 0; i < d.length; i += 4) { d[i] = d[i + 1] = d[i + 2] = 255 - d[i]; }
    ctx.putImageData(img, 0, 0);
    return await new Promise((r) => canvas.toBlob((b) => r(b || blob), 'image/png'));
  } catch {
    return blob;
  }
}

function showPreview(blob, urls) {
  const box = $('#shot-preview');
  const img = box.querySelector('img');
  if (img.src.startsWith('blob:')) URL.revokeObjectURL(img.src);
  img.src = URL.createObjectURL(blob);
  $('#shot-read').textContent = urls.map(defang).join('\n');
  box.hidden = false;
}

// Where the page runs inside Claude (artifact preview), the screenshot can be read by Claude instead of on-device OCR:
// enabled by <meta name="lg-ocr" content="claude">. Falls back to Tesseract when unavailable.
const OCR_MODE = document.querySelector('meta[name="lg-ocr"]')?.content || 'device';
let samplePromise;
async function readWithClaude(blob) {
  if (OCR_MODE !== 'claude' || !window.claude?.use) return null;
  samplePromise ??= window.claude.use('sample').catch(() => null);
  const sample = await samplePromise;
  if (!sample) return null;
  try {
    const lim = await sample.limits?.();
    if (lim && lim.images === false) return null;
    const v = await sample.json(
      'This is a screenshot a user suspects may contain a malicious link. Do NOT visit anything. ' +
      'Transcribe it. Return JSON only: {"text": "<all visible text, exactly as written, any language>", ' +
      '"urls": ["<every web address, link or bare domain exactly as shown, character for character; do not fix typos, do not add or guess anything. ' +
      'If one link wraps onto the next line (for example https://bankmuscat then .tdgsc.shop/om), join the pieces into one link>"]}',
      { images: [blob], modelTier: 'default' });
    if (!v || typeof v !== 'object') return null;
    const text = typeof v.text === 'string' ? v.text : '';
    const urls = [...new Set((Array.isArray(v.urls) ? v.urls : []).filter((u) => typeof u === 'string').flatMap((u) => extractUrls(u)))];
    return { text, urls: urls.length ? urls : urlsFromOcr(text) };
  } catch (e) {
    console.warn('Claude OCR unavailable', e);
    return null;
  }
}

async function scanImage(blob) {
  results.replaceChildren();
  showPreview(blob, []);
  let urls = await decodeQr(blob);
  let text = urls.join('\n');
  const viaClaude = !urls.length && OCR_MODE === 'claude' ? (setStatus('ocrRunning'), await readWithClaude(blob)) : null;
  if (urls.length) {
    setStatus('qrFound');
  } else if (viaClaude) {
    ({ text, urls } = viaClaude);
  } else {
    setStatus('ocrRunning');
    try {
      const Tesseract = await loadTesseract();
      const opts = VENDOR ? { workerPath: vendorUrl('tesseract/worker.min.js'), corePath: vendorUrl('tesseract/core/'), langPath: vendorUrl('tesseract/lang'), gzip: false } : {};
      const worker = await Tesseract.createWorker(['eng', 'ara'], 1, opts); // Arabic too, so the message text can be analysed
      const { data } = await worker.recognize(await prepareForOcr(blob));
      await worker.terminate();
      text = data.text;
      urls = urlsFromOcr(text);
    } catch (e) {
      console.error(e);
      setStatus('ocrFailed');
      return;
    }
  }
  if (!urls.length) { setStatus('ocrNoUrl'); return; }
  showPreview(blob, urls);
  // The link goes straight to the checks (and the remote sandbox): the person never copies or taps it.
  // Show the message with its links defanged (hxxps://evil[.]com) so nothing in the box can be copied and opened by mistake.
  input.value = refang(text)
    .replace(/h(?:tt|xx)ps?:\/\//gi, (m) => m.replace(/^h(?:tt|xx)p/i, 'hxxp'))
    .replace(/([a-z0-9-])\.(?=[a-z]{2,})/gi, '$1[.]')
    .trim();
  const sandbox = server?.providers?.urlscan;
  setStatus(sandbox ? 'ocrReadSandbox' : 'ocrRead', { count: urls.length });
  await scanText(text, { urls, keepStatus: true });
  if (!sandbox) statusEl.textContent += ' ' + t(lang, 'noSandbox');
}

// ---------- examples to try ----------
const EXAMPLES = [
  { key: 'ex_absher', text: 'بطاقة بنك مسقط الائتمانية. لديكم 3,022 نقطة في بطاقتكم، والتي ستنتهي صلاحيتها غداً. استبدلوا نقاطكم واحصلوا على مقلاة هوائية مجانية. https://bankmuscat.tdgsc.shop/om' },
  { key: 'ex_parcel', text: 'بريد عمان: شحنتك متوقفة بسبب رسوم التوصيل 0.300 ر.ع. ادفع الآن: https://bit.ly/3xYzAbc' },
  { key: 'ex_homoglyph', text: 'Your PayPal account is limited. Verify now: https://xn--pypal-4ve.com/signin' },
  { key: 'ex_safe', text: 'https://www.bankmuscat.com' },
];
function renderExamples() {
  const box = $('#examples');
  if (!box) return;
  const label = document.createElement('span');
  label.textContent = t(lang, 'tryExample');
  box.replaceChildren(label, ...EXAMPLES.map((ex) => {
    const b = document.createElement('button');
    b.type = 'button'; b.className = 'chip'; b.textContent = t(lang, ex.key);
    b.addEventListener('click', () => { input.value = ex.text; scanText(ex.text); });
    return b;
  }));
}

// ---------- wiring ----------
$('#scan').addEventListener('click', () => scanText(input.value));
input.addEventListener('keydown', (e) => { if (e.key === 'Enter' && (e.ctrlKey || e.metaKey)) scanText(input.value); });
$('#paste').addEventListener('click', async () => {
  try {
    const items = await navigator.clipboard.read?.();
    const img = items?.find((i) => i.types.some((ty) => ty.startsWith('image/')));
    if (img) return scanImage(await img.getType(img.types.find((ty) => ty.startsWith('image/'))));
  } catch { /* fall back to text */ }
  try { input.value = await navigator.clipboard.readText(); scanText(input.value); } catch { input.focus(); }
});
$('#file').addEventListener('change', (e) => { const f = e.target.files[0]; if (f) scanImage(f); e.target.value = ''; });
document.addEventListener('paste', (e) => {
  const file = [...(e.clipboardData?.files || [])].find((f) => f.type.startsWith('image/'));
  if (file) { e.preventDefault(); scanImage(file); }
});
const drop = $('#drop');
drop.addEventListener('dragover', (e) => { e.preventDefault(); drop.classList.add('over'); });
drop.addEventListener('dragleave', () => drop.classList.remove('over'));
drop.addEventListener('drop', (e) => {
  e.preventDefault(); drop.classList.remove('over');
  const f = [...e.dataTransfer.files].find((x) => x.type.startsWith('image/'));
  if (f) scanImage(f);
  else { const txt = e.dataTransfer.getData('text'); if (txt) { input.value = txt; scanText(txt); } }
});

// Android "Share → Link Guard" (Web Share Target) lands here with ?text= / ?url=.
const qs = new URLSearchParams(location.search);
const shared = [qs.get('title'), qs.get('text'), qs.get('url')].filter(Boolean).join('\n');

try { if ('serviceWorker' in navigator) navigator.serviceWorker.register('sw.js').catch(() => {}); } catch { /* sandboxed frame */ }

// An image shared from the gallery arrives through the service worker (POST share target) and waits in a cache.
async function takeSharedFromCache() {
  if (!qs.has('shared') || !('caches' in window)) return false;
  history.replaceState(null, '', location.pathname);
  const c = await caches.open('link-guard-share');
  const img = await c.match('shared-image');
  const txt = await c.match('shared-text');
  await Promise.all([c.delete('shared-image'), c.delete('shared-text')]);
  if (img) { setStatus('sharedImage'); await scanImage(await img.blob()); return true; }
  if (txt) { const s = await txt.text(); input.value = s; await scanText(s); return true; }
  return false;
}

detectServer().then(async () => {
  if (await takeSharedFromCache()) return;
  if (shared) {
    input.value = shared;
    history.replaceState(null, '', location.pathname);
    scanText(shared);
  }
});
applyLang();
