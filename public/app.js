import { extractUrls, defang } from './core/extract.js';
import { analyzeUrl } from './core/heuristics.js';
import { analyzeMessage } from './core/message.js';
import { combine } from './core/verdict.js';
import { t, STRINGS } from './core/i18n.js';

const $ = (s) => document.querySelector(s);
const input = $('#input');
const statusEl = $('#status');
const results = $('#results');

let lang = localStorage.getItem('lang') || (navigator.language?.startsWith('ar') ? 'ar' : 'en');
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
  if (lastRun) render(lastRun);
}
$('#lang').addEventListener('click', () => {
  lang = lang === 'ar' ? 'en' : 'ar';
  localStorage.setItem('lang', lang);
  applyLang();
});

// ---------- server detection ----------
async function detectServer() {
  try {
    const r = await fetch('api/health', { cache: 'no-store' });
    if (r.ok) server = await r.json();
  } catch { server = null; }
  applyLang();
}

// ---------- scanning ----------
function setStatus(key, params) { statusEl.textContent = key ? t(lang, key, params) : ''; }

async function scanText(text) {
  const urls = extractUrls(text).slice(0, 10);
  if (!urls.length) { setStatus('noUrl'); results.replaceChildren(); return; }
  setStatus('scanning');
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
  setStatus('');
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
  if (item.sandbox?.status === 'done') reputation.push({ provider: 'urlscan.io', verdict: item.sandbox.verdict, detail: item.sandbox.detail });
  const exp = item.remote?.expanded;
  const expanded = Boolean(exp && !exp.error && exp.chain.length);
  return combine(item.heur, { message: item.message, reputation, redirects, expanded });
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

    const ul = node.querySelector('.reasons');
    const shown = v.findings.filter((f) => f.weight !== 0 || f.key.startsWith('rep') || f.key === 'redirectRisk' || f.key === 'invalid');
    if (!shown.length) shown.push({ key: 'noFindings', severity: 'info' });
    for (const f of shown) {
      const li = document.createElement('li');
      li.className = f.weight < 0 ? 'good' : f.severity;
      li.textContent = t(lang, f.key, f.params);
      ul.append(li);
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
      for (const [id, name] of [['gsb', 'Google Safe Browsing'], ['vt', 'VirusTotal'], ['urlscan', 'urlscan.io']]) {
        if (!prov[id]) { const li = document.createElement('li'); li.className = 'off'; li.textContent = `${name}: ${t(lang, 'provider_off')}`; lis.push(li); }
      }
      box.querySelector('ul').replaceChildren(...lis);
    }

    if (item.sandbox) {
      const box = node.querySelector('.sandbox');
      box.hidden = false;
      box.querySelector('h3').textContent = t(lang, 'sandboxShot');
      const img = box.querySelector('img');
      const a = box.querySelector('a');
      if (item.sandbox.status === 'done') {
        box.querySelector('.sandbox-status').textContent = '';
        img.src = item.sandbox.screenshot;
        a.href = item.sandbox.report;
        a.textContent = t(lang, 'sandboxReport');
      } else {
        box.querySelector('.sandbox-status').textContent = t(lang, 'sandboxPending');
        img.remove(); a.remove();
      }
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

// ---------- screenshot OCR (runs on the device; the image never leaves it) ----------
let tesseractPromise;
function loadTesseract() {
  tesseractPromise ??= new Promise((resolve, reject) => {
    const s = document.createElement('script');
    s.src = 'https://cdn.jsdelivr.net/npm/tesseract.js@5/dist/tesseract.min.js';
    s.onload = () => resolve(window.Tesseract);
    s.onerror = reject;
    document.head.append(s);
  });
  return tesseractPromise;
}

async function scanImage(blob) {
  setStatus('ocrRunning');
  try {
    const Tesseract = await loadTesseract();
    const worker = await Tesseract.createWorker('eng');
    const { data } = await worker.recognize(blob);
    await worker.terminate();
    // OCR often splits URLs at line breaks or inserts spaces around dots/slashes.
    const text = data.text.replace(/\s*([./:])\s*/g, '$1');
    const urls = extractUrls(text);
    if (!urls.length) { setStatus('ocrNoUrl'); return; }
    input.value = data.text.trim();
    await scanText(data.text + '\n' + urls.join('\n'));
  } catch (e) {
    console.error(e);
    setStatus('ocrFailed');
  }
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

if ('serviceWorker' in navigator) navigator.serviceWorker.register('sw.js').catch(() => {});

detectServer().then(() => {
  if (shared) {
    input.value = shared;
    history.replaceState(null, '', location.pathname);
    scanText(shared);
  }
});
applyLang();
