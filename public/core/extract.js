// Pull URLs out of free text: pasted SMS/WhatsApp/e-mail bodies or OCR output.

/** Undo common "defanging" (hxxp, [.], (dot)) so we can analyse the real URL. */
export function refang(text) {
  return String(text)
    .replace(/h[xX]{2}p(s?):\/\//g, 'http$1://')
    .replace(/\[\s*\.\s*\]|\(\s*\.\s*\)|\{\s*\.\s*\}|\[dot\]|\(dot\)/gi, '.')
    .replace(/\[\s*:\s*\]/g, ':')
    .replace(/[\u200B-\u200D\u2060\uFEFF]/g, ''); // zero-width chars used to hide links
}

// Domains without a scheme, e.g. "absher-sa.com/login" in an SMS.
const BARE_DOMAIN = /(?:^|[\s"'<>(\[،,])((?:[a-z0-9\u00a1-\uffff](?:[a-z0-9\u00a1-\uffff-]{0,61}[a-z0-9\u00a1-\uffff])?\.)+(?:[a-z]{2,24}|xn--[a-z0-9-]{2,59})(?::\d{2,5})?(?:[/?#][^\s"'<>،]*)?)/gi;
const WITH_SCHEME = /\b(?:https?|ftp):\/\/[^\s"'<>،]+/gi;
const OTHER_SCHEMES = /\b(?:javascript|data|vbscript):[^\s"'<>]+/gi;

const TRAILING = /[).,;:!?\]}'"»،؟]+$/;

// Common words that look like domains in OCR text ("e.g", "i.e") are filtered by needing a known-ish TLD shape.
const FILE_LIKE = /\.(?:png|jpe?g|gif|txt|pdf|docx?)$/i;

export function extractUrls(text) {
  const src = refang(text);
  const found = [];
  const seen = new Set();
  const push = (raw) => {
    let u = raw.replace(TRAILING, '');
    if (!u) return;
    const key = u.toLowerCase();
    if (seen.has(key)) return;
    seen.add(key);
    found.push(u);
  };

  const consumed = [];
  for (const m of src.matchAll(WITH_SCHEME)) { push(m[0]); consumed.push([m.index, m.index + m[0].length]); }
  for (const m of src.matchAll(OTHER_SCHEMES)) { push(m[0]); consumed.push([m.index, m.index + m[0].length]); }
  for (const m of src.matchAll(BARE_DOMAIN)) {
    const start = m.index + m[0].indexOf(m[1]);
    if (consumed.some(([a, b]) => start >= a && start < b)) continue;
    if (FILE_LIKE.test(m[1]) && !m[1].includes('/')) continue;
    if (/@/.test(src.slice(Math.max(0, start - 1), start))) continue; // e-mail address
    push(m[1]);
  }
  return found;
}

/** Turn user input into a URL object, adding http:// when the scheme is missing. */
export function normalizeUrl(input) {
  let s = refang(String(input).trim());
  if (!s) return null;
  if (/^(javascript|data|vbscript):/i.test(s)) {
    try { return new URL(s); } catch { return null; }
  }
  if (!/^[a-z][a-z0-9+.-]*:\/\//i.test(s)) s = 'http://' + s;
  try {
    const u = new URL(s);
    if (!u.hostname) return null;
    return u;
  } catch {
    return null;
  }
}

/** Make a URL safe to display: not clickable, dots bracketed (industry "defang" style). */
export function defang(url) {
  return String(url).replace(/^http/i, 'hxxp').replace(/\./g, '[.]');
}
