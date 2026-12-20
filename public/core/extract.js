// Pull URLs out of free text: pasted SMS/WhatsApp/e-mail bodies or OCR output.

/** Undo common "defanging" (hxxp, [.], (dot)) so we can analyse the real URL. */
export function refang(text) {
  return String(text)
    .replace(/h[xX]{2}p(s?):\/\//g, 'http$1://')
    .replace(/\[\s*\.\s*\]|\(\s*\.\s*\)|\{\s*\.\s*\}|\[dot\]|\(dot\)/gi, '.')
    .replace(/\[\s*:\s*\]/g, ':')
    .replace(/[\u200B-\u200F\u202A-\u202E\u2060\u2066-\u2069\uFEFF]/g, ''); // zero-width and bidi control chars used to hide or flip links
}

// Domains without a scheme, e.g. "bankmuscat-om.com/login" in an SMS.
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

/** Pull URLs out of OCR text, repairing the usual OCR damage (spaces around dots/slashes, odd quote marks). */
export function urlsFromOcr(raw) {
  const cleaned = refang(raw)
    .replace(/[\u2018\u2019\u201C\u201D«»]/g, ' ')
    .replace(/[ \t]+(?=\r?\n)/g, '')
    // Links wrapped across lines in a chat bubble: "https://bankmuscat" + newline + ".tdgsc.shop/om".
    .replace(/([a-z0-9/.-])[ \t]*\r?\n[ \t]*(?=[./][a-z0-9])/gi, '$1')
    .replace(/([./-])[ \t]*\r?\n[ \t]*(?=[a-z0-9-]*[./?=][a-z0-9])/gi, '$1')
    // A scheme with a dot-less host is unfinished: glue the next line's domain-looking start to it.
    .replace(/(https?:\/\/[a-z0-9-]+)[ \t]*\r?\n[ \t]*(?=[a-z0-9-]+\.[a-z])/gi, '$1.')
    .replace(/[ \t]*([./?=&_])[ \t]*/g, '$1')
    .replace(/(https?)\s*:\s*\/\s*\/\s*/gi, '$1://')
    .replace(/([^\s/:])(https?:\/\/)/gi, '$1 $2'); // keep "word. https://…" apart after the join above
  // Joining across spaces can glue sentences together ("hold. Pay" -> "hold.Pay"): a bare domain with
  // capital letters in its host is almost always such an artefact, so drop it.
  return extractUrls(cleaned).filter((u) => {
    if (/^(javascript|data):/i.test(u)) return true;
    const scheme = /^[a-z]+:\/\//i.test(u);
    const host = u.replace(/^[a-z]+:\/\//i, '').split(/[/?#:]/)[0];
    return /\.[a-z]{2,}$/i.test(host) && (scheme || host === host.toLowerCase());
  });
}
