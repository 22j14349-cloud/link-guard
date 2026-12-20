// Turn a sandbox run (urlscan.io result JSON + the page's rendered DOM) into plain evidence:
// "this page asks for your card number", "it tried to download WhatsApp-Gold.apk", "its certificate is 2 days old".

const FIELD_PATTERNS = {
  password: [/type\s*=\s*["']?password/i, /autocomplete\s*=\s*["']?(current|new)-password/i],
  card: [/cc-(number|csc|exp)/i, /\b(card[\s_-]?(number|no|num)|cardnumber|cvv|cvc|cvv2|expiry|exp[\s_-]?date)\b/i, /رقم\s*البطاقة|تاريخ\s*الانتهاء|رمز\s*الأمان/],
  otp: [/one-time-code/i, /\b(otp|verification[\s_-]?code|sms[\s_-]?code|pin)\b/i, /رمز\s*(التحقق|التفعيل)|الرمز\s*المرسل|كود\s*التفعيل/],
  idNumber: [/\b(national[\s_-]?id|civil[\s_-]?id|resident[\s_-]?card|id[\s_-]?number|ssn)\b/i, /رقم\s*(الهوية|البطاقة\s*المدنية|الرقم\s*المدني|المدني)|البطاقة\s*المدنية|الرقم\s*المدني|الهوية\s*الوطنية/],
};

/** Collect the attributes of every <input>/<select>/<textarea> plus nearby label text, then look for sensitive fields. */
export function detectSensitiveFields(dom) {
  const html = String(dom || '').slice(0, 2_000_000);
  const inputs = html.match(/<(input|select|textarea)\b[^>]*>/gi) || [];
  const labels = html.match(/<label\b[^>]*>[\s\S]{0,200}?<\/label>/gi) || [];
  const placeholders = [...inputs, ...labels].join('\n');
  const asks = {};
  for (const [kind, patterns] of Object.entries(FIELD_PATTERNS)) {
    asks[kind] = patterns.some((p) => p.test(placeholders));
  }
  // A visible password field is the strongest signal; hidden inputs are ignored for it.
  if (asks.password) asks.password = inputs.some((i) => /type\s*=\s*["']?password/i.test(i) || /-password/i.test(i));
  return { ...asks, inputCount: inputs.filter((i) => !/type\s*=\s*["']?hidden/i.test(i)).length };
}

export function extractEvidence(result, dom) {
  const page = result?.page || {};
  const v = result?.verdicts || {};
  const overall = v.overall || {};
  const us = v.urlscan || {};
  const brands = [...(overall.brands || []), ...(us.brands || [])]
    .map((b) => (typeof b === 'string' ? b : b?.name || b?.key))
    .filter(Boolean);
  const downloads = (result?.meta?.processors?.download?.data || []).map((d) => ({
    filename: d.filename || d.name || (d.url ? d.url.split('/').pop() : 'file'),
    mimeType: d.mimeType || d.filetype || '',
    size: d.filesize || d.size || null,
  }));
  const fields = detectSensitiveFields(dom);
  return {
    finalUrl: page.url || null,
    title: page.title || null,
    country: page.country || null,
    ip: page.ip || null,
    tlsAgeDays: Number.isFinite(page.tlsAgeDays) ? page.tlsAgeDays : null,
    brands: [...new Set(brands)],
    malicious: Boolean(overall.malicious),
    score: overall.score ?? us.score ?? 0,
    categories: [...new Set([...(overall.categories || []), ...(us.categories || [])])],
    downloads,
    asks: { password: fields.password, card: fields.card, otp: fields.otp, idNumber: fields.idNumber },
  };
}

/** Domain registration date via RDAP (free, no key). Returns age in days or null. */
export async function domainAgeDays(domain, { fetch, now = Date.now() } = {}) {
  try {
    const res = await fetch(`https://rdap.org/domain/${encodeURIComponent(domain)}`, {
      headers: { accept: 'application/rdap+json, application/json' },
      redirect: 'follow',
      signal: AbortSignal.timeout(5000),
    });
    if (!res.ok) return null;
    const data = await res.json();
    const ev = (data.events || []).find((e) => /registration/i.test(e.eventAction || ''));
    if (!ev?.eventDate) return null;
    const t = Date.parse(ev.eventDate);
    return Number.isFinite(t) ? Math.max(0, Math.floor((now - t) / 86_400_000)) : null;
  } catch {
    return null;
  }
}
