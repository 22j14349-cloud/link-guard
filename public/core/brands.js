// Brands that phishing campaigns commonly impersonate, with their official registrable domains.
// Focus on the Gulf / Arab region plus global brands. Extend freely.
export const BRANDS = [
  // Saudi Arabia / Gulf: government, telecom, banks, delivery
  { name: 'absher', domains: ['absher.sa', 'moi.gov.sa'] },
  { name: 'nafath', domains: ['iam.gov.sa', 'nafath.sa'] },
  { name: 'tawakkalna', domains: ['sdaia.gov.sa', 'tawakkalna.gov.sa'] },
  { name: 'stc', domains: ['stc.com.sa', 'stc.com', 'stcpay.com.sa'] },
  { name: 'mobily', domains: ['mobily.com.sa'] },
  { name: 'zain', domains: ['sa.zain.com', 'zain.com'] },
  { name: 'alrajhi', domains: ['alrajhibank.com.sa', 'alrajhibank.com'] },
  { name: 'alahli', domains: ['alahli.com', 'snb.com'] },
  { name: 'riyadbank', domains: ['riyadbank.com'] },
  { name: 'alinma', domains: ['alinma.com'] },
  { name: 'aramex', domains: ['aramex.com'] },
  { name: 'smsa', domains: ['smsaexpress.com'] },
  { name: 'splonline', domains: ['splonline.com.sa'] },
  { name: 'saudipost', domains: ['splonline.com.sa'] },
  { name: 'emiratesnbd', domains: ['emiratesnbd.com'] },
  { name: 'etisalat', domains: ['etisalat.ae', 'eand.com'] },
  { name: 'emiratespost', domains: ['emiratespost.ae'] },
  // Global
  { name: 'paypal', domains: ['paypal.com', 'paypal.me', 'paypalobjects.com'] },
  { name: 'apple', domains: ['apple.com', 'icloud.com'] },
  { name: 'icloud', domains: ['icloud.com', 'apple.com'] },
  { name: 'google', domains: ['google.com', 'google.com.sa', 'goo.gl', 'youtube.com', 'gmail.com', 'googleusercontent.com', 'googleapis.com', 'gstatic.com'] },
  { name: 'microsoft', domains: ['microsoft.com', 'live.com', 'office.com', 'microsoftonline.com', 'outlook.com'] },
  { name: 'outlook', domains: ['outlook.com', 'live.com', 'office.com', 'microsoft.com'] },
  { name: 'amazon', domains: ['amazon.com', 'amazonaws.com', 'amazon.sa', 'amazon.ae', 'amazon.eg'] },
  { name: 'netflix', domains: ['netflix.com'] },
  { name: 'facebook', domains: ['facebook.com', 'fb.com', 'meta.com'] },
  { name: 'instagram', domains: ['instagram.com'] },
  { name: 'whatsapp', domains: ['whatsapp.com', 'wa.me', 'whatsapp.net'] },
  { name: 'snapchat', domains: ['snapchat.com'] },
  { name: 'tiktok', domains: ['tiktok.com'] },
  { name: 'dhl', domains: ['dhl.com'] },
  { name: 'fedex', domains: ['fedex.com'] },
  { name: 'binance', domains: ['binance.com'] },
  { name: 'noon', domains: ['noon.com'] },
];

// Characters that look like Latin letters (Cyrillic, Greek, digits).
const CONFUSABLES = {
  'а': 'a', 'е': 'e', 'о': 'o', 'р': 'p', 'с': 'c', 'у': 'y', 'х': 'x', 'і': 'i', 'ј': 'j', 'ѕ': 's',
  'ԁ': 'd', 'һ': 'h', 'ԛ': 'q', 'ԝ': 'w', 'ɡ': 'g', 'ӏ': 'l', 'ո': 'n', 'ս': 'u',
  'α': 'a', 'ο': 'o', 'ρ': 'p', 'ν': 'v', 'τ': 't', 'ι': 'i', 'κ': 'k', 'χ': 'x', 'ε': 'e',
  '0': 'o', '1': 'l', '3': 'e', '4': 'a', '5': 's', '7': 't', '8': 'b', '@': 'a', '$': 's',
  'ı': 'i', 'ł': 'l', 'ø': 'o', 'ß': 'b',
};

/** Reduce a label to how it *looks*, so "paypa1", "pаypal" (Cyrillic а) and "rnicrosoft" collapse to the brand. */
export function skeleton(label) {
  let s = label.normalize('NFKD').replace(/[\u0300-\u036f]/g, '').toLowerCase();
  s = [...s].map((ch) => CONFUSABLES[ch] ?? ch).join('');
  return s.replace(/rn/g, 'm').replace(/vv/g, 'w').replace(/cl/g, 'd').replace(/-/g, '');
}

export function levenshtein(a, b) {
  if (a === b) return 0;
  const prev = Array.from({ length: b.length + 1 }, (_, i) => i);
  for (let i = 1; i <= a.length; i++) {
    let diag = prev[0];
    prev[0] = i;
    for (let j = 1; j <= b.length; j++) {
      const tmp = prev[j];
      prev[j] = Math.min(prev[j] + 1, prev[j - 1] + 1, diag + (a[i - 1] === b[j - 1] ? 0 : 1));
      diag = tmp;
    }
  }
  return prev[b.length];
}

export function isOfficialDomain(registrable, brand) {
  return brand.domains.includes(registrable);
}

export function officialBrandFor(registrable) {
  return BRANDS.find((b) => b.domains.includes(registrable)) || null;
}
