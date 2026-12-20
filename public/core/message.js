// Scam cues in the *message* around a link (SMS, WhatsApp, e-mail). Arabic + English.
// This is what makes a link "in context" riskier: a parcel fee + urgency + link is a classic smishing pattern.

const CUES = [
  { key: 'urgency', weight: 8, patterns: [/عاجل/, /فورا|فوراً|بأسرع وقت|الحين/, /خلال\s*\d+\s*(ساعة|ساعات|دقيقة|دقائق)/, /آخر\s*(فرصة|مهلة|تنبيه)/, /\burgent\b/i, /\bimmediately\b/i, /within\s+\d+\s*(hours?|minutes?)/i, /\bfinal (notice|warning)\b/i, /\bact now\b/i] },
  { key: 'accountThreat', weight: 10, patterns: [/(إيقاف|تعليق|حظر|تجميد|إلغاء)\s*(حسابك|بطاقتك|خدماتك|الحساب|اشتراكك|شريحتك)/, /(بينقفل|بيتوقف|بينحظر|راح يتوقف|راح ينقفل)/, /(تحديث|تحديثّ)\s*(بيانات|البيانات)\s*(البنكية|الحساب)?/, /تحديث\s*(بياناتك|البيانات|معلوماتك)/, /سيتم\s*(إيقاف|إغلاق|تعليق)/, /\b(suspended|locked|blocked|deactivated)\b/i, /\bverify your (account|identity)\b/i, /\bunusual (activity|sign-?in)\b/i] },
  { key: 'prize', weight: 10, patterns: [/مبروك|تهانينا|ألف مبروك/, /(ربحت|فزت|جائزة|سحب|كسبت|استرداد نقدي|كاش باك)/, /\b(congratulations|you('ve| have)? won|winner|prize|reward|gift card)\b/i] },
  { key: 'parcelFee', weight: 10, patterns: [/(شحنتك|طردك|الشحنة|الطرد|شحنه|طلبيتك|الطلبية)/, /رسوم\s*(التوصيل|الشحن|الجمارك|جمركية)/, /\b(parcel|package|shipment)\b.*\b(fee|pending|held|failed)\b/i, /\bcustoms fee\b/i, /\bredelivery\b/i] },
  { key: 'payment', weight: 8, patterns: [/(سداد|مخالفة|غرامة|فاتورة)\s*(مستحقة|متأخرة)?/, /استرداد\s*(المبلغ|مبلغ)/, /\b(unpaid|overdue|outstanding) (bill|invoice|toll|fine)\b/i, /\brefund\b/i] },
  { key: 'credentials', weight: 12, patterns: [/(رمز التحقق|كلمة المرور|الرقم السري|رمز OTP|بيانات البطاقة|الكود اللي وصلك|الرمز اللي وصلك|أرسل الكود|ارسل الرمز)/i, /\b(otp|one-time code|password|pin|cvv|card number)\b/i] },
  { key: 'impersonation', weight: 6, patterns: [/(أبشر|نفاذ|توكلنا|البريد السعودي|سبل|الراجحي|الأهلي|مصرف|وزارة|الجوازات|المرور)/, /\b(absher|nafath|aramex|smsa|dhl|fedex|paypal|apple|netflix|bank)\b/i] },
];

export function analyzeMessage(text) {
  const found = [];
  const s = String(text || '');
  for (const cue of CUES) {
    if (cue.patterns.some((p) => p.test(s))) found.push({ key: 'msg_' + cue.key, weight: cue.weight, severity: 'low' });
  }
  const score = Math.min(30, found.reduce((a, f) => a + f.weight, 0));
  return { score, findings: found };
}
