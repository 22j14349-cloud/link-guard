// Combine offline heuristics, message context and (optional) reputation results into one verdict.

export const THRESHOLDS = { suspicious: 25, dangerous: 60 };

const RANK = { safe: 0, unknown: 0, suspicious: 1, dangerous: 2 };

/** Findings from the sandbox run ("what would have happened if you clicked"). */
export function evidenceFindings(ev, { official = false } = {}) {
  const out = [];
  if (!ev) return out;
  const add = (key, weight, params) => out.push({ key, weight, severity: weight >= 40 ? 'high' : weight >= 15 ? 'medium' : 'low', ...(params ? { params } : {}) });
  if (ev.downloads?.length) add('ev_download', 45, { file: ev.downloads.map((d) => d.filename).join(', ') });
  if (!official) {
    if (ev.asks?.card) add('ev_card', 35);
    if (ev.asks?.password) add('ev_password', 25);
    if (ev.asks?.otp) add('ev_otp', 25);
    if (ev.asks?.idNumber) add('ev_id', 20);
    if (ev.brands?.length) add('ev_brand', 30, { brand: ev.brands.join(', ') });
  }
  if (Number.isFinite(ev.tlsAgeDays) && ev.tlsAgeDays < 14 && !official) add('ev_newCert', 10, { days: ev.tlsAgeDays });
  return out;
}

export function domainAgeFindings(days) {
  if (!Number.isFinite(days)) return [];
  if (days < 30) return [{ key: 'newDomain', weight: 30, severity: 'medium', params: { days } }];
  if (days < 180) return [{ key: 'youngDomain', weight: 10, severity: 'low', params: { days } }];
  if (days > 3 * 365) return [{ key: 'oldDomain', weight: -5, severity: 'info', params: { years: Math.floor(days / 365) } }];
  return [];
}

export function verdictFromScore(score) {
  if (score >= THRESHOLDS.dangerous) return 'dangerous';
  if (score >= THRESHOLDS.suspicious) return 'suspicious';
  return 'safe';
}

/**
 * @param {object} heur        result of analyzeUrl()
 * @param {object} [opts]
 * @param {object} [opts.message]     result of analyzeMessage() for the surrounding text
 * @param {Array}  [opts.reputation]  [{ provider, verdict: 'safe'|'suspicious'|'dangerous'|'unknown', detail }]
 * @param {Array}  [opts.redirects]   heuristic results for each hop after expanding the link
 * @param {boolean} [opts.expanded]   true when the scan server resolved the link's final destination
 * @param {object} [opts.evidence]    sandbox evidence (see server/evidence.js)
 * @param {number} [opts.domainAge]   days since the final domain was registered
 */
export function combine(heur, { message, reputation = [], redirects = [], expanded = false, evidence = null, domainAge = null } = {}) {
  const findings = [...heur.findings];
  let score = heur.score;
  const official = heur.findings.some((f) => f.key === 'officialDomain');

  for (const f of [...domainAgeFindings(domainAge), ...evidenceFindings(evidence, { official })]) {
    findings.push(f);
    score += f.weight;
  }
  score = Math.max(0, Math.min(100, score));

  // A short link we couldn't follow hides its destination: never call it safe on its own.
  if (!expanded && heur.findings.some((f) => f.key === 'shortener')) {
    findings.push({ key: 'shortenerUnresolved', weight: 15, severity: 'medium' });
    score += 15;
  }

  // A link is judged by its worst hop: a clean shortener pointing at a phishing page is a phishing link.
  for (const hop of redirects) {
    if (hop.score > score) {
      score = hop.score;
      findings.push({ key: 'redirectRisk', weight: 0, severity: 'high', params: { url: hop.url } });
    }
  }

  // Context only raises a link that already has *some* signal, so a clean link in a scary SMS isn't condemned.
  if (message && message.score > 0 && score > 0) {
    findings.push(...message.findings);
    score = Math.min(100, score + message.score);
  }

  let verdict = verdictFromScore(score);
  for (const r of reputation) {
    if (RANK[r.verdict] > RANK[verdict]) verdict = r.verdict;
    if (r.verdict === 'dangerous') findings.unshift({ key: 'repDangerous', weight: 0, severity: 'high', params: { provider: r.provider, detail: r.detail || '' } });
    else if (r.verdict === 'suspicious') findings.unshift({ key: 'repSuspicious', weight: 0, severity: 'medium', params: { provider: r.provider, detail: r.detail || '' } });
  }
  if (verdict === 'dangerous') score = Math.max(score, THRESHOLDS.dangerous);
  else if (verdict === 'suspicious') score = Math.max(score, THRESHOLDS.suspicious);

  if (!heur.url) verdict = 'unknown';
  // Strongest reasons first; reputation hits stay on top.
  const top = (k) => (k.startsWith('rep') || k === 'redirectRisk' ? 1 : 0);
  findings.sort((a, b) => (top(b.key) - top(a.key)) || (b.weight - a.weight));
  return { verdict, score, findings };
}
