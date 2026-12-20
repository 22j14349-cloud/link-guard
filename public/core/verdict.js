// Combine offline heuristics, message context and (optional) reputation results into one verdict.

export const THRESHOLDS = { suspicious: 25, dangerous: 60 };

const RANK = { safe: 0, unknown: 0, suspicious: 1, dangerous: 2 };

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
 */
export function combine(heur, { message, reputation = [], redirects = [], expanded = false } = {}) {
  const findings = [...heur.findings];
  let score = heur.score;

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
  return { verdict, score, findings };
}
