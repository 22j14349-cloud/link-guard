// Pluggable reputation providers. Each provider:
//   name: string, enabled(env): boolean, check(url, { env, fetch }): Promise<{ verdict, detail, link? }>
// verdict is 'safe' | 'suspicious' | 'dangerous' | 'unknown'. Add a provider by appending to PROVIDERS.

const GSB_THREATS = ['MALWARE', 'SOCIAL_ENGINEERING', 'UNWANTED_SOFTWARE', 'POTENTIALLY_HARMFUL_APPLICATION'];

export const safeBrowsing = {
  name: 'Google Safe Browsing',
  id: 'gsb',
  enabled: (env) => Boolean(env.GSB_API_KEY),
  async check(url, { env, fetch }) {
    const res = await fetch(`https://safebrowsing.googleapis.com/v4/threatMatches:find?key=${encodeURIComponent(env.GSB_API_KEY)}`, {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({
        client: { clientId: 'link-guard', clientVersion: '0.1.0' },
        threatInfo: {
          threatTypes: GSB_THREATS,
          platformTypes: ['ANY_PLATFORM'],
          threatEntryTypes: ['URL'],
          threatEntries: [{ url }],
        },
      }),
    });
    if (!res.ok) throw new Error(`HTTP ${res.status}`);
    const data = await res.json();
    if (data.matches?.length) {
      const types = [...new Set(data.matches.map((m) => m.threatType))].join(', ');
      return { verdict: 'dangerous', detail: types };
    }
    return { verdict: 'safe', detail: '' };
  },
};

export function vtUrlId(url) {
  return Buffer.from(url).toString('base64').replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
}

export const virusTotal = {
  name: 'VirusTotal',
  id: 'vt',
  enabled: (env) => Boolean(env.VT_API_KEY),
  async check(url, { env, fetch }) {
    const headers = { 'x-apikey': env.VT_API_KEY };
    const res = await fetch(`https://www.virustotal.com/api/v3/urls/${vtUrlId(url)}`, { headers });
    if (res.status === 404) {
      // Unknown to VT: queue it so the next check has data.
      await fetch('https://www.virustotal.com/api/v3/urls', {
        method: 'POST',
        headers: { ...headers, 'content-type': 'application/x-www-form-urlencoded' },
        body: new URLSearchParams({ url }).toString(),
      }).catch(() => {});
      return { verdict: 'unknown', detail: 'not seen before, submitted for analysis' };
    }
    if (!res.ok) throw new Error(`HTTP ${res.status}`);
    const data = await res.json();
    const s = data?.data?.attributes?.last_analysis_stats || {};
    const mal = s.malicious || 0, sus = s.suspicious || 0;
    const total = mal + sus + (s.harmless || 0) + (s.undetected || 0);
    const detail = `${mal}/${total} engines flag it`;
    const link = `https://www.virustotal.com/gui/url/${vtUrlId(url)}`;
    if (mal >= 2) return { verdict: 'dangerous', detail, link };
    if (mal === 1 || sus >= 1) return { verdict: 'suspicious', detail, link };
    return { verdict: 'safe', detail, link };
  },
};

export const urlscan = {
  name: 'urlscan.io',
  id: 'urlscan',
  enabled: (env) => Boolean(env.URLSCAN_API_KEY),
  /** Submits the URL to urlscan's sandbox browser. The verdict arrives later via result(). */
  async submit(url, { env, fetch }) {
    const res = await fetch('https://urlscan.io/api/v1/scan/', {
      method: 'POST',
      headers: { 'API-Key': env.URLSCAN_API_KEY, 'content-type': 'application/json' },
      body: JSON.stringify({ url, visibility: env.URLSCAN_VISIBILITY || 'unlisted' }),
    });
    if (!res.ok) throw new Error(`HTTP ${res.status}`);
    const data = await res.json();
    return { uuid: data.uuid, report: data.result };
  },
  async result(uuid, { fetch }) {
    if (!/^[0-9a-f-]{36}$/i.test(uuid)) throw new Error('bad uuid');
    const res = await fetch(`https://urlscan.io/api/v1/result/${uuid}/`);
    if (res.status === 404) return { status: 'pending' };
    if (!res.ok) throw new Error(`HTTP ${res.status}`);
    const data = await res.json();
    const o = data?.verdicts?.overall || {};
    const verdict = o.malicious ? 'dangerous' : (o.score || 0) > 0 ? 'suspicious' : 'safe';
    return {
      status: 'done',
      verdict,
      detail: [o.categories?.join(', '), o.brands?.map((b) => b.name || b).join(', ')].filter(Boolean).join(' · '),
      screenshot: `https://urlscan.io/screenshots/${uuid}.png`,
      report: `https://urlscan.io/result/${uuid}/`,
      finalUrl: data?.page?.url || null,
    };
  },
};

export const PROVIDERS = [safeBrowsing, virusTotal];

export async function runReputation(url, { env, fetch, providers = PROVIDERS }) {
  const active = providers.filter((p) => p.enabled(env));
  const results = await Promise.all(active.map(async (p) => {
    try {
      return { provider: p.name, ...(await p.check(url, { env, fetch })) };
    } catch (e) {
      return { provider: p.name, verdict: 'unknown', detail: `error: ${e.message}` };
    }
  }));
  return results;
}
