# حارس الروابط · Link Guard

> افحص أي رابط مشبوه قبل أن تفتحه: الصق الرابط أو الرسالة كاملة، أو الصق لقطة شاشة، وسيعطيك التطبيق حكماً واضحاً (آمن / مشبوه / خطير) مع الأسباب بالعربية. الرابط لا يُفتح على جهازك أبداً.

Link Guard is a responsive web app / PWA (phone and desktop, Arabic and English) that tells you whether a link is
**safe, suspicious or dangerous**, and *why*, without ever opening the link on your device.

## What it does

| Input | How |
|---|---|
| Paste a link | Analysed instantly, offline. |
| Paste a whole SMS / WhatsApp / e-mail | Every link is extracted (including defanged `hxxp://evil[.]com` and bare `absher-sa.com/login`), and the message text itself is scored for scam cues. |
| Screenshot | Paste (Ctrl+V), drag-and-drop or pick an image. Text is read **on the device** with Tesseract.js; the image is never uploaded. |
| Android "Share" | Installed as a PWA, Link Guard appears in the share sheet (Web Share Target), so you can share a suspicious message straight to it. |

### Layers of analysis

1. **Offline heuristics** (`public/core/`, runs in the browser and in Node)
   - Brand impersonation: lookalike domains (`paypa1.com`, `rnicrosoft`), homoglyph / punycode attacks (`pаypal.com` with a Cyrillic `а`),
     brand name in the wrong place (`paypal.com.secure-login.xyz`, `absher-sa.com`), right name with the wrong ending (`netflix.co`).
     The brand list is tuned for the Gulf region (Absher, Nafath, STC, Al Rajhi, SNB, Aramex, SMSA, SPL, Emirates NBD, etisalat…) plus global brands.
   - Structure: raw IP hosts, `user@host` tricks, excessive subdomains, odd ports, very long / heavily encoded URLs, open-redirect parameters.
   - Delivery: URL shorteners, cheap TLDs common in abuse, free hosting (netlify.app, pages.dev, github.io…).
   - Malware: direct downloads of `.apk`, `.exe`, `.scr`, `.msi`, archives…
   - Message context (Arabic + English): urgency, account-suspension threats, prizes, parcel / customs fees, payment, OTP / password requests.
2. **Scan server** (`server/`, optional)
   - Follows redirects **server-side** to reveal where short links really go. Only status codes and `Location` headers are read; page bodies are discarded.
     Every hop's DNS answer is checked so links can't reach private / internal addresses (SSRF guard).
   - Reputation lookups through pluggable providers: **Google Safe Browsing v4**, **VirusTotal v3**.
   - **urlscan.io sandbox**: the link is opened in urlscan's isolated cloud browser; the app shows its verdict and a screenshot of the page, so you can see the page without visiting it.
3. **Verdict** (`public/core/verdict.js`): score 0–100 → safe (< 25), suspicious (25–59), dangerous (≥ 60).
   A link is judged by its worst redirect hop, any threat-database hit raises the verdict, an official brand domain lowers it, and an un-followed short link is never called safe.

Without the server (for example hosted as static files) the app runs in **local mode**: heuristics only, fully offline after the first visit.

## How it compares, and what's new

| | Google Safe Browsing / browsers | VirusTotal / urlscan.io | Norton Genie, Bitdefender Scamio, Trend Micro ScamCheck | **Link Guard** |
|---|---|---|---|---|
| Checks before you click | only when you click | yes | yes | yes |
| Explains *why* in plain language | no | expert UI | partly (AI chat) | **yes, every rule explained, Arabic first** |
| Reads the whole message, not just the link | no | no | yes | **yes, with Arabic smishing patterns** |
| Screenshot input | no | no | yes (uploaded to vendor) | **yes, OCR stays on the device** |
| Works offline | no | no | no | **yes (heuristics)** |
| Sandbox screenshot of the page | no | urlscan only | no | **yes (urlscan.io)** |
| Gulf brands (Absher, Nafath, STC, Al Rajhi…) | generic | generic | generic | **built in** |
| Open source, self-hostable, keys stay yours | no | no | no | **yes** |

## Run it

Requires Node.js ≥ 20.12. No `npm install` needed: there are no runtime dependencies.

```bash
cp .env.example .env      # optional: add API keys
npm start                 # http://localhost:8080
npm test
```

Open the URL on a phone on the same network and choose "Add to Home screen" to install it.

### API keys (all optional)

| Variable | Service | Notes |
|---|---|---|
| `GSB_API_KEY` | [Google Safe Browsing](https://developers.google.com/safe-browsing/v4/get-started) | The v4 Lookup API is free for non-commercial use; commercial use needs Google Web Risk. |
| `VT_API_KEY` | [VirusTotal](https://www.virustotal.com/gui/my-apikey) | Free public key: 4 requests/minute, 500/day, non-commercial. |
| `URLSCAN_API_KEY` | [urlscan.io](https://urlscan.io/user/profile/) | `URLSCAN_VISIBILITY` defaults to `unlisted`. |

Keys stay on the server; the browser never sees them.

### Endpoints

- `GET /api/health` → which providers are configured
- `POST /api/scan` `{ "url": "…" }` → redirect chain, reputation results, sandbox submission
- `GET /api/sandbox/:uuid` → urlscan.io result (`pending` until ready)

Rate-limited to 30 scans per minute per IP.

## Adding a reputation provider

Append an object to `PROVIDERS` in `server/providers/index.js`:

```js
export const myProvider = {
  name: 'My Feed', id: 'myfeed',
  enabled: (env) => Boolean(env.MYFEED_KEY),
  async check(url, { env, fetch }) {
    // return { verdict: 'safe' | 'suspicious' | 'dangerous' | 'unknown', detail: '…' }
  },
};
```

## Project layout

```
public/            the PWA (served as static files)
  core/            analysis engine shared by browser, server and tests
  app.js           UI, OCR, share target
  sw.js            offline cache
server/            optional scan server (Node, no deps)
test/              node:test suites (npm test)
```

## Safety notes and limits

- The app never navigates to, fetches or renders the scanned link in your browser. Links are shown defanged (`hxxps://evil[.]com`) and are not clickable.
- Heuristics give false positives (e.g. a new legitimate shop on a `.shop` domain) and false negatives (a brand-new phishing site on a clean-looking domain). The threat databases and sandbox cover part of that gap.
- The server follows redirects with plain HTTP requests; JavaScript-based redirects are only visible through the urlscan.io sandbox.
- OCR uses the English model, which is enough for URLs; very small or blurry screenshots may need manual copying.

## Ideas for next steps

- Native wrappers (Capacitor) to read links straight from SMS on Android and add an iOS share extension.
- Community reporting: let users report confirmed scams to build a regional feed of Arabic smishing domains.
- Domain-age lookup (RDAP) so a domain registered yesterday raises the score.
- Browser extension that checks links on hover in search results.
