// Offline shell: the heuristics run fully offline once the app has been opened once.
const CACHE = 'link-guard-v3';
const SHELL = ['./', 'index.html', 'styles.css', 'app.js', 'manifest.webmanifest', 'icons/icon.svg',
  'core/extract.js', 'core/heuristics.js', 'core/brands.js', 'core/punycode.js', 'core/message.js', 'core/verdict.js', 'core/i18n.js', 'core/emergency.js'];

self.addEventListener('install', (e) => {
  e.waitUntil(caches.open(CACHE).then((c) => c.addAll(SHELL)).then(() => self.skipWaiting()));
});
self.addEventListener('activate', (e) => {
  e.waitUntil(caches.keys().then((keys) => Promise.all(keys.filter((k) => k !== CACHE).map((k) => caches.delete(k)))).then(() => self.clients.claim()));
});
self.addEventListener('fetch', (e) => {
  const url = new URL(e.request.url);
  // Android "Share → Link Guard" with a screenshot or text: park it in a cache, then open the app to scan it.
  if (e.request.method === 'POST' && url.pathname.endsWith('/share-target')) {
    e.respondWith((async () => {
      const form = await e.request.formData();
      const c = await caches.open('link-guard-share');
      const image = form.get('image');
      if (image && image.size) await c.put('shared-image', new Response(image, { headers: { 'content-type': image.type || 'image/png' } }));
      const text = ['title', 'text', 'url'].map((k) => form.get(k)).filter(Boolean).join('\n');
      if (text.trim()) await c.put('shared-text', new Response(text));
      return Response.redirect(new URL('./?shared=1', self.registration.scope).href, 303);
    })());
    return;
  }
  if (e.request.method !== 'GET' || url.origin !== location.origin || url.pathname.includes('/api/')) return;
  // Network first so updates land quickly; cache as offline fallback. Share-target URLs fall back to the shell.
  e.respondWith(
    fetch(e.request)
      .then((res) => { if (res.ok && !url.search) { const copy = res.clone(); caches.open(CACHE).then((c) => c.put(e.request, copy)); } return res; })
      .catch(() => caches.match(e.request, { ignoreSearch: true }).then((r) => r || caches.match('index.html')))
  );
});
