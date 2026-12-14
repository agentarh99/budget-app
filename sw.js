// Offline cache for the app shell only. Budget data never passes through here:
// it lives encrypted in IndexedDB and the page has no network access (CSP connect-src 'none').
const CACHE = 'vault-budget-v10';
const FILES = ['./', './index.html', './app.js', './styles.css', './manifest.webmanifest',
  './icon-192.png', './icon-512.png', './apple-touch-icon.png', './statements.js',
  './vendor/pdf.min.js', './vendor/pdf.worker.min.js'];
self.addEventListener('install', e => e.waitUntil(caches.open(CACHE).then(c => c.addAll(FILES)).then(() => self.skipWaiting())));
self.addEventListener('activate', e => e.waitUntil(caches.keys().then(ks =>
  Promise.all(ks.filter(k => k !== CACHE).map(k => caches.delete(k)))).then(() => self.clients.claim())));
self.addEventListener('fetch', e => {
  if (e.request.method !== 'GET' || new URL(e.request.url).origin !== location.origin) return;
  e.respondWith(caches.match(e.request, {ignoreSearch: true}).then(r => r || fetch(e.request)));
});
