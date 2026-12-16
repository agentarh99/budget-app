// Offline cache for the app shell only. Budget data never passes through here:
// it lives encrypted in IndexedDB and the page has no network access (CSP connect-src 'none').
//
// Integrity: every file below has a pinned SHA-256 hash. On install the worker downloads each file
// fresh, checks it against its hash, and refuses to install (keeping the previous version) if any
// file has been altered. The hashes are written by scripts/stamp.py; do not edit them by hand.
const CACHE = 'vault-budget-v15';
const HASHES = {
  /*HASHES-START*/
  './': '05dfac81797f846e1947d5b431080b55d170c962aff2c13155840b79620499c9',
  './index.html': '05dfac81797f846e1947d5b431080b55d170c962aff2c13155840b79620499c9',
  './app.js': 'e4170c026880c88257e68cf4cea48c956f49d8a2ee3ec3134b993cdd5b29e5f8',
  './styles.css': '76b47e533896eee1da79aa18edf44d8a7b40a2ad9b2d680a4b92a0c698446bc6',
  './statements.js': 'f638239e70604d19b54cdd3e558988d17e37fca6021e2c912e2d9f8623b487e7',
  './manifest.webmanifest': '4cc88e4cefef968a48446978552968b9e0c5c51a749bbf4650493006137a0dce',
  './icon-192.png': '832d8a650e1c684a7eeb1809d0cd93cae53bcdd5af5fa8a865dd6daa2fd9b46c',
  './icon-512.png': '2aab2d027573965f191fac7c8b5fb1932d42a4e60164c8e8f2cab7d6bd38c248',
  './apple-touch-icon.png': '1217bde0099f42ee02c28918c9ec7719d3a94c2952174d66afdd01aab60d0531',
  './vendor/pdf.min.js': '44ec6f011027ee77791386b66c14876a5fc29e20bf0433c07c6726fff7212b72',
  './vendor/pdf.worker.min.js': 'bd88805178a26c729db8c0107a5b630cb900ec070f4d8c7529a3e45530afd41d',
  /*HASHES-END*/
};
// Response headers kept with cached files, so the host's security headers still apply offline.
const KEEP = ['Content-Type', 'Content-Security-Policy', 'X-Frame-Options', 'X-Content-Type-Options',
  'Referrer-Policy', 'Permissions-Policy', 'Cross-Origin-Opener-Policy', 'Cross-Origin-Resource-Policy'];
const hex = buf => [...new Uint8Array(buf)].map(b => b.toString(16).padStart(2, '0')).join('');
async function fetchVerified(path) {
  // Redirects are followed (some hosts send /index.html to /), but the final answer must come from
  // this origin: a sign-in page from an access gate or anything else fails the check and is not cached.
  const res = await fetch(path, {cache: 'reload', credentials: 'same-origin'});
  if (!res.ok || new URL(res.url).origin !== location.origin) throw new Error(`${path}: unexpected response`);
  const body = await res.arrayBuffer();
  const got = hex(await crypto.subtle.digest('SHA-256', body));
  if (got !== HASHES[path]) throw new Error(`${path}: integrity check failed`);
  const headers = new Headers();
  for (const h of KEEP) if (res.headers.has(h)) headers.set(h, res.headers.get(h));
  return new Response(body, {headers}); // fresh response: no redirect flag, security headers kept
}
self.addEventListener('install', e => e.waitUntil((async () => {
  const files = Object.keys(HASHES);
  const verified = await Promise.all(files.map(fetchVerified)); // any mismatch aborts the install
  const c = await caches.open(CACHE);
  await Promise.all(files.map((f, i) => c.put(f, verified[i])));
  await self.skipWaiting();
})()));
self.addEventListener('activate', e => e.waitUntil(caches.keys().then(ks =>
  Promise.all(ks.filter(k => k !== CACHE).map(k => caches.delete(k)))).then(() => self.clients.claim())));
self.addEventListener('fetch', e => {
  const u = new URL(e.request.url);
  if (e.request.method !== 'GET' || u.origin !== location.origin || u.pathname.startsWith('/api/')) return; // account API: always live, never cached
  e.respondWith(caches.match(e.request, {ignoreSearch: true}).then(r => r || fetch(e.request)));
});
