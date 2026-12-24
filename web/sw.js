// Minimal service worker: caches the app shell only. API calls are never cached.
const CACHE = 'envx-shell-v8';
const SHELL = ['./', 'index.html', 'theme.js', 'icons.js', 'scenes.js', 'core.js', 'nav.js', 'charts.js', 'help.js', 'qr.js', 'org.js', 'project.js', 'settings.js', 'connect.js', 'admin.js', 'server.js', 'account.js', 'app.js', 'style.css', 'icon.svg', 'sans.woff2', 'mono.woff2', 'art.webp'];
self.addEventListener('install', e => e.waitUntil(caches.open(CACHE).then(c => c.addAll(SHELL)).then(() => self.skipWaiting())));
self.addEventListener('activate', e => e.waitUntil(
  caches.keys().then(ks => Promise.all(ks.filter(k => k !== CACHE).map(k => caches.delete(k)))).then(() => self.clients.claim())));
self.addEventListener('fetch', e => {
  const u = new URL(e.request.url);
  if (e.request.method !== 'GET' || u.origin !== location.origin || /^\/(api|oauth|mcp|\.well-known)(\/|$)/.test(u.pathname)) return;
  const kept = () => caches.match(e.request);
  e.respondWith(fetch(e.request).then(r => {
    if (r.status > 501) return kept().then(c => c || r); // the server is restarting behind its proxy: open the app, it says so and waits
    if (r.ok) { const copy = r.clone(); caches.open(CACHE).then(c => c.put(e.request, copy)); }
    return r;
  }).catch(kept));
});
