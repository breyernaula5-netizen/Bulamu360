/* Bulamu360 app service worker: lets the site install as a phone app and open when the network is weak.
   Pages: network first (always fresh when online), cached copy when offline.
   Images, styles and scripts from this site: served from cache and refreshed in the background.
   Never caches accounts, payments, plans, admin or any API call. */
const VERSION = 'b360-v2';
const SHELL = ['/', '/app', '/site.webmanifest', '/bulamu360-logo.png', '/favicon-192.png', '/favicon-512.png'];
const NEVER = /^\/(api|admin|plan|member|followup|tracker)(\/|$)/;

self.addEventListener('install', event => {
  event.waitUntil(caches.open(VERSION).then(c => c.addAll(SHELL)).catch(() => {}).then(() => self.skipWaiting()));
});
self.addEventListener('activate', event => {
  event.waitUntil(caches.keys().then(keys => Promise.all(keys.filter(k => k !== VERSION).map(k => caches.delete(k)))).then(() => self.clients.claim()));
});
self.addEventListener('fetch', event => {
  const req = event.request;
  if (req.method !== 'GET') return;
  const url = new URL(req.url);
  const sameOrigin = url.origin === self.location.origin;
  if (sameOrigin && NEVER.test(url.pathname)) return;
  if (req.mode === 'navigate') {
    event.respondWith(fetch(req).then(res => {
      if (res.ok && sameOrigin) { const copy = res.clone(); caches.open(VERSION).then(c => c.put(req, copy)); }
      return res;
    }).catch(() => caches.match(req).then(hit => hit || caches.match('/'))));
    return;
  }
  // Fonts and CDN files load directly: the site's security rules also apply inside the worker.
  if (!sameOrigin) return;
  const cacheable = /\.(png|jpe?g|webp|svg|ico|css|js|woff2?)$/i.test(url.pathname) && url.pathname !== '/sw.js';
  if (!cacheable) return;
  event.respondWith(caches.open(VERSION).then(cache => cache.match(req).then(hit => {
    const fresh = fetch(req).then(res => { if (res.ok || res.type === 'opaque') cache.put(req, res.clone()); return res; }).catch(() => hit);
    return hit || fresh;
  })));
});
