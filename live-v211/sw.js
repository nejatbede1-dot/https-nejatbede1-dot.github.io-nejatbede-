// Service worker for نجات بده.
//
// The app is a single HTML document, so the shell is small: the document, the
// manifest and the icons. Bump VERSION on every release - the cache name carries
// it, and activate deletes every cache that does not match, which is what makes
// an update replace the old shell instead of serving it forever.
const VERSION = 'v211.1';
const CACHE_NAME = `nejat-bede-${VERSION}`;
const SHELL = ['/', '/index.html', '/manifest.json', '/icons/icon-192.png', '/icons/icon-512.png'];

self.addEventListener('install', (event) => {
  event.waitUntil(
    caches.open(CACHE_NAME)
      .then((cache) => cache.addAll(SHELL))
      .then(() => self.skipWaiting())
  );
});

self.addEventListener('activate', (event) => {
  event.waitUntil(
    caches.keys()
      .then((keys) => Promise.all(keys.filter((key) => key !== CACHE_NAME).map((key) => caches.delete(key))))
      .then(() => self.clients.claim())
  );
});

self.addEventListener('fetch', (event) => {
  const request = event.request;
  if (request.method !== 'GET') return;

  let url;
  try { url = new URL(request.url); } catch { return; }

  // /api/* is never cached and never intercepted: a cached session, order or
  // cart would be a correctness bug, not a speed win.
  if (url.origin !== self.location.origin) return;
  if (url.pathname === '/api' || url.pathname.startsWith('/api/')) return;

  // Navigations go to the network first so a deploy is picked up immediately,
  // and fall back to the cached document when the network is gone.
  if (request.mode === 'navigate') {
    event.respondWith(
      fetch(request).catch(() => caches.match('/index.html').then((cached) => cached || caches.match('/')))
    );
    return;
  }

  event.respondWith(
    caches.match(request).then((cached) => cached || fetch(request))
  );
});
