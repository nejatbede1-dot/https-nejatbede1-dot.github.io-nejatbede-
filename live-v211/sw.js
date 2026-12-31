// Service worker for نجات بده.
//
// The app is a single HTML document, so the shell is small: the document, the
// manifest and the icons. Bump VERSION on every release - the cache name carries
// it, and activate deletes every cache that does not match, which is what makes
// an update replace the old shell instead of serving it forever.
const VERSION = 'v340.0';
const CACHE_NAME = `nejat-bede-${VERSION}`;
const SHELL = [
  '/', '/index.html', '/qrcode.min.js', '/manifest.json', '/icons/icon-192.png', '/icons/icon-512.png',
  '/i18n/en.json', '/i18n/ar.json', '/i18n/fr.json', '/i18n/de.json', '/i18n/tr.json',
  '/i18n/es.json', '/i18n/ru.json', '/i18n/zh-CN.json', '/i18n/hi.json', '/i18n/id.json'
];

self.addEventListener('install', (event) => {
  event.waitUntil(
    caches.open(CACHE_NAME)
      .then((cache) => cache.addAll(SHELL))
      .then(() => self.skipWaiting())
  );
});

// Announce the new build to every window this worker controls. Without this the
// page keeps running the shell it was opened with and never learns an update
// already landed.
const announceUpdate = () => {
  if (!self.clients || typeof self.clients.matchAll !== 'function') return Promise.resolve();
  return self.clients.matchAll({ type: 'window', includeUncontrolled: true }).then((clients) => {
    clients.forEach((client) => client.postMessage({ type: 'NEJAT_UPDATE_READY', version: VERSION }));
  });
};

self.addEventListener('activate', (event) => {
  event.waitUntil(
    caches.keys()
      .then((keys) => Promise.all(keys.filter((key) => key !== CACHE_NAME).map((key) => caches.delete(key))))
      .then(() => self.clients.claim())
      .then(() => announceUpdate())
  );
});

// Update channel: the page can ask which build controls it, and can accept a
// waiting worker without waiting for every tab to close.
self.addEventListener('message', (event) => {
  const data = (event && event.data) || {};
  if (data.type === 'NEJAT_SKIP_WAITING') {
    self.skipWaiting();
    return;
  }
  if (data.type === 'NEJAT_GET_VERSION' && event.source && typeof event.source.postMessage === 'function') {
    event.source.postMessage({ type: 'NEJAT_VERSION', version: VERSION });
  }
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
