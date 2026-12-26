import { DatabaseSync } from 'node:sqlite';
import fs from 'node:fs';
import vm from 'node:vm';
import worker from './live-v211/index.js';

const root = new URL('./', import.meta.url);
const read = (path) => fs.readFileSync(new URL(path, root));

let assertions = 0;
const check = (condition, message) => {
  assertions += 1;
  if (!condition) throw Error(message);
};

const pngSize = (buffer) => {
  const signature = buffer.subarray(0, 8).toString('hex');
  if (signature !== '89504e470d0a1a0a') return null;
  return { width: buffer.readUInt32BE(16), height: buffer.readUInt32BE(20), bitDepth: buffer[24], colorType: buffer[25] };
};

// --- manifest -------------------------------------------------------------
const manifest = JSON.parse(read('live-v211/manifest.json').toString('utf8'));
check(manifest.name === 'نجات بده', 'the manifest name must be نجات بده');
check(manifest.short_name === 'نجات بده', 'the manifest short_name must be نجات بده');
check(manifest.start_url === '/', 'start_url must be /');
check(manifest.scope === '/', 'scope must be /');
check(manifest.display === 'standalone', 'display must be standalone');
check(manifest.orientation === 'portrait', 'orientation must be portrait');
check(manifest.background_color === '#ffffff', 'background_color must be #ffffff');
check(manifest.theme_color === '#0f172a', 'theme_color must be #0f172a');
check(manifest.lang === 'fa', 'lang must be fa');
check(manifest.dir === 'rtl', 'dir must be rtl');
check(Array.isArray(manifest.icons) && manifest.icons.length === 2, 'the manifest must declare two icons');
for (const size of [192, 512]) {
  const icon = manifest.icons.find((entry) => entry.sizes === `${size}x${size}`);
  check(Boolean(icon), `an icon must be declared for ${size}x${size}`);
  check(icon.type === 'image/png', `the ${size} icon must be a png`);
  check(String(icon.purpose || '').split(' ').includes('maskable'), `the ${size} icon must be maskable`);
  const file = new URL(`live-v211${icon.src}`, root);
  check(fs.existsSync(file), `${icon.src} must exist`);
  const size_ = pngSize(fs.readFileSync(file));
  check(size_ && size_.width === size && size_.height === size, `${icon.src} must really be ${size}x${size}`);
}

// --- the worker serves both assets with the right type --------------------
const assets = new Map([
  ['/manifest.json', read('live-v211/manifest.json')],
  ['/sw.js', read('live-v211/sw.js')]
]);
const assetEnv = {
  CURSOR_SECRET: 'pwa-test-secret-0123456789abcdefgh',
  ASSETS: {
    async fetch(request) {
      const path = new URL(request.url).pathname;
      // The assets layer labels everything by extension; the worker must override.
      if (!assets.has(path)) return new Response('not found', { status: 404, headers: { 'Content-Type': 'text/plain' } });
      return new Response(assets.get(path), { status: 200, headers: { 'Content-Type': 'text/plain' } });
    }
  }
};

const get = (path, init = {}) => worker.fetch(new Request(`https://nejatbede.ir${path}`, init), assetEnv);

let response = await get('/manifest.json');
check(response.status === 200, 'the manifest must be served');
check(response.headers.get('Content-Type') === 'application/manifest+json; charset=utf-8', 'the manifest must be served as application/manifest+json');
check(response.headers.get('Cache-Control') === 'no-cache', 'the manifest must not be cached by the edge');
check(JSON.parse(await response.text()).name === 'نجات بده', 'the served manifest must be the real manifest');

response = await get('/sw.js');
check(response.status === 200, 'the service worker must be served');
check(response.headers.get('Content-Type') === 'application/javascript; charset=utf-8', 'the service worker must be served as application/javascript');
check(response.headers.get('Cache-Control') === 'no-cache', 'the service worker must never be edge-cached');
check((await response.text()).includes('nejat-bede-'), 'the served worker must be the real worker');

response = await get('/sw.js', { method: 'HEAD' });
check(response.status === 200 && response.headers.get('Content-Type').startsWith('application/javascript'), 'HEAD must carry the type too');

response = await worker.fetch(new Request('https://nejatbede.ir/sw.js'), { CURSOR_SECRET: assetEnv.CURSOR_SECRET });
check(response.status === 503 && (await response.json()).error === 'asset_not_available', 'a missing ASSETS binding must be reported, not crash');

response = await worker.fetch(new Request('https://nejatbede.ir/sw.js'), {
  CURSOR_SECRET: assetEnv.CURSOR_SECRET,
  ASSETS: { fetch: async () => new Response('gone', { status: 404 }) }
});
check(response.status === 404 && (await response.json()).error === 'asset_not_found', 'a missing asset must be 404');

// --- index.html -----------------------------------------------------------
const html = read('live-v211/index.html').toString('utf8');
const head = html.slice(0, html.indexOf('</head>'));
check(head.includes('<link rel="manifest" href="/manifest.json">'), 'index.html must link the manifest');
check(head.includes('<meta name="theme-color" content="#0f172a">'), 'index.html must set theme-color');
check(head.includes('<link rel="apple-touch-icon" sizes="180x180" href="/icons/apple-touch-icon.png">'), 'index.html must set the apple touch icon');
check(head.includes('<link rel="icon" href="/icons/favicon.svg" type="image/svg+xml">'), 'index.html must set the svg favicon');
check(head.includes('<link rel="icon" href="/icons/favicon-32.png" sizes="32x32" type="image/png">'), 'index.html must set a png favicon fallback');
const installUi = html.slice(html.indexOf('id="installFab"'));
check(installUi.length > 0, 'index.html must render an install button');
check(html.includes('id="installBanner"'), 'the install entry must be a banner the page layout owns');
check(/<\/header>\s*<div id="installBanner"/.test(html), 'the install banner must sit right under the header, not float over content');
check(installUi.includes('>نصب کن<'), 'the install button must be labelled نصب کن');
check(installUi.includes("'beforeinstallprompt'"), 'the install button must use the browser prompt when the browser offers one');
check(installUi.includes("'appinstalled'"), 'an installed app must drop the install button');
check(installUi.includes('افزودن به صفحهٔ خانه'), 'iOS users must be shown the add-to-home-screen step');
check(installUi.includes('باز کردن در مرورگر'), 'in-app browsers must be told to reopen the site in a browser');
check(installUi.includes('display-mode: standalone'), 'the button must hide itself when already installed');
for (const [file, size] of [['/icons/favicon-32.png', 32], ['/icons/apple-touch-icon.png', 180]]) {
  const iconPath = new URL(`live-v211${file}`, root);
  check(fs.existsSync(iconPath), `${file} must exist`);
  const png = fs.readFileSync(iconPath);
  check(png.readUInt32BE(16) === size && png.readUInt32BE(20) === size, `${file} must really be ${size}x${size}`);
}
check(fs.readFileSync(new URL('live-v211/icons/favicon.svg', root), 'utf8').includes('#176b3a'), 'the favicon must use the brand green');
check(head.includes('<meta name="apple-mobile-web-app-capable" content="yes">'), 'index.html must set apple-mobile-web-app-capable');
check(head.includes('<meta name="apple-mobile-web-app-status-bar-style" content="black-translucent">'), 'index.html must set the status bar style');
check(head.includes('<meta name="apple-mobile-web-app-title" content="نجات بده">'), 'index.html must set the home screen title');

// The registration lives in its own block; later blocks (the update checker) are
// allowed to follow it, so the block is selected by content, not by position.
const registrationScript = html
  .split('<script>')
  .find((block) => block.includes("navigator.serviceWorker.register('/sw.js')")) || '';
check(registrationScript.includes("navigator.serviceWorker.register('/sw.js')"), 'index.html must register the service worker');
check(registrationScript.includes("'serviceWorker' in navigator"), 'registration must be feature-detected');
check(registrationScript.includes("config.environment === 'production'"), 'registration must be gated on the production environment');
check(registrationScript.indexOf("config.environment === 'production'") < registrationScript.indexOf("register('/sw.js')"),
  'the production check must guard the registration, not follow it');
check(html.includes('/api/health/config'), 'the gate must ask the worker for its environment');

// --- the service worker, executed ----------------------------------------
const swSource = read('live-v211/sw.js').toString('utf8');
check(/const VERSION = '[^']+';/.test(swSource), 'the worker must declare a cache version');
check(/nejat-bede-\$\{VERSION\}/.test(swSource), 'the cache name must include the version');

const stores = new Map();
// The Cache API matches on absolute URLs; keying by pathname keeps the stubs
// comparable with the relative shell list the worker precaches.
const cacheKey = (value) => {
  const raw = typeof value === 'string' ? value : value.url;
  try { return new URL(raw, 'https://nejatbede.ir').pathname; } catch { return raw; }
};
const makeCache = (store) => ({
  async addAll(urls) { for (const url of urls) store.set(cacheKey(url), { url, from: 'cache' }); },
  async put(request, response) { store.set(cacheKey(request), response); },
  async match(request) { return store.get(cacheKey(request)); }
});
const caches = {
  async open(name) {
    if (!stores.has(name)) stores.set(name, new Map());
    return makeCache(stores.get(name));
  },
  async keys() { return [...stores.keys()]; },
  async delete(name) { return stores.delete(name); },
  async match(request) {
    for (const store of stores.values()) {
      const hit = store.get(cacheKey(request));
      if (hit) return hit;
    }
    return undefined;
  }
};

let networkUp = true;
const networkCalls = [];
const fetchStub = async (request) => {
  networkCalls.push(request.url || request);
  if (!networkUp) throw new Error('offline');
  return { url: request.url || request, from: 'network' };
};

const listeners = new Map();
let skipWaitingCalled = false;
let claimCalled = false;
const self = {
  location: { origin: 'https://nejatbede.ir' },
  addEventListener(type, handler) { listeners.set(type, [...(listeners.get(type) || []), handler]); },
  async skipWaiting() { skipWaitingCalled = true; },
  clients: { async claim() { claimCalled = true; } }
};

vm.runInContext(swSource, vm.createContext({ self, caches, fetch: fetchStub, URL, console }), { filename: 'sw.js' });
check(['install', 'activate', 'fetch'].every((type) => listeners.has(type)), 'the worker must listen for install, activate and fetch');

const dispatch = async (type, event = {}) => {
  const waits = [];
  let responded = null;
  for (const handler of listeners.get(type) || []) {
    handler({ ...event, waitUntil: (promise) => waits.push(promise), respondWith: (promise) => { responded = promise; } });
  }
  await Promise.all(waits);
  return { responded, waits };
};

await dispatch('install');
const currentCache = [...stores.keys()][0];
check(stores.size === 1 && /^nejat-bede-/.test(currentCache), 'install must create the versioned cache');
const shell = [...stores.get(currentCache).keys()];
check(shell.includes('/') && shell.includes('/index.html'), 'install must precache the app shell');
check(shell.includes('/manifest.json') && shell.includes('/icons/icon-192.png'), 'install must precache the manifest and icons');
check(skipWaitingCalled, 'install must take over immediately');

// A previous version must not survive the update.
stores.set('nejat-bede-v1.0', new Map([['/', { url: '/', from: 'cache' }]]));
await dispatch('activate');
check(!stores.has('nejat-bede-v1.0'), 'activate must delete an older cache');
check(stores.has(currentCache), 'activate must keep the current cache');
check(claimCalled, 'activate must claim the open clients');

// /api/* is never intercepted and never cached.
for (const path of ['/api/orders', '/api/health', '/api/cart', '/api/coupons/validate']) {
  const { responded, waits } = await dispatch('fetch', { request: { method: 'GET', url: `https://nejatbede.ir${path}`, mode: 'cors' } });
  check(responded === null && waits.length === 0, `${path} must not be intercepted by the service worker`);
}
const { responded: postResponded } = await dispatch('fetch', { request: { method: 'POST', url: 'https://nejatbede.ir/api/orders', mode: 'cors' } });
check(postResponded === null, 'a POST must not be intercepted');
check(!networkCalls.some((url) => String(url).includes('/api/')), 'the service worker must never touch the network for /api/*');
check([...stores.values()].every((store) => ![...store.keys()].some((key) => String(key).includes('/api/'))), 'no /api/* response may be stored');

// Static assets come from the cache; navigations prefer the network.
let { responded } = await dispatch('fetch', { request: { method: 'GET', url: 'https://nejatbede.ir/icons/icon-192.png', mode: 'no-cors' } });
check((await responded).from === 'cache', 'a cached asset must be served from the cache');
({ responded } = await dispatch('fetch', { request: { method: 'GET', url: 'https://nejatbede.ir/', mode: 'navigate' } }));
check((await responded).from === 'network', 'an online navigation must go to the network first');

networkUp = false;
({ responded } = await dispatch('fetch', { request: { method: 'GET', url: 'https://nejatbede.ir/', mode: 'navigate' } }));
const offline = await responded;
check(offline && String(offline.url).includes('index.html'), 'an offline navigation must fall back to the cached shell');
networkUp = true;

const before = networkCalls.length;
({ responded } = await dispatch('fetch', { request: { method: 'GET', url: 'https://cdn.example.com/lib.js', mode: 'no-cors' } }));
check(responded === null && networkCalls.length === before, 'a cross-origin request must be left to the browser');

// --- the assets pipeline must publish all of it --------------------------
const assetsIgnore = fs.existsSync(new URL('live-v211/.assetsignore', root))
  ? read('live-v211/.assetsignore').toString('utf8').split('\n').map((line) => line.trim()).filter((line) => line && !line.startsWith('#'))
  : [];
for (const path of ['manifest.json', 'sw.js', 'icons/']) {
  check(!assetsIgnore.includes(path) && !assetsIgnore.includes(path.replace(/\/$/, '')), `${path} must not be excluded from the assets bundle`);
}
for (const config of ['worker/wrangler.toml', 'worker/wrangler.staging.toml', 'worker/wrangler.production.toml']) {
  const toml = read(config).toString('utf8');
  check(toml.includes('run_worker_first = ["/api/*", "/manifest.json", "/sw.js"]'), `${config} must route the PWA assets through the worker`);
}

console.log(`PWA manifest + service worker tests: PASS (${assertions} assertions)`);
