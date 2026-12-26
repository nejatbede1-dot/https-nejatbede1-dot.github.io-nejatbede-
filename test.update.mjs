// Contract tests for the update system.
//
// A release only reaches a visitor if the Worker publishes it, the document
// compares itself against it, and the service worker announces itself when it
// takes over. Each of the three is exercised here, plus the version agreement
// that scripts/verify-version.mjs enforces at build time.
import fs from 'node:fs';
import vm from 'node:vm';
import worker from './live-v211/index.js';

const root = new URL('./', import.meta.url);
const read = (path) => fs.readFileSync(new URL(path, root), 'utf8');

let assertions = 0;
const check = (condition, message) => {
  assertions += 1;
  if (!condition) throw Error(message);
};

const pkg = JSON.parse(read('package.json'));
const release = `v${pkg.version.split('.')[2]}`;
const swRelease = read('live-v211/sw.js').match(/const VERSION = '([^']+)'/)[1];
const html = read('live-v211/index.html');

// --- /api/version ---------------------------------------------------------
const assets = new Map([
  ['/manifest.json', read('live-v211/manifest.json')],
  ['/sw.js', read('live-v211/sw.js')],
  ['/index.html', html]
]);
const env = {
  ENVIRONMENT: 'production',
  CURSOR_SECRET: 'update-test-secret-0123456789abcdefgh',
  ALLOWED_ORIGINS: 'https://nejatbede.ir',
  ASSETS: {
    async fetch(request) {
      const path = new URL(request.url).pathname;
      if (!assets.has(path)) return new Response('not found', { status: 404 });
      return new Response(assets.get(path), { status: 200 });
    }
  }
};
const request = (path, init = {}) => worker.fetch(new Request(`https://nejatbede.ir${path}`, init), env);

let response = await request('/api/version');
check(response.status === 200, '/api/version must answer 200');
check(response.headers.get('Cache-Control') === 'no-store', '/api/version must never be cached');
const info = await response.json();
check(info.ok === true, '/api/version must report ok');
check(info.service === 'nejat-bede-api', '/api/version must name the service');
check(info.version === release, `/api/version must report ${release}`);
check(info.sw_version === swRelease, `/api/version must report the service worker version ${swRelease}`);
check(/^\d{4}-\d{2}-\d{2}$/.test(String(info.released_at)), '/api/version must report a release date');
check(info.environment === 'production', '/api/version must report the environment');
check(info.update && info.update.check_path === '/api/version', '/api/version must publish its own check path');
check(info.update.sw_path === '/sw.js', '/api/version must publish the service worker path');

// The document signature lets a tab detect that it outlived a deploy, so it has
// to be computed the same way on both sides: the text of every inline script.
const inlineScripts = (source) => [...source.matchAll(/<script(?![^>]*\bsrc=)[^>]*>([\s\S]*?)<\/script>/g)].map((match) => match[1]);
const { createHash } = await import('node:crypto');
const expectedSignature = createHash('sha256').update(inlineScripts(html).join('\u0000'), 'utf8').digest('hex').slice(0, 12);
check(/^[0-9a-f]{12}$/.test(String(info.page_signature)), '/api/version must publish a 12-hex document signature');
check(info.page_signature === expectedSignature, 'the document signature must hash the inline scripts of index.html');
check(inlineScripts(html).length === 39, `index.html must expose 39 inline scripts, found ${inlineScripts(html).length}`);
check(/window\.pageSignatureV1 = async function/.test(html), 'the page must be able to sign itself');
check(/script:not\(\[src\]\)/.test(html), 'the page must sign the same inline scripts the worker hashes');
check(/info\.page_signature/.test(html), 'the page must compare itself with the published signature');
check(/قدیمی‌تر از سرور/.test(html), 'a stale tab must be told it is stale');
check(html.includes('id="settingsPageSignature"') && html.includes('id="settingsServerSignature"'), 'the about page must show both signatures');
check(!/kv\('[^']*', '<span/.test(html), 'the signature rows must not go through kv(), which escapes its value');

response = await request('/api/version', { method: 'HEAD' });
check(response.status === 200, 'HEAD /api/version must answer 200');
check(response.headers.get('Cache-Control') === 'no-store', 'HEAD /api/version must not be cacheable');

response = await request('/api/version', { method: 'OPTIONS', headers: { Origin: 'https://nejatbede.ir' } });
check(response.status === 204, 'OPTIONS /api/version must be answered by CORS preflight');
check(response.headers.get('Access-Control-Allow-Methods').includes('GET'), 'preflight must allow GET');

// A broken configuration must not hide the deployed version: that is exactly the
// moment an operator needs to know what is running.
const brokenEnv = { ENVIRONMENT: 'production', ASSETS: env.ASSETS };
response = await worker.fetch(new Request('https://nejatbede.ir/api/version'), brokenEnv);
check(response.status === 200, '/api/version must answer even when configuration is incomplete');
check((await response.json()).version === release, 'the version must survive a configuration error');
response = await worker.fetch(new Request('https://nejatbede.ir/api/health'), brokenEnv);
check(response.status === 503, '/api/health must still report the configuration error');

// The health endpoint and the version endpoint may never disagree.
response = await request('/api/health');
const health = await response.json();
check(health.version === info.version, '/api/health and /api/version must agree');

// --- the document ---------------------------------------------------------
check(html.includes(`window.NEJAT_RELEASE={version:'${release}',swVersion:'${swRelease}'}`), 'the document must declare its build');
check(html.includes('<span id="buildVersion">'), 'the document must show the running build');
check(html.includes('id="updateBar"') && html.includes('id="updateReload"') && html.includes('id="updateLater"'), 'the update banner and its actions must exist');
check(html.includes("fetch('/api/version'"), 'the document must poll /api/version');
check(html.includes("cache: 'no-store'"), 'the version poll must bypass caches');
check(html.includes('setInterval(checkVersion'), 'the version poll must repeat while the tab stays open');
check(html.includes("addEventListener('visibilitychange'"), 'returning to the tab must re-check the version');
check(html.includes("caches.delete"), 'accepting an update must clear the cached shell first');
check(html.includes('location.reload'), 'accepting an update must reload the document');
check(html.includes('NEJAT_UPDATE_READY') && html.includes('controllerchange'), 'the document must react to a new service worker taking control');
check(html.includes("cache: 'no-store'"), 'the registration path must not reuse a cached config');
check(html.indexOf('id="updateBar"') < html.indexOf("fetch('/api/version'"), 'the banner must exist before the checker that shows it');

// --- the service worker ---------------------------------------------------
const listeners = new Map();
let skipWaitingCalled = false;
const posted = [];
const self = {
  location: { origin: 'https://nejatbede.ir' },
  addEventListener(type, handler) { listeners.set(type, [...(listeners.get(type) || []), handler]); },
  async skipWaiting() { skipWaitingCalled = true; },
  clients: {
    async claim() { return undefined; },
    async matchAll() { return [{ postMessage: (message) => posted.push(message) }]; }
  }
};
const stores = new Map();
const caches = {
  async open(name) { if (!stores.has(name)) stores.set(name, new Map()); return { async addAll() {}, async put() {}, async match() {} }; },
  async keys() { return [...stores.keys()]; },
  async delete(name) { return stores.delete(name); },
  async match() { return undefined; }
};
const swSource = read('live-v211/sw.js');
vm.runInContext(swSource, vm.createContext({ self, caches, fetch: async () => ({ from: 'network' }), URL, console }), { filename: 'sw.js' });
check([...listeners.keys()].includes('message'), 'the service worker must listen for messages from the page');

const dispatch = async (type, event = {}) => {
  const waits = [];
  for (const handler of listeners.get(type) || []) {
    handler({ ...event, waitUntil: (promise) => waits.push(promise), respondWith: () => {} });
  }
  await Promise.all(waits);
};

await dispatch('install');
const cacheName = [...stores.keys()][0];
check(cacheName === `nejat-bede-${swRelease}`, `the cache name must carry the release (${swRelease})`);

stores.set('nejat-bede-v0.1', new Map());
await dispatch('activate');
check(!stores.has('nejat-bede-v0.1'), 'activating a release must drop the previous cache');
check(posted.some((message) => message.type === 'NEJAT_UPDATE_READY' && message.version === swRelease),
  'activating a release must announce it to the open windows');

skipWaitingCalled = false;
await dispatch('message', { data: { type: 'NEJAT_SKIP_WAITING' } });
check(skipWaitingCalled, 'the page must be able to accept a waiting worker');

const replies = [];
await dispatch('message', { data: { type: 'NEJAT_GET_VERSION' }, source: { postMessage: (message) => replies.push(message) } });
check(replies.some((message) => message.type === 'NEJAT_VERSION' && message.version === swRelease),
  'asking the controller for its version must return the release');

await dispatch('message', { data: { type: 'SOMETHING_ELSE' }, source: { postMessage: (message) => replies.push(message) } });
check(replies.length === 1, 'an unknown message must be ignored');

console.log(`Update system tests: PASS (${assertions} assertions; release ${release}, service worker ${swRelease})`);
