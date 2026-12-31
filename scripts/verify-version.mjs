// Verify that every layer of the release agrees on one version.
//
// The update system only works if the version a client is told about, the
// version the Worker reports, the service-worker cache name and the document
// that gets served are the same string. This script is the gate: a release that
// bumps some layers and forgets others never reaches production.
//
// Usage: node scripts/verify-version.mjs
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const fail = (message) => {
  console.error(`ERROR: ${message}`);
  process.exit(2);
};
const read = (rel) => fs.readFileSync(path.join(root, rel), 'utf8');

const pkg = JSON.parse(read('package.json'));
if (!/^0\.0\.\d+$/.test(pkg.version)) fail(`package.json version is not in the release format: ${pkg.version}`);
const release = `v${pkg.version.split('.')[2]}`;
const expectedSw = process.env.RELEASE_VERSION?.trim() || release;
if (expectedSw !== release) fail(`RELEASE_VERSION (${expectedSw}) does not match package.json (${release})`);

const checks = [];
const expect = (label, actual, wanted) => {
  checks.push(label);
  if (actual !== wanted) fail(`${label}: expected ${wanted}, found ${actual ?? 'nothing'}`);
};

// --- Worker: what the server says it is ----------------------------------
const worker = read('live-v211/index.js');
expect('worker RELEASE_VERSION', worker.match(/(?:const|var) RELEASE_VERSION = ['"]([^'"]+)['"]/)?.[1], release);
const swRelease = worker.match(/(?:const|var) SW_RELEASE = ['"]([^'"]+)['"]/)?.[1];
if (!swRelease || !/^v\d+\.\d+$/.test(swRelease)) fail(`worker SW_RELEASE is malformed: ${swRelease}`);
if (!swRelease.startsWith(release)) fail(`worker SW_RELEASE (${swRelease}) does not belong to ${release}`);
expect('worker RELEASE_DATE', /^\d{4}-\d{2}-\d{2}$/.test(worker.match(/(?:const|var) RELEASE_DATE = ['"]([^'"]+)['"]/)?.[1] || '') ? 'set' : '', 'set');
if (!/url\.pathname === ['"]\/api\/version['"]/.test(worker)) fail('the worker must expose /api/version');
if (!worker.includes('version: RELEASE_VERSION')) fail('/api/health must report RELEASE_VERSION');
if (/version: ['"]v\d+['"],/.test(worker)) fail('a hardcoded version literal is still present in the worker');

// --- Service worker: the cache name that decides what survives ------------
expect('service worker VERSION', read('live-v211/sw.js').match(/const VERSION = '([^']+)'/)?.[1], swRelease);

// --- Manifest: the installed app carries the release it was built for ------
expect('manifest.json version', JSON.parse(read('live-v211/manifest.json')).version, release);

// --- Document: the build a rendered tab claims ----------------------------
const html = read('live-v211/index.html');
expect('index.html title', html.match(/<title>نجات بده \| مشتری و فروشنده \| (v\d+)<\/title>/)?.[1], release);
expect('index.html NEJAT_RELEASE', html.match(/window\.NEJAT_RELEASE=\{version:'([^']+)'/)?.[1], release);
expect('index.html NEJAT_RELEASE.swVersion', html.match(/window\.NEJAT_RELEASE=\{version:'[^']+',swVersion:'([^']+)'\}/)?.[1], swRelease);
expect('index.html buildVersion chip', html.match(/<span id="buildVersion">([^<]+)<\/span>/)?.[1], release);
if (!html.includes("fetch('/api/version'")) fail('the document must check /api/version for a newer build');
if (!html.includes('id="updateBar"')) fail('the document must render the update banner');

// --- Test contract --------------------------------------------------------
expect('test.mjs health version contract', read('test.mjs').match(/j\.version!=='([^']+)'/)?.[1], release);

// --- Verification scripts' defaults --------------------------------------
for (const script of [
  'scripts/verify-release.mjs',
  'scripts/verify-artifact.mjs',
  'scripts/create-release-manifest.mjs',
  'scripts/verify-manifest.mjs',
  'scripts/verify-reproducibility.mjs'
]) {
  expect(`${script} default release`, read(script).match(/process\.env\.RELEASE_VERSION\?\.trim\(\)\s*\|\|\s*'([^']+)'/)?.[1], release);
}

// --- Packaging: one asset directory, one entry point ---------------------
for (const config of ['worker/wrangler.toml', 'worker/wrangler.staging.toml', 'worker/wrangler.production.toml']) {
  const toml = read(config);
  if (!/main = "\.\.\/live-v211\/index\.js"/.test(toml)) fail(`${config} must deploy live-v211/index.js`);
  if (!/directory = "\.\.\/live-v211"/.test(toml)) fail(`${config} must publish live-v211 as its assets directory`);
}

// --- Release manifest (when present) -------------------------------------
const manifestPath = path.join(root, 'RELEASE-MANIFEST.json');
if (fs.existsSync(manifestPath)) {
  const manifest = JSON.parse(fs.readFileSync(manifestPath, 'utf8'));
  expect('RELEASE-MANIFEST.json version', manifest.version, release);
}

console.log(`Version verification: PASS (${release}; service worker ${swRelease}; ${checks.length} layers agree)`);
