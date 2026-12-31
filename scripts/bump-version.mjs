// Bump the release in every place a version lives.
//
// A release is spread over layers that cache independently: package.json (the
// release record), the Worker (what /api/health and /api/version report), the
// service worker (the cache name that decides whether an old shell survives),
// the HTML document (the build a rendered tab claims), the contract test and the
// verification scripts' defaults. Bumping them by hand is how a deploy ends up
// announcing v212 while serving v211 forever, so every edit happens here at once
// and scripts/verify-version.mjs refuses the release if any of them drifts.
//
// Usage: node scripts/bump-version.mjs 0.0.212 [--date 2026-12-25]
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const fail = (message) => {
  console.error(`ERROR: ${message}`);
  process.exit(2);
};

const args = process.argv.slice(2);
const version = (args[0] || '').trim();
if (!/^0\.0\.\d+$/.test(version)) fail('Usage: node scripts/bump-version.mjs 0.0.212 [--date YYYY-MM-DD]');
const dateFlag = args.indexOf('--date');
const date = dateFlag === -1 ? new Date().toISOString().slice(0, 10) : String(args[dateFlag + 1] || '').trim();
if (!/^\d{4}-\d{2}-\d{2}$/.test(date)) fail(`Invalid release date: ${date}`);

const release = `v${version.split('.')[2]}`;
const swRelease = `${release}.0`;

const read = (rel) => fs.readFileSync(path.join(root, rel), 'utf8');
const write = (rel, content) => fs.writeFileSync(path.join(root, rel), content);

function replaceIn(rel, pairs) {
  let content = read(rel);
  for (const [from, to] of pairs) {
    if (!content.includes(from)) fail(`${rel} does not contain the expected text: ${from.slice(0, 80)}`);
    content = content.split(from).join(to);
  }
  write(rel, content);
  console.log(`  updated ${rel}`);
}

console.log(`Bumping release to ${release} (package.json ${version}, service worker ${swRelease}, ${date})`);

replaceIn('package.json', [[`"version": "${JSON.parse(read('package.json')).version}"`, `"version": "${version}"`]]);

const workerPairs = [
  ['RELEASE_VERSION', release],
  ['SW_RELEASE', swRelease],
  ['RELEASE_DATE', date]
].map(([name, value]) => {
  const match = read('live-v211/index.js').match(new RegExp(`(?:const|var) ${name} = (['"])[^'"]+\\1`));
  if (!match) fail(`live-v211/index.js does not declare ${name}`);
  const quote = match[1];
  return [match[0], `${match[0].startsWith('var ') ? 'var' : 'const'} ${name} = ${quote}${value}${quote}`];
});
replaceIn('live-v211/index.js', workerPairs);

replaceIn('live-v211/manifest.json', [
  [`"version": "${JSON.parse(read('live-v211/manifest.json')).version}"`, `"version": "${release}"`]
]);

replaceIn('live-v211/sw.js', [
  [`const VERSION = '${read('live-v211/sw.js').match(/const VERSION = '([^']+)'/)[1]}';`, `const VERSION = '${swRelease}';`]
]);

const html = read('live-v211/index.html');
const htmlVersion = html.match(/window\.NEJAT_RELEASE=\{version:'([^']+)'/)?.[1];
const htmlSw = html.match(/window\.NEJAT_RELEASE=\{version:'[^']+',swVersion:'([^']+)'\}/)?.[1];
if (!htmlVersion || !htmlSw) fail('live-v211/index.html does not declare window.NEJAT_RELEASE');
replaceIn('live-v211/index.html', [
  [`<title>نجات بده | مشتری و فروشنده | ${htmlVersion}</title>`, `<title>نجات بده | مشتری و فروشنده | ${release}</title>`],
  [`window.NEJAT_RELEASE={version:'${htmlVersion}',swVersion:'${htmlSw}'}`, `window.NEJAT_RELEASE={version:'${release}',swVersion:'${swRelease}'}`],
  [`<span id="buildVersion">${htmlVersion}</span>`, `<span id="buildVersion">${release}</span>`]
]);

const testVersion = read('test.mjs').match(/j\.version!=='([^']+)'/)?.[1];
if (!testVersion) fail("test.mjs does not assert the health version contract");
replaceIn('test.mjs', [[`j.version!=='${testVersion}'`, `j.version!=='${release}'`]]);

for (const script of [
  'scripts/verify-release.mjs',
  'scripts/verify-artifact.mjs',
  'scripts/create-release-manifest.mjs',
  'scripts/verify-manifest.mjs',
  'scripts/verify-reproducibility.mjs'
]) {
  const current = read(script).match(/process\.env\.RELEASE_VERSION\?\.trim\(\)\s*\|\|\s*'([^']+)'/)?.[1];
  if (!current) fail(`${script} does not declare a RELEASE_VERSION default`);
  // Whitespace around || differs between scripts, so the default is replaced in
  // place rather than by matching a normalised literal.
  const updated = read(script).replace(
    /(process\.env\.RELEASE_VERSION\?\.trim\(\)\s*\|\|\s*')[^']+(')/,
    `$1${release}$2`
  );
  write(script, updated);
  console.log(`  updated ${script}`);
}

console.log(`Release bumped to ${release}. Next:
  node scripts/verify-version.mjs
  node scripts/create-release-manifest.mjs
  npm run release:check`);
