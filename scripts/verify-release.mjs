import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const expected = process.env.RELEASE_VERSION?.trim() || 'v339';
function fail(message) { console.error(`ERROR: ${message}`); process.exit(2); }
// The deployable entry point is whatever wrangler uploads, so it is read from the
// config instead of a path that has drifted into the archive.
const configPath = path.join(root,'worker','wrangler.toml');
if (!fs.existsSync(configPath)) fail('worker/wrangler.toml is missing.');
const mainMatch = fs.readFileSync(configPath,'utf8').match(/^main\s*=\s*"([^"]+)"/m);
if (!mainMatch) fail('worker/wrangler.toml does not declare a main entry point.');
const entry = path.resolve(path.dirname(configPath), mainMatch[1]);
for (const file of [entry, path.join(root,'migrations'), path.join(root,'package.json'), path.join(root,'scripts','create-release-manifest.mjs'), path.join(root,'scripts','verify-manifest.mjs'), path.join(root,'scripts','verify-version.mjs')]) if (!fs.existsSync(file)) fail(`Required release path is missing: ${file}`);
const pkg = JSON.parse(fs.readFileSync(path.join(root,'package.json'),'utf8'));
const versionFromRelease = `0.0.${expected.replace(/^v/, '')}`;
if (pkg.version !== versionFromRelease) fail(`package.json version must match the current release (${versionFromRelease}); found ${pkg.version}.`);
const source = fs.readFileSync(entry,'utf8');
if (!new RegExp(`(?:const|var) RELEASE_VERSION = ['"]${expected}['"]`).test(source)) fail(`Worker ${path.relative(root, entry)} does not declare expected release version ${expected}.`);
const dir=path.join(root,'migrations'); const files=fs.readdirSync(dir).filter(n=>/^\d+_[A-Za-z0-9._-]+\.sql$/.test(n)).sort((a,b)=>Number(a.split('_')[0])-Number(b.split('_')[0])||a.localeCompare(b));
if(!files.length) fail('No migrations found.');
for(let i=0;i<files.length;i++){const n=Number(files[i].split('_')[0]); if(n!==i+1) fail(`Migration sequence invalid at ${files[i]}.`); if(!fs.readFileSync(path.join(dir,files[i]),'utf8').trim()) fail(`Migration ${files[i]} is empty.`);}
console.log(`Release verification: PASS (${expected}; ${files.length} migrations)`);
