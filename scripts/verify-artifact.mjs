import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const expected = process.env.RELEASE_VERSION?.trim() || 'v340';
function fail(message) { console.error(`ERROR: ${message}`); process.exit(2); }

const requiredFiles = [
  'README.md', 'package.json', 'test.mjs', 'test.integration.mjs', 'test.monitoring.mjs', 'test.cart.mjs', 'test.coupons.mjs', 'test.classifieds.mjs', 'test.pwa.mjs', 'test.update.mjs', 'test.settings.mjs', 'test.seed.mjs', 'test.payouts.mjs', 'scripts/seed-official-posts.mjs','scripts/repair-production-migrations.mjs', 'UPDATES.md',
  'live-v211/index.js', 'live-v211/index.html', 'live-v211/manifest.json', 'live-v211/sw.js', 'live-v211/icons/icon-192.png', 'live-v211/icons/icon-512.png','live-v211/core/password.js','live-v211/core/crypto.js','live-v211/core/http.js','live-v211/core/gateway.js','live-v211/core/des3.js','live-v211/core/des3.js','live-v211/core/gateway.js','live-v211/core/des3.js','live-v211/core/des3.js', 'worker/wrangler.toml', 'shared/monitoring.js',
  'migrations/0001_live_baseline.sql', 'migrations/0002_error_events.sql', 'migrations/0003_cart.sql', 'migrations/0004_coupons.sql', 'migrations/0005_classifieds_moderation.sql', 'migrations/0013_social_reply_notifications.sql', 'migrations/0014_social_comment_likes_and_mentions.sql', 'migrations/0015_social_user_reports_and_mutes.sql', 'migrations/0016_post_search_fts.sql', 'migrations/0017_comment_search_fts.sql', 'migrations/0018_comment_reports.sql', 'migrations/0019_notification_preferences.sql', 'migrations/0020_post_pins.sql',
  'scripts/prepare-staging.mjs', 'scripts/deploy-staging.mjs', 'scripts/prepare-production.mjs', 'scripts/deploy-production.mjs',
  'scripts/verify-migrations.mjs', 'scripts/verify-release.mjs', 'scripts/verify-artifact.mjs', 'scripts/create-release-manifest.mjs', 'scripts/verify-manifest.mjs', 'scripts/verify-reproducibility.mjs', 'scripts/verify-version.mjs', 'scripts/smoke-browser.mjs', 'scripts/bump-version.mjs'
];
for (const rel of requiredFiles) {
  const p = path.join(root, rel);
  if (!fs.existsSync(p) || (fs.statSync(p).isFile() && fs.statSync(p).size === 0)) fail(`Required artifact missing or empty: ${rel}`);
}
const forbidden = ['worker/wrangler.staging.toml', 'worker/wrangler.production.toml', '.env', '.env.local', '.dev.vars', 'RELEASE-MANIFEST.json'];
const allowStagingConfigForDeploy = process.env.ARTIFACT_CHECK_ALLOW_STAGING === '1';
const allowProductionConfigForDryRun = process.env.ARTIFACT_CHECK_ALLOW_PRODUCTION === '1';
const allowManifestForDeploy = process.env.ARTIFACT_CHECK_ALLOW_MANIFEST === '1';
for (const rel of forbidden) {
  if (rel === 'worker/wrangler.staging.toml' && allowStagingConfigForDeploy) continue;
  if (rel === 'worker/wrangler.production.toml' && allowProductionConfigForDryRun) continue;
  if (rel === 'RELEASE-MANIFEST.json' && allowManifestForDeploy) continue;
  if (fs.existsSync(path.join(root, rel))) fail(`Sensitive/generated file must not be packaged: ${rel}`);
}
const source = fs.readFileSync(path.join(root, 'live-v211/index.js'), 'utf8');
// The Worker keeps one release constant and reports it from /api/health and
// /api/version; an inline literal would drift from the rest of the release.
if (!new RegExp(`(?:const|var) RELEASE_VERSION = ['"]${expected}['"]`).test(source)) fail(`Worker version mismatch: expected ${expected}.`);
const test = fs.readFileSync(path.join(root, 'test.mjs'), 'utf8');
if (!test.includes(`j.version!=='${expected}'`) && !test.includes(`j.version!=="${expected}"`)) fail(`Contract test version mismatch: expected ${expected}.`);
const pkg = JSON.parse(fs.readFileSync(path.join(root, 'package.json'), 'utf8'));
if (pkg.name !== 'nejat-bede-cloudflare' || pkg.private !== true) fail('package.json release metadata is invalid.');
console.log(`Artifact verification: PASS (${expected}; ${requiredFiles.length} required files; sensitive staging files absent)`);
