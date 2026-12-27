#!/usr/bin/env node
// Opens the deployed page in a real browser and checks the pieces that unit
// tests cannot see: does the feed actually render, do the buttons exist, does
// rich text escape, does the page throw. Run after a deploy:
//   PRODUCTION_BASE_URL=https://nejatbede.ir npm run smoke:browser
// It needs playwright-core and a Chromium binary; both are resolved from the
// environment so the release gate stays browser-free.
const BASE_URL = (process.env.PRODUCTION_BASE_URL || process.argv[2] || 'https://nejatbede.ir').replace(/\/+$/, '');
const CHROMIUM = process.env.CHROMIUM_PATH || '/usr/bin/chromium';
const PLAYWRIGHT_CANDIDATES = [
  process.env.PLAYWRIGHT_CORE,
  'playwright-core',
  '/tmp/pw/node_modules/playwright-core/index.mjs'
].filter(Boolean);

const loadPlaywright = async () => {
  for (const candidate of PLAYWRIGHT_CANDIDATES) {
    try { return await import(candidate); } catch {}
  }
  return null;
};

const playwright = await loadPlaywright();
if (!playwright) {
  console.error('smoke:browser needs playwright-core (npm i -D playwright-core) and set PLAYWRIGHT_CORE if it lives elsewhere.');
  process.exit(2);
}

const results = [];
const check = (name, passed, detail = '') => results.push({ name, passed: Boolean(passed), detail });
const warnings = [];

const browser = await playwright.chromium.launch({ executablePath: CHROMIUM, args: ['--no-sandbox'] });
try {
  const page = await browser.newPage({ viewport: { width: 420, height: 900 } });
  page.on('pageerror', (error) => warnings.push(`pageerror: ${error.message.slice(0, 200)}`));
  page.on('console', (message) => {
    if (message.type() !== 'error') return;
    const text = message.text();
    // A guest asking for their own profile is a 401 by design.
    if (text.includes('401') || text.includes('Failed to load resource')) return;
    warnings.push(`console: ${text.slice(0, 200)}`);
  });
  const feedResponses = [];
  page.on('response', (response) => {
    if (response.url().includes('/api/social/feed')) feedResponses.push(response.status());
  });

  const version = await fetch(`${BASE_URL}/api/version`).then((response) => response.json()).catch(() => null);
  check('version endpoint answers', Boolean(version?.ok), version?.version || 'no response');

  await page.goto(`${BASE_URL}/`, { waitUntil: 'domcontentloaded', timeout: 45000 });
  check('page loads with a title', Boolean(await page.title()), await page.title());

  await page.waitForFunction(() => typeof window.showTab === 'function', null, { timeout: 30000 });
  const hooks = await page.evaluate(() => ['socialRichText', 'shareSocialPost', 'toggleSocialCommentLike', 'reportSocialUser',
    'toggleSocialMute', 'unmuteSocialUser', 'loadSocialMutes', 'loadAdminUserReports', 'resolveUserReport', 'openSocialPost',
    'runSocialCommentSearch', 'loadSocialFeed', 'reportSocialComment',
    'loadAdminCommentReports', 'resolveCommentReport',
    'loadSocialNotificationPrefs', 'saveSocialNotificationPrefs', 'toggleSocialPin'].map((name) => [name, typeof window[name]]));
  const missingHooks = hooks.filter(([, type]) => type !== 'function').map(([name]) => name);
  check('page actors exist', missingHooks.length === 0, missingHooks.join(', '));

  await page.evaluate(() => window.showTab('social'));
  await page.waitForTimeout(4000);

  const feed = await page.evaluate(() => ({
    cards: document.querySelectorAll('#socialFeed article[data-post-id]').length,
    empty: Boolean(document.querySelector('#socialFeed .empty')),
    notice: Boolean(document.querySelector('#socialFeed .notice')),
    moreVisible: Boolean(document.getElementById('socialMoreBtn') && !document.getElementById('socialMoreBtn').classList.contains('hidden')),
    cursor: typeof window.socialFeedCursor === 'string' ? window.socialFeedCursor : null,
    rtl: getComputedStyle(document.documentElement).direction,
    postLink: typeof window.socialPostLink === 'function'
  }));

  check('feed request succeeds', feedResponses.includes(200), `statuses: ${feedResponses.join(',')}`);
  check('feed shows cards or an honest empty note', feed.cards > 0 || feed.empty || feed.notice, `${feed.cards} cards`);
  check('load-more agrees with the cursor', feed.moreVisible === Boolean(feed.cursor), `visible=${feed.moreVisible} cursor=${Boolean(feed.cursor)}`);
  check('page direction is rtl', feed.rtl === 'rtl', feed.rtl);

  const rich = await page.evaluate(() => ({
    hashtag: window.socialRichText('سلام #نجات'),
    escaped: window.socialRichText('<img src=x onerror=alert(1)>'),
    mentioned: window.socialRichText('سلام @author جان'),
    email: window.socialRichText('نشانی a@b.com را بنویس'),
    bell: window.socialNotificationText({ kind: 'mention', actor_name: 'سارا' })
  }));
  check('hashtag becomes a search link', rich.hashtag.includes('searchSocialTag(') && rich.hashtag.includes('#نجات'), rich.hashtag.slice(0, 60));
  check('html in a post is escaped', !rich.escaped.includes('<img') && rich.escaped.includes('&lt;img'), rich.escaped.slice(0, 40));
  check('mention points at the profile', rich.mentioned.includes('openSocialProfile('), rich.mentioned.slice(0, 60));
  check('an email address is not mistaken for a mention', !rich.email.includes('openSocialProfile('), rich.email.slice(0, 60));
  check('bell text is a sentence', /\S/.test(rich.bell) && rich.bell.length > 4, rich.bell);

  const commentShelf = await page.evaluate(async () => {
    const box = document.getElementById('socialSearchComments');
    if (!box) return { missing: true };
    try { await window.runSocialCommentSearch('', 0); } catch (error) { return { threw: error.message }; }
    return { missing: false, cleared: box.innerHTML === '' };
  });
  check('comment shelf exists and clears quietly', !commentShelf.missing && commentShelf.cleared, JSON.stringify(commentShelf));

  check('no page errors', warnings.length === 0, warnings.join(' | '));
} finally {
  await browser.close();
}

for (const { name, passed, detail } of results) {
  console.log(`${passed ? 'PASS' : 'FAIL'} ${name}${detail ? ` :: ${detail}` : ''}`);
}
const failed = results.filter((result) => !result.passed);
console.log(`\nBrowser smoke ${failed.length ? 'FAIL' : 'PASS'} (${results.length - failed.length}/${results.length}) against ${BASE_URL}`);
if (failed.length) {
  console.error(`Failed: ${failed.map((result) => result.name).join(', ')}`);
  process.exit(1);
}
