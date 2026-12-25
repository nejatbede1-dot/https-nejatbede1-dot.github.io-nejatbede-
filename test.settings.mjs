// Contract tests for the v213 settings hub, the guest session and dark mode.
//
// Three layers are covered: the pure settings core (executed exactly as it ships
// inside the document), the document/styling contract that the hub depends on,
// and the Worker route the hub uses to save a profile. The core is DOM-free so
// it can be run here instead of only being exercised in a browser.
import { DatabaseSync } from 'node:sqlite';
import fs from 'node:fs';
import vm from 'node:vm';
import worker from './live-v211/index.js';

const root = new URL('./', import.meta.url);
const read = (path) => fs.readFileSync(new URL(path, root), 'utf8');
const html = read('live-v211/index.html');

let assertions = 0;
const check = (condition, message) => {
  assertions += 1;
  if (!condition) throw Error(message);
};

// --- the settings core, executed as it ships ------------------------------
const coreBlock = html.match(/<script id="settingsCore">([\s\S]*?)<\/script>/);
check(Boolean(coreBlock), 'index.html must ship the settings core block');
const coreContext = vm.createContext({});
vm.runInContext(coreBlock[1], coreContext, { filename: 'settings-core.js' });
const CORE = coreContext.NEJAT_SETTINGS_CORE;
check(Boolean(CORE) && typeof CORE === 'object', 'the core must publish NEJAT_SETTINGS_CORE');

check(CORE.THEME_KEY === 'nejatThemeV1', 'the theme preference key must be stable');
check(CORE.GUEST_KEY === 'nejatGuestSessionV1', 'the guest session key must be stable');
check(CORE.FONT_KEY === 'nejatFontScaleV1', 'the font scale key must be stable');
check(CORE.NOTIFICATION_KEY === 'nejatNotificationSettingsV1', 'the notification prefs key must be the one the notification panel already reads');
check(JSON.stringify(CORE.THEMES) === JSON.stringify(['light', 'dark', 'system']), 'the theme modes must be light, dark and system');
check(JSON.stringify(CORE.FONT_SCALES) === JSON.stringify([90, 100, 110, 120]), 'the font scales must be the four supported steps');

check(CORE.GROUPS.length === 4, 'the hub must group its rows like a settings list');
check(new Set(CORE.GROUPS.map((group) => group.key)).size === CORE.GROUPS.length, 'group keys must be unique');
check(CORE.GROUPS.every((group) => CORE.pagesForGroup(group.key).length > 0), 'every group must hold at least one row');
check(CORE.PAGES.length === 7, 'the hub must expose seven sub-pages');
check(new Set(CORE.PAGES.map((page) => page.key)).size === CORE.PAGES.length, 'sub-page keys must be unique');
check(CORE.PAGES.every((page) => CORE.GROUPS.some((group) => group.key === page.group)), 'every sub-page must belong to a declared group');
check(CORE.PAGES.every((page) => Boolean(page.title && page.icon && page.summary)), 'every sub-page needs a title, an icon and a summary');
const requiredPages = ['account', 'login', 'privacy', 'security', 'notifications', 'appearance', 'about'];
check(requiredPages.every((key) => Boolean(CORE.pageFor(key))), 'the hub must keep account, login, privacy, security, notifications, appearance and about');

check(CORE.normalizeThemeMode('dark') === 'dark', 'dark must be an accepted theme mode');
check(CORE.normalizeThemeMode('light') === 'light', 'light must be an accepted theme mode');
check(CORE.normalizeThemeMode('system') === 'system', 'system must be an accepted theme mode');
check(CORE.normalizeThemeMode('DARK') === 'system', 'an unknown mode must fall back to system');
check(CORE.normalizeThemeMode(undefined) === 'system', 'a missing mode must fall back to system');

check(CORE.resolveTheme('dark', false) === 'dark', 'an explicit dark choice must win over the system preference');
check(CORE.resolveTheme('light', true) === 'light', 'an explicit light choice must win over the system preference');
check(CORE.resolveTheme('system', true) === 'dark', 'system must follow a dark device');
check(CORE.resolveTheme('system', false) === 'light', 'system must follow a light device');
check(CORE.resolveTheme('nonsense', true) === 'dark', 'an unknown mode must behave like system');

check(CORE.parseTheme('{"mode":"dark"}') === 'dark', 'a stored dark choice must be read back');
check(CORE.parseTheme('{"mode":"neon"}') === 'system', 'a stored unknown mode must be ignored');
check(CORE.parseTheme('{}') === 'system', 'an empty record must fall back to system');
check(CORE.parseTheme('not-json') === 'system', 'a corrupt record must not break the theme');
check(CORE.themeRecord('dark', '2026-12-25T00:00:00.000Z').mode === 'dark', 'the stored theme record must keep the mode');
check(CORE.themeRecord('dark', '2026-12-25T00:00:00.000Z').updatedAt === '2026-12-25T00:00:00.000Z', 'the stored theme record must keep the timestamp');
check(CORE.themeColor('dark') !== CORE.themeColor('light'), 'the two themes must publish different browser chrome colours');
check(/^#[0-9a-f]{6}$/i.test(CORE.themeColor('dark')), 'the dark chrome colour must be a hex colour');
check(/^#[0-9a-f]{6}$/i.test(CORE.themeColor('light')), 'the light chrome colour must be a hex colour');

check(CORE.normalizeFontScale(90) === 90, 'a supported font scale must be kept');
check(CORE.normalizeFontScale(110) === 110, 'a supported font scale must be kept');
check(CORE.normalizeFontScale(120) === 120, 'a supported font scale must be kept');
check(CORE.normalizeFontScale(95) === 100, 'an unsupported font scale must fall back to 100');
check(CORE.normalizeFontScale('abc') === 100, 'a non-numeric font scale must fall back to 100');
check(CORE.normalizeFontScale(undefined) === 100, 'a missing font scale must fall back to 100');
check(CORE.parseFontScale('{"scale":120}') === 120, 'a stored font scale must be read back');
check(CORE.parseFontScale('junk') === 100, 'a corrupt font scale record must fall back to 100');

const session = CORE.createGuestSession('2026-12-25T10:00:00.000Z');
check(session.id === 'guest', 'a guest session must never carry a server user id');
check(session.role === 'guest', 'a guest session must declare the guest role');
check(typeof session.name === 'string' && session.name.length > 0, 'a guest session must have a display name');
check(session.startedAt === '2026-12-25T10:00:00.000Z', 'a guest session must record when it started');
check(CORE.parseGuestSession(JSON.stringify(session))?.role === 'guest', 'a stored guest session must be read back');
check(CORE.parseGuestSession('{"id":"guest","role":"customer","startedAt":"x"}') === null, 'a customer role must not be accepted as a guest session');
check(CORE.parseGuestSession('{"id":"u1","role":"guest","startedAt":"x"}') === null, 'a guest session must not impersonate a server user');
check(CORE.parseGuestSession('{"id":"guest","role":"guest"}') === null, 'a guest session without a start time must be rejected');
check(CORE.parseGuestSession('not-json') === null, 'a corrupt guest record must be rejected');
check(CORE.parseGuestSession('null') === null, 'a null guest record must be rejected');

check(CORE.guestAccount(null) === null, 'no session means no guest account');
const guestAccount = CORE.guestAccount(session);
check(guestAccount.loggedIn === true, 'a guest account must count as a signed-in shell');
check(guestAccount.role === 'guest', 'a guest account must keep the guest role');
check(guestAccount.guest === true, 'a guest account must be marked so privileged paths can refuse it');
check(guestAccount.phone === '', 'a guest account must not invent a phone number');

check(CORE.GUEST_ALLOWED_TABS.includes('customer'), 'guests must be able to browse the marketplace');
check(CORE.GUEST_ALLOWED_TABS.includes('settings'), 'guests must be able to open settings');
check(CORE.GUEST_ALLOWED_TABS.includes('social'), 'guests must be able to read the social feed');
check(!CORE.GUEST_ALLOWED_TABS.includes('seller'), 'guests must not reach the seller panel');
check(!CORE.GUEST_ALLOWED_TABS.includes('orders'), 'guests must not reach the orders page');
check(!CORE.GUEST_ALLOWED_TABS.includes('admin'), 'guests must not reach the admin page');
for (const tab of ['customer', 'onlineShops', 'discounts', 'social', 'classifieds', 'settings']) {
  check(CORE.guestAllowsTab(tab) === true, `a guest must be allowed into ${tab}`);
}
for (const tab of ['seller', 'orders', 'admin', 'subscription', 'assistant', 'sellerApplicationsAdmin', 'sellerRegisterSection']) {
  check(CORE.guestAllowsTab(tab) === false, `a guest must be refused ${tab}`);
}
check(CORE.guestAllowsTab('something-else') === false, 'an unknown tab must be refused for guests');
check(CORE.guestBlockedMessage('orders').includes('ورود'), 'the orders refusal must tell the guest to sign in');
check(CORE.guestBlockedMessage('seller').includes('فروشنده'), 'the seller refusal must name the seller panel');
check(CORE.guestBlockedMessage('admin').includes('مدیر'), 'the admin refusal must name the admin role');
check(CORE.guestBlockedMessage('weird') !== CORE.guestBlockedMessage('orders'), 'each refusal must explain its own case');

check(CORE.pageFor('privacy')?.key === 'privacy', 'a known sub-page must resolve');
check(CORE.pageFor('nope') === null, 'an unknown sub-page must not resolve');
check(CORE.pagesForGroup('account').length === 2, 'the account group must hold account and login');
check(CORE.pagesForGroup('app').length === 2, 'the app group must hold notifications and appearance');
check(CORE.settingsHash('privacy') === '#settings/privacy', 'a sub-page must have its own hash');
check(CORE.settingsHash('nope') === '#settings', 'an unknown sub-page must fall back to the hub hash');
check(CORE.parseSettingsHash('#settings').sub === '', 'the hub hash must resolve to the hub');
check(CORE.parseSettingsHash('#settings/appearance').sub === 'appearance', 'a sub-page hash must resolve to its page');
check(CORE.parseSettingsHash('#settings/zzz').sub === '', 'an unknown sub-page hash must resolve to the hub');
check(CORE.parseSettingsHash('#social') === null, 'a non-settings hash must not be claimed');
check(CORE.parseSettingsHash('#settings').page === 'settings', 'the settings hash must route to the settings page');

check(CORE.maskPhone('09123456789') === '0912***6789', 'a phone number must be masked before display');
check(CORE.maskPhone('') === '', 'an empty phone must stay empty');
check(CORE.maskPhone('123') === '—', 'a too-short phone must not be echoed');
check(CORE.maskEmail('ali@example.com').startsWith('al***@'), 'an email must keep only a short prefix');
check(CORE.maskEmail('') === '', 'an empty email must stay empty');
check(CORE.identityLabel(null) === 'مهمان', 'a signed-out visitor must be labelled as a guest');
check(CORE.identityLabel(guestAccount) === 'مهمان', 'a guest session must be labelled as a guest');
check(CORE.identityLabel({ loggedIn: true, role: 'customer', name: 'علی' }).includes('مشتری'), 'a customer must be labelled by role');
check(CORE.accountSummary(null).label === 'مهمان', 'the hub header must fall back to the guest label');
check(CORE.accountSummary({ loggedIn: true, role: 'customer', phone: '09123456789', name: 'علی' }).detail.includes('0912***6789'), 'the hub header must mask the phone');

check(CORE.readNotificationPrefs('{}').order === true, 'order notifications must default to on');
check(CORE.readNotificationPrefs('{}').message === true, 'message notifications must default to on');
check(CORE.readNotificationPrefs('{}').alert === true, 'alert notifications must default to on');
check(CORE.readNotificationPrefs('{"order":false}').order === false, 'a stored preference must be honoured');
check(CORE.readNotificationPrefs('{"order":false}').message === true, 'the other preferences must stay on');
check(CORE.readNotificationPrefs('junk').alert === true, 'a corrupt record must fall back to the defaults');
const toggled = CORE.toggleNotificationPrefs({ order: true, message: true, alert: true }, 'alert', false);
check(toggled.alert === false, 'toggling a preference must switch it off');
check(toggled.order === true, 'toggling one preference must leave the others alone');
check(CORE.toggleNotificationPrefs({}, 'unknown', false).order === true, 'an unknown preference key must be ignored');
const untouched = { order: true, message: true, alert: true };
CORE.toggleNotificationPrefs(untouched, 'order', false);
check(untouched.order === true, 'toggling must not mutate the caller record');

// --- the document ---------------------------------------------------------
check(html.includes('<section id="settings" class="hidden">'), 'the settings page must be a real section');
check(html.includes('id="settingsHub"'), 'the hub needs its own container');
for (const group of ['account', 'privacy', 'app', 'about']) {
  check(html.includes(`id="settingsGroup-${group}" data-settings-group="${group}"`), `the ${group} group needs its own container`);
}
check(html.includes('id="settingsSubPage"'), 'sub-pages need a container');
check(html.includes('id="settingsBack"') || html.includes('onclick="closeSettingsPage()"'), 'a sub-page must be closable');
check(html.includes('aria-label="بازگشت به فهرست تنظیمات"'), 'the back control must be labelled for screen readers');
check(html.includes('id="settingsSubTitle"'), 'a sub-page must show its title');
check(html.includes('id="settingsSubBody"'), 'a sub-page must own its body');
check(html.includes('id="settingsTab" onclick="showTab(\'settings\')"'), 'the navigation must offer a settings entry');
check(html.includes("'assistant','settings']"), 'the settings page must be a routable page');
check(html.includes('id="guestLoginV1" onclick="startGuestSessionV1()"'), 'the guest login control must call a real handler');
check(html.includes('id="guestLogoutV1" onclick="endGuestSessionV1()"'), 'the guest session must be endable');
check(html.includes('id="guestBanner" class="guest-banner hidden"'), 'the guest banner must start hidden');
check(html.includes('window.startGuestSessionV1 = function'), 'the guest login handler must be defined');
check(html.includes('function guestAccountV213()'), 'the account resolver must look at the guest session');
check(html.includes('return guestAccountV213() }'), 'the account resolver must fall back to the guest session');
check(html.includes('if(core && core.parseGuestSession(localStorage.getItem(core.GUEST_KEY)))'), 'tab access must check the guest session');
check(html.includes('a.role===\'guest\''), 'the account card must show the guest state');

const bootIndex = html.indexOf('nejatThemeV1');
const styleIndex = html.indexOf('<style>');
check(bootIndex > 0 && bootIndex < styleIndex, 'the theme must be resolved before the first stylesheet');
check(html.includes("matchMedia('(prefers-color-scheme: dark)').matches"), 'the system theme must be honoured before first paint');
check(html.includes("document.documentElement.setAttribute('data-theme'"), 'the resolved theme must be set on the document element');
check(html.includes('html[data-theme="dark"]'), 'the stylesheet must scope dark rules to the resolved theme');
check(html.includes(':root{--n-surface:#fff'), 'the light palette must be declared as tokens');
check(html.includes('color-scheme:dark'), 'dark mode must tell the browser to render native controls dark');
check(html.includes('html[data-theme="dark"] .muted'), 'muted text must be re-tuned for dark backgrounds');
check(html.includes('html[data-theme="dark"] .price'), 'the price colour must stay readable on a dark card');
check(html.includes('html[data-theme="dark"] .notice'), 'notices must keep their contrast in dark mode');
check(html.includes('html[data-theme="dark"] input'), 'form controls must be readable in dark mode');
check(html.includes('html[data-theme="dark"] [style*="background:#fff"]'), 'inline white panels must be contained in dark mode');
check(html.includes(':focus-visible{outline:2px solid'), 'keyboard focus must stay visible');
check(html.includes('.settings-row{display:flex'), 'the hub rows must be list rows with an icon and a chevron');
check(html.includes('.settings-chev'), 'the hub rows must show a disclosure chevron');
check(html.includes('.theme-option.active'), 'the chosen theme must be visibly marked');
check(html.includes('@media(max-width:520px){.settings-row'), 'the hub must stay usable on a phone');
check(html.includes("meta[name=\"theme-color\"]"), 'the browser chrome colour must follow the theme');
check(html.includes('applyNejatStoredPreferences'), 'the stored theme must be applied on load');
check(html.includes("addEventListener('change'"), 'a system theme change must re-resolve the theme');

for (const handler of [
  'startGuestSessionV1', 'endGuestSessionV1', 'openSettingsPage', 'closeSettingsPage',
  'renderSettingsPage', 'setNejatThemeV1', 'setNejatFontScaleV1', 'setNejatNotificationV1',
  'saveSettingsPrivacyV1', 'saveSettingsDisplayNameV1', 'loadSettingsSessionsV1', 'revokeOtherSessionsV1'
]) {
  check(html.includes(`window.${handler} = `), `the settings UI must expose ${handler}`);
}

check(html.includes("apiJson('/api/social/profiles/'+encodeURIComponent(_me&&_me.id?_me.id:''),{method:'PATCH'"), 'the social profile must be patched through the plural collection route');
check(!html.includes("apiJson('/api/social/profile',{method:'PATCH'"), 'the singular profile route must no longer be patched');
check(!html.includes("apiJson('/api/social/profile',{method:'PUT'"), 'the singular profile route must not be written to at all');
check((html.match(/\/api\/social\/profiles\//g) || []).length >= 3, 'every profile read and write must use the plural route');

const ids = [...html.matchAll(/\sid="([^"]+)"/g)].map((match) => match[1]);
check(new Set(ids).size === ids.length, 'no element id may be declared twice');

// --- the Worker route the hub writes through ------------------------------
const db = new DatabaseSync(':memory:');
for (const file of fs.readdirSync(new URL('./migrations/', import.meta.url))
  .filter((name) => /^\d+_[A-Za-z0-9._-]+\.sql$/.test(name))
  .sort((a, b) => Number(a.split('_')[0]) - Number(b.split('_')[0]) || a.localeCompare(b))) {
  db.exec(fs.readFileSync(new URL(`migrations/${file}`, import.meta.url), 'utf8'));
}
function prepare(sql) {
  const statement = {
    sql,
    params: [],
    bind(...args) { statement.params = args; return statement; },
    async first() { const row = db.prepare(sql).get(...statement.params); return row ? { ...row } : null; },
    async all() { const rows = db.prepare(sql).all(...statement.params); return { results: rows.map((row) => ({ ...row })) }; },
    async run() {
      const result = db.prepare(sql).run(...statement.params);
      return { success: true, meta: { changes: Number(result.changes), last_row_id: Number(result.lastInsertRowid) } };
    }
  };
  return statement;
}
const env = {
  CURSOR_SECRET: 'settings-test-secret-0123456789abcdef',
  ALLOWED_ORIGINS: 'https://example.com',
  DB: {
    prepare,
    async batch(statements) {
      db.exec('BEGIN');
      try {
        const results = statements.map((statement) => {
          const result = db.prepare(statement.sql).run(...statement.params);
          return { success: true, meta: { changes: Number(result.changes), last_row_id: Number(result.lastInsertRowid) } };
        });
        db.exec('COMMIT');
        return results;
      } catch (error) {
        db.exec('ROLLBACK');
        throw error;
      }
    }
  }
};
async function req(method, path, body, headers = {}, targetEnv = env) {
  const init = { method, headers: { ...(body !== undefined ? { 'Content-Type': 'application/json' } : {}), ...headers } };
  if (body !== undefined) init.body = typeof body === 'string' ? body : JSON.stringify(body);
  const response = await worker.fetch(new Request('https://example.com' + path, init), targetEnv);
  const text = await response.text();
  let json = null;
  try { json = text ? JSON.parse(text) : null; } catch { json = null; }
  return { status: response.status, json, text, headers: response.headers };
}

let r = await req('POST', '/api/auth/register', { phone: '09365557001', password: 'Settings!2026' });
check(r.status === 201 && Boolean(r.json?.token), 'the guest user fixture must register');
const me = r.json.user;
const auth = { Authorization: `Bearer ${r.json.token}` };
r = await req('POST', '/api/auth/register', { phone: '09365557002', password: 'Settings!2026' });
check(r.status === 201 && Boolean(r.json?.token), 'the other user fixture must register');
const other = r.json.user;

r = await req('PATCH', `/api/social/profiles/${me.id}`, { display_name: 'کاربر تنظیمات', bio: '', website: '', is_private: false }, auth);
check(r.status === 200 && r.json?.ok === true, 'a user must be able to create their own profile through the plural route');
check(r.json.profile?.display_name === 'کاربر تنظیمات', 'the saved display name must be returned');
check(Number(r.json.profile?.is_private) === 0, 'a public profile must be stored as not private');

r = await req('PATCH', `/api/social/profiles/${me.id}`, { display_name: 'کاربر تنظیمات', bio: 'سلام', website: 'https://example.com', is_private: true }, auth);
check(r.status === 200 && Number(r.json?.profile?.is_private) === 1, 'the privacy switch must persist');
check(r.json.profile?.bio === 'سلام', 'the bio must be stored alongside the switch');

r = await req('PATCH', '/api/social/profile', { display_name: 'کاربر تنظیمات', bio: '', website: '', is_private: false }, auth);
check(r.status === 200 && r.json?.ok === true, 'the singular route must keep working as a deprecated alias');

r = await req('PATCH', `/api/social/profiles/${me.id}`, { display_name: 'کاربر تنظیمات', bio: '', website: '', is_private: false });
check(r.status === 401 && r.json?.error === 'unauthorized', 'editing a profile must require a session');

r = await req('PATCH', `/api/social/profiles/${me.id}`, { display_name: 'کاربر تنظیمات', bio: '', website: '', is_private: false }, { ...auth, 'Content-Type': 'text/plain' });
check(r.status === 415 && r.json?.error === 'content_type_required', 'a profile write must be JSON');

r = await req('PATCH', `/api/social/profiles/${me.id}`, { display_name: 'x', bio: '', website: '', is_private: false }, auth);
check(r.status === 400 && r.json?.error === 'invalid_profile', 'a one character display name must be refused');

r = await req('PATCH', `/api/social/profiles/${me.id}`, { display_name: 'کاربر تنظیمات', bio: '', website: 'http://insecure.example', is_private: false }, auth);
check(r.status === 400 && r.json?.error === 'invalid_profile', 'an insecure website must be refused');

r = await req('PATCH', `/api/social/profiles/${me.id}`, '{not json', auth);
check(r.status === 400 && r.json?.error === 'invalid_json', 'a malformed profile body must be refused');

r = await req('PATCH', `/api/social/profiles/${other.id}`, { display_name: 'کاربر تنظیمات', bio: '', website: '', is_private: false }, auth);
check(r.status === 403 && r.json?.error === 'forbidden_profile_target', 'a profile write must never target another account');
check(r.json?.ok === false, 'a refused profile write must report failure');

r = await req('PUT', `/api/social/profiles/${me.id}`, {});
check(r.status === 405 && r.headers.get('Allow') === 'GET, PATCH, OPTIONS', 'the plural profile route must advertise its methods');

r = await req('OPTIONS', `/api/social/profiles/${me.id}`, undefined, { Origin: 'https://example.com' });
check(r.status === 204, 'the plural profile route must answer CORS preflight');
check(r.headers.get('Access-Control-Allow-Methods').includes('PATCH'), 'preflight must allow PATCH');

r = await req('GET', `/api/social/profiles/${me.id}`);
check(r.status === 200 && r.json?.profile?.user_id === me.id, 'a public profile must be readable through the plural route');
check(Array.isArray(r.json.posts), 'a profile read must return the post list');

r = await req('GET', '/api/social/profiles/00000000-0000-4000-8000-000000000000');
check(r.status === 404 && r.json?.error === 'profile_not_found', 'an unknown profile must be 404');

r = await req('PATCH', '/api/social/profiles/%E0%A4%A', { display_name: 'کاربر تنظیمات', bio: '', website: '', is_private: false }, auth);
check(r.status === 400 && r.json?.error === 'invalid_profile_target', 'a malformed profile id must be refused');

// --- the social tab opens the in-app feed, not a page that never existed --
r = await req('GET', '/social/');
check(r.status === 308 && r.headers.get('Location') === '/#social', 'the legacy /social/ path must redirect to the feed tab');

r = await req('GET', '/social');
check(r.status === 308 && r.headers.get('Location') === '/#social', 'the legacy /social path must redirect to the feed tab');

r = await req('POST', '/social/', {});
check(r.status === 405 && r.headers.get('Allow') === 'GET, HEAD', 'the Worker must refuse non-read methods on the social redirect');

const page = read('live-v211/index.html');
check(!page.includes('href="/social/"'), 'no link may point at the dead /social/ page');
check(!page.includes("location.href='/social/'"), 'the social tab must not navigate away from the app');
check(/id="socialTab"[^>]*onclick="showTab\('social'\)"/.test(page), 'the social tab must open the in-app social page');

const socialStart = page.indexOf('<section id="social"');
const socialSection = page.slice(socialStart, page.indexOf('</section>', socialStart));
for (const id of ['socialFeed', 'socialPostContent', 'socialPostVisibility', 'socialPostMedia', 'socialDisplayName', 'socialPrivate', 'socialFollowUserId', 'socialFollowRequests', 'socialGuestNote']) {
  check(socialSection.includes(`id="${id}"`), `the social page must render #${id}`);
}
check(page.includes("apiJson('/api/social/feed"), 'the social page must load the real feed endpoint');
check(page.includes('window.syncSocialGuestState'), 'the social page must hide the writing surfaces from guests');

// --- the release notes must describe what shipped ------------------------
const updates = read('UPDATES.md');
check(updates.includes('v213'), 'the release notes must describe v213');
check(/تنظیمات|settings/i.test(updates), 'the release notes must mention the settings hub');
check(/مهمان|guest/i.test(updates), 'the release notes must mention the guest session');
check(/تاریک|dark/i.test(updates), 'the release notes must mention dark mode');
check(/profiles/.test(updates), 'the release notes must mention the plural profile route');

console.log(`Settings hub + guest session + dark mode tests: PASS (${assertions} assertions)`);
