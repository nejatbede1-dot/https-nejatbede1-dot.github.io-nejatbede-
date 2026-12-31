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
for (const tab of ['seller', 'orders', 'admin', 'subscription', 'assistant', 'sellerApplicationsAdmin']) {
  check(CORE.guestAllowsTab(tab) === false, `a guest must be refused ${tab}`);
}
check(CORE.guestAllowsTab('sellerRegisterSection') === true, 'guests must be able to open the seller registration form');
check(CORE.guestAllowsTab('accountsSection') === true, 'guests must be able to open the accounts page');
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

// --- a carousel post may carry up to 20 media items ----------------------
const mediaStore = new Map();
const mediaEnv = {
  ...env,
  SOCIAL_MEDIA: {
    async put(key, bytes) { mediaStore.set(key, bytes.byteLength ?? bytes.length); },
    async delete(key) { mediaStore.delete(key); },
    async get() { return null; }
  }
};
function png(name) {
  return new File([new Uint8Array([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a, 1, 2, 3, 4])], name, { type: 'image/png' });
}
function mp4(name) {
  return new File([new Uint8Array([0x00, 0x00, 0x00, 0x18, 0x66, 0x74, 0x79, 0x70, 0x69, 0x73, 0x6f, 0x6d])], name, { type: 'video/mp4' });
}
async function postFiles(files, content = 'پست رسانه‌ای تنظیمات', targetEnv = mediaEnv) {
  const form = new FormData();
  form.append('content', content);
  form.append('visibility', 'public');
  for (const file of files) form.append('media', file, file.name);
  const response = await worker.fetch(new Request('https://example.com/api/social/posts', { method: 'POST', headers: { ...auth }, body: form }), targetEnv);
  const text = await response.text();
  let json = null;
  try { json = text ? JSON.parse(text) : null; } catch { json = null; }
  return { status: response.status, json };
}

let mediaRun = await postFiles(Array.from({ length: 20 }, (_, index) => png(`photo-${index}.png`)));
check(mediaRun.status === 201, 'a post with 20 photos must be accepted');
check(mediaRun.json?.post?.media?.length === 20, 'all 20 media items must be stored on the post');
const twentyId = mediaRun.json.post.id;
check(db.prepare('SELECT COUNT(*) AS n FROM post_media WHERE post_id = ?').get(twentyId).n === 20, 'the carousel must persist 20 post_media rows');
check(db.prepare('SELECT COUNT(DISTINCT sort_order) AS n FROM post_media WHERE post_id = ?').get(twentyId).n === 20, 'every carousel item must keep its own sort order');
check(db.prepare('SELECT post_type FROM posts WHERE id = ?').get(twentyId).post_type === 'image', 'an all-photo carousel must be typed image');
check(mediaStore.size === 20, 'each carousel item must be written to the media bucket once');

mediaRun = await postFiles(Array.from({ length: 21 }, (_, index) => png(`overflow-${index}.png`)));
check(mediaRun.status === 400 && mediaRun.json?.error === 'too_many_media', 'a post with 21 media items must be refused');
check(mediaRun.json?.limit === 20, 'the refusal must publish the 20 item limit');
check(mediaStore.size === 20, 'a refused upload must not leave objects in the media bucket');

mediaRun = await postFiles([...Array.from({ length: 19 }, (_, index) => png(`mixed-${index}.png`)), mp4('clip.mp4')]);
check(mediaRun.status === 201, 'a carousel may mix photos and one video');
check(db.prepare('SELECT post_type FROM posts WHERE id = ?').get(mediaRun.json.post.id).post_type === 'mixed', 'a mixed carousel must be typed mixed');
check(mediaRun.json?.post?.media?.filter((item) => item.media_type === 'video').length === 1, 'the video must keep its media type');

mediaRun = await postFiles([new File([new Uint8Array([0x47, 0x49, 0x46, 0x38])], 'x.gif', { type: 'image/gif' })]);
check(mediaRun.status === 400 && mediaRun.json?.error === 'unsupported_media', 'an unsupported media type must still be refused');

const workerLimit = Number(read('live-v211/index.js').match(/(?:const|var) SOCIAL_MAX_MEDIA_ITEMS = (\d+);/)?.[1]);
check(workerLimit === 20, 'the worker limit must be 20');
const pageLimit = Number(read('live-v211/index.html').match(/var SOCIAL_MAX_MEDIA_ITEMS=(\d+);/)?.[1]);
check(pageLimit === workerLimit, 'the picker limit must match the worker limit');
check(read('live-v211/index.html').includes('data-max-items'), 'the picker must advertise the limit to the page');
check(!read('live-v211/index.html').includes('files.length>4'), 'no four item check may be left in the page');
check(/حداکثر ۲۰ مورد/.test(read('live-v211/index.html')), 'the composer label must state the 20 item limit');

// --- listings are horizontal snap rails on small screens ------------------
const markup = read('live-v211/index.html');
check(/scroll-snap-type:x mandatory/.test(markup), 'the rails must snap horizontally');
check(/scroll-snap-align:start/.test(markup), 'every rail card must snap to the start edge');
check(/scroll-snap-stop:always/.test(markup), 'a swipe must stop on the next card instead of skipping');
for (const id of ['customerList', 'publicDiscountsList', 'onlineShopsList', 'classifiedFeed', 'socialFeed', 'sellerList', 'shopProfilePackages']) {
  check(new RegExp(`id="${id}"[^>]*data-rail`).test(markup), `#${id} must be a rail track`);
}
check(/id="socialFeed"[^>]*hrail--full/.test(markup), 'the feed must show one post per screen');
check(/\.hrail--full\{gap:0;padding:2px 0 10px\}/.test(markup), 'the feed rail must be full-bleed so a card matches the viewport');
check(markup.includes("if(track.classList.contains('hrail--full'))track.before(nav);"), 'the feed pager must sit above the card so it stays visible');
check(markup.includes("nav.setAttribute('data-rail-nav'"), 'the pager must be findable by rail id');

check(/<div class="deck-bar" id="deckBar">/.test(markup), 'the deck bar exists');
check(markup.includes('data-deck-prev') && markup.includes('data-deck-next'), 'the deck has previous and next buttons');
check(/function deckTurn\(direction\)\s*\{[\s\S]{0,240}showTab\(next\)/.test(markup), 'turning a page goes through showTab so permissions still apply');
check(markup.includes("if (!next) return false;"), 'the deck stops at the last permitted page');
check(markup.includes("return canOpenTab(id, true);"), 'the deck lists pages by probing canOpenTab quietly');
check(/function canOpenTab\(t,quiet=false\)/.test(markup), 'canOpenTab must be probeable without a toast');
check(/const deny=\(message\)=>\{ if\(!quiet\)toast\(message\); return false; \};/.test(markup), 'a quiet probe stays silent');
check(markup.includes('window.NEJAT_CURRENT_PAGE=t;'), 'showTab records the current page for the deck');
check(markup.includes("if(typeof window.renderDeck==='function')window.renderDeck();"), 'every tab switch refreshes the deck bar');
check(markup.includes("target.closest('[data-rail],[data-no-deck],input,textarea,select,video')"), 'a swipe on a rail or a field never turns the page');
check(markup.includes('if (event.defaultPrevented) return;'), 'the deck leaves arrow keys to a focused rail');
check(markup.includes('NEJAT_DECK_SWIPE_PX'), 'the swipe needs a minimum travel before it turns a page');
check(markup.includes("toPersianDigitsV213(index + 1) + ' از ' + toPersianDigitsV213(pages.length)"), 'the page counter uses Persian digits');
check(/\.deck-dot\{[^}]*min-height:0/.test(markup), 'the global 42px button rule must not stretch the dots');
check(/\.deck-dot\{[^}]*background:transparent!important/.test(markup), 'the dark theme button colour must not paint the dots');
check(/\.deck-in-next\{animation:deckInNext/.test(markup) && /\.deck-in-prev\{animation:deckInPrev/.test(markup), 'a turned page slides in from the side it came from');
check(/@media\(prefers-reduced-motion:reduce\)\{\.deck-in-next,\.deck-in-prev\{animation:none\}\}/.test(markup), 'page turning respects reduced motion');

// Chrome reads a sideways drag on the page body as "back"; without these two
// guards a phone swipe threw people out of the site instead of turning a page.
check(markup.includes('html{overscroll-behavior-x:none}'), 'the page must not hand horizontal drags to history navigation');
check(/if \(Math\.abs\(dx\) > 12 && Math\.abs\(dx\) > Math\.abs\(dy\) \* 1\.2\) event\.preventDefault\(\);/.test(markup), 'a horizontal drag that belongs to the deck must cancel the browser default');
check(markup.includes("}, { passive: false });"), 'the drag canceller cannot be passive');
check(markup.includes("document.addEventListener('wheel', function (event) {"), 'a trackpad swipe turns pages');
check(markup.includes("document.addEventListener('mousedown', function (event) {"), 'a mouse drag turns pages');

// A split of the assistant page once dropped a whole module, and nothing caught
// it because the only symptom was a console error at runtime.
const handlerNames = new Set();
for (const handler of markup.matchAll(/on(?:click|change|submit|input|keyup|keydown|blur|focus)="([^"]*)"/g)) {
  for (const call of handler[1].matchAll(/(?<![\w$.])([A-Za-z_$][\w$]*)\s*\(/g)) handlerNames.add(call[1]);
}
const declared = new Set([
  ...[...markup.matchAll(/function\s+([A-Za-z_$][\w$]*)\s*\(/g)].map((m) => m[1]),
  ...[...markup.matchAll(/(?:var|let|const)\s+([A-Za-z_$][\w$]*)\s*=/g)].map((m) => m[1]),
  ...[...markup.matchAll(/window\.([A-Za-z_$][\w$]*)\s*=/g)].map((m) => m[1])
]);
const keywords = new Set(['if', 'for', 'while', 'switch', 'return', 'typeof', 'new', 'catch']);
const builtins = new Set(['String', 'Number', 'Boolean', 'Array', 'Object', 'JSON', 'Date', 'parseInt', 'parseFloat', 'isNaN', 'encodeURIComponent', 'decodeURIComponent', 'setTimeout', 'clearTimeout', 'fetch', 'alert', 'confirm']);
const brokenHandlers = [...handlerNames].filter((name) => !declared.has(name) && !keywords.has(name) && !builtins.has(name));
check(brokenHandlers.length === 0, 'no inline handler may call an undefined function', brokenHandlers.join(', '));

check(markup.includes('function queueManagerAlertV1('), 'the manager alert queue exists');
check(markup.includes('function refreshManagerAlertsV1('), 'the alert refresh button has an implementation');
check(markup.includes('function markAllManagerAlertsReadV1('), 'the read all button has an implementation');
check(markup.includes('function clearReadManagerAlertsV1('), 'the clear read button has an implementation');
check(markup.includes("var MANAGER_ALERTS_KEY = 'nejatManagerAlertsV1';"), 'alerts use the key the admin badge reads');
check(markup.includes('if (readSeenManagerAlertsV1().indexOf(id) !== -1) return null;'), 'a cleared alert must not come back on refresh');
check(markup.includes('if (alert.read) markManagerAlertSeenV1(alert.id);'), 'clearing read alerts remembers them');
check(!markup.includes('escapeHtmlV101'), 'one escaper only: nothing may call the removed escapeHtmlV101');
check(markup.includes("document.addEventListener('DOMContentLoaded',function(){renderCustomer();renderSeller();renderOrderAccountStatus();});"), 'the first render waits until the account helpers exist');
check(!/^renderCustomer\(\);renderSeller\(\);/m.test(markup), 'no render may run before getCurrentAccount is defined');

// A <script src> that is not in the assets directory 404s on every single page
// load, and nothing else notices because the page still works.
const localScripts = [...markup.matchAll(/<script[^>]+src="([^"]+)"/g)]
  .map((m) => m[1])
  .filter((src) => src.startsWith('/') && !src.startsWith('//'));
const missingScripts = localScripts.filter((src) => !fs.existsSync(new URL('./live-v211' + src, import.meta.url)));
check(missingScripts.length === 0, 'every local <script src> must exist in live-v211', missingScripts.join(', '));
check(localScripts.every((src) => !src.includes('advertising-tariffs')), 'the dead advertising-tariffs script tag must stay removed');
check(/account\.role!=='customer'\)\{box\.innerHTML='<div class="notice">برای دیدن درخواست‌های دنبال‌کردن/.test(markup), 'guests must not call the follow-request endpoint and eat a 401');

// The interface is drawn with inline icons, not emoji: an emoji is whatever
// glyph the operating system happens to ship, and it broke the brand mark once
// already.
const iconUses = [...markup.matchAll(/<use href="#i-([a-z0-9-]+)"/g)].map((m) => m[1]);
const iconSymbols = new Set([...markup.matchAll(/<symbol id="i-([a-z0-9-]+)"/g)].map((m) => m[1]));
check(iconSymbols.size >= 30, 'the icon sprite must define the interface icons', `${iconSymbols.size} symbols`);
check(iconUses.length > 100, 'the markup must use those icons', `${iconUses.length} uses`);
check(iconUses.every((name) => iconSymbols.has(name)), 'every icon used must be defined in the sprite');
const markupOnly = markup.split(/<script[\s\S]*?<\/script>/).join('');
check(!/[\u{1F000}-\u{1FAFF}\u{2600}-\u{27BF}\u{2B00}-\u{2BFF}]/u.test(markupOnly), 'no emoji may be left in the markup');
check(/\.ic\{width:1em;height:1em/.test(markup), 'icons must scale with the text around them');
check(markup.includes('.icon-sprite{display:none}'), 'the sprite itself must not be painted');
check(/h2 \.ic,h3 \.ic,h4 \.ic\{width:\.85em/.test(markup), 'heading icons must step back from the text');
check(markup.includes('Lucide'), 'the icon set must keep its licence note');
check((markup.match(/hrail--full/g) || []).length >= 2 && !/id="(customerList|classifiedFeed)"[^>]*hrail--full/.test(markup), 'only the feed may take a full screen per card');
check(/@media\(min-width:900px\)\{\s*\.hrail:not\(\.hrail--full\)\{display:grid/.test(markup), 'cards must return to a grid above 900px');
check(/@media\(max-width:520px\)\{\.hrail:not\(\.hrail--full\)>\*\{flex-basis:88%/.test(markup), 'a phone must show one card with a peek of the next');
check(/prefers-reduced-motion:reduce\)\{\.hrail\{scroll-behavior:auto/.test(markup), 'reduced motion must drop smooth scrolling');
check(markup.includes("event.key==='ArrowRight'") && markup.includes("event.key==='ArrowLeft'"), 'arrow keys must step the rail');
check(markup.includes('PageDown') && markup.includes("event.key==='Home'"), 'page and home/end keys must step the rail');
check(/INPUT\|TEXTAREA\|SELECT\|BUTTON\|A/.test(markup), 'the rail must not steal arrow keys from inputs and buttons');
check(markup.includes("event.pointerType==='touch'"), 'mouse drag must leave touch scrolling to the browser');
check(markup.includes('setPointerCapture'), 'mouse drag must keep tracking outside the track');
check(markup.includes('MutationObserver'), 'rails filled by a render must be wired on the fly');
check(/if\(hrailWired\.has\(track\)\)hrailStatus\(track\)/.test(markup), 'a re-rendered rail must refresh its counter');
check(markup.includes("aria-roledescription','carousel'"), 'the rail must announce itself as a carousel');
check(markup.includes('decoding="async"'), 'rail images must decode off the main thread');
check(!/swiper|embla|keen-slider|splide/i.test(read('package.json')), 'no carousel library may be added');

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
for (const id of ['socialFeed', 'socialPostContent', 'socialPostVisibility', 'socialPostMedia', 'socialDisplayName', 'socialPrivate', 'socialPeopleQuery', 'socialPeopleList', 'socialPublicCard', 'socialMyStats', 'socialFollowRequests', 'socialGuestNote']) {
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
