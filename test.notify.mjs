// Owner alerts over WhatsApp: the number is a Worker secret, so the only thing
// the browser can ask for is "who do I message", and only an admin may ask.
import { DatabaseSync } from 'node:sqlite';
import crypto from 'node:crypto';
import fs from 'node:fs';
import worker from './live-v211/index.js';

let passed = 0;
const check = (condition, message) => {
  if (!condition) throw Error(message);
  passed += 1;
};

const TOKEN = 'a'.repeat(64);
const tokenHash = async (value) => crypto.createHash('sha256').update(value).digest('hex');

const db = new DatabaseSync(':memory:');
for (const file of fs.readdirSync(new URL('./migrations/', import.meta.url))
  .filter((name) => /^\d+_[A-Za-z0-9._-]+\.sql$/.test(name))
  .sort((a, b) => Number(a.split('_')[0]) - Number(b.split('_')[0]) || a.localeCompare(b))) {
  db.exec(fs.readFileSync(new URL(`migrations/${file}`, import.meta.url), 'utf8'));
}

const prepare = (sql) => {
  let params = [];
  return {
    bind(...args) { params = args; return this; },
    async first() {
      const row = db.prepare(sql).get(...params);
      return row ? { ...row } : null;
    },
    async all() {
      const rows = db.prepare(sql).all(...params);
      return { results: rows.map((row) => ({ ...row })) };
    },
    async run() {
      const result = db.prepare(sql).run(...params);
      return { success: true, meta: { changes: Number(result.changes), last_row_id: Number(result.lastInsertRowid) } };
    }
  };
};

const baseEnv = () => ({
  CURSOR_SECRET: 'notify-test-secret-0123456789abcdef',
  DB: { prepare, async batch(statements) { return statements.map((statement) => statement.run ? statement.run() : statement); } }
});

const seedUser = async (id, role, token) => {
  db.prepare("INSERT OR REPLACE INTO users (id, phone, role, status) VALUES (?, ?, ?, 'active')")
    .run(id, '09' + String(100000000 + passed), role);
  db.prepare('INSERT OR REPLACE INTO sessions (id, user_id, token_hash, expires_at) VALUES (?, ?, ?, ?)')
    .run('sess_' + id, id, await tokenHash(token), '2099-01-01 00:00:00');
};

const call = (env, { method = 'GET', token = '', body } = {}) => {
  const headers = {};
  if (token) headers.Authorization = 'Bearer ' + token;
  if (body) headers['Content-Type'] = 'application/json';
  return worker.fetch(new Request('https://nejatbede.ir/api/admin/alert-recipient', { method, headers, body }), env);
};

// --- the route itself -------------------------------------------------------
{
  const env = baseEnv();
  const res = await call(env);
  check(res.status === 401, 'a guest must not learn who the owner is');
  check(res.headers.get('Cache-Control') === 'no-store', 'the recipient must never be cached');
}

{
  const env = baseEnv();
  await seedUser('cust_1', 'customer', TOKEN);
  const res = await call(env, { token: TOKEN });
  check(res.status === 403, 'a customer must not read the owner number either');
}

{
  const env = baseEnv();
  env.ALERT_WHATSAPP_TO = '+989016361979';
  env.ALERT_OWNER_NAME = 'علی حیدری';
  await seedUser('admin_1', 'admin', TOKEN);
  const res = await call(env, { token: TOKEN });
  const data = await res.json();
  check(res.status === 200, 'an admin must get the recipient');
  check(data.configured === true, 'a configured secret must report configured');
  check(data.wa_number === '989016361979', 'wa.me needs country-coded digits without the plus');
  check(data.name === 'علی حیدری', 'the owner name must round-trip');
  check(res.headers.get('Cache-Control') === 'no-store', 'the response must stay uncached');
}

{
  const env = baseEnv();
  env.ALERT_WHATSAPP_TO = '09016361979';
  await seedUser('admin_2', 'admin', TOKEN);
  const data = await (await call(env, { token: TOKEN })).json();
  check(data.wa_number === '989016361979', 'a local 09… number must normalise to 989…');
}

for (const broken of ['', 'abc', '12345']) {
  const env = baseEnv();
  env.ALERT_WHATSAPP_TO = broken;
  await seedUser('admin_3', 'admin', TOKEN);
  const data = await (await call(env, { token: TOKEN })).json();
  check(data.configured === false, `an unusable secret (${JSON.stringify(broken)}) must report unconfigured`);
}

{
  const env = baseEnv();
  await seedUser('admin_4', 'admin', TOKEN);
  const res = await call(env, { method: 'POST', token: TOKEN, body: '{}' });
  check(res.status === 405, 'the recipient is readable, not writable');
}

// --- the button in the page -------------------------------------------------
{
  const markup = fs.readFileSync(new URL('./live-v211/index.html', import.meta.url), 'utf8');
  check(/onclick="sendManagerAlertsToWhatsAppV1\(\)"/.test(markup), 'the alert panel must offer the WhatsApp button');
  check(/window.sendManagerAlertsToWhatsAppV1 = sendManagerAlertsToWhatsAppV1/.test(markup), 'the button handler must be globally reachable');
  check(markup.includes("'/api/admin/alert-recipient'"), 'the page must ask the server for the recipient');
  check(!/\b(?:0?989|98)?9016361979\b/.test(markup), 'the owner number must never be written into the public page');
  check(!/\b989016361979\b/.test(markup) && !/\b09016361979\b/.test(markup), 'no form of the number may appear in the page');
  check(/data\.wa_number/.test(markup), 'the page must build the link from the server answer');
  check(/wa\.me\//.test(markup), 'the hand-off must use the wa.me deep link');
  check(markup.includes('ALERT_WHATSAPP_TO'), 'the page must tell the admin where the number is configured');
  check(/ارسال خودکار واتساپ<\/b> به اعتبارنامهٔ سرور/.test(markup), 'the panel must admit that automated sending needs a provider');
  check(/replace\(\/<\[\^>\]\*>\/g, ' '\)/.test(markup), 'alert text must drop its markup before it reaches WhatsApp');
  check(/replace\(\/&amp;\/g, '&'\)/.test(markup), 'alert text must unescape entities before it reaches WhatsApp');
  check(/function reapplyRouteAfterAuthV1\(\)/.test(markup), 'a role-gated deep link must be re-applied once the session is known');
  check(/if \(typeof reapplyRouteAfterAuthV1 === 'function'\) reapplyRouteAfterAuthV1\(\);/.test(markup), 'the re-apply must run after the session resolves');
  check(/if \(!canOpenTab\(page, true\)\) return false;/.test(markup), 'the re-apply must respect tab permissions quietly');
  check(markup.includes('id="adminAlertsShortcutCard"'), 'the admin panel must point at the alert panel');
  check(/onclick="openManagerAlertsFromAdminV1\(\)"/.test(markup), 'the admin panel needs the shortcut button');
  check(/function openManagerAlertsFromAdminV1\(\) \{\s*if \(!showTab\('assistant'\)\) return false;/.test(markup), 'the shortcut must switch to the assistant page');
  check(/adminAlertShortcutCountV1/.test(markup), 'the admin card must show the alert count');
  check(markup.includes("set('assistantTab',admin)"), 'the assistant tab must be admin-only, matching the tab permission');
  check(/if\(!authSessionVerifiedV1 && typeof window\.refreshAuthSessionV1 === 'function'\)\{/.test(markup), 'a tap before the session resolves must verify and retry, not get refused');
  check(/حساب شما مشتری است/.test(markup), 'a refused admin tab must say which account is signed in');
}

// --- the owner's own phone cannot be claimed by someone else -----------------
{
  const env = baseEnv();
  env.RESERVED_PHONES = '+989016361979, 09120000000';
  const res = await worker.fetch(new Request('https://nejatbede.ir/api/auth/register', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json', 'CF-Connecting-IP': '203.0.113.9' },
    body: JSON.stringify({ phone: '09016361979', password: 'a-long-enough-password' })
  }), env);
  const data = await res.json();
  check(res.status === 403, 'a reserved phone must be refused before anything else happens');
  check(data.error === 'phone_reserved', 'the refusal must name the reservation');
  check(data.hint === 'owner_claim_code_required', 'the refusal must say a claim code is needed');
}

{
  const env = baseEnv();
  env.RESERVED_PHONES = '989016361979';
  env.OWNER_CLAIM_CODE = 'owner-claim-code-0123456789';
  const res = await worker.fetch(new Request('https://nejatbede.ir/api/auth/register', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json', 'CF-Connecting-IP': '203.0.113.10' },
    body: JSON.stringify({ phone: '09016361979', password: 'a-long-enough-password', claim_code: 'wrong-code-0123456789' })
  }), env);
  check(res.status === 403, 'a wrong claim code must not unlock the number');
}

{
  const env = baseEnv();
  env.RESERVED_PHONES = '989016361979';
  env.OWNER_CLAIM_CODE = 'owner-claim-code-0123456789';
  const res = await worker.fetch(new Request('https://nejatbede.ir/api/auth/register', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json', 'CF-Connecting-IP': '203.0.113.11' },
    body: JSON.stringify({ phone: '09016361979', password: 'a-long-enough-password', claim_code: 'owner-claim-code-0123456789' })
  }), env);
  const data = await res.json();
  check(res.status !== 403, 'the owner, holding the claim code, must be able to register');
  if (!data.ok) console.log('   owner register answered:', res.status, JSON.stringify(data));
  check(data.ok === true, 'the owner registration must succeed');
}

{
  const env = baseEnv();
  env.RESERVED_PHONES = '09120000000';
  const res = await worker.fetch(new Request('https://nejatbede.ir/api/auth/register', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json', 'CF-Connecting-IP': '203.0.113.12' },
    body: JSON.stringify({ phone: '09351112233', password: 'a-long-enough-password' })
  }), env);
  const data = await res.json();
  check(!(data.error === 'phone_reserved'), 'numbers outside the list must register normally');
}

{
  const env = baseEnv();
  env.RESERVED_PHONES = '';
  const res = await worker.fetch(new Request('https://nejatbede.ir/api/auth/register', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json', 'CF-Connecting-IP': '203.0.113.13' },
    body: JSON.stringify({ phone: '09016361979', password: 'a-long-enough-password' })
  }), env);
  check((await res.json()).error !== 'phone_reserved', 'an empty reservation list must not block anything');
}

console.log(`Owner WhatsApp alert tests: PASS (${passed} assertions)`);
