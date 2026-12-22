import { DatabaseSync } from 'node:sqlite';
import fs from 'node:fs';
import worker from './live-v211/index.js';

const db = new DatabaseSync(':memory:');
for (const file of fs.readdirSync(new URL('./migrations/', import.meta.url))
  .filter((name) => /^\d+_[A-Za-z0-9._-]+\.sql$/.test(name))
  .sort((a, b) => Number(a.split('_')[0]) - Number(b.split('_')[0]) || a.localeCompare(b))) {
  db.exec(fs.readFileSync(new URL(`./migrations/${file}`, import.meta.url), 'utf8'));
}

let assertions = 0;
const check = (condition, message) => {
  assertions += 1;
  if (!condition) throw Error(message);
};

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
  CURSOR_SECRET: 'classifieds-test-secret-0123456789ab',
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
// Production is the only environment where new ads wait for review.
const prodEnv = { ...env, ENVIRONMENT: 'production', ALLOWED_ORIGINS: 'https://example.com' };

let ipCounter = 0;
async function req(method, path, body, headers = {}, target = env) {
  const init = {
    method,
    headers: { 'CF-Connecting-IP': `10.2.${Math.floor(ipCounter / 250)}.${++ipCounter % 250}`, ...(body !== undefined ? { 'Content-Type': 'application/json' } : {}), ...headers }
  };
  if (body !== undefined) init.body = JSON.stringify(body);
  const response = await worker.fetch(new Request('https://example.com' + path, init), target);
  const text = await response.text();
  let json = null;
  try { json = text ? JSON.parse(text) : null; } catch { json = null; }
  return { status: response.status, json, text };
}

const register = async (phone) => {
  const r = await req('POST', '/api/auth/register', { phone, password: 'Classified!2026' });
  if (!r.json?.token) throw Error(`register failed for ${phone}: ${r.status} ${r.text}`);
  return { token: r.json.token, id: r.json.user?.id || db.prepare('SELECT id FROM users WHERE phone = ?').get(phone).id };
};
const bearer = (token) => ({ Authorization: `Bearer ${token}` });
const adPayload = (overrides = {}) => ({
  title: 'Used bicycle in good condition',
  description: 'Selling a bicycle, barely used, pick up in the centre.',
  category: 'vehicles',
  location: 'Tabriz',
  price: 1500000,
  is_negotiable: false,
  contact_visible: false,
  ...overrides
});
const adStatus = (id) => db.prepare('SELECT status, moderation_note, reviewed_by, reviewed_at FROM classified_ads WHERE id = ?').get(id);
const auditRows = (id) => db.prepare('SELECT from_status, to_status, note, actor_user_id FROM classified_moderation_audit WHERE ad_id = ? ORDER BY id').all(id);

// --- fixtures -------------------------------------------------------------
const owner = await register('09365557940');
const reporter = await register('09365557941');
const admin = await register('09365557942');
db.prepare("UPDATE users SET role = 'admin' WHERE id = ?").run(admin.id);

// --- a new ad waits for review in production -----------------------------
let r = await req('POST', '/api/classifieds', adPayload({ contact_phone: '09120000001', contact_visible: true }), bearer(owner.token), prodEnv);
check(r.status === 201 && r.json?.ad?.status === 'pending', 'a production ad must be created as pending');
const pendingId = r.json.ad.id;
check(adStatus(pendingId).status === 'pending', 'the stored status must be pending');

r = await req('POST', '/api/classifieds', adPayload(), bearer(owner.token));
check(r.status === 201 && r.json?.ad?.status === 'active', 'outside production an ad publishes directly');
const liveId = r.json.ad.id;

r = await req('GET', '/api/classifieds?limit=50', undefined, {}, prodEnv);
check(r.status === 200 && !r.json.ads.some((ad) => ad.id === pendingId), 'a pending ad must not appear in the public list');
check(r.json.ads.some((ad) => ad.id === liveId), 'an active ad must appear in the public list');

r = await req('GET', `/api/classifieds/${pendingId}`, undefined, {}, prodEnv);
check(r.status === 404, 'a pending ad must not be readable by id');

// --- the admin queue ------------------------------------------------------
r = await req('GET', '/api/admin/classifieds?status=pending', undefined, bearer(admin.token), prodEnv);
check(r.status === 200 && r.json?.ads?.some((ad) => ad.id === pendingId), 'the pending queue must list the ad');
check(Number(r.json.ads.find((ad) => ad.id === pendingId).open_reports) === 0, 'the queue must carry the open report count');
r = await req('GET', '/api/admin/classifieds', undefined, bearer(owner.token), prodEnv);
check(r.status === 403 && r.json?.error === 'forbidden', 'the moderation queue must be admin only');
r = await req('GET', '/api/admin/classifieds', undefined, undefined, prodEnv);
check(r.status === 401, 'the moderation queue requires a session');
r = await req('GET', '/api/admin/classifieds?status=bogus', undefined, bearer(admin.token), prodEnv);
check(r.status === 400 && r.json?.error === 'invalid_status_filter', 'an unknown status filter must be rejected');

// --- decisions ------------------------------------------------------------
r = await req('POST', `/api/admin/classifieds/${pendingId}/moderate`, { decision: 'approve' }, bearer(owner.token), prodEnv);
check(r.status === 403 && r.json?.error === 'forbidden', 'a non-admin must not moderate');
r = await req('POST', `/api/admin/classifieds/${pendingId}/moderate`, { decision: 'maybe' }, bearer(admin.token), prodEnv);
check(r.status === 400 && r.json?.error === 'invalid_decision', 'an unknown decision must be rejected');
r = await req('POST', `/api/admin/classifieds/${pendingId}/moderate`, { decision: 'approve' }, bearer(admin.token), prodEnv);
check(r.status === 200 && r.json?.ad?.status === 'active', 'approving must publish the ad');
check(adStatus(pendingId).status === 'active' && adStatus(pendingId).reviewed_by === admin.id, 'the approval must record the reviewer');
check(adStatus(pendingId).reviewed_at !== null, 'the approval must record a timestamp');
let audits = auditRows(pendingId);
check(audits.length === 1 && audits[0].from_status === 'pending' && audits[0].to_status === 'active', 'the approval must be audited');

r = await req('GET', `/api/classifieds/${pendingId}`, undefined, {}, prodEnv);
check(r.status === 200 && r.json?.ad?.id === pendingId, 'an approved ad must be publicly readable');
check(r.json.ad.contact_phone === '09120000001', 'a visible contact phone must be returned');

r = await req('POST', `/api/admin/classifieds/${pendingId}/moderate`, { decision: 'approve' }, bearer(admin.token), prodEnv);
check(r.status === 409 && r.json?.error === 'ad_not_moderatable', 'an already live ad must not be approved twice');

// --- an owner who is also an admin cannot rule on their own ad -----------
db.prepare("UPDATE users SET role = 'admin' WHERE id = ?").run(owner.id);
r = await req('POST', '/api/classifieds', adPayload({ title: 'Second listing from the owner' }), bearer(owner.token), prodEnv);
const ownId = r.json.ad.id;
r = await req('POST', `/api/admin/classifieds/${ownId}/moderate`, { decision: 'approve' }, bearer(owner.token), prodEnv);
check(r.status === 403 && r.json?.error === 'cannot_moderate_own_ad', 'an admin must not approve their own ad');
check(adStatus(ownId).status === 'pending', 'the refused decision must leave the ad pending');
db.prepare("UPDATE users SET role = 'customer' WHERE id = ?").run(owner.id);

// --- hidden contact details ----------------------------------------------
r = await req('POST', '/api/classifieds', adPayload({ title: 'Listing with a hidden phone', contact_phone: '09120000002', contact_visible: false }), bearer(owner.token), prodEnv);
const hiddenId = r.json.ad.id;
await req('POST', `/api/admin/classifieds/${hiddenId}/moderate`, { decision: 'approve' }, bearer(admin.token), prodEnv);
r = await req('GET', `/api/classifieds/${hiddenId}`, undefined, {}, prodEnv);
check(r.status === 200 && r.json?.ad?.contact_phone === null, 'a hidden contact phone must never be returned');

// --- rejection ------------------------------------------------------------
r = await req('POST', '/api/classifieds', adPayload({ title: 'Third listing to be rejected' }), bearer(owner.token), prodEnv);
const rejectId = r.json.ad.id;
r = await req('POST', `/api/admin/classifieds/${rejectId}/moderate`, { decision: 'reject', note: 'Prohibited item' }, bearer(admin.token), prodEnv);
check(r.status === 200 && r.json?.ad?.status === 'rejected', 'rejecting must move the ad to rejected');
check(adStatus(rejectId).moderation_note === 'Prohibited item', 'the rejection note must be stored');
audits = auditRows(rejectId);
check(audits.length === 1 && audits[0].to_status === 'rejected' && audits[0].note === 'Prohibited item', 'the rejection must be audited with its note');
r = await req('GET', '/api/classifieds?limit=50', undefined, {}, prodEnv);
check(!r.json.ads.some((ad) => ad.id === rejectId), 'a rejected ad must stay out of the public list');
r = await req('GET', `/api/classifieds/${rejectId}`, undefined, {}, prodEnv);
check(r.status === 404, 'a rejected ad must not be readable by id');

r = await req('POST', `/api/admin/classifieds/${rejectId}/moderate`, { decision: 'approve' }, bearer(admin.token), prodEnv);
check(r.status === 200 && r.json?.ad?.status === 'active', 'a rejected ad must be approvable after an appeal');
check(auditRows(rejectId).length === 2, 'the appeal decision must add a second audit row');

// --- reports --------------------------------------------------------------
r = await req('POST', `/api/classifieds/${liveId}/report`, { reason: 'spam', note: 'Repeated posting' }, bearer(reporter.token));
check(r.status === 201 && r.json?.report?.status === 'open', 'a user must be able to report an active ad');
r = await req('POST', `/api/classifieds/${liveId}/report`, { reason: 'fraud' }, bearer(reporter.token));
check(r.status === 409 && r.json?.error === 'already_reported', 'one report per user per ad');
r = await req('POST', `/api/classifieds/${liveId}/report`, { reason: 'spam' }, bearer(owner.token));
check(r.status === 400 && r.json?.error === 'cannot_report_own_ad', 'an owner must not report their own ad');
r = await req('POST', `/api/classifieds/${liveId}/report`, { reason: 'nonsense' }, bearer(reporter.token));
check(r.status === 400 && r.json?.error === 'invalid_report_reason', 'an unknown reason must be rejected');
r = await req('POST', '/api/classifieds/does-not-exist/report', { reason: 'spam' }, bearer(reporter.token));
check(r.status === 404 && r.json?.error === 'ad_not_found', 'reporting an unknown ad must be 404');
r = await req('POST', `/api/classifieds/${liveId}/report`, { reason: 'spam' });
check(r.status === 401, 'reporting requires a session');

r = await req('GET', '/api/admin/classified-reports', undefined, bearer(admin.token));
check(r.status === 200 && r.json?.reports?.some((report) => report.ad_id === liveId), 'the report queue must list the report');
check(r.json.reports[0].ad_title === 'Used bicycle in good condition', 'the report queue must join the ad title');
r = await req('GET', '/api/admin/classified-reports', undefined, bearer(reporter.token));
check(r.status === 403, 'the report queue must be admin only');

r = await req('GET', `/api/admin/classifieds?status=active&limit=50`, undefined, bearer(admin.token));
const liveRow = r.json.ads.find((ad) => ad.id === liveId);
check(Number(liveRow.open_reports) === 1, 'the moderation queue must count open reports');

// Taking down a reported live ad actions its reports.
r = await req('POST', `/api/admin/classifieds/${liveId}/moderate`, { decision: 'reject', note: 'Confirmed spam' }, bearer(admin.token));
check(r.status === 200 && r.json?.ad?.status === 'rejected', 'a reported live ad must be takedownable');
const reportStatus = db.prepare('SELECT status FROM classified_reports WHERE ad_id = ?').get(liveId);
check(reportStatus.status === 'actioned', 'rejecting an ad must action its open reports');
r = await req('GET', '/api/admin/classified-reports?status=actioned', undefined, bearer(admin.token));
check(r.json.reports.some((report) => report.ad_id === liveId), 'the actioned report must move to the actioned queue');
r = await req('GET', '/api/admin/classified-reports', undefined, bearer(admin.token));
check(!r.json.reports.some((report) => report.ad_id === liveId), 'the actioned report must leave the open queue');

// --- daily cap ------------------------------------------------------------
const spammer = await register('09365557943');
for (let i = 0; i < 5; i += 1) {
  r = await req('POST', '/api/classifieds', adPayload({ title: `Bulk listing number ${i + 1}` }), bearer(spammer.token), prodEnv);
  check(r.status === 201, `listing ${i + 1} of 5 must be accepted`);
}
r = await req('POST', '/api/classifieds', adPayload({ title: 'Bulk listing number six' }), bearer(spammer.token), prodEnv);
check(r.status === 429 && r.json?.error === 'classified_daily_limit', 'the sixth ad in a day must be refused');

// --- scheduled sweep ------------------------------------------------------
db.prepare("INSERT INTO classified_ads (id, user_id, title, description, category, location, status, expires_at) VALUES ('old-expired', ?, 'Expired listing', 'This one is past its window.', 'misc', 'Tabriz', 'active', datetime('now', '-2 days'))").run(owner.id);
db.prepare("INSERT INTO classified_ads (id, user_id, title, description, category, location, status, expires_at, updated_at) VALUES ('old-removed', ?, 'Removed long ago', 'Removed more than ninety days ago.', 'misc', 'Tabriz', 'removed', datetime('now', '+10 days'), datetime('now', '-100 days'))").run(owner.id);
db.prepare("INSERT INTO classified_ads (id, user_id, title, description, category, location, status, expires_at, updated_at) VALUES ('fresh-removed', ?, 'Removed yesterday', 'Removed recently, keep it.', 'misc', 'Tabriz', 'removed', datetime('now', '+10 days'), datetime('now', '-1 day'))").run(owner.id);

await worker.scheduled({ scheduledTime: Date.UTC(2026, 5, 1, 3, 2, 0) }, prodEnv);

check(adStatus('old-expired').status === 'expired', 'the sweep must expire an ad past its window');
check(db.prepare("SELECT id FROM classified_ads WHERE id = 'old-removed'").get() === undefined, 'the sweep must purge a removed ad older than 90 days');
check(db.prepare("SELECT id FROM classified_ads WHERE id = 'fresh-removed'").get() !== undefined, 'the sweep must keep a recently removed ad');
check(adStatus(pendingId).status === 'active', 'the sweep must not touch a live, unexpired ad');
r = await req('GET', '/api/classifieds?limit=50', undefined, {}, prodEnv);
check(!r.json.ads.some((ad) => ad.id === 'old-expired'), 'an expired ad must drop out of the public list');

console.log(`classifieds moderation + reports + sweep tests: PASS (${assertions} assertions)`);
