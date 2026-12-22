import { DatabaseSync } from 'node:sqlite';
import fs from 'node:fs';
import worker from './worker/index.js';
import * as mon from './shared/monitoring.js';

// ---------------------------------------------------------------------------
// Real SQLite schema + D1-shaped adapter (same pattern as test.integration.mjs)
// ---------------------------------------------------------------------------

const db = new DatabaseSync(':memory:');
for (const file of fs.readdirSync(new URL('./migrations/', import.meta.url))
  .filter(n => /^\d+_[A-Za-z0-9._-]+\.sql$/.test(n))
  .sort((a, b) => Number(a.split('_')[0]) - Number(b.split('_')[0]) || a.localeCompare(b))) {
  db.exec(fs.readFileSync(new URL(`./migrations/${file}`, import.meta.url), 'utf8'));
}

const prepare = (sql) => {
  let params = [];
  return {
    bind(...args) { params = args; return this; },
    async first() { const row = db.prepare(sql).get(...params); return row ? { ...row } : null; },
    async all() { return { results: db.prepare(sql).all(...params).map(r => ({ ...r })) }; },
    async run() {
      const result = db.prepare(sql).run(...params);
      return { success: true, meta: { changes: Number(result.changes), last_row_id: Number(result.lastInsertRowid) } };
    }
  };
};

const env = { CURSOR_SECRET: 'm'.repeat(32), ENVIRONMENT: 'test', DB: { prepare } };
const reset = () => db.exec('DELETE FROM error_events; DELETE FROM error_notification_log; DELETE FROM error_heal_state; DELETE FROM auth_rate_limits;');

let passed = 0;
const check = (condition, label) => {
  if (!condition) throw new Error(`FAILED: ${label}`);
  passed += 1;
};

// ---------------------------------------------------------------------------
// 1. Central error logging
// ---------------------------------------------------------------------------

reset();
const loggedId = await mon.logErrorEvent(env, {
  severity: 'critical', source: 'd1', event: 'db_failure', requestId: 'req-1', userId: 'u-1',
  route: '/api/orders', message: 'constraint exploded', stack: 'Error: x\n  at y', metadata: { attempt: 2 }
});
check(typeof loggedId === 'string' && loggedId.length > 0, 'logErrorEvent returns an id');

const stored = db.prepare('SELECT * FROM error_events WHERE id = ?').get(loggedId);
check(stored.environment === 'test', 'environment is recorded');
check(stored.source === 'd1' && stored.severity === 'critical', 'source and severity are recorded');
check(stored.event === 'db_failure' && stored.request_id === 'req-1' && stored.user_id === 'u-1', 'event and correlation ids are recorded');
check(stored.route === '/api/orders' && stored.message === 'constraint exploded', 'route and message are recorded');
check(String(stored.stack).includes('at y'), 'stack is recorded');
check(JSON.parse(stored.metadata).attempt === 2, 'metadata is stored as JSON');
check(stored.created_at && String(stored.created_at).length >= 19, 'timestamp is defaulted by the database');

// Unknown enum values are coerced rather than rejected, so logging never fails.
const coerced = await mon.logErrorEvent(env, { severity: 'shout', source: 'nope', event: 'coerce' });
const coercedRow = db.prepare('SELECT source, severity FROM error_events WHERE id = ?').get(coerced);
check(coercedRow.source === 'worker' && coercedRow.severity === 'error', 'invalid enums fall back to safe defaults');

// Credentials must never reach storage.
const secretId = await mon.logErrorEvent(env, { severity: 'error', event: 'leak', message: 'token ghp_ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789 used' });
const secretRow = db.prepare('SELECT message FROM error_events WHERE id = ?').get(secretId);
check(secretRow.message.includes('[redacted]') && !secretRow.message.includes('ghp_ABCDEF'), 'credentials are redacted');

// Logging must be inert, never throwing, when there is no usable database.
check(await mon.logErrorEvent({}, { event: 'no_db' }) === null, 'no database returns null');
check(await mon.logErrorEvent({ DB: { prepare() { throw new Error('boom'); } } }, { event: 'broken' }) === null, 'broken database returns null');
check(await mon.logErrorEvent({ ...env, ERROR_MONITORING_ENABLED: 'false' }, { event: 'off' }) === null, 'disabled monitoring returns null');

// Action results attach to the event row.
await mon.logAction(env, loggedId, { action: 'retry', result: 'succeeded' });
const actionRow = db.prepare('SELECT action_taken, action_result FROM error_events WHERE id = ?').get(loggedId);
check(actionRow.action_taken === 'retry' && actionRow.action_result === 'succeeded', 'logAction records action_taken/action_result');

// ---------------------------------------------------------------------------
// 2. Classification helpers
// ---------------------------------------------------------------------------

check(mon.severityFromStatus(503) === 'error', '5xx maps to error');
check(mon.severityFromStatus(404) === 'warn', '4xx maps to warn');
check(mon.severityFromStatus(200) === 'info', '2xx maps to info');
const classified = mon.classifyError(Object.assign(new Error('nope'), { code: 'bad_thing' }), { route: '/r', requestId: 'q' });
check(classified.event === 'bad_thing' && classified.severity === 'critical', 'classifyError uses the error code');

// ---------------------------------------------------------------------------
// 3. Health summary
// ---------------------------------------------------------------------------

reset();
await mon.logErrorEvent(env, { severity: 'critical', event: 'c1' });
await mon.logErrorEvent(env, { severity: 'critical', event: 'c2' });
await mon.logErrorEvent(env, { severity: 'info', event: 'i1' });
const summary = await mon.healthErrorSummary(env);
check(summary.available === true && summary.critical_count === 2, 'health summary counts recent criticals');
check(typeof summary.last_critical_at === 'string', 'health summary reports the last critical timestamp');
check((await mon.healthErrorSummary({})).available === false, 'health summary degrades without a database');

// ---------------------------------------------------------------------------
// 4. Admin listing and filters
// ---------------------------------------------------------------------------

reset();
await mon.logErrorEvent(env, { severity: 'critical', source: 'd1', event: 'alpha', route: '/a' });
await mon.logErrorEvent(env, { severity: 'warn', source: 'worker', event: 'beta', route: '/b' });
await mon.logErrorEvent(env, { severity: 'critical', source: 'worker', event: 'gamma', route: '/c' });

const all = await mon.listErrorEvents(env, {});
check(all.total === 3 && all.rows.length === 3, 'listing returns every event');
check(all.rows[0].metadata === null || typeof all.rows[0].metadata === 'object', 'metadata is decoded for clients');
check((await mon.listErrorEvents(env, { severity: 'critical' })).total === 2, 'severity filter works');
check((await mon.listErrorEvents(env, { source: 'd1' })).total === 1, 'source filter works');
check((await mon.listErrorEvents(env, { event: 'beta' })).total === 1, 'event filter works');
const paged = await mon.listErrorEvents(env, { limit: 2, offset: 2 });
check(paged.rows.length === 1 && paged.total === 3, 'pagination keeps the total');

// ---------------------------------------------------------------------------
// 5. Notification rate limiting
// ---------------------------------------------------------------------------

reset();
const realFetch = globalThis.fetch;
let fetchCalls = [];
let fetchResponder = () => new Response('{}', { status: 200 });
globalThis.fetch = async (url, init) => { fetchCalls.push({ url: String(url), init }); return fetchResponder(); };

try {
  const alertEnv = { ...env, ALERT_WEBHOOK_URL: 'https://hooks.example.com/x' };

  check(mon.notificationsConfigured(env).length === 0, 'no channels configured by default');
  check((await mon.dispatchNotification(env, { event: 'x', severity: 'critical' })).status === 'skipped', 'dispatch is skipped without channels');

  const first = await mon.dispatchNotification(alertEnv, { event: 'unhandled_exception', severity: 'critical', route: '/api/orders', message: 'boom' });
  check(first.status === 'sent' && fetchCalls.length === 1, 'first alert is sent');

  // Same event + route inside the window is deduplicated.
  const duplicate = await mon.dispatchNotification(alertEnv, { event: 'unhandled_exception', severity: 'critical', route: '/api/orders', message: 'boom' });
  check(duplicate.status === 'suppressed' && fetchCalls.length === 1, 'duplicate alert is suppressed without a second call');

  // A different key is still blocked once the per-channel cap is reached.
  const capped = await mon.dispatchNotification({ ...alertEnv, ALERT_MAX_PER_WINDOW: '1' }, { event: 'other', severity: 'critical', route: '/api/x' });
  check(capped.status === 'suppressed' && fetchCalls.length === 1, 'per-channel window cap is enforced');

  // Raising the cap lets distinct keys through, and the cap then stops the flood.
  reset();
  const roomy = { ...alertEnv, ALERT_MAX_PER_WINDOW: '3' };
  const beforeRoomy = fetchCalls.length;
  for (const route of ['/1', '/2', '/3', '/4']) {
    await mon.dispatchNotification(roomy, { event: 'flood', severity: 'critical', route });
  }
  check(fetchCalls.length - beforeRoomy === 3, 'window cap allows exactly the configured number of alerts');

  // A failing transport is reported, not thrown.
  fetchResponder = () => new Response('nope', { status: 500 });
  reset();
  const failed = await mon.dispatchNotification(alertEnv, { event: 'bad_transport', severity: 'critical', route: '/t' });
  check(failed.channels[0].status === 'rejected', 'a rejected transport is reported as rejected');

  fetchResponder = () => { throw new Error('network down'); };
  reset();
  const threw = await mon.dispatchNotification(alertEnv, { event: 'throwing', severity: 'critical', route: '/t2' });
  check(threw.channels[0].status === 'failed', 'a throwing transport is contained');
} finally {
  globalThis.fetch = realFetch;
}

// ---------------------------------------------------------------------------
// 6. Auto-fix: expired auth_rate_limits
// ---------------------------------------------------------------------------

reset();
db.prepare("INSERT INTO auth_rate_limits (bucket, key_hash, window_start, request_count, expires_at) VALUES ('login', ?, 1, 1, ?)").run('a'.repeat(64), Date.now() - 60_000);
db.prepare("INSERT INTO auth_rate_limits (bucket, key_hash, window_start, request_count, expires_at) VALUES ('login', ?, 1, 1, ?)").run('b'.repeat(64), Date.now() + 600_000);

const dryPurge = await mon.purgeExpiredAuthRateLimits(env, { dryRun: true });
check(dryPurge.status === 'dry_run' && dryPurge.would_delete === 1, 'dry-run reports expired auth rows');
check(db.prepare('SELECT COUNT(*) AS c FROM auth_rate_limits').get().c === 2, 'dry-run deletes nothing');

const realPurge = await mon.purgeExpiredAuthRateLimits(env, { dryRun: false });
check(realPurge.status === 'applied' && realPurge.deleted === 1, 'applied purge removes expired auth rows');
check(db.prepare('SELECT COUNT(*) AS c FROM auth_rate_limits').get().c === 1, 'future auth rows survive the purge');

// ---------------------------------------------------------------------------
// 7. Auto-fix: retention purge
// ---------------------------------------------------------------------------

reset();
db.prepare("INSERT INTO error_events (id, created_at, environment, source, severity, event) VALUES ('old', datetime('now','-100 days'), 'test', 'worker', 'error', 'old_event')").run();
db.prepare("INSERT INTO error_events (id, created_at, environment, source, severity, event) VALUES ('new', datetime('now','-1 days'), 'test', 'worker', 'error', 'new_event')").run();
db.prepare("INSERT INTO error_notification_log (id, channel, dedupe_key, created_at) VALUES ('n-old', 'webhook', 'k', datetime('now','-100 days'))").run();

const dryRetention = await mon.purgeErrorEvents(env, { dryRun: true });
check(dryRetention.status === 'dry_run' && dryRetention.would_delete === 1 && dryRetention.retention_days === 90, 'dry-run reports retention candidates');
check(db.prepare('SELECT COUNT(*) AS c FROM error_events').get().c === 2, 'dry-run keeps old events');

const realRetention = await mon.purgeErrorEvents(env, { dryRun: false });
check(realRetention.status === 'applied' && realRetention.deleted === 1, 'applied retention removes the old event');
check(db.prepare("SELECT COUNT(*) AS c FROM error_events WHERE id = 'new'").get().c === 1, 'recent events survive retention');
check(db.prepare('SELECT COUNT(*) AS c FROM error_notification_log').get().c === 0, 'old notification rows are purged too');

// Retention is bounded to a sane window.
check(mon.retentionDays({ ERROR_EVENT_RETENTION_DAYS: '5' }) === 90, 'retention below the floor is ignored');
check(mon.retentionDays({ ERROR_EVENT_RETENTION_DAYS: '30' }) === 30, 'retention accepts the floor');

// ---------------------------------------------------------------------------
// 8. Auto-fix: additive schema recreation
// ---------------------------------------------------------------------------

reset();
db.exec('DROP INDEX idx_error_notification_log_dedupe; DROP TABLE error_notification_log;');

const drySchema = await mon.ensureRequiredSchema(env, { dryRun: true });
check(drySchema.status === 'dry_run' && drySchema.would_create.includes('error_notification_log'), 'dry-run reports missing monitoring tables');
check(db.prepare("SELECT COUNT(*) AS c FROM sqlite_master WHERE name = 'error_notification_log'").get().c === 0, 'dry-run creates nothing');

const realSchema = await mon.ensureRequiredSchema(env, { dryRun: false });
check(realSchema.status === 'applied' && realSchema.created.includes('error_notification_log'), 'applied healing recreates the table');
check(db.prepare("SELECT COUNT(*) AS c FROM sqlite_master WHERE name = 'error_notification_log'").get().c === 1, 'table exists after healing');

const noDrift = await mon.ensureRequiredSchema(env, { dryRun: true });
check(noDrift.status === 'no_drift', 'healthy schema reports no drift');

// Application tables are reported, never invented.
const bareDb = new DatabaseSync(':memory:');
bareDb.exec(fs.readFileSync(new URL('./migrations/0002_error_events.sql', import.meta.url), 'utf8'));
const bareEnv = { ...env, DB: { prepare: (sql) => {
  let params = [];
  return {
    bind(...args) { params = args; return this; },
    async first() { const row = bareDb.prepare(sql).get(...params); return row ? { ...row } : null; },
    async all() { return { results: bareDb.prepare(sql).all(...params).map(r => ({ ...r })) }; },
    async run() { return { meta: { changes: Number(bareDb.prepare(sql).run(...params).changes) } }; }
  };
} } };
const drift = await mon.ensureRequiredSchema(bareEnv, { dryRun: false });
check(drift.status === 'drift_reported' && drift.missing_app_tables.includes('users'), 'application drift is reported');
check(bareDb.prepare("SELECT COUNT(*) AS c FROM sqlite_master WHERE name = 'users'").get().c === 0, 'application tables are never auto-created');
check(bareDb.prepare("SELECT COUNT(*) AS c FROM error_events WHERE event = 'schema_drift'").get().c === 1, 'drift is logged as a critical event');

// ---------------------------------------------------------------------------
// 9. Auto-fix: transient D1 retry
// ---------------------------------------------------------------------------

let attempts = 0;
const retried = await mon.retryTransient(async () => {
  attempts += 1;
  if (attempts < 3) throw new Error('D1_ERROR: storage busy');
  return 'ok';
}, { baseDelayMs: 1, sleep: async () => {} });
check(retried === 'ok' && attempts === 3, 'transient D1 errors are retried until they succeed');

let hardAttempts = 0;
let hardThrew = false;
try {
  await mon.retryTransient(async () => {
    hardAttempts += 1;
    throw new Error('UNIQUE constraint failed');
  }, { baseDelayMs: 1, sleep: async () => {} });
} catch { hardThrew = true; }
check(hardThrew && hardAttempts === 1, 'non-transient errors are not retried');
check(mon.isTransientD1Error(new Error('database is locked')) === true, 'lock contention is transient');
check(mon.isTransientD1Error(new Error('CHECK constraint failed')) === false, 'constraint failures are not transient');

// ---------------------------------------------------------------------------
// 10. Auto-fix: GitHub issue reporting
// ---------------------------------------------------------------------------

reset();
const ghEvent = { event: 'unhandled_exception', severity: 'critical', route: '/api/orders', message: 'boom', requestId: 'r1' };
const ghEnv = { ...env, GITHUB_TOKEN: 'ghp_testtokenvalue1234567890', GITHUB_REPO: 'owner/repo' };

const ghFetch = globalThis.fetch;
let ghCalls = [];
let ghIssues = [];
globalThis.fetch = async (url, init = {}) => {
  ghCalls.push({ url: String(url), method: init.method || 'GET', body: init.body ? JSON.parse(init.body) : null });
  if (String(url).includes('/issues?') ) return new Response(JSON.stringify(ghIssues), { status: 200 });
  if (String(url).endsWith('/issues')) return new Response(JSON.stringify({ number: 7 }), { status: 201 });
  return new Response('{}', { status: 201 });
};

try {
  check((await mon.reportToGitHub(env, ghEvent)).status === 'skipped', 'GitHub reporting is skipped without a token');
  check((await mon.reportToGitHub(ghEnv, ghEvent, { dryRun: true })).status === 'dry_run' && ghCalls.length === 0, 'dry-run performs no GitHub calls');

  const created = await mon.reportToGitHub(ghEnv, ghEvent, { dryRun: false });
  check(created.status === 'created' && created.issue === 7, 'a new issue is created');
  const createCall = ghCalls.find(c => c.method === 'POST' && c.url.endsWith('/issues'));
  check(String(createCall.body.body).includes('auto-error-signature:'), 'the issue body carries a dedupe marker');
  check(Array.isArray(createCall.body.labels) && createCall.body.labels[0] === 'auto-error', 'the issue is labelled');

  ghCalls = [];
  ghIssues = [{ number: 9, body: createCall.body.body }];
  const commented = await mon.reportToGitHub(ghEnv, ghEvent, { dryRun: false });
  check(commented.status === 'commented' && commented.issue === 9, 'a repeat occurrence comments instead of reopening');
  check(!ghCalls.some(c => c.method === 'POST' && c.url.endsWith('/issues')), 'no duplicate issue is created');
} finally {
  globalThis.fetch = ghFetch;
}

// ---------------------------------------------------------------------------
// 11. Self-heal guardrails
// ---------------------------------------------------------------------------

reset();
const seedExpired = () => db.prepare("INSERT INTO auth_rate_limits (bucket, key_hash, window_start, request_count, expires_at) VALUES ('login', ?, 1, 1, ?)").run('c'.repeat(64), Date.now() - 60_000);

seedExpired();
const defaultRun = await mon.runSelfHeal(env, { trigger: 'test' });
check(defaultRun.dry_run === true, 'self-heal is dry-run by default');
check(db.prepare('SELECT COUNT(*) AS c FROM auth_rate_limits').get().c === 1, 'default self-heal mutates nothing');
check(defaultRun.actions.some(a => a.action === 'ensure_schema' && a.status === 'no_drift'), 'self-heal checks schema');
check(defaultRun.actions.some(a => a.action === 'purge_auth_rate_limits' && a.status === 'dry_run'), 'self-heal dry-runs the purge');

reset(); seedExpired();
const noConfirm = await mon.runSelfHeal({ ...env, AUTO_HEAL_DRY_RUN: 'false' }, { trigger: 'test' });
check(noConfirm.dry_run === true, 'turning dry-run off still requires the confirm phrase');
check(db.prepare('SELECT COUNT(*) AS c FROM auth_rate_limits').get().c === 1, 'no mutation without confirmation');

reset(); seedExpired();
const confirmed = await mon.runSelfHeal({ ...env, AUTO_HEAL_DRY_RUN: 'false', AUTO_HEAL_CONFIRM: 'I_UNDERSTAND' }, { trigger: 'test' });
check(confirmed.dry_run === false, 'both gates together allow execution');
check(db.prepare('SELECT COUNT(*) AS c FROM auth_rate_limits').get().c === 0, 'confirmed self-heal removes expired rows');

const disabled = await mon.runSelfHeal({ ...env, AUTO_HEAL_ENABLED: 'false' }, { trigger: 'test' });
check(disabled.skipped === true, 'AUTO_HEAL_ENABLED=false disables the whole run');

// Every action lands in error_events with action_taken/action_result.
const actionRows = db.prepare("SELECT action_taken, action_result FROM error_events WHERE event = 'auto_heal_action'").all();
check(actionRows.length >= 4, 'each auto-fix action is logged');
check(actionRows.every(r => r.action_taken && r.action_result), 'logged actions carry action_taken and action_result');
check(actionRows.some(r => r.action_taken === 'purge_auth_rate_limits'), 'the purge action is logged by name');

// A scan never throws, even when the database is unusable.
const brokenScan = await mon.scanAndAlert({ ...env, DB: { prepare() { throw new Error('down'); } } }, { trigger: 'test' });
check(brokenScan.healed && brokenScan.alerted === 0, 'scanAndAlert survives a broken database');

// ---------------------------------------------------------------------------
// 12. Admin routes
// ---------------------------------------------------------------------------

reset();
await mon.logErrorEvent(env, { severity: 'critical', source: 'd1', event: 'admin_visible', route: '/a' });

const fake = (user) => {
  const calls = [];
  return {
    calls,
    respond: (body, status = 200, extra = {}) => { calls.push({ body, status, extra }); return { status, body, extra }; },
    getSessionUser: async () => user,
    rateLimit: () => null,
    requestId: 'req-admin'
  };
};

const unauth = fake(null);
const unauthResult = await mon.handleMonitoringRoutes(new Request('https://x.test/api/admin/errors'), env, unauth);
check(unauthResult.status === 401, 'admin error log requires a session');

const forbidden = fake({ id: 'u', role: 'customer' });
check((await mon.handleMonitoringRoutes(new Request('https://x.test/api/admin/errors'), env, forbidden)).status === 403, 'admin error log rejects non-admins');

const adminHelpers = fake({ id: 'u', role: 'admin' });
const listResult = await mon.handleMonitoringRoutes(new Request('https://x.test/api/admin/errors?severity=critical'), env, adminHelpers);
check(listResult.status === 200 && listResult.body.ok === true && listResult.body.total === 1, 'admin can list errors');
check(listResult.body.summary && listResult.body.summary.available === true, 'admin listing includes the health summary');

const badFilter = fake({ id: 'u', role: 'admin' });
check((await mon.handleMonitoringRoutes(new Request('https://x.test/api/admin/errors?severity=loud'), env, badFilter)).status === 400, 'invalid severity filter is rejected');

const badPage = fake({ id: 'u', role: 'admin' });
check((await mon.handleMonitoringRoutes(new Request('https://x.test/api/admin/errors?limit=500'), env, badPage)).status === 400, 'invalid pagination is rejected');

const wrongMethod = fake({ id: 'u', role: 'admin' });
check((await mon.handleMonitoringRoutes(new Request('https://x.test/api/admin/errors', { method: 'POST' }), env, wrongMethod)).status === 405, 'wrong method is rejected');

const notOurs = fake({ id: 'u', role: 'admin' });
check(await mon.handleMonitoringRoutes(new Request('https://x.test/api/orders'), env, notOurs) === null, 'unrelated paths are passed through');

const healResult = await mon.handleMonitoringRoutes(new Request('https://x.test/api/admin/errors/self-heal', { method: 'POST' }), env, fake({ id: 'u', role: 'admin' }));
check(healResult.status === 200 && healResult.body.dry_run === true, 'the self-heal endpoint stays dry-run under default env');

// Worker-level: unauthenticated admin access is 401 through the real router.
const workerAdmin = await worker.fetch(new Request('https://x.test/api/admin/errors'), env);
check(workerAdmin.status === 401, 'worker returns 401 for the admin error log without a session');

// ---------------------------------------------------------------------------
// 13. Global error boundary
// ---------------------------------------------------------------------------

reset();
const boundary = await mon.recordBoundaryError(env, { error: new Error('escaped'), request: new Request('https://x.test/api/boom'), requestId: 'req-9' });
check(typeof boundary.id === 'string', 'the boundary records an event id');
const boundaryRow = db.prepare('SELECT event, severity, route, request_id FROM error_events WHERE id = ?').get(boundary.id);
check(boundaryRow.event === 'unhandled_exception' && boundaryRow.severity === 'critical', 'the boundary logs a critical unhandled_exception');
check(boundaryRow.route === '/api/boom' && boundaryRow.request_id === 'req-9', 'the boundary captures route and request id');

// An unexpected throw inside the router must become a logged 500, not an escape.
reset();
const hostile = {
  url: 'https://x.test/api/admin/errors',
  headers: new Headers(),
  get method() { throw new Error('handler exploded'); }
};
const boundaryResponse = await worker.fetch(hostile, env);
const boundaryJson = await boundaryResponse.json();
check(boundaryResponse.status === 500 && boundaryJson.error === 'internal_error', 'the worker boundary returns 500 internal_error');
check(db.prepare("SELECT COUNT(*) AS c FROM error_events WHERE event = 'unhandled_exception'").get().c === 1, 'the worker boundary persists the failure');

// Health surfaces the recent criticals.
const health = await worker.fetch(new Request('https://x.test/api/health'), env);
const healthJson = await health.json();
check(health.status === 200 && healthJson.errors.available === true, 'health includes an error summary');
check(healthJson.errors.critical_count >= 1, 'health reports the critical error count');

// ---------------------------------------------------------------------------
// 14. Retention schema and cron wiring
// ---------------------------------------------------------------------------

const indexNames = db.prepare("SELECT name FROM sqlite_master WHERE type = 'index' AND tbl_name = 'error_events'").all().map(r => r.name);
for (const name of ['idx_error_events_created', 'idx_error_events_severity', 'idx_error_events_source']) {
  check(indexNames.includes(name), `error_events index ${name} exists`);
}
check(mon.MONITORING_CRON === '*/15 * * * *', 'monitoring cron is every 15 minutes');

console.log(`error monitoring + self-healing tests: PASS (${passed} assertions)`);
