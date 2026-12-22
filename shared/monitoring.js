/**
 * Error monitoring and self-healing for nejat-bede.
 *
 * This module is deliberately dependency-free and never imports worker
 * internals, so both `worker/index.js` and `live-v211/index.js` can use it.
 *
 * Two rules shape the whole file:
 *
 * 1. Logging must never break the request that is already failing. Every write
 *    path is wrapped and returns null/false instead of throwing.
 * 2. Auto-fix actions must never surprise anyone. They are dry-run by default
 *    and additionally require AUTO_HEAL_CONFIRM=I_UNDERSTAND before they touch
 *    data or an external service.
 */

/**
 * Guardian cron. One entry, every 5 minutes, on the Workers Free plan where
 * every invocation has a 10ms CPU budget. Each tick therefore runs exactly one
 * job, chosen from a fixed rotation, so no single invocation accumulates work.
 */
export const GUARDIAN_CRON = '*/5 * * * *';

const PHASE_WINDOW_MS = 5 * 60 * 1000;

/**
 * Rotation over a 30-minute cycle. Alert sweeps and maintenance never share a
 * tick: the sweep is the only job that can fan out into network calls, and the
 * purges are the only jobs that write, so splitting them keeps both cheap.
 */
const GUARDIAN_PHASES = [
  'alert_sweep',
  'ensure_schema',
  'alert_sweep',
  'purge_auth_rate_limits',
  'alert_sweep',
  'purge_error_events'
];

/** Deterministic from the cron timestamp, so the rotation needs no stored state. */
export const guardianPhase = (scheduledTime) => Math.floor(Number(scheduledTime || Date.now()) / PHASE_WINDOW_MS) % GUARDIAN_PHASES.length;

export const guardianJob = (scheduledTime) => GUARDIAN_PHASES[guardianPhase(scheduledTime)];

/** The legacy security-audit retention job runs once a day at 03:00 UTC. */
export const isDailyCleanupWindow = (scheduledTime) => {
  const at = new Date(Number(scheduledTime || Date.now()));
  return at.getUTCHours() === 3 && at.getUTCMinutes() < 5;
};

export const SEVERITIES = ['info', 'warn', 'error', 'critical'];
export const SOURCES = ['worker', 'd1', 'github', 'cloudflare', 'client'];

const DEFAULT_RETENTION_DAYS = 90;
const MIN_RETENTION_DAYS = 30;
const MAX_RETENTION_DAYS = 365;
const DEFAULT_ALERT_WINDOW_SECONDS = 900;
const DEFAULT_ALERT_MAX_PER_WINDOW = 5;
const CONFIRM_PHRASE = 'I_UNDERSTAND';
const MAX_MESSAGE = 2000;
const MAX_STACK = 8000;
const FETCH_TIMEOUT_MS = 5000;

// ---------------------------------------------------------------------------
// Configuration
// ---------------------------------------------------------------------------

const flag = (value, defaultValue) => {
  const raw = String(value ?? '').trim().toLowerCase();
  if (!raw) return defaultValue;
  if (raw === 'false' || raw === '0' || raw === 'no' || raw === 'off') return false;
  if (raw === 'true' || raw === '1' || raw === 'yes' || raw === 'on') return true;
  return defaultValue;
};

const boundedInt = (value, fallback, min, max) => {
  const raw = Number(value);
  if (!Number.isInteger(raw) || raw < min || raw > max) return fallback;
  return raw;
};

export const monitoringEnabled = (env) => flag(env?.ERROR_MONITORING_ENABLED, true);
export const autoHealEnabled = (env) => flag(env?.AUTO_HEAL_ENABLED, true);
export const retentionDays = (env) => boundedInt(env?.ERROR_EVENT_RETENTION_DAYS, DEFAULT_RETENTION_DAYS, MIN_RETENTION_DAYS, MAX_RETENTION_DAYS);

/** Dry-run is the default. Only an explicit falsey value turns it off. */
export const autoHealDryRun = (env) => flag(env?.AUTO_HEAL_DRY_RUN, true);

/** Writing to production data or an external service needs the confirm phrase. */
export const autoHealConfirmed = (env) => String(env?.AUTO_HEAL_CONFIRM ?? '').trim() === CONFIRM_PHRASE;

export const alertWindowSeconds = (env) => boundedInt(env?.ALERT_RATE_WINDOW_SECONDS, DEFAULT_ALERT_WINDOW_SECONDS, 60, 86_400);
export const alertMaxPerWindow = (env) => boundedInt(env?.ALERT_MAX_PER_WINDOW, DEFAULT_ALERT_MAX_PER_WINDOW, 1, 100);

export const environmentName = (env) => String(env?.ENVIRONMENT || '').trim() || 'unknown';

const hasDb = (env) => !!env?.DB && typeof env.DB.prepare === 'function';

// ---------------------------------------------------------------------------
// Sanitising helpers
// ---------------------------------------------------------------------------

const REDACTIONS = [
  /\bgh[pousr]_[A-Za-z0-9]{16,}\b/g,
  /\bcfut_[A-Za-z0-9]{16,}\b/g,
  /\bBearer\s+[A-Za-z0-9._-]{8,}\b/gi,
  /\b[A-Fa-f0-9]{64}\b/g
];

/** Strip anything that looks like a credential before it reaches storage. */
export const redact = (value) => {
  let text = String(value ?? '');
  for (const pattern of REDACTIONS) text = text.replace(pattern, '[redacted]');
  return text;
};

const clip = (value, max) => {
  const text = redact(value);
  return text.length > max ? `${text.slice(0, max)}…` : text;
};

const normalizeSeverity = (value) => (SEVERITIES.includes(value) ? value : 'error');
const normalizeSource = (value) => (SOURCES.includes(value) ? value : 'worker');

export const severityFromStatus = (status) => {
  const code = Number(status);
  if (!Number.isFinite(code)) return 'error';
  if (code >= 500) return 'error';
  if (code >= 400) return 'warn';
  return 'info';
};

/** Turn a thrown value into an error_events row body. */
export const classifyError = (error, context = {}) => {
  const code = error && typeof error === 'object' && typeof error.code === 'string' ? error.code : '';
  return {
    severity: context.severity || 'critical',
    source: normalizeSource(context.source || 'worker'),
    event: context.event || code || 'unhandled_exception',
    message: clip(error?.message || String(error ?? 'unknown_error'), MAX_MESSAGE),
    stack: clip(error?.stack || '', MAX_STACK),
    route: context.route || null,
    requestId: context.requestId || null,
    userId: context.userId || null,
    metadata: context.metadata || null
  };
};

// ---------------------------------------------------------------------------
// Central logging
// ---------------------------------------------------------------------------

/**
 * Persist one error event. Returns the row id, or null when monitoring is
 * disabled, the database is absent, or the insert fails.
 */
export async function logErrorEvent(env, input = {}) {
  if (!monitoringEnabled(env) || !hasDb(env)) return null;
  try {
    const id = input.id || crypto.randomUUID();
    await env.DB.prepare(
      `INSERT INTO error_events
         (id, environment, source, severity, event, request_id, user_id, route, message, stack, metadata, action_taken, action_result)
       VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`
    ).bind(
      id,
      environmentName(env),
      normalizeSource(input.source),
      normalizeSeverity(input.severity),
      String(input.event || 'unknown_event').slice(0, 120),
      input.requestId || null,
      input.userId || null,
      input.route || null,
      input.message == null ? null : clip(input.message, MAX_MESSAGE),
      input.stack == null ? null : clip(input.stack, MAX_STACK),
      input.metadata == null ? null : clip(JSON.stringify(input.metadata), MAX_MESSAGE),
      input.actionTaken || null,
      input.actionResult == null ? null : clip(input.actionResult, MAX_MESSAGE)
    ).run();
    return id;
  } catch {
    return null;
  }
}

/** Record the outcome of an auto-fix action against an existing event row. */
export async function logAction(env, id, { action, result }) {
  if (!id || !hasDb(env)) return false;
  try {
    await env.DB.prepare(
      `UPDATE error_events SET action_taken = ?, action_result = ? WHERE id = ?`
    ).bind(action || null, result == null ? null : clip(result, MAX_MESSAGE), id).run();
    return true;
  } catch {
    return false;
  }
}

const decodeRow = (row) => {
  let metadata = row.metadata ?? null;
  if (typeof metadata === 'string' && metadata) {
    try { metadata = JSON.parse(metadata); } catch { /* keep raw text */ }
  }
  return { ...row, metadata };
};

/** Read the durable log. Used by GET /api/admin/errors. */
export async function listErrorEvents(env, query = {}) {
  if (!hasDb(env)) throw new Error('database_not_configured');
  const where = [];
  const binds = [];
  if (query.severity) { where.push('severity = ?'); binds.push(String(query.severity)); }
  if (query.source) { where.push('source = ?'); binds.push(String(query.source)); }
  if (query.event) { where.push('event = ?'); binds.push(String(query.event)); }
  if (query.requestId) { where.push('request_id = ?'); binds.push(String(query.requestId)); }
  if (query.since) { where.push('created_at >= ?'); binds.push(String(query.since)); }
  if (query.until) { where.push('created_at <= ?'); binds.push(String(query.until)); }
  const clause = where.length ? `WHERE ${where.join(' AND ')}` : '';
  const limit = boundedInt(query.limit, 50, 1, 100);
  const offset = boundedInt(query.offset, 0, 0, 100_000);

  const total = await env.DB.prepare(`SELECT COUNT(*) AS count FROM error_events ${clause}`)
    .bind(...binds).first();
  const rows = await env.DB.prepare(
    `SELECT id, created_at, environment, source, severity, event, request_id, user_id, route,
            message, stack, metadata, action_taken, action_result
     FROM error_events ${clause}
     ORDER BY created_at DESC, id DESC
     LIMIT ? OFFSET ?`
  ).bind(...binds, limit, offset).all();

  return { rows: (rows?.results || []).map(decodeRow), total: Number(total?.count ?? 0), limit, offset };
}

// ---------------------------------------------------------------------------
// Health summary
// ---------------------------------------------------------------------------

/** Recent critical-error summary for /api/health. Never throws. */
export async function healthErrorSummary(env, { minutes = 60 } = {}) {
  if (!monitoringEnabled(env) || !hasDb(env)) return { available: false };
  try {
    const window = boundedInt(minutes, 60, 1, 10_080);
    const row = await env.DB.prepare(
      `SELECT COUNT(*) AS count, MAX(created_at) AS last_at
       FROM error_events
       WHERE severity = 'critical' AND created_at >= datetime('now', ?)`
    ).bind(`-${window} minutes`).first();
    return {
      available: true,
      window_minutes: window,
      critical_count: Number(row?.count ?? 0),
      last_critical_at: row?.last_at ?? null
    };
  } catch {
    return { available: false };
  }
}

// ---------------------------------------------------------------------------
// Retention
// ---------------------------------------------------------------------------

/**
 * Delete error events and notification rows older than the retention window.
 * Dry-run reports the count it would remove and changes nothing.
 */
export async function purgeErrorEvents(env, { dryRun = true } = {}) {
  if (!hasDb(env)) return { action: 'purge_error_events', status: 'skipped', reason: 'database_not_configured' };
  const days = retentionDays(env);
  try {
    if (dryRun) {
      const row = await env.DB.prepare(
        `SELECT COUNT(*) AS count FROM error_events WHERE created_at < datetime('now', ?)`
      ).bind(`-${days} days`).first();
      return { action: 'purge_error_events', status: 'dry_run', retention_days: days, would_delete: Number(row?.count ?? 0) };
    }
    const result = await retryTransient(
      () => env.DB.prepare(`DELETE FROM error_events WHERE created_at < datetime('now', ?)`).bind(`-${days} days`).run(),
      { attempts: 3, baseDelayMs: 25 }
    );
    await retryTransient(
      () => env.DB.prepare(`DELETE FROM error_notification_log WHERE created_at < datetime('now', ?)`).bind(`-${days} days`).run(),
      { attempts: 3, baseDelayMs: 25 }
    );
    return { action: 'purge_error_events', status: 'applied', retention_days: days, deleted: Number(result?.meta?.changes ?? 0) };
  } catch (error) {
    return { action: 'purge_error_events', status: 'failed', error: clip(error?.message, 200) };
  }
}

// ---------------------------------------------------------------------------
// D1 transient retry
// ---------------------------------------------------------------------------

const TRANSIENT_PATTERNS = [
  /D1_ERROR/i,
  /SQLITE_BUSY/i,
  /SQLITE_LOCKED/i,
  /database is locked/i,
  /network connection lost/i,
  /fetch failed/i,
  /timed? ?out/i,
  /internal error/i,
  /storage (is )?(busy|unavailable)/i
];

export const isTransientD1Error = (error) => {
  const text = `${error?.code || ''} ${error?.message || error || ''}`;
  return TRANSIENT_PATTERNS.some((pattern) => pattern.test(text));
};

/**
 * Retry a D1 operation with exponential backoff. Only transient failures are
 * retried; a constraint violation is rethrown immediately.
 */
export async function retryTransient(operation, { attempts = 3, baseDelayMs = 50, maxDelayMs = 1000, sleep } = {}) {
  const wait = sleep || ((ms) => new Promise((resolve) => setTimeout(resolve, ms)));
  let lastError;
  for (let attempt = 1; attempt <= attempts; attempt += 1) {
    try {
      return await operation(attempt);
    } catch (error) {
      lastError = error;
      if (attempt === attempts || !isTransientD1Error(error)) throw error;
      const backoff = Math.min(maxDelayMs, baseDelayMs * 2 ** (attempt - 1));
      await wait(backoff + Math.floor(Math.random() * baseDelayMs));
    }
  }
  throw lastError;
}

// ---------------------------------------------------------------------------
// Additive schema healing
// ---------------------------------------------------------------------------

const MONITORING_DDL = [
  `CREATE TABLE IF NOT EXISTS error_events (
     id TEXT PRIMARY KEY,
     created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
     environment TEXT NOT NULL DEFAULT 'unknown',
     source TEXT NOT NULL CHECK (source IN ('worker', 'd1', 'github', 'cloudflare', 'client')),
     severity TEXT NOT NULL CHECK (severity IN ('info', 'warn', 'error', 'critical')),
     event TEXT NOT NULL,
     request_id TEXT,
     user_id TEXT,
     route TEXT,
     message TEXT,
     stack TEXT,
     metadata TEXT,
     action_taken TEXT,
     action_result TEXT
   )`,
  `CREATE INDEX IF NOT EXISTS idx_error_events_created ON error_events(created_at DESC, id DESC)`,
  `CREATE INDEX IF NOT EXISTS idx_error_events_severity ON error_events(severity, created_at DESC)`,
  `CREATE INDEX IF NOT EXISTS idx_error_events_source ON error_events(source, created_at DESC)`,
  `CREATE INDEX IF NOT EXISTS idx_error_events_event ON error_events(event, created_at DESC)`,
  `CREATE TABLE IF NOT EXISTS error_notification_log (
     id TEXT PRIMARY KEY,
     channel TEXT NOT NULL CHECK (channel IN ('webhook', 'telegram', 'email')),
     dedupe_key TEXT NOT NULL,
     created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
   )`,
  `CREATE INDEX IF NOT EXISTS idx_error_notification_log_window ON error_notification_log(channel, created_at DESC)`,
  `CREATE INDEX IF NOT EXISTS idx_error_notification_log_dedupe ON error_notification_log(dedupe_key, created_at DESC)`
];

const MONITORING_OBJECTS = [
  'error_events',
  'idx_error_events_created',
  'idx_error_events_severity',
  'idx_error_events_source',
  'idx_error_events_event',
  'error_notification_log',
  'idx_error_notification_log_window',
  'idx_error_notification_log_dedupe'
];

/** Application tables the platform cannot run without. Drift is reported only. */
export const REQUIRED_APP_TABLES = [
  'users', 'sessions', 'products', 'orders', 'order_items', 'payments',
  'security_audit', 'auth_rate_limits'
];

/**
 * Recreate the monitoring tables/indexes if they are missing, and report drift
 * in application tables.
 *
 * Only additive `IF NOT EXISTS` DDL is ever executed, and only for objects this
 * module owns. Application tables are reported, never created here: their real
 * definition lives in migrations/, and recreating them from partial DDL would
 * be a destructive guess.
 */
export async function ensureRequiredSchema(env, { dryRun = true } = {}) {
  if (!hasDb(env)) return { action: 'ensure_schema', status: 'skipped', reason: 'database_not_configured' };
  try {
    const existing = await env.DB.prepare(
      `SELECT name FROM sqlite_master WHERE name NOT LIKE 'sqlite_%'`
    ).all();
    const present = new Set((existing?.results || []).map((row) => row.name));
    const missingMonitoring = MONITORING_OBJECTS.filter((name) => !present.has(name));
    const missingApp = REQUIRED_APP_TABLES.filter((name) => !present.has(name));

    if (missingApp.length) {
      await logErrorEvent(env, {
        severity: 'critical',
        source: 'd1',
        event: 'schema_drift',
        message: `missing application tables: ${missingApp.join(', ')}`,
        metadata: { missing_tables: missingApp, detected_by: 'ensure_required_schema' },
        actionTaken: 'report_schema_drift',
        actionResult: 'reported_only'
      });
    }

    if (!missingMonitoring.length) {
      return { action: 'ensure_schema', status: missingApp.length ? 'drift_reported' : 'no_drift', missing_app_tables: missingApp };
    }
    if (dryRun) {
      return { action: 'ensure_schema', status: 'dry_run', would_create: missingMonitoring, missing_app_tables: missingApp };
    }

    const created = [];
    for (const statement of MONITORING_DDL) {
      const name = statement.match(/(?:TABLE|INDEX) IF NOT EXISTS ([A-Za-z0-9_]+)/)?.[1];
      if (!name || present.has(name)) continue;
      await env.DB.prepare(statement).run();
      created.push(name);
    }
    return { action: 'ensure_schema', status: 'applied', created, missing_app_tables: missingApp };
  } catch (error) {
    return { action: 'ensure_schema', status: 'failed', error: clip(error?.message, 200) };
  }
}

// ---------------------------------------------------------------------------
// Expired auth rate-limit cleanup
// ---------------------------------------------------------------------------

/** Remove expired auth_rate_limits rows (expires_at is epoch milliseconds). */
export async function purgeExpiredAuthRateLimits(env, { dryRun = true, now = Date.now() } = {}) {
  if (!hasDb(env)) return { action: 'purge_auth_rate_limits', status: 'skipped', reason: 'database_not_configured' };
  try {
    if (dryRun) {
      const row = await env.DB.prepare(
        `SELECT COUNT(*) AS count FROM auth_rate_limits WHERE expires_at <= ?`
      ).bind(now).first();
      return { action: 'purge_auth_rate_limits', status: 'dry_run', would_delete: Number(row?.count ?? 0) };
    }
    const result = await retryTransient(
      () => env.DB.prepare(`DELETE FROM auth_rate_limits WHERE expires_at <= ?`).bind(now).run(),
      { attempts: 3, baseDelayMs: 25 }
    );
    return { action: 'purge_auth_rate_limits', status: 'applied', deleted: Number(result?.meta?.changes ?? 0) };
  } catch (error) {
    return { action: 'purge_auth_rate_limits', status: 'failed', error: clip(error?.message, 200) };
  }
}

// ---------------------------------------------------------------------------
// Notifications
// ---------------------------------------------------------------------------

const notificationChannels = (env) => {
  const channels = [];
  if (env?.ALERT_WEBHOOK_URL) channels.push('webhook');
  if (env?.ALERT_TELEGRAM_BOT_TOKEN && env?.ALERT_TELEGRAM_CHAT_ID) channels.push('telegram');
  if (env?.ALERT_EMAIL_WEBHOOK_URL) channels.push('email');
  return channels;
};

export const notificationsConfigured = (env) => notificationChannels(env);

/** Count dispatches inside the window for this channel and for this dedupe key. */
export async function shouldNotify(env, { channel, dedupeKey, windowSeconds, maxPerWindow }) {
  if (!hasDb(env)) return false;
  const window = `-${boundedInt(windowSeconds, alertWindowSeconds(env), 60, 86_400)} seconds`;
  try {
    const forChannel = await env.DB.prepare(
      `SELECT COUNT(*) AS count FROM error_notification_log WHERE channel = ? AND created_at >= datetime('now', ?)`
    ).bind(channel, window).first();
    if (Number(forChannel?.count ?? 0) >= boundedInt(maxPerWindow, alertMaxPerWindow(env), 1, 100)) return false;

    const forKey = await env.DB.prepare(
      `SELECT COUNT(*) AS count FROM error_notification_log WHERE dedupe_key = ? AND created_at >= datetime('now', ?)`
    ).bind(String(dedupeKey), window).first();
    return Number(forKey?.count ?? 0) === 0;
  } catch {
    return false;
  }
}

const recordNotification = async (env, channel, dedupeKey) => {
  try {
    await env.DB.prepare(
      `INSERT INTO error_notification_log (id, channel, dedupe_key) VALUES (?, ?, ?)`
    ).bind(crypto.randomUUID(), channel, String(dedupeKey)).run();
    return true;
  } catch {
    return false;
  }
};

const alertText = (env, event) => [
  `[${event.severity}] ${event.event}`,
  `env: ${environmentName(env)}`,
  event.route ? `route: ${event.route}` : null,
  event.requestId ? `request: ${event.requestId}` : null,
  event.message ? `message: ${clip(event.message, 500)}` : null
].filter(Boolean).join('\n');

const postJson = async (url, body) => {
  const response = await fetch(url, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify(body),
    signal: typeof AbortSignal?.timeout === 'function' ? AbortSignal.timeout(FETCH_TIMEOUT_MS) : undefined
  });
  return response.ok;
};

const senders = {
  webhook: (env, event) => postJson(env.ALERT_WEBHOOK_URL, {
    severity: event.severity,
    event: event.event,
    environment: environmentName(env),
    route: event.route,
    request_id: event.requestId,
    message: clip(event.message, 500),
    text: alertText(env, event)
  }),
  telegram: (env, event) => postJson(
    `https://api.telegram.org/bot${env.ALERT_TELEGRAM_BOT_TOKEN}/sendMessage`,
    { chat_id: env.ALERT_TELEGRAM_CHAT_ID, text: alertText(env, event), disable_web_page_preview: true }
  ),
  email: (env, event) => postJson(env.ALERT_EMAIL_WEBHOOK_URL, {
    to: env.ALERT_EMAIL_TO || null,
    subject: `[${environmentName(env)}] ${event.severity}: ${event.event}`,
    text: alertText(env, event)
  })
};

/** Dispatch one alert to every configured channel, respecting the rate limits. */
export async function dispatchNotification(env, event) {
  const channels = notificationChannels(env);
  if (!channels.length) return { status: 'skipped', reason: 'no_channels_configured', channels: [] };

  const dedupeKey = `${event.event}:${event.route || '-'}`;
  const results = [];
  for (const channel of channels) {
    const allowed = await shouldNotify(env, { channel, dedupeKey });
    if (!allowed) { results.push({ channel, status: 'suppressed' }); continue; }
    try {
      const ok = await senders[channel](env, event);
      if (ok) await recordNotification(env, channel, dedupeKey);
      results.push({ channel, status: ok ? 'sent' : 'rejected' });
    } catch {
      results.push({ channel, status: 'failed' });
    }
  }
  const sent = results.some((r) => r.status === 'sent');
  const broken = results.some((r) => r.status === 'failed' || r.status === 'rejected');
  return { status: sent ? 'sent' : broken ? 'failed' : 'suppressed', channels: results };
}

/** True only when every configured channel delivered or was deliberately throttled. */
const fullyHandled = (dispatched) => {
  const channels = dispatched?.channels || [];
  return channels.length > 0 && channels.every((c) => c.status === 'sent' || c.status === 'suppressed');
};

/** Log a critical error and alert on it in one step. */
export async function notifyCritical(env, event) {
  if (!monitoringEnabled(env)) return { status: 'skipped' };
  return dispatchNotification(env, event);
}

// ---------------------------------------------------------------------------
// GitHub issue reporting
// ---------------------------------------------------------------------------

const githubConfig = (env) => {
  const token = String(env?.GITHUB_TOKEN || '').trim();
  const repo = String(env?.GITHUB_REPO || '').trim();
  if (!token || !/^[\w.-]+\/[\w.-]+$/.test(repo)) return null;
  return { token, repo, label: String(env?.GITHUB_ERROR_LABEL || 'auto-error').trim() };
};

const signatureFor = async (event) => {
  const text = `${event.event}|${event.route || ''}|${clip(event.message || '', 200)}`;
  const digest = await crypto.subtle.digest('SHA-256', new TextEncoder().encode(text));
  return [...new Uint8Array(digest)].slice(0, 6).map((b) => b.toString(16).padStart(2, '0')).join('');
};

/**
 * Create or update a GitHub issue for a critical code error.
 *
 * The issue body carries an HTML marker derived from the error signature, so a
 * repeat occurrence comments on the existing issue instead of opening a new
 * one. Never merges, never pushes, never touches a pull request.
 */
export async function reportToGitHub(env, event, { dryRun = true } = {}) {
  const config = githubConfig(env);
  if (!config) return { action: 'github_report', status: 'skipped', reason: 'github_not_configured' };

  const signature = await signatureFor(event);
  const marker = `<!-- auto-error-signature:${signature} -->`;
  const action = 'github_report';

  if (dryRun) return { action, status: 'dry_run', signature, repo: config.repo };

  const api = (path) => `https://api.github.com/repos/${config.repo}${path}`;
  const headers = {
    Authorization: `Bearer ${config.token}`,
    Accept: 'application/vnd.github+json',
    'User-Agent': 'nejat-bede-error-monitor',
    'Content-Type': 'application/json'
  };
  const timeout = typeof AbortSignal?.timeout === 'function' ? AbortSignal.timeout(FETCH_TIMEOUT_MS) : undefined;

  try {
    const listResponse = await fetch(api(`/issues?state=open&labels=${encodeURIComponent(config.label)}&per_page=100`), { headers, signal: timeout });
    if (!listResponse.ok) return { action, status: 'failed', stage: 'list', http_status: listResponse.status };

    const issues = await listResponse.json();
    const existing = Array.isArray(issues) ? issues.find((issue) => String(issue?.body || '').includes(marker)) : null;

    const body = [
      marker,
      `**${event.severity}** \`${event.event}\` in \`${environmentName(env)}\``,
      '',
      event.route ? `Route: \`${event.route}\`` : null,
      event.requestId ? `Request: \`${event.requestId}\`` : null,
      '',
      '```',
      clip(event.message || '', 1500),
      '```',
      event.stack ? `\n<details><summary>Stack</summary>\n\n\`\`\`\n${clip(event.stack, 4000)}\n\`\`\`\n\n</details>` : null,
      '',
      '_Opened automatically by the nejat-bede error monitor. It will not be closed or merged automatically._'
    ].filter((line) => line !== null).join('\n');

    if (existing) {
      const response = await fetch(api(`/issues/${existing.number}/comments`), {
        method: 'POST',
        headers,
        body: JSON.stringify({ body: `Recurred at ${new Date().toISOString()}\n\n${body}` }),
        signal: timeout
      });
      return { action, status: response.ok ? 'commented' : 'failed', issue: existing.number, http_status: response.status };
    }

    const response = await fetch(api('/issues'), {
      method: 'POST',
      headers,
      body: JSON.stringify({
        title: `[auto] ${event.event}: ${clip(event.message || 'error', 80)}`,
        body,
        labels: [config.label]
      }),
      signal: timeout
    });
    const created = response.ok ? await response.json() : null;
    return { action, status: response.ok ? 'created' : 'failed', issue: created?.number ?? null, http_status: response.status };
  } catch (error) {
    return { action, status: 'failed', error: clip(error?.message, 200) };
  }
}

// ---------------------------------------------------------------------------
// Self-healing orchestration
// ---------------------------------------------------------------------------

// Statuses that mean a cycle actually did or found something worth keeping.
const MEANINGFUL_STATUSES = new Set(['applied', 'failed', 'drift_reported']);

const isMeaningful = (result) =>
  MEANINGFUL_STATUSES.has(result?.status) ||
  (result?.status === 'dry_run' && (Number(result.would_delete) > 0 || (result.would_create?.length ?? 0) > 0));

/**
 * Persist one compact row per cycle. A quiet dry-run writes nothing, so the log
 * grows with real events rather than with the cron schedule.
 */
const recordHealCycle = async (env, trigger, actions) => {
  const meaningful = actions.filter(isMeaningful);
  if (!meaningful.length) return null;
  return logErrorEvent(env, {
    severity: meaningful.some((a) => a.status === 'failed') ? 'warn' : 'info',
    source: 'worker',
    event: 'auto_heal_cycle',
    message: meaningful.map((a) => `${a.action}: ${a.status}`).join(', '),
    metadata: { trigger, actions },
    actionTaken: meaningful.map((a) => a.action).join(','),
    actionResult: meaningful.map((a) => a.status).join(',')
  });
};

/**
 * Run exactly one auto-fix action.
 *
 * The Guardian calls this once per tick so a single invocation stays well
 * inside the Free-plan CPU budget; four actions in one invocation is what the
 * admin endpoint does, and that path is interactive and rare.
 */
export async function runSelfHealStep(env, { action, trigger = 'cron' } = {}) {
  const result = { action, trigger, dry_run: true, status: 'skipped', outcome: null };
  if (!monitoringEnabled(env) || !autoHealEnabled(env)) return result;
  if (!hasDb(env)) { result.reason = 'database_not_configured'; return result; }

  // Executing anything requires both gates: dry-run off AND the confirm phrase.
  const dryRun = autoHealDryRun(env) || !autoHealConfirmed(env);
  result.dry_run = dryRun;

  let outcome;
  if (action === 'ensure_schema') outcome = await ensureRequiredSchema(env, { dryRun });
  else if (action === 'purge_auth_rate_limits') outcome = await purgeExpiredAuthRateLimits(env, { dryRun });
  else if (action === 'purge_error_events') outcome = await purgeErrorEvents(env, { dryRun });
  else return result;

  result.status = outcome.status;
  result.outcome = outcome;
  await recordHealCycle(env, trigger, [outcome]);
  return result;
}

/**
 * Run the whole safe auto-fix set. Only the admin endpoint uses this; the cron
 * splits the same work across ticks via runSelfHealStep.
 */
export async function runSelfHeal(env, { trigger = 'admin' } = {}) {
  const summary = { trigger, dry_run: true, actions: [] };
  if (!monitoringEnabled(env) || !autoHealEnabled(env)) { summary.skipped = true; return summary; }

  const dryRun = autoHealDryRun(env) || !autoHealConfirmed(env);
  summary.dry_run = dryRun;

  summary.actions.push(await ensureRequiredSchema(env, { dryRun }));
  summary.actions.push(await purgeExpiredAuthRateLimits(env, { dryRun }));
  summary.actions.push(await purgeErrorEvents(env, { dryRun }));

  await recordHealCycle(env, trigger, summary.actions);
  return summary;
}

/**
 * Alert on criticals that were never handled.
 *
 * One narrow range scan served by idx_error_events_severity (severity equality
 * plus a created_at range, verified with EXPLAIN QUERY PLAN), capped at a
 * handful of rows. Rows are marked handled afterwards so the next sweep does
 * not repeat the work; rows whose transport failed stay unhandled so a later
 * tick retries them once the channel recovers.
 */
export async function sweepCriticalAlerts(env, { limit = 5 } = {}) {
  const result = { action: 'alert_sweep', status: 'skipped', scanned: 0, alerted: 0, reported: 0 };
  if (!monitoringEnabled(env) || !hasDb(env)) return result;

  const rows = await env.DB.prepare(
    `SELECT id, environment, source, severity, event, request_id, user_id, route, message
     FROM error_events
     WHERE severity = 'critical' AND action_taken IS NULL AND created_at >= datetime('now', ?)
     ORDER BY created_at DESC
     LIMIT ?`
  ).bind(`-${alertWindowSeconds(env)} seconds`, boundedInt(limit, 5, 1, 20)).all();

  const pending = rows?.results || [];
  result.scanned = pending.length;
  if (!pending.length) { result.status = 'idle'; return result; }

  const githubDryRun = autoHealDryRun(env) || !autoHealConfirmed(env);
  for (const row of pending) {
    const dispatched = await dispatchNotification(env, row);
    if (dispatched.status === 'sent') result.alerted += 1;
    const report = await reportToGitHub(env, row, { dryRun: githubDryRun });
    if (report.status === 'created' || report.status === 'commented') result.reported += 1;
    if (fullyHandled(dispatched)) {
      await logAction(env, row.id, {
        action: 'alert_sweep',
        result: JSON.stringify({ notify: dispatched.status, github: report.status })
      });
    }
  }
  result.status = 'swept';
  return result;
}

/**
 * The Guardian: one cron tick, one job.
 *
 * The rotation is derived from the cron timestamp, so there is no state to read
 * or write just to decide what to do. Errors propagate to the caller, which
 * logs them and rethrows so a failed tick is visible in Cloudflare analytics.
 */
export async function runGuardian(env, { scheduledTime = Date.now(), cleanupSecurityAudit } = {}) {
  const job = isDailyCleanupWindow(scheduledTime) && typeof cleanupSecurityAudit === 'function'
    ? 'security_audit_cleanup'
    : guardianJob(scheduledTime);

  if (job === 'security_audit_cleanup') {
    const cleanup = await cleanupSecurityAudit(env);
    return { job, status: 'applied', deleted: Number(cleanup?.meta?.changes ?? 0) };
  }
  if (job === 'alert_sweep') {
    return { job, ...(await sweepCriticalAlerts(env)) };
  }
  const step = await runSelfHealStep(env, { action: job, trigger: 'guardian' });
  return { job, status: step.status, dry_run: step.dry_run, outcome: step.outcome };
}

// ---------------------------------------------------------------------------
// HTTP surface
// ---------------------------------------------------------------------------

const ERROR_FILTERS = new Set(['severity', 'source', 'event', 'requestId', 'since', 'until', 'limit', 'offset']);

/**
 * Admin routes. Returns a Response, or null when the path is not ours so the
 * caller can continue routing.
 *
 * helpers: { respond, getSessionUser, requestId, rateLimit, limit }
 */
export async function handleMonitoringRoutes(request, env, helpers = {}) {
  const url = new URL(request.url);
  const { respond, getSessionUser, requestId = '', rateLimit, limit } = helpers;
  if (typeof respond !== 'function') return null;

  const isList = url.pathname === '/api/admin/errors';
  const isHeal = url.pathname === '/api/admin/errors/self-heal';
  if (!isList && !isHeal) return null;

  if (request.method === 'OPTIONS') {
    return respond({ ok: true }, 200, { Allow: isList ? 'GET, OPTIONS' : 'POST, OPTIONS' });
  }
  if (isList && request.method !== 'GET') return respond({ ok: false, error: 'method_not_allowed' }, 405, { Allow: 'GET, OPTIONS' });
  if (isHeal && request.method !== 'POST') return respond({ ok: false, error: 'method_not_allowed' }, 405, { Allow: 'POST, OPTIONS' });

  if (!hasDb(env)) return respond({ ok: false, error: 'database_not_configured' }, 503);

  let user = null;
  try { user = typeof getSessionUser === 'function' ? await getSessionUser(request, env) : null; } catch { user = null; }
  if (!user) return respond({ ok: false, error: 'unauthorized' }, 401);
  if (user.role !== 'admin') return respond({ ok: false, error: 'forbidden' }, 403);

  if (typeof rateLimit === 'function') {
    const limited = rateLimit(request, 'adminErrorRead', limit ?? 30, requestId);
    if (limited) return limited;
  }

  if (isList) {
    const query = {};
    for (const [key, value] of url.searchParams) {
      if (ERROR_FILTERS.has(key)) query[key] = value;
    }
    if (query.severity && !SEVERITIES.includes(query.severity)) return respond({ ok: false, error: 'invalid_severity_filter' }, 400);
    if (query.source && !SOURCES.includes(query.source)) return respond({ ok: false, error: 'invalid_source_filter' }, 400);
    const limitValue = query.limit === undefined ? undefined : Number(query.limit);
    if (limitValue !== undefined && (!Number.isInteger(limitValue) || limitValue < 1 || limitValue > 100)) {
      return respond({ ok: false, error: 'invalid_pagination' }, 400);
    }
    const offsetValue = query.offset === undefined ? undefined : Number(query.offset);
    if (offsetValue !== undefined && (!Number.isInteger(offsetValue) || offsetValue < 0)) {
      return respond({ ok: false, error: 'invalid_pagination' }, 400);
    }
    try {
      const result = await listErrorEvents(env, query);
      return respond({ ok: true, ...result, summary: await healthErrorSummary(env) });
    } catch {
      return respond({ ok: false, error: 'error_log_unavailable' }, 503);
    }
  }

  // Guardrails are environment-only. A request can never widen them.
  try {
    const summary = await runSelfHeal(env, { trigger: 'admin' });
    return respond({ ok: true, ...summary });
  } catch {
    return respond({ ok: false, error: 'self_heal_failed' }, 500);
  }
}

// ---------------------------------------------------------------------------
// Global error boundary
// ---------------------------------------------------------------------------

/**
 * Record an error that escaped the request handler. Logging and alerting are
 * best-effort; this never throws, so the caller can always return a 500.
 */
export async function recordBoundaryError(env, { error, request, requestId, route, userId } = {}) {
  const path = route || (request ? new URL(request.url).pathname : null);
  const event = classifyError(error, { requestId, route: path, userId, severity: 'critical', event: 'unhandled_exception' });
  const id = await logErrorEvent(env, event);

  let alertStatus = 'skipped';
  try {
    alertStatus = (await notifyCritical(env, event))?.status ?? 'skipped';
  } catch { alertStatus = 'failed'; }

  // Criticals alert inline, rate-limited. Marking the row handled keeps the
  // Guardian sweep from re-alerting the same error a few minutes later; a
  // failed transport is left unhandled so the sweep can retry it.
  if (id && (alertStatus === 'sent' || alertStatus === 'suppressed')) {
    await logAction(env, id, { action: 'alert_inline', result: alertStatus });
  }
  return { id, event, alertStatus };
}
