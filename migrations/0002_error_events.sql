-- Migration 0002: error monitoring and self-healing
--
-- Durable error log for every layer (worker, D1, GitHub, Cloudflare) plus the
-- notification rate-limit ledger.
--
-- Writes to error_events must never fail a request, so the table has no
-- foreign keys and every non-key column except severity/source is nullable.
--
-- The Guardian cron runs on the Workers Free plan (10ms CPU per invocation),
-- so every query it issues must be a small index range scan. The composite
-- index on (severity, created_at) is what serves the alert sweep: EXPLAIN QUERY
-- PLAN reports SEARCH ... USING INDEX idx_error_events_severity, with no table
-- scan. A dedicated partial index was tried and dropped because the planner
-- never chose it.

PRAGMA foreign_keys = ON;

CREATE TABLE IF NOT EXISTS error_events (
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
);

CREATE INDEX IF NOT EXISTS idx_error_events_created
  ON error_events(created_at DESC, id DESC);
CREATE INDEX IF NOT EXISTS idx_error_events_severity
  ON error_events(severity, created_at DESC);
CREATE INDEX IF NOT EXISTS idx_error_events_source
  ON error_events(source, created_at DESC);
CREATE INDEX IF NOT EXISTS idx_error_events_event
  ON error_events(event, created_at DESC);

-- One row per notification actually dispatched. The alert path reads this
-- table to suppress duplicate alerts and to cap alerts per window.
CREATE TABLE IF NOT EXISTS error_notification_log (
  id TEXT PRIMARY KEY,
  channel TEXT NOT NULL CHECK (channel IN ('webhook', 'telegram', 'email')),
  dedupe_key TEXT NOT NULL,
  created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
);

CREATE INDEX IF NOT EXISTS idx_error_notification_log_window
  ON error_notification_log(channel, created_at DESC);
CREATE INDEX IF NOT EXISTS idx_error_notification_log_dedupe
  ON error_notification_log(dedupe_key, created_at DESC);
