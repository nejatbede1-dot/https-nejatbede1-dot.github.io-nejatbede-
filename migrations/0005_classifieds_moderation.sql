-- Migration 0005: classifieds moderation
--
-- status gains 'pending' (awaiting review), 'rejected' (refused by a moderator)
-- and 'expired' (window closed). SQLite cannot alter a CHECK constraint, so the
-- table is rebuilt - create, copy, drop, rename - instead of altered in place.
-- Existing rows keep their status: 'active' stays 'active'.
--
-- Public list and detail already filter on status = 'active' AND
-- expires_at > CURRENT_TIMESTAMP, so pending and rejected ads are invisible
-- without touching those queries.

PRAGMA foreign_keys = ON;

CREATE TABLE classified_ads_new (
  id TEXT PRIMARY KEY,
  user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  title TEXT NOT NULL CHECK (length(trim(title)) BETWEEN 3 AND 120),
  description TEXT NOT NULL CHECK (length(trim(description)) BETWEEN 1 AND 4000),
  category TEXT NOT NULL CHECK (length(trim(category)) BETWEEN 2 AND 80),
  price INTEGER CHECK (price IS NULL OR price >= 0),
  is_negotiable INTEGER NOT NULL DEFAULT 0 CHECK (is_negotiable IN (0, 1)),
  location TEXT NOT NULL CHECK (length(trim(location)) BETWEEN 2 AND 160),
  image_urls TEXT NOT NULL DEFAULT '[]' CHECK (json_valid(image_urls)),
  contact_phone TEXT,
  contact_visible INTEGER NOT NULL DEFAULT 0 CHECK (contact_visible IN (0, 1)),
  status TEXT NOT NULL DEFAULT 'active' CHECK (status IN ('pending', 'active', 'rejected', 'removed', 'expired')),
  moderation_note TEXT,
  reviewed_by TEXT REFERENCES users(id) ON DELETE SET NULL,
  reviewed_at TEXT,
  expires_at TEXT NOT NULL DEFAULT (datetime('now', '+30 days')),
  created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
  updated_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
);

INSERT INTO classified_ads_new (
  id, user_id, title, description, category, price, is_negotiable, location,
  image_urls, contact_phone, contact_visible, status, expires_at, created_at, updated_at
)
SELECT
  id, user_id, title, description, category, price, is_negotiable, location,
  image_urls, contact_phone, contact_visible, status, expires_at, created_at, updated_at
FROM classified_ads;

DROP TABLE classified_ads;
ALTER TABLE classified_ads_new RENAME TO classified_ads;

CREATE INDEX IF NOT EXISTS idx_classified_ads_category ON classified_ads(category, status, expires_at);
CREATE INDEX IF NOT EXISTS idx_classified_ads_public ON classified_ads(status, expires_at, created_at DESC, id DESC);
CREATE INDEX IF NOT EXISTS idx_classified_ads_user ON classified_ads(user_id, status, created_at DESC);
-- Serves the moderation queue, which reads one status newest-first.
CREATE INDEX IF NOT EXISTS idx_classified_ads_queue ON classified_ads(status, created_at DESC, id DESC);

CREATE TABLE IF NOT EXISTS classified_reports (
  id TEXT PRIMARY KEY,
  ad_id TEXT NOT NULL,
  reporter_user_id TEXT NOT NULL,
  reason TEXT NOT NULL CHECK (reason IN ('spam', 'fraud', 'prohibited', 'wrong_category', 'other')),
  note TEXT CHECK (note IS NULL OR length(note) <= 500),
  status TEXT NOT NULL DEFAULT 'open' CHECK (status IN ('open', 'dismissed', 'actioned')),
  created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
  UNIQUE (ad_id, reporter_user_id),
  FOREIGN KEY (ad_id) REFERENCES classified_ads(id) ON DELETE CASCADE,
  FOREIGN KEY (reporter_user_id) REFERENCES users(id) ON DELETE CASCADE
);

CREATE INDEX IF NOT EXISTS idx_classified_reports_queue
  ON classified_reports(status, created_at DESC, id DESC);

CREATE TABLE IF NOT EXISTS classified_moderation_audit (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  ad_id TEXT NOT NULL,
  actor_user_id TEXT NOT NULL,
  from_status TEXT NOT NULL,
  to_status TEXT NOT NULL,
  note TEXT,
  created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
  FOREIGN KEY (ad_id) REFERENCES classified_ads(id) ON DELETE CASCADE,
  FOREIGN KEY (actor_user_id) REFERENCES users(id) ON DELETE RESTRICT,
  CHECK (from_status <> to_status),
  CHECK (from_status IN ('pending', 'active', 'rejected')),
  CHECK (to_status IN ('active', 'rejected'))
);
