-- One row per silenced kind, not a comma list: the check in notifySocial becomes
-- a single primary-key lookup, and an unknown kind cannot be stored.
CREATE TABLE IF NOT EXISTS notification_mutes (
  user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  kind TEXT NOT NULL CHECK (kind IN ('follow', 'follow_request', 'like', 'comment', 'reply', 'comment_like', 'mention')),
  created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
  PRIMARY KEY (user_id, kind)
);
