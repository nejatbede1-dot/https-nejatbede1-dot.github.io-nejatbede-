-- A moderation decision used to happen behind the author's back: the post left
-- the feed and nobody said why. The bell now carries that news, so the kind check
-- has to widen (SQLite cannot do that in place) and the row needs to remember the
-- reason and whether it was a hide or a restore.
--
-- notification_mutes keeps its old kinds on purpose: a reader can silence likes
-- and mentions, never the notice that their own post was removed.
CREATE TABLE notifications_new (
  id TEXT PRIMARY KEY,
  user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  actor_user_id TEXT REFERENCES users(id) ON DELETE SET NULL,
  kind TEXT NOT NULL CHECK (kind IN ('follow','follow_request','like','comment','reply','comment_like','mention','moderation')),
  post_id TEXT,
  comment_id TEXT,
  note TEXT,
  is_read INTEGER NOT NULL DEFAULT 0 CHECK (is_read IN (0, 1)),
  created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
);

INSERT INTO notifications_new (id, user_id, actor_user_id, kind, post_id, comment_id, note, is_read, created_at)
  SELECT id, user_id, actor_user_id, kind, post_id, comment_id, NULL, is_read, created_at FROM notifications;

DROP TABLE notifications;
ALTER TABLE notifications_new RENAME TO notifications;

CREATE INDEX IF NOT EXISTS idx_notifications_user_created ON notifications(user_id, is_read, created_at DESC);
