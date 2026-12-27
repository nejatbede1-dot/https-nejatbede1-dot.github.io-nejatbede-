-- A reply is not a comment on the post: it answers a person. The bell has to say
-- so, which means the kind check needs its own value. SQLite cannot widen a CHECK
-- in place, so the table is rebuilt and the rows are carried over untouched.
CREATE TABLE notifications_new (
  id TEXT PRIMARY KEY,
  user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  actor_user_id TEXT REFERENCES users(id) ON DELETE SET NULL,
  kind TEXT NOT NULL CHECK (kind IN ('follow','follow_request','like','comment','reply')),
  post_id TEXT,
  comment_id TEXT,
  is_read INTEGER NOT NULL DEFAULT 0 CHECK (is_read IN (0, 1)),
  created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
);

INSERT INTO notifications_new (id, user_id, actor_user_id, kind, post_id, comment_id, is_read, created_at)
  SELECT id, user_id, actor_user_id, kind, post_id, comment_id, is_read, created_at FROM notifications;

DROP TABLE notifications;
ALTER TABLE notifications_new RENAME TO notifications;

CREATE INDEX IF NOT EXISTS idx_notifications_user_created ON notifications(user_id, is_read, created_at DESC);
