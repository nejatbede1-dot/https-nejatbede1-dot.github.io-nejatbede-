-- Harassment usually happens in the reply, not in the post, so a comment can be
-- reported on its own. Same shape as post_reports: one open file per reporter
-- and target, and a moderation status the admin queue moves forward.
CREATE TABLE IF NOT EXISTS comment_reports (
  id TEXT PRIMARY KEY,
  comment_id TEXT NOT NULL REFERENCES post_comments(id) ON DELETE CASCADE,
  post_id TEXT NOT NULL,
  reporter_user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  reason TEXT NOT NULL CHECK (reason IN ('spam', 'abuse', 'fraud', 'other')),
  note TEXT,
  status TEXT NOT NULL DEFAULT 'open' CHECK (status IN ('open', 'hidden', 'dismissed')),
  reviewed_by TEXT REFERENCES users(id) ON DELETE SET NULL,
  reviewed_at TEXT,
  created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
  UNIQUE (comment_id, reporter_user_id)
);

CREATE INDEX IF NOT EXISTS idx_comment_reports_status
  ON comment_reports(status, created_at DESC);
CREATE INDEX IF NOT EXISTS idx_comment_reports_post
  ON comment_reports(post_id);
