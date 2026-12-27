-- One pinned post per profile, so a seller can keep their best listing on top.
-- The flag lives on the row; the pin action clears the previous one.
ALTER TABLE posts ADD COLUMN is_pinned INTEGER NOT NULL DEFAULT 0 CHECK (is_pinned IN (0, 1));

CREATE INDEX IF NOT EXISTS idx_posts_pinned ON posts(user_id, is_pinned, created_at DESC);
