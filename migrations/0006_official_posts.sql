-- Official posts are seeded, not authored. Each one carries a stable seed key so
-- re-running scripts/seed-official-posts.mjs updates the post in place instead of
-- adding another copy to the feed.
ALTER TABLE posts ADD COLUMN seed_key TEXT;

CREATE UNIQUE INDEX IF NOT EXISTS idx_posts_seed_key ON posts(seed_key) WHERE seed_key IS NOT NULL;
