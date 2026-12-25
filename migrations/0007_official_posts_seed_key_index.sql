-- The unique index has to be unconditional, not partial: SQLite refuses
-- `ON CONFLICT(seed_key)` against a partial index unless the conflict target
-- repeats the index WHERE clause. NULL stays distinct in a plain unique index,
-- so ordinary user posts (seed_key IS NULL) are still unconstrained.
DROP INDEX IF EXISTS idx_posts_seed_key;

CREATE UNIQUE INDEX IF NOT EXISTS idx_posts_seed_key ON posts(seed_key);
