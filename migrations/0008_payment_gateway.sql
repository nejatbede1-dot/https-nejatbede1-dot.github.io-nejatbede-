-- The payments table used to be an internal record only: no provider, no
-- authority, no proof of settlement. A gateway now fills those fields, and the
-- callback is the only writer of paid_at.
ALTER TABLE payments ADD COLUMN provider TEXT NOT NULL DEFAULT 'mock';
ALTER TABLE payments ADD COLUMN authority TEXT;
ALTER TABLE payments ADD COLUMN ref_id TEXT;
ALTER TABLE payments ADD COLUMN paid_at TEXT;
ALTER TABLE payments ADD COLUMN callback_status TEXT;

CREATE UNIQUE INDEX IF NOT EXISTS payments_authority_key ON payments(authority) WHERE authority IS NOT NULL;
CREATE INDEX IF NOT EXISTS payments_status_created_idx ON payments(status, created_at);
