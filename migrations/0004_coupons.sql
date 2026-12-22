-- Migration 0004: promo coupons
--
-- A coupon is either platform-wide (seller_user_id NULL) or scoped to one
-- seller, in which case every line in the basket must come from that seller.
-- Codes are stored uppercase so lookup is exact and case never matters.
--
-- redemption_count is a counter, not a derived value: the total redemption
-- limit is enforced by the CHECK below on every redemption, which makes the
-- limit hold even when two checkouts race. A count-then-insert check in the
-- Worker cannot close that race, because the count and the insert are separate
-- statements.
--
-- Orders keep a snapshot (coupon_code, discount_total) so a coupon can be
-- deleted or edited later without rewriting order history.

PRAGMA foreign_keys = ON;

CREATE TABLE IF NOT EXISTS coupons (
  id TEXT PRIMARY KEY,
  code TEXT NOT NULL UNIQUE,
  seller_user_id TEXT,
  discount_type TEXT NOT NULL CHECK (discount_type IN ('percentage', 'fixed')),
  discount_value INTEGER NOT NULL CHECK (discount_value > 0),
  max_discount_amount INTEGER CHECK (max_discount_amount IS NULL OR max_discount_amount > 0),
  min_subtotal INTEGER NOT NULL DEFAULT 0 CHECK (min_subtotal >= 0),
  starts_at TEXT NOT NULL,
  ends_at TEXT NOT NULL,
  total_redemption_limit INTEGER CHECK (total_redemption_limit IS NULL OR total_redemption_limit > 0),
  per_user_limit INTEGER NOT NULL DEFAULT 1 CHECK (per_user_limit > 0),
  redemption_count INTEGER NOT NULL DEFAULT 0 CHECK (redemption_count >= 0),
  status TEXT NOT NULL DEFAULT 'active' CHECK (status IN ('active', 'paused', 'expired')),
  created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
  updated_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
  FOREIGN KEY (seller_user_id) REFERENCES users(id) ON DELETE CASCADE,
  CHECK (datetime(starts_at) IS NOT NULL AND datetime(ends_at) IS NOT NULL AND datetime(starts_at) < datetime(ends_at)),
  CHECK (discount_type <> 'percentage' OR discount_value BETWEEN 1 AND 100),
  CHECK (max_discount_amount IS NULL OR discount_type = 'percentage'),
  -- Named so the Worker can tell this rejection apart from any other CHECK failure.
  CONSTRAINT coupon_redemption_limit CHECK (total_redemption_limit IS NULL OR redemption_count <= total_redemption_limit)
);

CREATE INDEX IF NOT EXISTS idx_coupons_seller
  ON coupons(seller_user_id, created_at DESC);

CREATE TABLE IF NOT EXISTS coupon_redemptions (
  id TEXT PRIMARY KEY,
  coupon_id TEXT NOT NULL,
  user_id TEXT NOT NULL,
  order_id TEXT NOT NULL,
  amount INTEGER NOT NULL CHECK (amount >= 0),
  created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
  UNIQUE (coupon_id, order_id),
  FOREIGN KEY (coupon_id) REFERENCES coupons(id) ON DELETE RESTRICT,
  FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE,
  FOREIGN KEY (order_id) REFERENCES orders(id) ON DELETE CASCADE
);

CREATE INDEX IF NOT EXISTS idx_coupon_redemptions_coupon
  ON coupon_redemptions(coupon_id);
CREATE INDEX IF NOT EXISTS idx_coupon_redemptions_user
  ON coupon_redemptions(coupon_id, user_id);


-- Per-user counters exist for the same reason as the coupon counter: a
-- count-then-insert check in the Worker cannot stop two concurrent checkouts by
-- the same user from both passing. The limit is snapshotted on each use, so a
-- seller lowering per_user_limit takes effect from the next redemption.
CREATE TABLE IF NOT EXISTS coupon_user_usage (
  coupon_id TEXT NOT NULL,
  user_id TEXT NOT NULL,
  used INTEGER NOT NULL DEFAULT 0 CHECK (used >= 0),
  limit_snapshot INTEGER NOT NULL CHECK (limit_snapshot > 0),
  updated_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
  PRIMARY KEY (coupon_id, user_id),
  FOREIGN KEY (coupon_id) REFERENCES coupons(id) ON DELETE CASCADE,
  FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE,
  CONSTRAINT coupon_user_limit CHECK (used <= limit_snapshot)
);

ALTER TABLE orders ADD COLUMN coupon_id TEXT REFERENCES coupons(id) ON DELETE SET NULL;
ALTER TABLE orders ADD COLUMN coupon_code TEXT;
ALTER TABLE orders ADD COLUMN discount_total INTEGER NOT NULL DEFAULT 0 CHECK (discount_total >= 0);
