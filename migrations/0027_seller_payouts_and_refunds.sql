-- Seller settlements and refunds.
--
-- Payments land in one pot and the platform keeps its commission, so a seller
-- needs a record of what was already paid out. A payout item is keyed by the
-- order item, which makes double settlement impossible even if two admins
-- press the button at once. Refunds keep their own ledger so a gateway refund
-- can wait for a human while the payment stays untouched.

CREATE TABLE seller_payouts (
  id TEXT PRIMARY KEY,
  seller_user_id TEXT NOT NULL REFERENCES users(id) ON DELETE RESTRICT,
  gross_amount INTEGER NOT NULL CHECK (gross_amount >= 0),
  commission_amount INTEGER NOT NULL CHECK (commission_amount >= 0),
  net_amount INTEGER NOT NULL CHECK (net_amount >= 0),
  item_count INTEGER NOT NULL CHECK (item_count >= 0),
  status TEXT NOT NULL DEFAULT 'pending' CHECK (status IN ('pending', 'paid', 'canceled')),
  method TEXT,
  reference TEXT,
  note TEXT,
  created_by TEXT REFERENCES users(id) ON DELETE SET NULL,
  created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
  paid_at TEXT,
  canceled_at TEXT
);

CREATE TABLE seller_payout_items (
  order_item_id INTEGER PRIMARY KEY REFERENCES order_items(id) ON DELETE CASCADE,
  payout_id TEXT NOT NULL REFERENCES seller_payouts(id) ON DELETE CASCADE,
  seller_user_id TEXT NOT NULL REFERENCES users(id) ON DELETE RESTRICT,
  order_id TEXT NOT NULL,
  gross_amount INTEGER NOT NULL CHECK (gross_amount >= 0),
  commission_amount INTEGER NOT NULL CHECK (commission_amount >= 0),
  net_amount INTEGER NOT NULL CHECK (net_amount >= 0),
  created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
);

CREATE INDEX idx_seller_payouts_seller ON seller_payouts(seller_user_id, created_at DESC);
CREATE INDEX idx_seller_payouts_status ON seller_payouts(status, created_at DESC);
CREATE INDEX idx_seller_payout_items_payout ON seller_payout_items(payout_id);
CREATE INDEX idx_seller_payout_items_order ON seller_payout_items(order_id);

CREATE TABLE payment_refunds (
  id TEXT PRIMARY KEY,
  payment_id TEXT NOT NULL REFERENCES payments(id) ON DELETE RESTRICT,
  order_id TEXT NOT NULL REFERENCES orders(id) ON DELETE RESTRICT,
  amount INTEGER NOT NULL CHECK (amount > 0),
  status TEXT NOT NULL DEFAULT 'pending' CHECK (status IN ('pending', 'completed', 'canceled', 'failed')),
  reason TEXT,
  provider TEXT,
  provider_ref TEXT,
  requested_by TEXT REFERENCES users(id) ON DELETE SET NULL,
  created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
  completed_at TEXT,
  canceled_at TEXT,
  failed_reason TEXT
);

CREATE INDEX idx_payment_refunds_payment ON payment_refunds(payment_id, created_at DESC);
CREATE INDEX idx_payment_refunds_status ON payment_refunds(status, created_at DESC);
CREATE UNIQUE INDEX idx_payment_refunds_active ON payment_refunds(payment_id) WHERE status IN ('pending', 'completed');
