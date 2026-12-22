-- Migration 0003: server-side shopping cart
--
-- A cart belongs to exactly one user (UNIQUE user_id), and cart_items stores
-- product references plus a quantity only. Price, stock and status are read
-- from products at request time, so a cart can never pin a stale price and a
-- checkout always prices against the current row.
--
-- UNIQUE (cart_id, product_id) makes adding the same product twice an increment
-- instead of a duplicate line. Quantity is capped at 1000, matching the limit
-- POST /api/orders already enforces per line item.

PRAGMA foreign_keys = ON;

CREATE TABLE IF NOT EXISTS carts (
  id TEXT PRIMARY KEY,
  user_id TEXT NOT NULL UNIQUE,
  created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
  updated_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
  FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE
);

CREATE TABLE IF NOT EXISTS cart_items (
  id TEXT PRIMARY KEY,
  cart_id TEXT NOT NULL,
  product_id TEXT NOT NULL,
  quantity INTEGER NOT NULL CHECK (quantity > 0 AND quantity <= 1000),
  created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
  updated_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
  UNIQUE (cart_id, product_id),
  FOREIGN KEY (cart_id) REFERENCES carts(id) ON DELETE CASCADE,
  FOREIGN KEY (product_id) REFERENCES products(id) ON DELETE CASCADE
);

-- Cart reads always filter by cart and then order by insertion, so one covering
-- index serves both the lookup and the ORDER BY without a sort step.
CREATE INDEX IF NOT EXISTS idx_cart_items_cart
  ON cart_items(cart_id, created_at, id);
