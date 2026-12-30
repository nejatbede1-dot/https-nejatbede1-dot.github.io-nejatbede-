-- Per-date capacity for service bookings. A row means the date is managed by
-- the calendar: missing dates are unavailable, and booked can never exceed
-- capacity. Products without rows keep the old global remaining behaviour.
CREATE TABLE IF NOT EXISTS service_date_capacity (
  id TEXT PRIMARY KEY,
  product_id TEXT NOT NULL,
  service_date TEXT NOT NULL,
  capacity INTEGER NOT NULL CHECK (capacity >= 0 AND capacity <= 10000),
  booked INTEGER NOT NULL DEFAULT 0 CHECK (booked >= 0 AND booked <= capacity),
  created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
  updated_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
  UNIQUE(product_id, service_date),
  FOREIGN KEY (product_id) REFERENCES products(id) ON DELETE CASCADE
);
CREATE INDEX IF NOT EXISTS idx_service_date_capacity_product_date
  ON service_date_capacity(product_id, service_date);

DROP TRIGGER IF EXISTS order_item_check_stock;
CREATE TRIGGER order_item_check_stock
BEFORE INSERT ON order_items
FOR EACH ROW
BEGIN
  SELECT CASE
    WHEN (SELECT status FROM products WHERE id = NEW.product_id) IS NULL
      THEN RAISE(ABORT, 'product_not_found')
    WHEN (SELECT status FROM products WHERE id = NEW.product_id) <> 'active'
      THEN RAISE(ABORT, 'product_not_active')
    WHEN NOT EXISTS (SELECT 1 FROM service_date_capacity WHERE product_id = NEW.product_id)
     AND (SELECT remaining FROM products WHERE id = NEW.product_id) < NEW.quantity
      THEN RAISE(ABORT, 'insufficient_stock')
  END;
END;

DROP TRIGGER IF EXISTS order_item_decrement_stock;
CREATE TRIGGER order_item_decrement_stock
AFTER INSERT ON order_items
FOR EACH ROW
WHEN NOT EXISTS (SELECT 1 FROM service_date_capacity WHERE product_id = NEW.product_id)
BEGIN
  UPDATE products SET remaining = remaining - NEW.quantity WHERE id = NEW.product_id;
END;

DROP TRIGGER IF EXISTS trg_orders_cancel_restore_stock;
CREATE TRIGGER trg_orders_cancel_restore_stock
AFTER UPDATE OF status ON orders
FOR EACH ROW
WHEN OLD.status = 'pending' AND NEW.status IN ('cancelled', 'rejected')
BEGIN
  UPDATE products
     SET remaining = remaining + (
       SELECT COALESCE(SUM(oi.quantity), 0)
       FROM order_items oi
       WHERE oi.order_id = NEW.id AND oi.product_id = products.id
     )
   WHERE id IN (SELECT product_id FROM order_items WHERE order_id = NEW.id)
     AND NOT EXISTS (SELECT 1 FROM service_date_capacity c WHERE c.product_id = products.id);
END;

-- Reject a stay whose any night is missing from the calendar or full.
CREATE TRIGGER order_item_check_service_capacity_stay
BEFORE INSERT ON order_items
FOR EACH ROW
WHEN NEW.service_type = 'stay'
 AND NEW.booking_end_date <> ''
 AND EXISTS (SELECT 1 FROM service_date_capacity WHERE product_id = NEW.product_id)
 AND (SELECT COUNT(*) FROM service_date_capacity c
      WHERE c.product_id = NEW.product_id
        AND c.service_date >= NEW.booking_date
        AND c.service_date < NEW.booking_end_date
        AND c.booked + NEW.quantity <= c.capacity)
     < CAST(julianday(NEW.booking_end_date) - julianday(NEW.booking_date) AS INTEGER)
BEGIN
  SELECT RAISE(ABORT, 'date_capacity_full');
END;

-- Reject a single-date service whose date is missing or full.
CREATE TRIGGER order_item_check_service_capacity_single
BEFORE INSERT ON order_items
FOR EACH ROW
WHEN NEW.service_type IN ('appointment', 'session', 'package')
 AND NEW.booking_date <> ''
 AND EXISTS (SELECT 1 FROM service_date_capacity WHERE product_id = NEW.product_id)
 AND NOT EXISTS (
   SELECT 1 FROM service_date_capacity c
   WHERE c.product_id = NEW.product_id
     AND c.service_date = NEW.booking_date
     AND c.booked + NEW.quantity <= c.capacity
 )
BEGIN
  SELECT RAISE(ABORT, 'date_capacity_full');
END;

CREATE TRIGGER order_item_reserve_service_capacity_stay
AFTER INSERT ON order_items
FOR EACH ROW
WHEN NEW.service_type = 'stay'
 AND NEW.booking_end_date <> ''
 AND EXISTS (SELECT 1 FROM service_date_capacity WHERE product_id = NEW.product_id)
BEGIN
  UPDATE service_date_capacity
     SET booked = booked + NEW.quantity, updated_at = CURRENT_TIMESTAMP
   WHERE product_id = NEW.product_id
     AND service_date >= NEW.booking_date
     AND service_date < NEW.booking_end_date;
END;

CREATE TRIGGER order_item_reserve_service_capacity_stay_remaining
AFTER INSERT ON order_items
FOR EACH ROW
WHEN NEW.service_type = 'stay'
 AND NEW.booking_end_date <> ''
 AND EXISTS (SELECT 1 FROM service_date_capacity WHERE product_id = NEW.product_id)
BEGIN
  UPDATE products
     SET remaining = MAX(0, remaining - NEW.quantity * CAST(julianday(NEW.booking_end_date) - julianday(NEW.booking_date) AS INTEGER))
   WHERE id = NEW.product_id;
END;

CREATE TRIGGER order_item_reserve_service_capacity_single
AFTER INSERT ON order_items
FOR EACH ROW
WHEN NEW.service_type IN ('appointment', 'session', 'package')
 AND NEW.booking_date <> ''
 AND EXISTS (SELECT 1 FROM service_date_capacity WHERE product_id = NEW.product_id)
BEGIN
  UPDATE service_date_capacity
     SET booked = booked + NEW.quantity, updated_at = CURRENT_TIMESTAMP
   WHERE product_id = NEW.product_id AND service_date = NEW.booking_date;
  UPDATE products SET remaining = MAX(0, remaining - NEW.quantity) WHERE id = NEW.product_id;
END;

CREATE TRIGGER trg_orders_cancel_release_service_capacity
AFTER UPDATE OF status ON orders
FOR EACH ROW
WHEN OLD.status = 'pending' AND NEW.status IN ('cancelled', 'rejected')
BEGIN
  UPDATE service_date_capacity
     SET booked = MAX(0, booked - (
       SELECT COALESCE(SUM(oi.quantity), 0)
       FROM order_items oi
       WHERE oi.order_id = NEW.id
         AND oi.product_id = service_date_capacity.product_id
         AND (
           (oi.service_type = 'stay' AND service_date_capacity.service_date >= oi.booking_date AND service_date_capacity.service_date < oi.booking_end_date)
           OR (oi.service_type <> 'stay' AND service_date_capacity.service_date = oi.booking_date)
         )
     )), updated_at = CURRENT_TIMESTAMP
   WHERE product_id IN (SELECT product_id FROM order_items WHERE order_id = NEW.id)
     AND EXISTS (
       SELECT 1 FROM order_items oi
       WHERE oi.order_id = NEW.id
         AND oi.product_id = service_date_capacity.product_id
         AND (
           (oi.service_type = 'stay' AND service_date_capacity.service_date >= oi.booking_date AND service_date_capacity.service_date < oi.booking_end_date)
           OR (oi.service_type <> 'stay' AND service_date_capacity.service_date = oi.booking_date)
         )
     );

  UPDATE products
     SET remaining = remaining + (
       SELECT COALESCE(SUM(CASE WHEN oi.service_type = 'stay'
         THEN oi.quantity * CAST(julianday(oi.booking_end_date) - julianday(oi.booking_date) AS INTEGER)
         ELSE oi.quantity END), 0)
       FROM order_items oi
       WHERE oi.order_id = NEW.id AND oi.product_id = products.id
     )
   WHERE id IN (SELECT product_id FROM order_items WHERE order_id = NEW.id)
     AND EXISTS (SELECT 1 FROM service_date_capacity c WHERE c.product_id = products.id);
END;
