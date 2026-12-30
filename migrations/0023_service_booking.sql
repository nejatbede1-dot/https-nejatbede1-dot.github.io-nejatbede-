ALTER TABLE order_items ADD COLUMN booking_date TEXT NOT NULL DEFAULT '';
ALTER TABLE order_items ADD COLUMN booking_time TEXT NOT NULL DEFAULT '';
CREATE INDEX IF NOT EXISTS idx_order_items_booking ON order_items(product_id, booking_date, booking_time);
