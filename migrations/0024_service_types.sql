ALTER TABLE products ADD COLUMN service_type TEXT NOT NULL DEFAULT 'appointment';
ALTER TABLE products ADD COLUMN service_details_json TEXT NOT NULL DEFAULT '{}';
ALTER TABLE order_items ADD COLUMN booking_end_date TEXT NOT NULL DEFAULT '';
ALTER TABLE order_items ADD COLUMN booking_guests INTEGER NOT NULL DEFAULT 1;
ALTER TABLE order_items ADD COLUMN booking_rooms INTEGER NOT NULL DEFAULT 1;
ALTER TABLE order_items ADD COLUMN service_type TEXT NOT NULL DEFAULT '';
ALTER TABLE order_items ADD COLUMN service_details_json TEXT NOT NULL DEFAULT '{}';
