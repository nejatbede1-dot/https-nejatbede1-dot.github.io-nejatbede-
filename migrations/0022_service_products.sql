-- Service listings: a product can be a physical item or a bookable service.
ALTER TABLE products ADD COLUMN kind TEXT NOT NULL DEFAULT 'goods' CHECK (kind IN ('goods','service'));
ALTER TABLE products ADD COLUMN service_mode TEXT NOT NULL DEFAULT '';
ALTER TABLE products ADD COLUMN duration_minutes INTEGER NOT NULL DEFAULT 0 CHECK (duration_minutes >= 0);
ALTER TABLE products ADD COLUMN commission_rate INTEGER NOT NULL DEFAULT 0 CHECK (commission_rate BETWEEN 0 AND 50);

-- Platform commission ledger for service orders (0 for goods in free mode).
ALTER TABLE order_items ADD COLUMN platform_fee INTEGER NOT NULL DEFAULT 0 CHECK (platform_fee >= 0);
