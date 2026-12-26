-- Bank Melli's gateway (Sadad) needs a numeric order id it can echo back on the
-- callback, so each payment attempt keeps the one we handed to the bank.
ALTER TABLE payments ADD COLUMN gateway_order_id TEXT;
