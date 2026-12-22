-- Migration 0001: Live baseline (reconstructed from production D1 sqlite_master)
--
-- Source of truth: production database "nejat-bede" (82e98eeb-2e2f-4fc8-87ff-0cea7664e5dc),
-- captured directly from sqlite_master. Reproduces the live schema exactly as it stands
-- after migrations 0001-0036 were applied, in one idempotent step.
--
-- 24 tables, 45 indexes, 30 triggers.
--
-- Excluded as Cloudflare/wrangler internals, not application schema:
--   _cf_KV, d1_migrations, sqlite_sequence, sqlite_autoindex_*
--
-- Ordering is dependency-safe: tables, then indexes, then triggers.

PRAGMA foreign_keys = ON;

-- ===== TABLES =====

-- advertising_tariff_sets
CREATE TABLE IF NOT EXISTS advertising_tariff_sets (
  id TEXT PRIMARY KEY,
  version INTEGER NOT NULL UNIQUE CHECK (version > 0),
  status TEXT NOT NULL DEFAULT 'draft' CHECK (status IN ('draft','published')),
  currency_code TEXT NOT NULL DEFAULT 'IRT' CHECK (currency_code = 'IRT'),
  effective_from TEXT NOT NULL,
  effective_to TEXT,
  created_by TEXT REFERENCES users(id) ON DELETE SET NULL,
  created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
  published_at TEXT,
  CHECK (datetime(effective_from) IS NOT NULL),
  CHECK (effective_to IS NULL OR (datetime(effective_to) IS NOT NULL AND datetime(effective_to) > datetime(effective_from))),
  CHECK ((status = 'draft' AND published_at IS NULL) OR (status = 'published' AND published_at IS NOT NULL))
);

-- advertising_tariffs
CREATE TABLE IF NOT EXISTS advertising_tariffs (
  id TEXT PRIMARY KEY,
  tariff_set_id TEXT NOT NULL REFERENCES advertising_tariff_sets(id) ON DELETE RESTRICT,
  section_code TEXT NOT NULL CHECK (section_code IN ('discounts','classifieds','online_shops','kalabarg','social')),
  business_segment TEXT NOT NULL DEFAULT 'general' CHECK (length(trim(business_segment)) BETWEEN 2 AND 80),
  placement_code TEXT NOT NULL CHECK (length(trim(placement_code)) BETWEEN 2 AND 80),
  billing_unit TEXT NOT NULL CHECK (billing_unit IN ('day','week','month')),
  duration_count INTEGER NOT NULL CHECK (duration_count BETWEEN 1 AND 365),
  price_toman INTEGER NOT NULL CHECK (price_toman > 0),
  created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
  UNIQUE (tariff_set_id, section_code, business_segment, placement_code, billing_unit, duration_count)
);

-- auth_rate_limits
CREATE TABLE IF NOT EXISTS auth_rate_limits (
  bucket TEXT NOT NULL CHECK (length(bucket) BETWEEN 1 AND 40),
  key_hash TEXT NOT NULL CHECK (length(key_hash) = 64),
  window_start INTEGER NOT NULL,
  request_count INTEGER NOT NULL CHECK (request_count > 0),
  expires_at INTEGER NOT NULL,
  PRIMARY KEY (bucket, key_hash)
);

-- classified_ads
CREATE TABLE IF NOT EXISTS classified_ads (
  id TEXT PRIMARY KEY,
  user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  title TEXT NOT NULL CHECK (length(trim(title)) BETWEEN 3 AND 120),
  description TEXT NOT NULL CHECK (length(trim(description)) BETWEEN 1 AND 4000),
  category TEXT NOT NULL CHECK (length(trim(category)) BETWEEN 2 AND 80),
  price INTEGER CHECK (price IS NULL OR price >= 0),
  is_negotiable INTEGER NOT NULL DEFAULT 0 CHECK (is_negotiable IN (0, 1)),
  location TEXT NOT NULL CHECK (length(trim(location)) BETWEEN 2 AND 160),
  image_urls TEXT NOT NULL DEFAULT '[]' CHECK (json_valid(image_urls)),
  contact_phone TEXT,
  contact_visible INTEGER NOT NULL DEFAULT 0 CHECK (contact_visible IN (0, 1)),
  status TEXT NOT NULL DEFAULT 'active' CHECK (status IN ('active', 'removed')),
  expires_at TEXT NOT NULL DEFAULT (datetime('now', '+30 days')),
  created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
  updated_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
);

-- discount_campaigns
CREATE TABLE IF NOT EXISTS discount_campaigns (
  id TEXT PRIMARY KEY,
  seller_user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  title TEXT NOT NULL CHECK (length(trim(title)) BETWEEN 3 AND 100),
  description TEXT NOT NULL DEFAULT '' CHECK (length(description) <= 500),
  discount_type TEXT NOT NULL CHECK (discount_type IN ('percentage','fixed_amount')),
  discount_value INTEGER NOT NULL CHECK (discount_value BETWEEN 1 AND 100000000),
  starts_at TEXT NOT NULL,
  ends_at TEXT NOT NULL,
  status TEXT NOT NULL DEFAULT 'active' CHECK (status IN ('active','paused')),
  created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
  updated_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
  CHECK (datetime(starts_at) IS NOT NULL AND datetime(ends_at) IS NOT NULL AND datetime(starts_at) < datetime(ends_at))
);

-- follow_requests
CREATE TABLE IF NOT EXISTS follow_requests (
  follower_user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  followed_user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
  PRIMARY KEY (follower_user_id, followed_user_id),
  CHECK (follower_user_id <> followed_user_id)
);

-- follows
CREATE TABLE IF NOT EXISTS follows (
  follower_user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  followed_user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
  PRIMARY KEY (follower_user_id, followed_user_id),
  CHECK (follower_user_id <> followed_user_id)
);

-- order_item_fulfillments
CREATE TABLE IF NOT EXISTS order_item_fulfillments (
  order_item_id INTEGER PRIMARY KEY,
  seller_user_id TEXT NOT NULL,
  delivered_by TEXT NOT NULL,
  delivered_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
  FOREIGN KEY (order_item_id) REFERENCES order_items(id) ON DELETE CASCADE,
  FOREIGN KEY (seller_user_id) REFERENCES users(id) ON DELETE RESTRICT,
  FOREIGN KEY (delivered_by) REFERENCES users(id) ON DELETE RESTRICT
);

-- order_items
CREATE TABLE IF NOT EXISTS order_items (   id INTEGER PRIMARY KEY AUTOINCREMENT,   order_id TEXT NOT NULL,   product_id TEXT NOT NULL,   quantity INTEGER NOT NULL CHECK (quantity > 0),   unit_price INTEGER NOT NULL CHECK (unit_price >= 0), original_unit_price INTEGER NOT NULL DEFAULT 0 CHECK (original_unit_price >= 0), discount_amount INTEGER NOT NULL DEFAULT 0 CHECK (discount_amount >= 0), discount_campaign_id TEXT,   FOREIGN KEY (order_id) REFERENCES orders(id) ON DELETE CASCADE,   FOREIGN KEY (product_id) REFERENCES products(id) ON DELETE RESTRICT );

-- order_status_audit
CREATE TABLE IF NOT EXISTS order_status_audit (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  order_id TEXT NOT NULL,
  actor_user_id TEXT NOT NULL,
  from_status TEXT NOT NULL,
  to_status TEXT NOT NULL,
  created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
  FOREIGN KEY (order_id) REFERENCES orders(id) ON DELETE CASCADE,
  FOREIGN KEY (actor_user_id) REFERENCES users(id) ON DELETE RESTRICT,
  CHECK (from_status <> to_status),
  CHECK (from_status IN ('pending','cancelled','approved','rejected')),
  CHECK (to_status IN ('pending','cancelled','approved','rejected'))
);

-- orders
CREATE TABLE IF NOT EXISTS orders (   id TEXT PRIMARY KEY,   customer_user_id TEXT NOT NULL,   total_amount INTEGER NOT NULL CHECK (total_amount >= 0),   status TEXT NOT NULL DEFAULT 'pending',   created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP, idempotency_key TEXT, idempotency_request_hash TEXT, delivery_code_hash TEXT,   FOREIGN KEY (customer_user_id) REFERENCES users(id) ON DELETE RESTRICT );

-- password_recovery_codes
CREATE TABLE IF NOT EXISTS password_recovery_codes (
  id TEXT PRIMARY KEY,
  user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  code_hash TEXT NOT NULL UNIQUE CHECK (length(code_hash) = 64),
  redemption_id TEXT,
  created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
  used_at TEXT
);

-- payment_status_audit
CREATE TABLE IF NOT EXISTS payment_status_audit (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  payment_id TEXT NOT NULL,
  order_id TEXT NOT NULL,
  actor_user_id TEXT NOT NULL,
  from_status TEXT NOT NULL CHECK (from_status IN ('pending','paid','failed','refunded')),
  to_status TEXT NOT NULL CHECK (to_status IN ('pending','paid','failed','refunded')),
  created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
  FOREIGN KEY (payment_id) REFERENCES payments(id),
  FOREIGN KEY (order_id) REFERENCES orders(id),
  FOREIGN KEY (actor_user_id) REFERENCES users(id)
);

-- payments
CREATE TABLE IF NOT EXISTS payments (   id TEXT PRIMARY KEY,   order_id TEXT NOT NULL UNIQUE,   amount INTEGER NOT NULL CHECK (amount >= 0),   status TEXT NOT NULL DEFAULT 'pending',   provider_ref TEXT,   created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,   FOREIGN KEY (order_id) REFERENCES orders(id) ON DELETE RESTRICT );

-- post_comments
CREATE TABLE IF NOT EXISTS post_comments (
  id TEXT PRIMARY KEY,
  post_id TEXT NOT NULL REFERENCES posts(id) ON DELETE CASCADE,
  user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  content TEXT NOT NULL CHECK (length(trim(content)) BETWEEN 1 AND 1000),
  is_deleted INTEGER NOT NULL DEFAULT 0 CHECK (is_deleted IN (0, 1)),
  created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
  updated_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
);

-- post_likes
CREATE TABLE IF NOT EXISTS post_likes (
  post_id TEXT NOT NULL REFERENCES posts(id) ON DELETE CASCADE,
  user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
  PRIMARY KEY (post_id, user_id)
);

-- post_media
CREATE TABLE IF NOT EXISTS post_media (
    id TEXT PRIMARY KEY,
    post_id TEXT NOT NULL REFERENCES posts(id) ON DELETE CASCADE,
    media_type TEXT NOT NULL CHECK (media_type IN ('image', 'video')) DEFAULT 'image',
    storage_key TEXT NOT NULL,
    thumbnail_key TEXT,
    file_size INTEGER CHECK (file_size IS NULL OR file_size >= 0),
    mime_type TEXT,
    duration_seconds INTEGER CHECK (duration_seconds IS NULL OR duration_seconds >= 0),
    width INTEGER CHECK (width IS NULL OR width >= 1),
    height INTEGER CHECK (height IS NULL OR height >= 1),
    sort_order INTEGER NOT NULL DEFAULT 0 CHECK (sort_order >= 0),
    created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
);

-- posts
CREATE TABLE IF NOT EXISTS posts (
    id TEXT PRIMARY KEY,
    user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    content TEXT,
    post_type TEXT NOT NULL CHECK (post_type IN ('text', 'image', 'video', 'mixed')) DEFAULT 'text',
    visibility TEXT NOT NULL CHECK (visibility IN ('public', 'followers', 'private')) DEFAULT 'public',
    is_published INTEGER NOT NULL DEFAULT 0 CHECK (is_published IN (0, 1)),
    is_deleted INTEGER NOT NULL DEFAULT 0 CHECK (is_deleted IN (0, 1)),
    like_count INTEGER NOT NULL DEFAULT 0 CHECK (like_count >= 0),
    comment_count INTEGER NOT NULL DEFAULT 0 CHECK (comment_count >= 0),
    created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
    updated_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
);

-- products
CREATE TABLE IF NOT EXISTS products (   id TEXT PRIMARY KEY,   seller_user_id TEXT NOT NULL,   name TEXT NOT NULL,   sale_price INTEGER NOT NULL CHECK (sale_price >= 0),   remaining INTEGER NOT NULL DEFAULT 0 CHECK (remaining >= 0),   status TEXT NOT NULL DEFAULT 'active',   created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP, original_price INTEGER NOT NULL DEFAULT 0 CHECK (original_price >= 0), category TEXT NOT NULL DEFAULT 'سایر', description TEXT, pickup_from TEXT, pickup_to TEXT, discount_campaign_id TEXT REFERENCES discount_campaigns(id) ON DELETE SET NULL,   FOREIGN KEY (seller_user_id) REFERENCES users(id) ON DELETE RESTRICT );

-- profiles
CREATE TABLE IF NOT EXISTS profiles (
    id TEXT PRIMARY KEY,
    user_id TEXT NOT NULL UNIQUE REFERENCES users(id) ON DELETE CASCADE,
    display_name TEXT NOT NULL DEFAULT 'کاربر نجات بده',
    bio TEXT,
    avatar_url TEXT,
    website TEXT,
    is_private INTEGER NOT NULL DEFAULT 0 CHECK (is_private IN (0, 1)),
    follower_count INTEGER NOT NULL DEFAULT 0 CHECK (follower_count >= 0),
    following_count INTEGER NOT NULL DEFAULT 0 CHECK (following_count >= 0),
    post_count INTEGER NOT NULL DEFAULT 0 CHECK (post_count >= 0),
    created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
    updated_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
);

-- security_audit
CREATE TABLE IF NOT EXISTS "security_audit" (
  id TEXT PRIMARY KEY,
  user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  event TEXT NOT NULL CHECK (event IN ('password_changed','logout_all','login_success','logout','session_revoked','logout_others')),
  request_id TEXT NOT NULL,
  session_id TEXT,
  created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
);

-- seller_applications
CREATE TABLE IF NOT EXISTS seller_applications (   id TEXT PRIMARY KEY,   user_id TEXT NOT NULL,   shop_name TEXT NOT NULL,   status TEXT NOT NULL DEFAULT 'pending' CHECK (status IN ('pending','approved','rejected')),   created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP, owner_name TEXT, shop_type TEXT, city TEXT, address TEXT, open_time TEXT, close_time TEXT, description TEXT,   FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE );

-- sessions
CREATE TABLE IF NOT EXISTS sessions (   id TEXT PRIMARY KEY,   user_id TEXT NOT NULL,   token_hash TEXT NOT NULL UNIQUE,   expires_at TEXT NOT NULL,   created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,   FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE );

-- users
CREATE TABLE IF NOT EXISTS users (   id TEXT PRIMARY KEY,   phone TEXT NOT NULL UNIQUE,   role TEXT NOT NULL CHECK (role IN ('customer','seller','admin')),   password_hash TEXT,   status TEXT NOT NULL DEFAULT 'active',   created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP );

-- ===== INDEXES =====

-- idx_advertising_tariff_sets_effective
CREATE INDEX IF NOT EXISTS idx_advertising_tariff_sets_effective
  ON advertising_tariff_sets(status, effective_from, effective_to);

-- idx_advertising_tariffs_lookup
CREATE INDEX IF NOT EXISTS idx_advertising_tariffs_lookup
  ON advertising_tariffs(tariff_set_id, section_code, business_segment, placement_code);

-- idx_auth_rate_limits_expiry
CREATE INDEX IF NOT EXISTS idx_auth_rate_limits_expiry
  ON auth_rate_limits(expires_at);

-- idx_classified_ads_category
CREATE INDEX IF NOT EXISTS idx_classified_ads_category ON classified_ads(category, status, expires_at);

-- idx_classified_ads_public
CREATE INDEX IF NOT EXISTS idx_classified_ads_public ON classified_ads(status, expires_at, created_at DESC, id DESC);

-- idx_classified_ads_user
CREATE INDEX IF NOT EXISTS idx_classified_ads_user ON classified_ads(user_id, status, created_at DESC);

-- idx_discount_campaigns_public
CREATE INDEX IF NOT EXISTS idx_discount_campaigns_public
  ON discount_campaigns(status, starts_at, ends_at);

-- idx_discount_campaigns_seller_created
CREATE INDEX IF NOT EXISTS idx_discount_campaigns_seller_created
  ON discount_campaigns(seller_user_id, created_at DESC);

-- idx_follow_requests_followed_created
CREATE INDEX IF NOT EXISTS idx_follow_requests_followed_created
  ON follow_requests(followed_user_id, created_at ASC);

-- idx_follow_requests_follower_created
CREATE INDEX IF NOT EXISTS idx_follow_requests_follower_created
  ON follow_requests(follower_user_id, created_at DESC);

-- idx_follows_followed_created
CREATE INDEX IF NOT EXISTS idx_follows_followed_created ON follows(followed_user_id, created_at DESC);

-- idx_follows_follower_created
CREATE INDEX IF NOT EXISTS idx_follows_follower_created ON follows(follower_user_id, created_at DESC);

-- idx_order_item_fulfillments_seller_delivered
CREATE INDEX IF NOT EXISTS idx_order_item_fulfillments_seller_delivered ON order_item_fulfillments(seller_user_id, delivered_at DESC);

-- idx_order_items_order
CREATE INDEX IF NOT EXISTS idx_order_items_order ON order_items(order_id);

-- idx_order_items_product
CREATE INDEX IF NOT EXISTS idx_order_items_product ON order_items(product_id);

-- idx_order_status_audit_actor_created
CREATE INDEX IF NOT EXISTS idx_order_status_audit_actor_created
  ON order_status_audit(actor_user_id, created_at, id);

-- idx_order_status_audit_order_created
CREATE INDEX IF NOT EXISTS idx_order_status_audit_order_created
  ON order_status_audit(order_id, created_at, id);

-- idx_orders_customer
CREATE INDEX IF NOT EXISTS idx_orders_customer ON orders(customer_user_id);

-- idx_orders_customer_idempotency
CREATE UNIQUE INDEX IF NOT EXISTS idx_orders_customer_idempotency ON orders(customer_user_id, idempotency_key) WHERE idempotency_key IS NOT NULL;

-- idx_orders_delivery_code_hash
CREATE UNIQUE INDEX IF NOT EXISTS idx_orders_delivery_code_hash ON orders(delivery_code_hash) WHERE delivery_code_hash IS NOT NULL;

-- idx_orders_status_created
CREATE INDEX IF NOT EXISTS idx_orders_status_created ON orders(status, created_at);

-- idx_password_recovery_user_unused
CREATE INDEX IF NOT EXISTS idx_password_recovery_user_unused
  ON password_recovery_codes(user_id, used_at, created_at);

-- idx_payment_status_audit_payment_created
CREATE INDEX IF NOT EXISTS idx_payment_status_audit_payment_created
  ON payment_status_audit(payment_id, created_at ASC, id ASC);

-- idx_payments_status_created
CREATE INDEX IF NOT EXISTS idx_payments_status_created ON payments(status, created_at);

-- idx_post_comments_post_created
CREATE INDEX IF NOT EXISTS idx_post_comments_post_created ON post_comments(post_id, is_deleted, created_at ASC, id ASC);

-- idx_post_comments_user_created
CREATE INDEX IF NOT EXISTS idx_post_comments_user_created ON post_comments(user_id, created_at DESC);

-- idx_post_likes_user_created
CREATE INDEX IF NOT EXISTS idx_post_likes_user_created ON post_likes(user_id, created_at DESC);

-- idx_post_media_post
CREATE INDEX IF NOT EXISTS idx_post_media_post ON post_media(post_id);

-- idx_post_media_type
CREATE INDEX IF NOT EXISTS idx_post_media_type ON post_media(media_type);

-- idx_posts_feed
CREATE INDEX IF NOT EXISTS idx_posts_feed ON posts(is_published, is_deleted, created_at DESC);

-- idx_posts_user_created
CREATE INDEX IF NOT EXISTS idx_posts_user_created ON posts(user_id, created_at DESC);

-- idx_posts_visibility
CREATE INDEX IF NOT EXISTS idx_posts_visibility ON posts(visibility, is_published, is_deleted);

-- idx_products_discount_campaign
CREATE INDEX IF NOT EXISTS idx_products_discount_campaign
  ON products(discount_campaign_id);

-- idx_products_public_catalog
CREATE INDEX IF NOT EXISTS idx_products_public_catalog
  ON products(status, remaining, created_at DESC, id DESC);

-- idx_products_seller
CREATE INDEX IF NOT EXISTS idx_products_seller ON products(seller_user_id);

-- idx_profiles_display_name
CREATE INDEX IF NOT EXISTS idx_profiles_display_name ON profiles(display_name);

-- idx_security_audit_event_created
CREATE INDEX IF NOT EXISTS idx_security_audit_event_created ON security_audit(event, created_at DESC, id DESC);

-- idx_security_audit_user_created
CREATE INDEX IF NOT EXISTS idx_security_audit_user_created ON security_audit(user_id, created_at DESC, id DESC);

-- idx_security_audit_user_event_created
CREATE INDEX IF NOT EXISTS idx_security_audit_user_event_created
  ON security_audit(user_id, event, created_at DESC, id DESC);

-- idx_security_audit_user_session_created
CREATE INDEX IF NOT EXISTS idx_security_audit_user_session_created
  ON security_audit(user_id, session_id, created_at DESC, id DESC);

-- idx_seller_applications_user_created
CREATE INDEX IF NOT EXISTS idx_seller_applications_user_created
  ON seller_applications(user_id, created_at DESC, id DESC);

-- idx_sessions_expired
CREATE INDEX IF NOT EXISTS idx_sessions_expired ON sessions(expires_at, id);

-- idx_sessions_expiry
CREATE INDEX IF NOT EXISTS idx_sessions_expiry ON sessions(expires_at);

-- idx_sessions_user
CREATE INDEX IF NOT EXISTS idx_sessions_user ON sessions(user_id);

-- idx_sessions_user_created
CREATE INDEX IF NOT EXISTS idx_sessions_user_created
  ON sessions(user_id, created_at DESC, id DESC);

-- ===== TRIGGERS =====

-- order_item_check_stock
CREATE TRIGGER IF NOT EXISTS order_item_check_stock
BEFORE INSERT ON order_items
FOR EACH ROW
BEGIN
  SELECT CASE
    WHEN (SELECT status FROM products WHERE id = NEW.product_id) IS NULL
      THEN RAISE(ABORT, 'product_not_found')
    WHEN (SELECT status FROM products WHERE id = NEW.product_id) <> 'active'
      THEN RAISE(ABORT, 'product_not_active')
    WHEN (SELECT remaining FROM products WHERE id = NEW.product_id) < NEW.quantity
      THEN RAISE(ABORT, 'insufficient_stock')
  END;
END;

-- order_item_decrement_stock
CREATE TRIGGER IF NOT EXISTS order_item_decrement_stock
AFTER INSERT ON order_items
FOR EACH ROW
BEGIN
  UPDATE products
     SET remaining = remaining - NEW.quantity
   WHERE id = NEW.product_id;
END;

-- trg_advertising_tariff_draft_only_delete
CREATE TRIGGER IF NOT EXISTS trg_advertising_tariff_draft_only_delete
BEFORE DELETE ON advertising_tariffs
FOR EACH ROW WHEN NOT EXISTS (
  SELECT 1 FROM advertising_tariff_sets s WHERE s.id = OLD.tariff_set_id AND s.status = 'draft'
)
BEGIN
  SELECT RAISE(ABORT, 'advertising_tariff_set_not_draft');
END;

-- trg_advertising_tariff_draft_only_insert
CREATE TRIGGER IF NOT EXISTS trg_advertising_tariff_draft_only_insert
BEFORE INSERT ON advertising_tariffs
FOR EACH ROW WHEN NOT EXISTS (
  SELECT 1 FROM advertising_tariff_sets s WHERE s.id = NEW.tariff_set_id AND s.status = 'draft'
)
BEGIN
  SELECT RAISE(ABORT, 'advertising_tariff_set_not_draft');
END;

-- trg_advertising_tariff_draft_only_update
CREATE TRIGGER IF NOT EXISTS trg_advertising_tariff_draft_only_update
BEFORE UPDATE ON advertising_tariffs
FOR EACH ROW WHEN NOT EXISTS (
  SELECT 1 FROM advertising_tariff_sets source_set
  WHERE source_set.id = OLD.tariff_set_id AND source_set.status = 'draft'
) OR NOT EXISTS (
  SELECT 1 FROM advertising_tariff_sets target_set
  WHERE target_set.id = NEW.tariff_set_id AND target_set.status = 'draft'
)
BEGIN
  SELECT RAISE(ABORT, 'advertising_tariff_set_not_draft');
END;

-- trg_advertising_tariff_publish_no_overlap
CREATE TRIGGER IF NOT EXISTS trg_advertising_tariff_publish_no_overlap
BEFORE UPDATE OF status ON advertising_tariff_sets
FOR EACH ROW WHEN OLD.status = 'draft' AND NEW.status = 'published'
 AND EXISTS (
   SELECT 1 FROM advertising_tariff_sets other
   WHERE other.status = 'published'
     AND datetime(COALESCE(other.effective_to, '9999-12-31 23:59:59')) > datetime(NEW.effective_from)
     AND datetime(COALESCE(NEW.effective_to, '9999-12-31 23:59:59')) > datetime(other.effective_from)
 )
BEGIN
  SELECT RAISE(ABORT, 'advertising_tariff_effective_period_overlap');
END;

-- trg_advertising_tariff_publish_nonempty
CREATE TRIGGER IF NOT EXISTS trg_advertising_tariff_publish_nonempty
BEFORE UPDATE OF status ON advertising_tariff_sets
FOR EACH ROW WHEN OLD.status = 'draft' AND NEW.status = 'published'
 AND NOT EXISTS (SELECT 1 FROM advertising_tariffs WHERE tariff_set_id = OLD.id)
BEGIN
  SELECT RAISE(ABORT, 'advertising_tariff_set_empty');
END;

-- trg_advertising_tariff_set_draft_only_insert
CREATE TRIGGER IF NOT EXISTS trg_advertising_tariff_set_draft_only_insert
BEFORE INSERT ON advertising_tariff_sets
FOR EACH ROW WHEN NEW.status <> 'draft' OR NEW.published_at IS NOT NULL
BEGIN
  SELECT RAISE(ABORT, 'advertising_tariff_set_must_start_as_draft');
END;

-- trg_advertising_tariff_set_immutable_delete
CREATE TRIGGER IF NOT EXISTS trg_advertising_tariff_set_immutable_delete
BEFORE DELETE ON advertising_tariff_sets
FOR EACH ROW WHEN OLD.status = 'published'
BEGIN
  SELECT RAISE(ABORT, 'published_advertising_tariff_set_immutable');
END;

-- trg_advertising_tariff_set_immutable_update
CREATE TRIGGER IF NOT EXISTS trg_advertising_tariff_set_immutable_update
BEFORE UPDATE ON advertising_tariff_sets
FOR EACH ROW WHEN OLD.status = 'published'
BEGIN
  SELECT RAISE(ABORT, 'published_advertising_tariff_set_immutable');
END;

-- trg_order_items_delete_pending_only
CREATE TRIGGER IF NOT EXISTS trg_order_items_delete_pending_only
BEFORE DELETE ON order_items
FOR EACH ROW
WHEN COALESCE((SELECT status FROM orders WHERE id = OLD.order_id), '') <> 'pending'
BEGIN
  SELECT RAISE(ABORT, 'order_items_locked');
END;

-- trg_order_items_insert_pending_only
CREATE TRIGGER IF NOT EXISTS trg_order_items_insert_pending_only
BEFORE INSERT ON order_items
FOR EACH ROW
WHEN COALESCE((SELECT status FROM orders WHERE id = NEW.order_id), '') <> 'pending'
BEGIN
  SELECT RAISE(ABORT, 'order_items_locked');
END;

-- trg_order_items_numeric_integrity_insert
CREATE TRIGGER IF NOT EXISTS trg_order_items_numeric_integrity_insert
BEFORE INSERT ON order_items
FOR EACH ROW
WHEN typeof(NEW.quantity) <> 'integer'
  OR NEW.quantity <= 0
  OR NEW.quantity > 9007199254740991
  OR typeof(NEW.unit_price) <> 'integer'
  OR NEW.unit_price < 0
  OR NEW.unit_price > 9007199254740991
BEGIN
  SELECT RAISE(ABORT, 'order_item_numeric_integrity');
END;

-- trg_order_items_numeric_integrity_update
CREATE TRIGGER IF NOT EXISTS trg_order_items_numeric_integrity_update
BEFORE UPDATE OF quantity, unit_price ON order_items
FOR EACH ROW
WHEN typeof(NEW.quantity) <> 'integer'
  OR NEW.quantity <= 0
  OR NEW.quantity > 9007199254740991
  OR typeof(NEW.unit_price) <> 'integer'
  OR NEW.unit_price < 0
  OR NEW.unit_price > 9007199254740991
BEGIN
  SELECT RAISE(ABORT, 'order_item_numeric_integrity');
END;

-- trg_order_items_update_pending_only
CREATE TRIGGER IF NOT EXISTS trg_order_items_update_pending_only
BEFORE UPDATE ON order_items
FOR EACH ROW
WHEN COALESCE((SELECT status FROM orders WHERE id = OLD.order_id), '') <> 'pending'
  OR COALESCE((SELECT status FROM orders WHERE id = NEW.order_id), '') <> 'pending'
BEGIN
  SELECT RAISE(ABORT, 'order_items_locked');
END;

-- trg_orders_cancel_restore_stock
CREATE TRIGGER IF NOT EXISTS trg_orders_cancel_restore_stock
AFTER UPDATE OF status ON orders
FOR EACH ROW
WHEN OLD.status = 'pending' AND NEW.status IN ('cancelled','rejected')
BEGIN
  UPDATE products
     SET remaining = remaining + (
       SELECT COALESCE(SUM(oi.quantity), 0)
       FROM order_items oi
       WHERE oi.order_id = NEW.id AND oi.product_id = products.id
     )
   WHERE id IN (SELECT product_id FROM order_items WHERE order_id = NEW.id);
END;

-- trg_orders_numeric_integrity_insert
CREATE TRIGGER IF NOT EXISTS trg_orders_numeric_integrity_insert
BEFORE INSERT ON orders
FOR EACH ROW
WHEN typeof(NEW.total_amount) <> 'integer'
  OR NEW.total_amount < 0
  OR NEW.total_amount > 9007199254740991
BEGIN
  SELECT RAISE(ABORT, 'order_numeric_integrity');
END;

-- trg_orders_numeric_integrity_update
CREATE TRIGGER IF NOT EXISTS trg_orders_numeric_integrity_update
BEFORE UPDATE OF total_amount ON orders
FOR EACH ROW
WHEN typeof(NEW.total_amount) <> 'integer'
  OR NEW.total_amount < 0
  OR NEW.total_amount > 9007199254740991
BEGIN
  SELECT RAISE(ABORT, 'order_numeric_integrity');
END;

-- trg_orders_status_validate
CREATE TRIGGER IF NOT EXISTS trg_orders_status_validate
BEFORE UPDATE OF status ON orders
FOR EACH ROW
WHEN NOT (
  (OLD.status = 'pending' AND NEW.status IN ('pending','cancelled','approved','rejected'))
  OR (OLD.status = 'approved' AND NEW.status = 'approved')
  OR (OLD.status = 'rejected' AND NEW.status = 'rejected')
  OR (OLD.status = 'cancelled' AND NEW.status = 'cancelled')
)
BEGIN
  SELECT RAISE(ABORT, 'invalid_order_status_transition');
END;

-- trg_payment_integrity_insert
CREATE TRIGGER IF NOT EXISTS trg_payment_integrity_insert
BEFORE INSERT ON payments
FOR EACH ROW
BEGIN
  SELECT CASE
    WHEN (SELECT id FROM orders WHERE id = NEW.order_id) IS NULL
      THEN RAISE(ABORT, 'payment_order_not_found')
    WHEN NEW.amount <> (SELECT total_amount FROM orders WHERE id = NEW.order_id)
      THEN RAISE(ABORT, 'payment_amount_mismatch')
    WHEN NEW.status NOT IN ('pending','paid','failed','refunded')
      THEN RAISE(ABORT, 'payment_status_invalid')
    WHEN NEW.status = 'paid' AND (SELECT status FROM orders WHERE id = NEW.order_id) <> 'approved'
      THEN RAISE(ABORT, 'payment_order_not_approved')
    WHEN NEW.status = 'refunded'
      THEN RAISE(ABORT, 'payment_refund_invalid')
  END;
END;

-- trg_payment_integrity_update
CREATE TRIGGER IF NOT EXISTS trg_payment_integrity_update
BEFORE UPDATE OF amount, status, order_id
ON payments
FOR EACH ROW
BEGIN
  SELECT CASE
    WHEN (SELECT id FROM orders WHERE id = NEW.order_id) IS NULL
      THEN RAISE(ABORT, 'payment_order_not_found')
    WHEN NEW.amount <> (SELECT total_amount FROM orders WHERE id = NEW.order_id)
      THEN RAISE(ABORT, 'payment_amount_mismatch')
    WHEN NEW.status NOT IN ('pending','paid','failed','refunded')
      THEN RAISE(ABORT, 'payment_status_invalid')
    WHEN NEW.status = 'paid' AND (SELECT status FROM orders WHERE id = NEW.order_id) <> 'approved'
      THEN RAISE(ABORT, 'payment_order_not_approved')
    WHEN OLD.status = 'refunded' AND NEW.status <> 'refunded'
      THEN RAISE(ABORT, 'payment_status_transition_invalid')
    WHEN OLD.status = 'paid' AND NEW.status NOT IN ('paid','refunded')
      THEN RAISE(ABORT, 'payment_status_transition_invalid')
    WHEN OLD.status = 'failed' AND NEW.status NOT IN ('failed','pending')
      THEN RAISE(ABORT, 'payment_status_transition_invalid')
    WHEN OLD.status = 'pending' AND NEW.status NOT IN ('pending','paid','failed')
      THEN RAISE(ABORT, 'payment_status_transition_invalid')
  END;
END;

-- trg_payment_status_audit_integrity
CREATE TRIGGER IF NOT EXISTS trg_payment_status_audit_integrity
BEFORE INSERT ON payment_status_audit
FOR EACH ROW
BEGIN
  SELECT CASE
    WHEN (SELECT order_id FROM payments WHERE id = NEW.payment_id) IS NULL
      THEN RAISE(ABORT, 'payment_audit_payment_not_found')
    WHEN NEW.order_id <> (SELECT order_id FROM payments WHERE id = NEW.payment_id)
      THEN RAISE(ABORT, 'payment_audit_order_mismatch')
    WHEN NEW.from_status = NEW.to_status
      THEN RAISE(ABORT, 'payment_audit_noop')
  END;
END;

-- trg_payments_numeric_integrity_insert
CREATE TRIGGER IF NOT EXISTS trg_payments_numeric_integrity_insert
BEFORE INSERT ON payments
FOR EACH ROW
WHEN typeof(NEW.amount) <> 'integer'
  OR NEW.amount < 0
  OR NEW.amount > 9007199254740991
BEGIN
  SELECT RAISE(ABORT, 'payment_numeric_integrity');
END;

-- trg_payments_numeric_integrity_update
CREATE TRIGGER IF NOT EXISTS trg_payments_numeric_integrity_update
BEFORE UPDATE OF amount ON payments
FOR EACH ROW
WHEN typeof(NEW.amount) <> 'integer'
  OR NEW.amount < 0
  OR NEW.amount > 9007199254740991
BEGIN
  SELECT RAISE(ABORT, 'payment_numeric_integrity');
END;

-- trg_product_discount_campaign_owner_insert
CREATE TRIGGER IF NOT EXISTS trg_product_discount_campaign_owner_insert
BEFORE INSERT ON products
FOR EACH ROW
WHEN NEW.discount_campaign_id IS NOT NULL
 AND NOT EXISTS (
   SELECT 1 FROM discount_campaigns c
   WHERE c.id = NEW.discount_campaign_id AND c.seller_user_id = NEW.seller_user_id
 )
BEGIN
  SELECT RAISE(ABORT, 'discount_campaign_owner_mismatch');
END;

-- trg_product_discount_campaign_owner_update
CREATE TRIGGER IF NOT EXISTS trg_product_discount_campaign_owner_update
BEFORE UPDATE OF discount_campaign_id ON products
FOR EACH ROW
WHEN NEW.discount_campaign_id IS NOT NULL
 AND NOT EXISTS (
   SELECT 1 FROM discount_campaigns c
   WHERE c.id = NEW.discount_campaign_id AND c.seller_user_id = NEW.seller_user_id
 )
BEGIN
  SELECT RAISE(ABORT, 'discount_campaign_owner_mismatch');
END;

-- trg_product_discount_campaign_single_assignment
CREATE TRIGGER IF NOT EXISTS trg_product_discount_campaign_single_assignment
BEFORE UPDATE OF discount_campaign_id ON products
FOR EACH ROW
WHEN NEW.discount_campaign_id IS NOT NULL
 AND OLD.discount_campaign_id IS NOT NULL
 AND NEW.discount_campaign_id <> OLD.discount_campaign_id
BEGIN
  SELECT RAISE(ABORT, 'product_already_in_campaign');
END;

-- trg_products_numeric_integrity_insert
CREATE TRIGGER IF NOT EXISTS trg_products_numeric_integrity_insert
BEFORE INSERT ON products
FOR EACH ROW
WHEN typeof(NEW.sale_price) <> 'integer'
  OR NEW.sale_price < 0
  OR NEW.sale_price > 9007199254740991
  OR typeof(NEW.remaining) <> 'integer'
  OR NEW.remaining < 0
  OR NEW.remaining > 9007199254740991
BEGIN
  SELECT RAISE(ABORT, 'product_numeric_integrity');
END;

-- trg_products_numeric_integrity_update
CREATE TRIGGER IF NOT EXISTS trg_products_numeric_integrity_update
BEFORE UPDATE OF sale_price, remaining ON products
FOR EACH ROW
WHEN typeof(NEW.sale_price) <> 'integer'
  OR NEW.sale_price < 0
  OR NEW.sale_price > 9007199254740991
  OR typeof(NEW.remaining) <> 'integer'
  OR NEW.remaining < 0
  OR NEW.remaining > 9007199254740991
BEGIN
  SELECT RAISE(ABORT, 'product_numeric_integrity');
END;

-- trg_sessions_cap_after_insert
CREATE TRIGGER IF NOT EXISTS trg_sessions_cap_after_insert
AFTER INSERT ON sessions
BEGIN
  DELETE FROM sessions
   WHERE user_id = NEW.user_id
     AND id NOT IN (
       SELECT id
         FROM sessions
        WHERE user_id = NEW.user_id
        ORDER BY created_at DESC, id DESC
        LIMIT 5
     );
END;
