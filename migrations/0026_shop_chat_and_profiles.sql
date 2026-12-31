-- Recovered production schema (v338) that the repo migrations were missing.
-- Adds shop chat, direct messages, groups, product questions, reviews and
-- the shop/profile columns the v338 worker expects.

ALTER TABLE users ADD COLUMN shop_enabled INTEGER NOT NULL DEFAULT 0;
ALTER TABLE notifications ADD COLUMN shop_id TEXT;
ALTER TABLE notifications ADD COLUMN product_id TEXT;
ALTER TABLE seller_applications ADD COLUMN announcement_text TEXT;
ALTER TABLE seller_applications ADD COLUMN announcement_expires_at TEXT;
ALTER TABLE seller_applications ADD COLUMN announcement_updated_at TEXT;
ALTER TABLE seller_applications ADD COLUMN logo_updated_at TEXT;
ALTER TABLE seller_applications ADD COLUMN cover_updated_at TEXT;
ALTER TABLE seller_applications ADD COLUMN gallery_json TEXT NOT NULL DEFAULT '[]';
ALTER TABLE seller_applications ADD COLUMN auto_reply_enabled INTEGER NOT NULL DEFAULT 0;
ALTER TABLE seller_applications ADD COLUMN auto_reply_text TEXT;
ALTER TABLE seller_applications ADD COLUMN auto_reply_updated_at TEXT;

CREATE TABLE IF NOT EXISTS direct_message_clears (
  user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  peer_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  cleared_seq INTEGER NOT NULL DEFAULT 0,
  cleared_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
  PRIMARY KEY (user_id, peer_id)
);

CREATE TABLE IF NOT EXISTS direct_message_hides (
  user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  message_id TEXT NOT NULL REFERENCES direct_messages(id) ON DELETE CASCADE,
  hidden_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
  PRIMARY KEY (user_id, message_id)
);

CREATE TABLE IF NOT EXISTS direct_message_pins (
  user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  peer_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  pinned_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
  PRIMARY KEY (user_id, peer_id)
);

CREATE TABLE IF NOT EXISTS direct_message_requests (
  owner_user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  requester_user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  status TEXT NOT NULL DEFAULT 'pending' CHECK (status IN ('pending', 'accepted', 'declined')),
  created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
  decided_at TEXT,
  PRIMARY KEY (owner_user_id, requester_user_id)
);

CREATE TABLE IF NOT EXISTS direct_messages (
  id TEXT PRIMARY KEY,
  sender_user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  recipient_user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  body TEXT NOT NULL,
  is_deleted INTEGER NOT NULL DEFAULT 0 CHECK (is_deleted IN (0, 1)),
  read_at TEXT,
  created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
, is_request INTEGER NOT NULL DEFAULT 0 CHECK (is_request IN (0, 1)), media_key TEXT, media_mime TEXT, media_size INTEGER, lat REAL CHECK (lat IS NULL OR (lat >= -90 AND lat <= 90)), lng REAL CHECK (lng IS NULL OR (lng >= -180 AND lng <= 180)), edited_at TEXT);

CREATE TABLE IF NOT EXISTS group_messages (
  id TEXT PRIMARY KEY,
  group_id TEXT NOT NULL REFERENCES message_groups(id) ON DELETE CASCADE,
  sender_user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  body TEXT NOT NULL DEFAULT '',
  media_key TEXT,
  media_mime TEXT,
  media_size INTEGER,
  lat REAL CHECK (lat IS NULL OR (lat >= -90 AND lat <= 90)),
  lng REAL CHECK (lng IS NULL OR (lng >= -180 AND lng <= 180)),
  is_deleted INTEGER NOT NULL DEFAULT 0 CHECK (is_deleted IN (0, 1)),
  created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
, edited_at TEXT);

CREATE TABLE IF NOT EXISTS group_read_marks (
  group_id TEXT NOT NULL REFERENCES message_groups(id) ON DELETE CASCADE,
  user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  last_rowid INTEGER NOT NULL DEFAULT 0,
  PRIMARY KEY (group_id, user_id)
);

CREATE TABLE IF NOT EXISTS message_group_members (
  group_id TEXT NOT NULL REFERENCES message_groups(id) ON DELETE CASCADE,
  user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  role TEXT NOT NULL DEFAULT 'member' CHECK (role IN ('owner', 'member')),
  joined_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
  PRIMARY KEY (group_id, user_id)
);

CREATE TABLE IF NOT EXISTS message_groups (
  id TEXT PRIMARY KEY,
  owner_user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  title TEXT NOT NULL,
  created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
);

CREATE TABLE IF NOT EXISTS message_reports (
  id TEXT PRIMARY KEY,
  message_id TEXT NOT NULL REFERENCES direct_messages(id) ON DELETE CASCADE,
  reporter_user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  reported_user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  body_snapshot TEXT NOT NULL DEFAULT '',
  reason TEXT NOT NULL CHECK (reason IN ('spam', 'abuse', 'fraud', 'other')),
  note TEXT,
  status TEXT NOT NULL DEFAULT 'open' CHECK (status IN ('open', 'hidden', 'dismissed')),
  created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
  reviewed_by TEXT,
  reviewed_at TEXT
);

CREATE TABLE IF NOT EXISTS product_questions (
  id TEXT PRIMARY KEY,
  product_id TEXT NOT NULL REFERENCES products(id) ON DELETE CASCADE,
  customer_user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  body TEXT NOT NULL,
  status TEXT NOT NULL DEFAULT 'published' CHECK (status IN ('published','hidden')),
  seller_reply TEXT,
  seller_reply_at TEXT,
  created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
);

CREATE TABLE IF NOT EXISTS seller_quick_replies (
  id TEXT PRIMARY KEY,
  seller_user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  body TEXT NOT NULL,
  created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
  updated_at TEXT
);

CREATE TABLE IF NOT EXISTS seller_shop_chat_pins (
  seller_user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  shop_id TEXT NOT NULL REFERENCES seller_applications(id) ON DELETE CASCADE,
  customer_user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
  PRIMARY KEY (seller_user_id, shop_id, customer_user_id)
);

CREATE TABLE IF NOT EXISTS shop_chat_clears (
  user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  shop_id TEXT NOT NULL REFERENCES seller_applications(id) ON DELETE CASCADE,
  customer_user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  cleared_seq INTEGER NOT NULL DEFAULT 0,
  cleared_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
  PRIMARY KEY (user_id, shop_id, customer_user_id)
);

CREATE TABLE IF NOT EXISTS shop_chat_reports (
  id TEXT PRIMARY KEY,
  shop_id TEXT NOT NULL REFERENCES seller_applications(id) ON DELETE CASCADE,
  customer_user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  message_id TEXT NOT NULL REFERENCES shop_messages(id) ON DELETE CASCADE,
  reporter_user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  reason TEXT NOT NULL CHECK (reason IN ('fake','fraud','spam','abuse','other')),
  note TEXT,
  status TEXT NOT NULL DEFAULT 'open' CHECK (status IN ('open','reviewed','dismissed')),
  created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
  reviewed_at TEXT,
  reviewed_by TEXT REFERENCES users(id) ON DELETE SET NULL,
  UNIQUE(message_id, reporter_user_id)
);

CREATE TABLE IF NOT EXISTS shop_follows (
  shop_id TEXT NOT NULL REFERENCES seller_applications(id) ON DELETE CASCADE,
  customer_user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
  PRIMARY KEY (shop_id, customer_user_id)
);

CREATE TABLE IF NOT EXISTS shop_messages (
  id TEXT PRIMARY KEY,
  shop_id TEXT NOT NULL REFERENCES seller_applications(id) ON DELETE CASCADE,
  customer_user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  sender_user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  body TEXT NOT NULL,
  read_at TEXT,
  created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
, media_key TEXT, media_mime TEXT, media_size INTEGER, hidden_at TEXT, hidden_by TEXT REFERENCES users(id) ON DELETE SET NULL, is_auto_reply INTEGER NOT NULL DEFAULT 0 CHECK (is_auto_reply IN (0,1)), lat REAL CHECK (lat IS NULL OR (lat >= -90 AND lat <= 90)), lng REAL CHECK (lng IS NULL OR (lng >= -180 AND lng <= 180)), reply_to_id TEXT, edited_at TEXT, deleted_at TEXT);

CREATE TABLE IF NOT EXISTS shop_reports (
  id TEXT PRIMARY KEY,
  shop_id TEXT NOT NULL REFERENCES seller_applications(id) ON DELETE CASCADE,
  reporter_user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  reason TEXT NOT NULL CHECK (reason IN ('fake','fraud','spam','abuse','other')),
  note TEXT,
  status TEXT NOT NULL DEFAULT 'open' CHECK (status IN ('open','resolved','dismissed')),
  reviewed_at TEXT,
  reviewed_by TEXT REFERENCES users(id) ON DELETE SET NULL,
  created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
);

CREATE TABLE IF NOT EXISTS shop_review_reports (
  id TEXT PRIMARY KEY,
  review_id TEXT NOT NULL REFERENCES shop_reviews(id) ON DELETE CASCADE,
  shop_id TEXT NOT NULL REFERENCES seller_applications(id) ON DELETE CASCADE,
  reporter_user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  reason TEXT NOT NULL CHECK (reason IN ('fake','fraud','spam','abuse','other')),
  note TEXT,
  status TEXT NOT NULL DEFAULT 'open' CHECK (status IN ('open','reviewed','dismissed')),
  reviewed_at TEXT,
  reviewed_by TEXT REFERENCES users(id) ON DELETE SET NULL,
  created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
  UNIQUE (review_id, reporter_user_id)
);

CREATE TABLE IF NOT EXISTS shop_reviews (
  id TEXT PRIMARY KEY,
  shop_id TEXT NOT NULL REFERENCES seller_applications(id) ON DELETE CASCADE,
  customer_user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  order_id TEXT NOT NULL REFERENCES orders(id) ON DELETE CASCADE,
  rating INTEGER NOT NULL CHECK (rating BETWEEN 1 AND 5),
  body TEXT NOT NULL CHECK (length(body) BETWEEN 1 AND 300),
  status TEXT NOT NULL DEFAULT 'published' CHECK (status IN ('published', 'hidden')),
  created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP, seller_reply TEXT, seller_reply_at TEXT, photo_key TEXT, photo_mime TEXT, photo_size INTEGER, photo_updated_at TEXT,
  UNIQUE (shop_id, customer_user_id)
);

CREATE INDEX IF NOT EXISTS idx_direct_messages_inbox
  ON direct_messages(recipient_user_id, read_at, created_at DESC);
CREATE INDEX IF NOT EXISTS idx_direct_messages_pair
  ON direct_messages(sender_user_id, recipient_user_id, created_at DESC);
CREATE INDEX IF NOT EXISTS idx_direct_messages_requests
  ON direct_messages(recipient_user_id, is_request, created_at DESC);
CREATE INDEX IF NOT EXISTS idx_dm_hides_message ON direct_message_hides(message_id);
CREATE INDEX IF NOT EXISTS idx_group_members_user ON message_group_members(user_id, joined_at DESC);
CREATE INDEX IF NOT EXISTS idx_group_messages_group ON group_messages(group_id, id);
CREATE INDEX IF NOT EXISTS idx_group_messages_group_row ON group_messages(group_id, is_deleted, created_at DESC);
CREATE INDEX IF NOT EXISTS idx_message_reports_message ON message_reports(message_id);
CREATE UNIQUE INDEX IF NOT EXISTS idx_message_reports_open_once
  ON message_reports(reporter_user_id, message_id) WHERE status = 'open';
CREATE INDEX IF NOT EXISTS idx_message_reports_status ON message_reports(status, created_at DESC);
CREATE INDEX IF NOT EXISTS idx_product_questions_customer
  ON product_questions(customer_user_id, created_at DESC);
CREATE INDEX IF NOT EXISTS idx_product_questions_product
  ON product_questions(product_id, status, created_at DESC, id DESC);
CREATE INDEX IF NOT EXISTS idx_seller_quick_replies_owner
  ON seller_quick_replies(seller_user_id, created_at DESC);
CREATE INDEX IF NOT EXISTS idx_seller_shop_chat_pins_thread
  ON seller_shop_chat_pins(shop_id, customer_user_id);
CREATE INDEX IF NOT EXISTS idx_shop_chat_clears_thread
  ON shop_chat_clears(shop_id, customer_user_id);
CREATE INDEX IF NOT EXISTS idx_shop_chat_reports_status
  ON shop_chat_reports(status, created_at DESC);
CREATE INDEX IF NOT EXISTS idx_shop_chat_reports_thread
  ON shop_chat_reports(shop_id, customer_user_id, created_at DESC);
CREATE INDEX IF NOT EXISTS idx_shop_follows_customer
  ON shop_follows(customer_user_id, created_at DESC);
CREATE INDEX IF NOT EXISTS idx_shop_messages_customer
  ON shop_messages(customer_user_id, created_at DESC);
CREATE INDEX IF NOT EXISTS idx_shop_messages_reply_to
  ON shop_messages(reply_to_id);
CREATE INDEX IF NOT EXISTS idx_shop_messages_shop_unread
  ON shop_messages(shop_id, read_at, created_at DESC);
CREATE INDEX IF NOT EXISTS idx_shop_messages_thread
  ON shop_messages(shop_id, customer_user_id, created_at DESC);
CREATE UNIQUE INDEX IF NOT EXISTS idx_shop_reports_one_open
  ON shop_reports(shop_id, reporter_user_id) WHERE status='open';
CREATE INDEX IF NOT EXISTS idx_shop_reports_status_created
  ON shop_reports(status, created_at DESC, id DESC);
CREATE INDEX IF NOT EXISTS idx_shop_review_reports_shop
  ON shop_review_reports(shop_id, created_at DESC);
CREATE INDEX IF NOT EXISTS idx_shop_review_reports_status
  ON shop_review_reports(status, created_at DESC, id DESC);
CREATE INDEX IF NOT EXISTS idx_shop_reviews_shop_created
  ON shop_reviews(shop_id, status, created_at DESC);
