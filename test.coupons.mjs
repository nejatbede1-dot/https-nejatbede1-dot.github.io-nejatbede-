import { DatabaseSync } from 'node:sqlite';
import fs from 'node:fs';
import worker from './live-v211/index.js';

const db = new DatabaseSync(':memory:');
for (const file of fs.readdirSync(new URL('./migrations/', import.meta.url))
  .filter((name) => /^\d+_[A-Za-z0-9._-]+\.sql$/.test(name))
  .sort((a, b) => Number(a.split('_')[0]) - Number(b.split('_')[0]) || a.localeCompare(b))) {
  db.exec(fs.readFileSync(new URL(`./migrations/${file}`, import.meta.url), 'utf8'));
}

let assertions = 0;
const check = (condition, message) => {
  assertions += 1;
  if (!condition) throw Error(message);
};

function prepare(sql) {
  const statement = {
    sql,
    params: [],
    bind(...args) { statement.params = args; return statement; },
    async first() { const row = db.prepare(sql).get(...statement.params); return row ? { ...row } : null; },
    async all() { const rows = db.prepare(sql).all(...statement.params); return { results: rows.map((row) => ({ ...row })) }; },
    async run() {
      const result = db.prepare(sql).run(...statement.params);
      return { success: true, meta: { changes: Number(result.changes), last_row_id: Number(result.lastInsertRowid) } };
    }
  };
  return statement;
}

const env = {
  CURSOR_SECRET: 'coupon-test-secret-0123456789abcdef',
  DB: {
    prepare,
    async batch(statements) {
      db.exec('BEGIN');
      try {
        const results = statements.map((statement) => {
          const result = db.prepare(statement.sql).run(...statement.params);
          return { success: true, meta: { changes: Number(result.changes), last_row_id: Number(result.lastInsertRowid) } };
        });
        db.exec('COMMIT');
        return results;
      } catch (error) {
        db.exec('ROLLBACK');
        throw error;
      }
    }
  }
};

// Every request gets its own client address so the in-isolate rate limiter never
// interferes with functional assertions.
let ipCounter = 0;
async function req(method, path, body, headers = {}) {
  const init = {
    method,
    headers: { 'CF-Connecting-IP': `10.1.${Math.floor(ipCounter / 250)}.${++ipCounter % 250}`, ...(body !== undefined ? { 'Content-Type': 'application/json' } : {}), ...headers }
  };
  if (body !== undefined) init.body = JSON.stringify(body);
  const response = await worker.fetch(new Request('https://example.com' + path, init), env);
  const text = await response.text();
  let json = null;
  try { json = text ? JSON.parse(text) : null; } catch { json = null; }
  return { status: response.status, json, text };
}

const register = async (phone) => {
  const r = await req('POST', '/api/auth/register', { phone, password: 'Coupon!2026' });
  if (!r.json?.token) throw Error(`register failed for ${phone}: ${r.status} ${r.text}`);
  return r.json.token;
};

const bearer = (token) => ({ Authorization: `Bearer ${token}` });
const orderCount = (code) => Number(db.prepare('SELECT COUNT(*) AS n FROM orders WHERE coupon_code = ?').get(code).n);
const redemptionCount = (couponId) => Number(db.prepare('SELECT COUNT(*) AS n FROM coupon_redemptions WHERE coupon_id = ?').get(couponId).n);

// --- fixtures -------------------------------------------------------------
const buyer = await register('09365557930');
const buyer2 = await register('09365557931');
const seller = await register('09365557932');
db.prepare("UPDATE users SET role = 'seller' WHERE phone = '09365557932'").run();
const sellerId = db.prepare("SELECT id FROM users WHERE phone = '09365557932'").get().id;
db.prepare("INSERT INTO users (id, phone, role, password_hash, status) VALUES ('seller-x','09365557939','seller','TEST_HASH','active')").run();
db.prepare("INSERT INTO products (id, seller_user_id, name, sale_price, remaining, status) VALUES ('p1', ?, 'Product one', 1000, 100, 'active')").run(sellerId);
db.prepare("INSERT INTO products (id, seller_user_id, name, sale_price, remaining, status) VALUES ('p2', 'seller-x', 'Product two', 2000, 100, 'active')").run();
db.prepare("INSERT INTO products (id, seller_user_id, name, sale_price, remaining, status) VALUES ('p3', ?, 'Product three', 400, 100, 'active')").run(sellerId);

const createCoupon = async (payload, token = seller) => req('POST', '/api/seller/coupons', payload, bearer(token));
const baseCoupon = {
  code: 'WELCOME10',
  discount_type: 'percentage',
  discount_value: 10,
  min_subtotal: 0,
  starts_at: '2020-01-01 00:00:00',
  ends_at: '2035-01-01 00:00:00',
  per_user_limit: 5
};

// --- seller CRUD ----------------------------------------------------------
let r = await createCoupon(baseCoupon);
check(r.status === 201 && r.json?.coupon?.code === 'WELCOME10', 'a seller must be able to create a coupon');
check(r.json.coupon.seller_user_id === sellerId, 'a seller coupon must be scoped to its creator');
const welcomeId = r.json.coupon.id;

r = await createCoupon({ ...baseCoupon });
check(r.status === 409 && r.json?.error === 'coupon_code_taken', 'a duplicate code must be rejected');

r = await createCoupon({ ...baseCoupon, code: 'LOWER', discount_value: 10 });
check(r.status === 201 && r.json?.coupon?.code === 'LOWER', 'codes are stored uppercase');
db.prepare("DELETE FROM coupons WHERE code = 'LOWER'").run();

r = await createCoupon({ ...baseCoupon, code: 'ab' });
check(r.status === 400 && r.json?.error === 'invalid_coupon_code', 'a too-short code must be rejected');
r = await createCoupon({ ...baseCoupon, code: 'PCT150', discount_value: 150 });
check(r.status === 400 && r.json?.error === 'invalid_discount_value', 'a percentage above 100 must be rejected');
r = await createCoupon({ ...baseCoupon, code: 'BADWIN', starts_at: '2035-01-01 00:00:00', ends_at: '2020-01-01 00:00:00' });
check(r.status === 400 && r.json?.error === 'invalid_coupon_window', 'an inverted window must be rejected');
r = await createCoupon({ ...baseCoupon, code: 'FIXEDMAX', discount_type: 'fixed', discount_value: 500, max_discount_amount: 100 });
check(r.status === 400 && r.json?.error === 'invalid_max_discount_amount', 'a cap on a fixed coupon must be rejected');

r = await req('GET', '/api/seller/coupons', undefined, bearer(seller));
check(r.status === 200 && r.json?.coupons?.some((c) => c.code === 'WELCOME10'), 'a seller must see their own coupons');
r = await req('GET', '/api/seller/coupons', undefined, bearer(buyer));
check(r.status === 403 && r.json?.error === 'seller_only', 'a buyer must not reach seller coupon routes');
r = await req('GET', '/api/seller/coupons', undefined);
check(r.status === 401, 'seller coupon routes require a session');

// --- validate: the happy path and the reason codes -----------------------
const validate = async (code, items, token = buyer) => req('POST', '/api/coupons/validate', { code, items }, bearer(token));

r = await validate('WELCOME10', [{ product_id: 'p1', quantity: 1 }]);
check(r.status === 200 && r.json?.valid === true, 'a valid code must validate');
check(r.json.subtotal === 1000 && r.json.discount === 100 && r.json.total === 900, 'a 10% code must discount 100 of 1000');
check(r.json.code === 'WELCOME10', 'validate must echo the normalised code');

r = await validate('welcome10', [{ product_id: 'p1', quantity: 1 }]);
check(r.json?.valid === true && r.json.code === 'WELCOME10', 'lookup must be case-insensitive');

r = await validate('NOPE', [{ product_id: 'p1', quantity: 1 }]);
check(r.status === 200 && r.json?.valid === false && r.json?.reason === 'invalid_code', 'an unknown code must come back invalid, not 404');
check(r.json.discount === 0 && r.json.total === r.json.subtotal, 'an invalid code must not change the total');

r = await validate('', [{ product_id: 'p1', quantity: 1 }]);
check(r.json?.reason === 'invalid_code', 'an empty code must be invalid');

r = await req('POST', '/api/coupons/validate', { code: 'WELCOME10', items: [] }, bearer(buyer));
check(r.status === 400 && r.json?.error === 'invalid_items', 'validate requires at least one item');
r = await req('POST', '/api/coupons/validate', { code: 'WELCOME10', items: [{ product_id: 'p1', quantity: 1 }] });
check(r.status === 401, 'validate requires a session');

// windows
r = await createCoupon({ ...baseCoupon, code: 'EXPIRED', ends_at: '2021-01-01 00:00:00' });
const expiredId = r.json.coupon.id;
r = await validate('EXPIRED', [{ product_id: 'p1', quantity: 1 }]);
check(r.json?.valid === false && r.json?.reason === 'coupon_expired', 'a code past its end must be coupon_expired');

r = await createCoupon({ ...baseCoupon, code: 'FUTURE', starts_at: '2030-01-01 00:00:00', ends_at: '2035-01-01 00:00:00' });
r = await validate('FUTURE', [{ product_id: 'p1', quantity: 1 }]);
check(r.json?.valid === false && r.json?.reason === 'coupon_not_started', 'a code before its start must be coupon_not_started');

r = await createCoupon({ ...baseCoupon, code: 'PAUSED' });
const pausedId = r.json.coupon.id;
r = await req('PATCH', `/api/seller/coupons/${pausedId}`, { status: 'paused' }, bearer(seller));
check(r.status === 200 && r.json?.coupon?.status === 'paused', 'a seller must be able to pause a coupon');
r = await validate('PAUSED', [{ product_id: 'p1', quantity: 1 }]);
check(r.json?.valid === false && r.json?.reason === 'coupon_paused', 'a paused code must be coupon_paused');
r = await req('POST', '/api/orders', { items: [{ product_id: 'p1', quantity: 1 }], coupon_code: 'PAUSED' }, bearer(buyer));
check(r.status === 409 && r.json?.error === 'coupon_paused', 'checkout must refuse a paused code');

db.prepare("UPDATE coupons SET status = 'expired' WHERE id = ?").run(pausedId);
r = await validate('PAUSED', [{ product_id: 'p1', quantity: 1 }]);
check(r.json?.reason === 'coupon_expired', 'an expired status must read as coupon_expired');

// min subtotal boundary
r = await createCoupon({ ...baseCoupon, code: 'MIN2000', min_subtotal: 2000, discount_value: 5 });
r = await validate('MIN2000', [{ product_id: 'p1', quantity: 1 }]);
check(r.json?.valid === false && r.json?.reason === 'coupon_min_subtotal' && r.json?.min_subtotal === 2000, 'below the minimum must report the threshold');
r = await validate('MIN2000', [{ product_id: 'p1', quantity: 2 }]);
check(r.json?.valid === true && r.json?.subtotal === 2000, 'exactly at the minimum must be valid');

// seller scope
r = await validate('WELCOME10', [{ product_id: 'p2', quantity: 1 }]);
check(r.json?.valid === false && r.json?.reason === 'coupon_seller_scope', 'another seller\'s product must break scope');
r = await validate('WELCOME10', [{ product_id: 'p1', quantity: 1 }, { product_id: 'p2', quantity: 1 }]);
check(r.json?.reason === 'coupon_seller_scope', 'one foreign line must break scope for the whole basket');
r = await validate('WELCOME10', [{ product_id: 'p1', quantity: 1 }, { product_id: 'p3', quantity: 1 }]);
check(r.json?.valid === true && r.json?.subtotal === 1400 && r.json?.discount === 140, 'two lines from the same seller must discount together');

// percentage cap
r = await createCoupon({ ...baseCoupon, code: 'CAP', discount_value: 50, max_discount_amount: 300 });
r = await validate('CAP', [{ product_id: 'p1', quantity: 1 }]);
check(r.json?.discount === 300, 'a percentage cap must bound the discount');

// fixed discount never exceeds the subtotal
r = await createCoupon({ ...baseCoupon, code: 'BIG', discount_type: 'fixed', discount_value: 5000 });
r = await validate('BIG', [{ product_id: 'p3', quantity: 1 }]);
check(r.json?.valid === true && r.json?.discount === 400 && r.json?.total === 0, 'a discount larger than the basket must stop at the subtotal');

// --- applying a coupon on POST /api/orders ------------------------------
r = await req('POST', '/api/orders', { items: [{ product_id: 'p1', quantity: 2 }], coupon_code: 'welcome10' }, bearer(buyer));
check(r.status === 201 && r.json?.order?.total_amount === 1800, 'checkout must apply the discount to the order total');
check(r.json.order.discount_total === 200 && r.json.order.coupon_code === 'WELCOME10', 'the response must echo the snapshot');
const discountedOrderId = r.json.order.id;
const discountedOrder = db.prepare('SELECT total_amount, discount_total, coupon_code, coupon_id FROM orders WHERE id = ?').get(discountedOrderId);
check(Number(discountedOrder.total_amount) === 1800 && Number(discountedOrder.discount_total) === 200, 'the order row must store the net total and the discount');
check(discountedOrder.coupon_code === 'WELCOME10' && discountedOrder.coupon_id === welcomeId, 'the order must snapshot the coupon id and code');
check(redemptionCount(welcomeId) === 1, 'a redemption row must be written with the order');
const redemption = db.prepare('SELECT amount, user_id, order_id FROM coupon_redemptions WHERE coupon_id = ?').get(welcomeId);
check(Number(redemption.amount) === 200, 'the redemption must record the discount amount');

r = await req('GET', `/api/orders/${discountedOrderId}`, undefined, bearer(buyer));
check(r.status === 200 && r.json?.order?.coupon_code === 'WELCOME10', 'order detail must expose the coupon code');
check(Number(r.json.order.discount_total) === 200, 'order detail must expose the discount');
r = await req('GET', '/api/orders', undefined, bearer(buyer));
check(r.json?.orders?.some((order) => order.coupon_code === 'WELCOME10'), 'the order list must expose the coupon code');

r = await req('POST', '/api/orders', { items: [{ product_id: 'p1', quantity: 1 }], coupon_code: 'NOPE' }, bearer(buyer));
check(r.status === 409 && r.json?.error === 'invalid_code', 'checkout must refuse an unknown code');
r = await req('POST', '/api/orders', { items: [{ product_id: 'p1', quantity: 1 }], coupon_code: 'bad code!' }, bearer(buyer));
check(r.status === 400 && r.json?.error === 'invalid_coupon_code', 'a malformed code must be rejected before lookup');

// --- the cart checkout path applies the coupon too ----------------------
await req('POST', '/api/cart', { product_id: 'p3', quantity: 2 }, bearer(buyer2));
r = await req('POST', '/api/cart/checkout', { coupon_code: 'WELCOME10' }, bearer(buyer2));
check(r.status === 201 && r.json?.order?.total_amount === 720, 'cart checkout must apply the coupon');
check(r.json.order.discount_total === 80 && r.json.order.coupon_code === 'WELCOME10', 'cart checkout must report the discount');
r = await req('GET', '/api/cart', undefined, bearer(buyer2));
check(r.json?.cart?.items?.length === 0, 'a discounted checkout must still clear the cart');

// --- per-user limit ------------------------------------------------------
r = await createCoupon({ ...baseCoupon, code: 'ONCEPER', per_user_limit: 1 });
const oncePerId = r.json.coupon.id;
r = await req('POST', '/api/orders', { items: [{ product_id: 'p1', quantity: 1 }], coupon_code: 'ONCEPER' }, bearer(buyer));
check(r.status === 201, 'the first use within the per-user limit must succeed');
r = await req('POST', '/api/orders', { items: [{ product_id: 'p1', quantity: 1 }], coupon_code: 'ONCEPER' }, bearer(buyer));
check(r.status === 409 && r.json?.error === 'coupon_user_limit_reached', 'the second use by the same user must be refused');
r = await req('POST', '/api/orders', { items: [{ product_id: 'p1', quantity: 1 }], coupon_code: 'ONCEPER' }, bearer(buyer2));
check(r.status === 201, 'another user must still be able to redeem it');
check(redemptionCount(oncePerId) === 2, 'exactly two redemptions must exist');

// --- total limit, two buyers, one slot -----------------------------------
r = await createCoupon({ ...baseCoupon, code: 'ONCE', discount_type: 'fixed', discount_value: 500, total_redemption_limit: 1, per_user_limit: 1 });
const onceId = r.json.coupon.id;
r = await req('POST', '/api/orders', { items: [{ product_id: 'p1', quantity: 1 }], coupon_code: 'ONCE' }, bearer(buyer));
check(r.status === 201 && r.json?.order?.total_amount === 500, 'the single slot must be redeemable once');
r = await req('POST', '/api/orders', { items: [{ product_id: 'p1', quantity: 1 }], coupon_code: 'ONCE' }, bearer(buyer2));
check(r.status === 409 && r.json?.error === 'coupon_exhausted', 'the second buyer must be refused once the slot is gone');
check(redemptionCount(onceId) === 1 && orderCount('ONCE') === 1, 'exactly one redemption and one order may exist');
check(Number(db.prepare('SELECT redemption_count AS n FROM coupons WHERE id = ?').get(onceId).n) === 1, 'the counter must match the redemptions');

// The counter is what makes the limit hold when two checkouts race: force the
// state a race would produce (counter spent, redemption rows not yet visible)
// and prove the batch fails and rolls the order back.
r = await createCoupon({ ...baseCoupon, code: 'GUARD', total_redemption_limit: 1 });
const guardId = r.json.coupon.id;
db.prepare('UPDATE coupons SET redemption_count = 1 WHERE id = ?').run(guardId);
r = await req('POST', '/api/orders', { items: [{ product_id: 'p1', quantity: 1 }], coupon_code: 'GUARD' }, bearer(buyer));
check(r.status === 409 && r.json?.error === 'coupon_exhausted', 'a spent counter must refuse the redemption even when the count looks free');
check(orderCount('GUARD') === 0, 'the refused checkout must leave no order behind');
check(redemptionCount(guardId) === 0, 'the refused checkout must leave no redemption behind');
check(Number(db.prepare('SELECT redemption_count AS n FROM coupons WHERE id = ?').get(guardId).n) === 1, 'the counter must be unchanged after the rollback');

// The per-user counter closes the same race for a single user double-submitting.
r = await createCoupon({ ...baseCoupon, code: 'UGUARD', per_user_limit: 1 });
const uguardId = r.json.coupon.id;
db.prepare("INSERT INTO coupon_user_usage (coupon_id, user_id, used, limit_snapshot) VALUES (?, ?, 1, 1)").run(uguardId, db.prepare("SELECT id FROM users WHERE phone = '09365557930'").get().id);
r = await req('POST', '/api/orders', { items: [{ product_id: 'p1', quantity: 1 }], coupon_code: 'UGUARD' }, bearer(buyer));
check(r.status === 409 && r.json?.error === 'coupon_user_limit_reached', 'a spent per-user counter must refuse the redemption');
check(orderCount('UGUARD') === 0, 'the refused per-user checkout must leave no order behind');
check(redemptionCount(uguardId) === 0, 'the refused per-user checkout must leave no redemption behind');

check(Number(db.prepare('SELECT used AS n FROM coupon_user_usage WHERE coupon_id = ? AND user_id = ?').get(oncePerId, db.prepare("SELECT id FROM users WHERE phone = '09365557930'").get().id).n) === 1, 'a successful redemption must increment the per-user counter');

// --- seller edits and deletion ------------------------------------------
r = await req('PATCH', `/api/seller/coupons/${welcomeId}`, { code: 'RENAMED' }, bearer(seller));
check(r.status === 400 && r.json?.error === 'coupon_code_immutable', 'the code must not be editable');
r = await req('PATCH', `/api/seller/coupons/${welcomeId}`, { min_subtotal: 5000 }, bearer(seller));
check(r.status === 200 && r.json?.coupon?.minSubtotal === 5000, 'a seller must be able to raise the minimum');
r = await req('PATCH', `/api/seller/coupons/${welcomeId}`, { min_subtotal: 0 }, bearer(seller));
check(r.status === 200, 'restoring the minimum must succeed');
r = await req('PATCH', `/api/seller/coupons/${welcomeId}`, { total_redemption_limit: 1 }, bearer(seller));
check(r.status === 409 && r.json?.error === 'coupon_limit_below_redemptions', 'a limit below the redemptions already made must be refused');
r = await req('PATCH', `/api/seller/coupons/${welcomeId}`, { min_subtotal: -5 }, bearer(seller));
check(r.status === 400 && r.json?.error === 'invalid_min_subtotal', 'a negative minimum must be rejected');
r = await req('PATCH', `/api/seller/coupons/${welcomeId}`, { min_subtotal: 0 }, bearer(buyer));
check(r.status === 403, 'a buyer must not edit coupons');
r = await req('PATCH', '/api/seller/coupons/does-not-exist', { min_subtotal: 0 }, bearer(seller));
check(r.status === 404 && r.json?.error === 'coupon_not_found', 'editing an unknown coupon must be 404');

r = await req('DELETE', `/api/seller/coupons/${welcomeId}`, undefined, bearer(seller));
check(r.status === 409 && r.json?.error === 'coupon_has_redemptions', 'a redeemed coupon must not be deletable');
r = await req('DELETE', `/api/seller/coupons/${expiredId}`, undefined, bearer(seller));
check(r.status === 200 && r.json?.deleted === expiredId, 'an unredeemed coupon must be deletable');
check(db.prepare('SELECT id FROM coupons WHERE id = ?').get(expiredId) === undefined, 'the deleted coupon must be gone');
r = await req('DELETE', `/api/seller/coupons/${expiredId}`, undefined, bearer(seller));
check(r.status === 404, 'deleting it twice must be 404');

// --- admin view ----------------------------------------------------------
r = await req('GET', '/api/admin/coupons', undefined, bearer(seller));
check(r.status === 403 && r.json?.error === 'forbidden', 'the admin list must be admin only');
db.prepare("UPDATE users SET role = 'admin' WHERE phone = '09365557932'").run();
r = await req('GET', '/api/admin/coupons', undefined, bearer(seller));
check(r.status === 200 && Array.isArray(r.json?.coupons), 'an admin must see every coupon');
const adminOnce = r.json.coupons.find((c) => c.code === 'ONCE');
check(adminOnce && Number(adminOnce.redemptions) === 1, 'the admin view must carry redemption counts');
check(Number(adminOnce.redemption_count) === 1, 'the admin view must carry the counter');
check(r.json.coupons.every((c) => 'seller_phone' in c), 'the admin view must join the seller phone');

console.log(`coupon contract + redemption integration tests: PASS (${assertions} assertions)`);
