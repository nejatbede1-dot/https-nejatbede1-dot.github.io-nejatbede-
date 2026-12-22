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
  CURSOR_SECRET: 'cart-test-secret-0123456789abcdef',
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

async function req(method, path, body, headers = {}) {
  const init = { method, headers: { ...(body !== undefined ? { 'Content-Type': 'application/json' } : {}), ...headers } };
  if (body !== undefined) init.body = JSON.stringify(body);
  const response = await worker.fetch(new Request('https://example.com' + path, init), env);
  const text = await response.text();
  let json = null;
  try { json = text ? JSON.parse(text) : null; } catch { json = null; }
  return { status: response.status, json, text, headers: response.headers };
}

// --- fixtures -------------------------------------------------------------
db.prepare("INSERT INTO users (id, phone, role, password_hash, status) VALUES ('seller-1','09365557901','seller','TEST_HASH','active')").run();
db.prepare("INSERT INTO products (id, seller_user_id, name, sale_price, remaining, status) VALUES ('p1','seller-1','Product one',1000,10,'active')").run();
db.prepare("INSERT INTO products (id, seller_user_id, name, sale_price, remaining, status) VALUES ('p2','seller-1','Product two',2500,5,'active')").run();
db.prepare("INSERT INTO products (id, seller_user_id, name, sale_price, remaining, status) VALUES ('p3','seller-1','Product three',500,3,'active')").run();
db.prepare("INSERT INTO products (id, seller_user_id, name, sale_price, remaining, status) VALUES ('p4','seller-1','Product four',800,2,'inactive')").run();

let r = await req('POST', '/api/auth/register', { phone: '09365557900', password: 'CartTest!2026' });
check(r.status === 201 && r.json?.token, 'register fixture failed');
const auth = { Authorization: `Bearer ${r.json.token}` };

// --- auth and empty state -------------------------------------------------
r = await req('GET', '/api/cart');
check(r.status === 401 && r.json?.error === 'unauthorized', 'cart read without a session must be 401');

r = await req('GET', '/api/cart', undefined, auth);
check(r.status === 200 && r.json?.cart?.id === null, 'a user without a cart row must get an empty view');
check(r.json.cart.items.length === 0 && r.json.cart.subtotal === 0 && r.json.cart.item_count === 0, 'empty cart counters must be zero');

r = await req('POST', '/api/cart/checkout', {}, auth);
check(r.status === 409 && r.json?.error === 'cart_empty', 'checkout with an empty cart must be 409');

// --- add, accumulate, replace --------------------------------------------
r = await req('POST', '/api/cart', { product_id: 'p1' }, auth);
check(r.status === 200 && r.json?.cart?.items?.length === 1, 'adding a product must create one line');
check(r.json.cart.items[0].quantity === 1 && r.json.cart.items[0].unit_price === 1000, 'default quantity is 1 at list price');
check(r.json.cart.subtotal === 1000 && r.json.cart.item_count === 1, 'subtotal must follow the line total');

r = await req('POST', '/api/cart', { product_id: 'p1', quantity: 2 }, auth);
check(r.status === 200 && r.json?.cart?.items?.[0]?.quantity === 3, 'adding the same product must increment, not duplicate');
check(r.json.cart.items.length === 1, 'increment must not create a second line');
check(r.json.cart.subtotal === 3000, 'subtotal must reflect the incremented quantity');

r = await req('PATCH', '/api/cart', { product_id: 'p1', quantity: 5 }, auth);
check(r.status === 200 && r.json?.cart?.items?.[0]?.quantity === 5, 'PATCH must set the absolute quantity');

r = await req('PATCH', '/api/cart', { product_id: 'p1', quantity: 0 }, auth);
check(r.status === 400 && r.json?.error === 'invalid_quantity', 'quantity 0 must be rejected');
r = await req('PATCH', '/api/cart', { product_id: 'p1', quantity: 1001 }, auth);
check(r.status === 400 && r.json?.error === 'invalid_quantity', 'quantity above 1000 must be rejected');
r = await req('PATCH', '/api/cart', { product_id: 'p2', quantity: 1 }, auth);
check(r.status === 404 && r.json?.error === 'cart_item_not_found', 'PATCH on a product not in the cart must be 404');

// --- stock and product guards --------------------------------------------
r = await req('POST', '/api/cart', { product_id: 'p3', quantity: 4 }, auth);
check(r.status === 409 && r.json?.error === 'insufficient_stock' && r.json?.available === 3, 'adding beyond stock must be 409 with the available count');
r = await req('PATCH', '/api/cart', { product_id: 'p1', quantity: 11 }, auth);
check(r.status === 409 && r.json?.error === 'insufficient_stock', 'PATCH beyond stock must be 409');
r = await req('POST', '/api/cart', { product_id: 'p4' }, auth);
check(r.status === 404 && r.json?.error === 'product_not_found', 'an inactive product must not be addable');
r = await req('POST', '/api/cart', { product_id: 'nope' }, auth);
check(r.status === 404 && r.json?.error === 'product_not_found', 'an unknown product must be 404');
r = await req('POST', '/api/cart', { product_id: '../etc' }, auth);
check(r.status === 400 && r.json?.error === 'invalid_product_id', 'a path-like product id must be rejected');
r = await req('POST', '/api/cart', { product_id: 'p1' }, { Authorization: 'Bearer not-a-session' });
check(r.status === 401, 'a bad bearer token must not write to a cart');

// --- removal --------------------------------------------------------------
r = await req('DELETE', '/api/cart?product_id=p1', undefined, auth);
check(r.status === 200 && r.json?.cart?.items?.length === 0, 'deleting one line must leave the cart empty');

r = await req('POST', '/api/cart', { product_id: 'p1', quantity: 2 }, auth);
r = await req('POST', '/api/cart', { product_id: 'p2', quantity: 1 }, auth);
check(r.status === 200 && r.json?.cart?.line_count === 2, 'two products must produce two lines');
r = await req('DELETE', '/api/cart', undefined, auth);
check(r.status === 200 && r.json?.cart?.line_count === 0 && r.json?.cart?.subtotal === 0, 'DELETE without a product id must clear the cart');

// --- checkout reuses order pricing ---------------------------------------
r = await req('POST', '/api/cart', { product_id: 'p1', quantity: 2 }, auth);
r = await req('POST', '/api/cart', { product_id: 'p2', quantity: 1 }, auth);
check(r.json?.cart?.subtotal === 4500, 'cart subtotal must be 2x1000 + 2500');

r = await req('POST', '/api/cart/checkout', {}, auth);
check(r.status === 201 && r.json?.ok === true, 'checkout must create an order');
check(r.json.order.total_amount === 4500 && r.json.order.status === 'pending', 'order total must match the cart subtotal');
const orderId = r.json.order.id;
const orderRow = db.prepare('SELECT id, customer_user_id, total_amount, status FROM orders WHERE id = ?').get(orderId);
check(orderRow && Number(orderRow.total_amount) === 4500 && orderRow.status === 'pending', 'the order row must be persisted as pending');
const itemRows = db.prepare('SELECT product_id, quantity, unit_price FROM order_items WHERE order_id = ? ORDER BY product_id').all(orderId);
check(itemRows.length === 2, 'checkout must write one order_item per cart line');
check(itemRows[0].product_id === 'p1' && Number(itemRows[0].quantity) === 2 && Number(itemRows[0].unit_price) === 1000, 'order items must carry quantity and unit price');
check(itemRows[1].product_id === 'p2' && Number(itemRows[1].quantity) === 1 && Number(itemRows[1].unit_price) === 2500, 'order items must carry the second line');

r = await req('GET', '/api/cart', undefined, auth);
check(r.status === 200 && r.json?.cart?.items?.length === 0, 'checkout must clear the cart');

// --- checkout idempotency -------------------------------------------------
r = await req('POST', '/api/cart', { product_id: 'p1', quantity: 1 }, auth);
const idempotentHeaders = { ...auth, 'Idempotency-Key': 'cart-key-1' };
r = await req('POST', '/api/cart/checkout', {}, idempotentHeaders);
check(r.status === 201 && !r.json?.replay, 'first checkout with an idempotency key must create the order');
const replayOrderId = r.json.order.id;

r = await req('POST', '/api/cart', { product_id: 'p1', quantity: 1 }, auth);
r = await req('POST', '/api/cart/checkout', {}, idempotentHeaders);
check(r.status === 200 && r.json?.replay === true && r.json?.order?.id === replayOrderId, 'a repeated idempotency key must replay the first order');
const duplicateCount = db.prepare('SELECT COUNT(*) AS n FROM orders WHERE idempotency_key = ?').get('cart-key-1').n;
check(Number(duplicateCount) === 1, 'a replay must not create a second order');

// --- checkout fails closed when stock moved after the add ----------------
r = await req('POST', '/api/cart', { product_id: 'p2', quantity: 1 }, auth);
db.prepare("UPDATE products SET remaining = 0 WHERE id = 'p2'").run();
r = await req('POST', '/api/cart/checkout', {}, auth);
check(r.status === 409 && r.json?.error === 'insufficient_stock', 'checkout must re-check stock and refuse');
r = await req('GET', '/api/cart', undefined, auth);
check(r.json?.cart?.items?.length === 2, 'a failed checkout must leave every cart line intact');
check(r.json.cart.items.some((item) => item.product_id === 'p2'), 'the out-of-stock line must still be in the cart');
db.prepare("UPDATE products SET remaining = 5 WHERE id = 'p2'").run();

// --- discounted pricing is shared with /api/orders -----------------------
db.prepare("INSERT INTO discount_campaigns (id, seller_user_id, title, discount_type, discount_value, starts_at, ends_at, status) VALUES ('c1','seller-1','Ten percent off','percentage',10,'2020-01-01 00:00:00','2035-01-01 00:00:00','active')").run();
db.prepare("UPDATE products SET discount_campaign_id = 'c1' WHERE id = 'p1'").run();
r = await req('GET', '/api/cart', undefined, auth);
const discounted = r.json?.cart?.items?.find((item) => item.product_id === 'p1');
check(discounted && discounted.unit_price === 900, 'cart pricing must apply an active percentage campaign');

db.prepare('DELETE FROM cart_items').run();
r = await req('POST', '/api/cart', { product_id: 'p1', quantity: 1 }, auth);
r = await req('POST', '/api/cart/checkout', {}, auth);
check(r.status === 201 && r.json?.order?.total_amount === 900, 'checkout must use the discounted price');

// --- the refactored /api/orders path still behaves ----------------------
r = await req('POST', '/api/orders', { items: [{ product_id: 'p2', quantity: 2 }] }, auth);
check(r.status === 201 && r.json?.order?.total_amount === 5000, 'POST /api/orders must still create orders after the refactor');

r = await req('POST', '/api/orders', { items: [{ product_id: 'p2', quantity: 2 }] }, { ...auth, 'Idempotency-Key': 'orders-key-1' });
check(r.status === 201, 'POST /api/orders with an idempotency key must create the order');
r = await req('POST', '/api/orders', { items: [{ product_id: 'p2', quantity: 2 }] }, { ...auth, 'Idempotency-Key': 'orders-key-1' });
check(r.status === 200 && r.json?.replay === true, 'POST /api/orders must still replay on a repeated idempotency key');
r = await req('POST', '/api/orders', { items: [{ product_id: 'p2', quantity: 3 }] }, { ...auth, 'Idempotency-Key': 'orders-key-1' });
check(r.status === 409 && r.json?.error === 'idempotency_key_reused', 'POST /api/orders must still reject a reused key with a different payload');

r = await req('POST', '/api/orders', { items: [{ product_id: 'p3', quantity: 99 }] }, auth);
check(r.status === 409 && r.json?.error === 'insufficient_stock', 'POST /api/orders must still enforce stock');
r = await req('POST', '/api/orders', { items: [{ product_id: 'p1', quantity: 1 }, { product_id: 'p1', quantity: 1 }] }, auth);
check(r.status === 400 && r.json?.error === 'duplicate_product', 'POST /api/orders must still reject duplicate lines');

// --- one cart per user ---------------------------------------------------
check(Number(db.prepare('SELECT COUNT(*) AS n FROM carts').get().n) === 1, 'a user must own exactly one cart row');

console.log(`cart contract + checkout integration tests: PASS (${assertions} assertions)`);
