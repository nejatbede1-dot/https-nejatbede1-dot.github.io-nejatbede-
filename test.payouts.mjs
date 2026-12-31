import { DatabaseSync } from 'node:sqlite';
import fs from 'node:fs';
import worker from './live-v211/index.js';

const db = new DatabaseSync(':memory:');
db.exec('PRAGMA foreign_keys = ON');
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
  CURSOR_SECRET: 'payout-test-secret-0123456789abcdef',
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

const register = async (phone) => {
  const r = await req('POST', '/api/auth/register', { phone, password: 'PayoutTest!2026' });
  check(r.status === 201 && r.json?.token, `register ${phone} failed`);
  return r.json.token;
};

// --- fixtures -------------------------------------------------------------
const adminToken = await register('09365557001');
db.prepare("UPDATE users SET role='admin' WHERE phone='09365557001'").run();
const sellerToken = await register('09365557002');
db.prepare("UPDATE users SET role='seller' WHERE phone='09365557002'").run();
const sellerId = db.prepare("SELECT id FROM users WHERE phone='09365557002'").get().id;
db.prepare("INSERT INTO seller_applications (id,user_id,shop_name,status) VALUES ('sa-1',?,'فروشگاه تست','approved')").run(sellerId);
const customerToken = await register('09365557003');
const customerId = db.prepare("SELECT id FROM users WHERE phone='09365557003'").get().id;
db.prepare("INSERT INTO products (id,seller_user_id,name,sale_price,remaining,status) VALUES ('p1',?,'کالای تست',1500,100,'active')").run(sellerId);

const admin = { Authorization: `Bearer ${adminToken}` };
const seller = { Authorization: `Bearer ${sellerToken}` };
const customer = { Authorization: `Bearer ${customerToken}` };

let orderSeq = 0;
const seedPaidOrder = ({ provider = 'mock', amount = 4000, lines = [[1500, 2, 300], [1000, 1, 100]] } = {}) => {
  orderSeq += 1;
  const orderId = `o-${orderSeq}`;
  const itemIds = [];
  db.prepare("INSERT INTO orders (id,customer_user_id,total_amount,status) VALUES (?,?,?,'pending')").run(orderId, customerId, amount);
  for (const [unit, qty, fee] of lines) {
    const result = db.prepare("INSERT INTO order_items (order_id,product_id,quantity,unit_price,platform_fee) VALUES (?,?,?,?,?)").run(orderId, 'p1', qty, unit, fee);
    const itemId = Number(result.lastInsertRowid);
    itemIds.push(itemId);
    db.prepare("INSERT INTO order_item_fulfillments (order_item_id,seller_user_id,delivered_by) VALUES (?,?,?)").run(itemId, sellerId, sellerId);
  }
  db.prepare("UPDATE orders SET status='approved' WHERE id=?").run(orderId);
  db.prepare("INSERT INTO payments (id,order_id,amount,status,provider) VALUES (?,?,?,'paid',?)").run(`pay-${orderId}`, orderId, amount, provider);
  return { orderId, itemIds };
};

const first = seedPaidOrder();

// --- access control -------------------------------------------------------
let r = await req('GET', '/api/seller/payouts');
check(r.status === 401 && r.json?.error === 'unauthorized', 'payout summary must need a session');
r = await req('GET', '/api/seller/payouts', undefined, customer);
check(r.status === 403 && r.json?.error === 'forbidden', 'a customer must not read seller payouts');
r = await req('GET', '/api/admin/payouts', undefined, seller);
check(r.status === 403, 'a seller must not read the admin payout list');
r = await req('POST', '/api/admin/payouts', { seller_user_id: sellerId }, seller);
check(r.status === 403, 'a seller must not create payouts');
r = await req('POST', `/api/admin/orders/${first.orderId}/refund`, { reason: 'تست' }, seller);
check(r.status === 403, 'a seller must not refund an order');

// --- eligibility ----------------------------------------------------------
r = await req('GET', '/api/seller/payouts', undefined, seller);
check(r.status === 200, 'a seller must read the payout summary');
check(r.json.eligible.item_count === 2, 'both delivered items must be eligible');
check(r.json.eligible.gross_amount === 4000 && r.json.eligible.commission_amount === 400 && r.json.eligible.net_amount === 3600, 'eligible totals must subtract the platform fee');
check(r.json.totals.pending.payout_count === 0 && r.json.payouts.length === 0, 'a fresh seller must have no payouts');

// --- create a payout ------------------------------------------------------
r = await req('POST', '/api/admin/payouts', { seller_user_id: sellerId, note: 'دوره اول' }, admin);
check(r.status === 201 && r.json?.payout?.status === 'pending', 'an admin must be able to open a payout');
const payout1 = r.json.payout;
check(payout1.item_count === 2 && payout1.gross_amount === 4000 && payout1.commission_amount === 400 && payout1.net_amount === 3600, 'the payout must freeze the eligible totals');

r = await req('GET', '/api/seller/payouts', undefined, seller);
check(r.json.eligible.item_count === 0, 'settled items must leave the eligible pot');
check(r.json.totals.pending.payout_count === 1 && r.json.totals.pending.net_amount === 3600, 'the pending total must carry the new payout');

r = await req('POST', '/api/admin/payouts', { seller_user_id: sellerId }, admin);
check(r.status === 409 && r.json?.error === 'no_eligible_items', 'a second payout with nothing eligible must be refused');

// --- reads ----------------------------------------------------------------
r = await req('GET', '/api/admin/payouts?status=pending', undefined, admin);
check(r.status === 200 && r.json.payouts.length === 1 && r.json.payouts[0].seller_phone === '09365557002', 'the admin list must expose the seller phone');
check(r.json.payouts[0].shop_name === 'فروشگاه تست', 'the admin list must expose the shop name');
r = await req('GET', '/api/admin/payouts?status=paid', undefined, admin);
check(r.status === 200 && r.json.payouts.length === 0, 'the status filter must apply');
r = await req('GET', `/api/admin/payouts/${payout1.id}`, undefined, admin);
check(r.status === 200 && r.json.items.length === 2, 'the admin detail must list the settled items');
r = await req('GET', `/api/seller/payouts/${payout1.id}`, undefined, seller);
check(r.status === 200 && r.json.items.length === 2, 'the seller detail must list the settled items');
r = await req('GET', `/api/seller/payouts/${payout1.id}`, undefined, customer);
check(r.status === 403, 'another seller must not read the payout detail');

// --- pay and cancel -------------------------------------------------------
r = await req('POST', `/api/admin/payouts/${payout1.id}/pay`, { method: 'bank', reference: 'TRX-1' }, admin);
check(r.status === 200 && r.json.payout.status === 'paid' && r.json.payout.paid_at, 'paying must close the payout');
check(r.json.payout.reference === 'TRX-1', 'the bank reference must be stored');
r = await req('POST', `/api/admin/payouts/${payout1.id}/pay`, {}, admin);
check(r.status === 409 && r.json?.error === 'payout_not_pending', 'a paid payout must not be paid twice');
r = await req('POST', `/api/admin/payouts/${payout1.id}/cancel`, {}, admin);
check(r.status === 409 && r.json?.error === 'payout_not_pending', 'a paid payout must not be canceled');

const second = seedPaidOrder({ amount: 800, lines: [[800, 1, 80]] });
r = await req('POST', '/api/admin/payouts', { seller_user_id: sellerId }, admin);
check(r.status === 201, 'a new delivery must be settleable');
const payout2 = r.json.payout;
r = await req('POST', `/api/admin/payouts/${payout2.id}/cancel`, { note: 'اشتباه' }, admin);
check(r.status === 200 && r.json.payout.status === 'canceled', 'a pending payout must be cancelable');
r = await req('GET', '/api/seller/payouts', undefined, seller);
check(r.json.eligible.item_count === 1 && r.json.eligible.net_amount === 720, 'canceling a payout must return its items to the eligible pot');

r = await req('POST', '/api/admin/payouts', { seller_user_id: sellerId }, admin);
check(r.status === 201, 'a canceled item must be settleable again');
const payout3 = r.json.payout;

// --- refunds release pending payouts -------------------------------------
r = await req('POST', `/api/admin/orders/${second.orderId}/refund`, { reason: 'مرجوعی مشتری' }, admin);
check(r.status === 201 && r.json?.refund?.status === 'completed', 'a mock payment must refund instantly');
check(r.json.refund.amount === 800 && r.json.refund.provider === 'mock', 'the refund must keep amount and provider');
r = await req('GET', `/api/admin/payouts/${payout3.id}`, undefined, admin);
check(r.status === 200 && r.json.payout.status === 'canceled', 'a refund must cancel the pending payout that held the item');
check(r.json.items.length === 0, 'a refund must release the refunded item from the payout');
r = await req('GET', '/api/seller/payouts', undefined, seller);
check(r.json.eligible.item_count === 0, 'a refunded item must never become eligible again');
r = await req('POST', `/api/admin/orders/${second.orderId}/refund`, { reason: 'تکرار' }, admin);
check(r.status === 409 && ['payment_already_refunded', 'refund_already_exists'].includes(r.json?.error), 'a refunded payment must not be refunded twice');
const refundedPayment = db.prepare("SELECT status FROM payments WHERE order_id=?").get(second.orderId);
check(refundedPayment.status === 'refunded', 'the payment row must move to refunded');
check(Number(db.prepare("SELECT COUNT(*) AS n FROM payment_status_audit WHERE order_id=? AND to_status='refunded'").get(second.orderId).n) === 1, 'the refund must be audited');

// --- partial and manual refunds ------------------------------------------
const third = seedPaidOrder({ provider: 'zarinpal', amount: 1000, lines: [[1000, 1, 100]] });
r = await req('POST', `/api/admin/orders/${third.orderId}/refund`, { reason: 'مرجوعی', amount: 500 }, admin);
check(r.status === 400 && r.json?.error === 'partial_refund_not_supported', 'a partial refund must be refused for now');
r = await req('POST', `/api/admin/orders/${third.orderId}/refund`, { reason: 'مرجوعی' }, admin);
check(r.status === 202 && r.json?.manual_required === true && r.json.refund.status === 'pending', 'a gateway refund must wait for a human');
check(db.prepare("SELECT status FROM payments WHERE order_id=?").get(third.orderId).status === 'paid', 'a pending refund must leave the payment paid');
const pendingRefund = r.json.refund;
r = await req('POST', `/api/admin/refunds/${pendingRefund.id}/complete`, { provider_ref: 'ZP-9' }, admin);
check(r.status === 200 && r.json.refund.status === 'completed' && r.json.refund.provider_ref === 'ZP-9', 'completing a manual refund must close it');
check(db.prepare("SELECT status FROM payments WHERE order_id=?").get(third.orderId).status === 'refunded', 'completing a manual refund must refund the payment');
r = await req('POST', `/api/admin/refunds/${pendingRefund.id}/complete`, {}, admin);
check(r.status === 200 && r.json.replay === true, 'completing a completed refund must replay');

const fourth = seedPaidOrder({ provider: 'zarinpal', amount: 500, lines: [[500, 1, 50]] });
r = await req('POST', `/api/admin/orders/${fourth.orderId}/refund`, { reason: 'انصراف' }, admin);
const cancelRefund = r.json.refund;
r = await req('POST', `/api/admin/refunds/${cancelRefund.id}/cancel`, {}, admin);
check(r.status === 200 && r.json.refund.status === 'canceled', 'a pending refund must be cancelable');
check(db.prepare("SELECT status FROM payments WHERE order_id=?").get(fourth.orderId).status === 'paid', 'canceling a refund must leave the payment paid');
r = await req('POST', `/api/admin/orders/${fourth.orderId}/refund`, { reason: 'دوباره' }, admin);
check(r.status === 202, 'a canceled refund must not block a new request');
r = await req('GET', '/api/admin/refunds?status=pending', undefined, admin);
check(r.status === 200 && r.json.refunds.length === 1, 'the refund list must filter by status');
r = await req('GET', `/api/admin/refunds/${cancelRefund.id}`, undefined, admin);
check(r.status === 200 && r.json.refund.status === 'canceled', 'the refund detail must be readable');

// --- the legacy payment-status button also releases payouts ---------------
const fifth = seedPaidOrder({ amount: 600, lines: [[600, 1, 60]] });
r = await req('POST', '/api/admin/payouts', { seller_user_id: sellerId }, admin);
const payout4 = r.json.payout;
r = await req('POST', `/api/admin/orders/${fifth.orderId}/payment-status`, { status: 'refunded' }, admin);
check(r.status === 200 && r.json.payment.status === 'refunded', 'the legacy payment button must still refund');
r = await req('GET', `/api/admin/payouts/${payout4.id}`, undefined, admin);
check(r.json.payout.status === 'pending' && r.json.items.length === 1, 'the legacy refund must release only the refunded item');
check(r.json.payout.gross_amount === 500 && r.json.payout.item_count === 1, 'the payout totals must shrink by the refunded item');

// --- method contract ------------------------------------------------------
r = await req('PUT', '/api/admin/payouts', {}, admin);
check(r.status === 405 && /POST/.test(r.headers.get('Allow') || ''), 'the payout collection must advertise GET and POST');

console.log(`seller payout + refund integration tests: PASS (${assertions} assertions)`);
