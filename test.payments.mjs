import { DatabaseSync } from 'node:sqlite';
import fs from 'node:fs';
import worker from './live-v211/index.js';
import { hashToken } from './live-v211/core/crypto.js';

const html = fs.readFileSync(new URL('./live-v211/index.html', import.meta.url), 'utf8');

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
  CURSOR_SECRET: 'payments-test-secret-0123456789abcdef',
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

const request = async (method, path, { body, token } = {}) => {
  const headers = {};
  if (body !== undefined) headers['Content-Type'] = 'application/json';
  if (token) headers.Authorization = `Bearer ${token}`;
  const response = await worker.fetch(new Request('https://example.com' + path, {
    method, headers, ...(body !== undefined ? { body: JSON.stringify(body) } : {})
  }), env);
  const text = await response.text();
  let json = null;
  try { json = text ? JSON.parse(text) : null; } catch { json = null; }
  return { status: response.status, json, text, location: response.headers.get('Location') || '' };
};

const seedUser = async (id, phone, role = 'customer') => {
  db.prepare('INSERT INTO users (id, phone, role, status) VALUES (?,?,?,?)').run(id, phone, role, 'active');
  db.prepare('INSERT INTO profiles (id, user_id, display_name) VALUES (?,?,?)').run(`profile-${id}`, id, `نمایهٔ ${id}`);
  const token = id.padEnd(64, '0').slice(0, 64).replace(/[^0-9a-f]/g, '0');
  db.prepare("INSERT INTO sessions (id, user_id, token_hash, expires_at) VALUES (?,?,?,datetime('now','+1 day'))")
    .run(`session-${id}`, id, await hashToken(token));
  return token;
};

const sellerToken = await seedUser('sellerpay', '09121000001', 'seller');
const customerToken = await seedUser('customerpay', '09121000002');
const otherToken = await seedUser('otherpay', '09121000003');
const adminToken = await seedUser('adminpay', '09121000004', 'admin');

db.prepare("INSERT INTO products (id, seller_user_id, name, sale_price, remaining, status) VALUES ('pay-p1','sellerpay','سیب',50000,10,'active')").run();

const order = await request('POST', '/api/orders', { body: { items: [{ product_id: 'pay-p1', quantity: 1 }] }, token: customerToken });
check(order.status === 201 && order.json?.order?.id, `a customer must be able to order (saw ${order.status})`);
const orderId = order.json.order.id;
check(Number(order.json.order.total_amount) === 50000, 'the order total must come from the product price');

// --- who may start a payment ---------------------------------------------
let r = await request('POST', `/api/orders/${orderId}/pay`);
check(r.status === 401 && r.json?.error === 'unauthorized', 'starting a payment needs a session');
r = await request('POST', `/api/orders/${orderId}/pay`, { body: {}, token: otherToken });
check(r.status === 404 && r.json?.error === 'order_not_found', 'another customer must not pay my order');
r = await request('POST', `/api/orders/${orderId}/pay`, { body: {}, token: customerToken });
check(r.status === 409 && r.json?.error === 'payment_order_not_approved', 'a pending order must not be paid before approval');
check(db.prepare('SELECT COUNT(*) AS n FROM payments WHERE order_id = ?').get(orderId).n === 0, 'a refused payment must not leave a row behind');

// the seller side approves, and only then may money move
r = await request('POST', `/api/admin/orders/${orderId}/status`, { body: { status: 'approved' }, token: adminToken });
check(r.status === 200, `an admin must be able to approve the order (saw ${r.status} ${r.text.slice(0, 120)})`);
check(db.prepare('SELECT status FROM orders WHERE id = ?').get(orderId).status === 'approved', 'the approval must reach the order');

// --- sandbox gateway ------------------------------------------------------
r = await request('POST', `/api/orders/${orderId}/pay`, { body: {}, token: customerToken });
check(r.status === 201 && r.json?.ok === true, `starting a payment must succeed (saw ${r.status} ${r.text.slice(0, 120)})`);
check(r.json.provider === 'mock' && r.json.sandbox === true, 'without a merchant id the sandbox provider must be used');
check(r.json.amount === 50000, 'the gateway must be asked for the order amount');
const authority = String(r.json.redirect_url || '').split('/pay/')[1] || '';
check(authority.startsWith('mock_'), 'the sandbox must hand back an authority');

const payRow = db.prepare('SELECT id, status, provider, authority FROM payments WHERE order_id = ?').get(orderId);
check(payRow && payRow.status === 'pending' && payRow.provider === 'mock' && payRow.authority === authority, 'a pending payment row must be stored with its authority');

const page = await request('GET', `/pay/${authority}`);
check(page.status === 200 && /درگاه آزمایشی/.test(page.text), 'the sandbox page must say it is a test gateway');
check(page.text.includes('۵۰٬۰۰۰'), 'the sandbox page must show the amount in Persian digits');
check(page.text.includes(`/api/payments/callback?token=${authority}&status=ok`), 'the sandbox success button must call the callback');
r = await request('GET', '/pay/mock_doesnotexist');
check(r.status === 404, 'an unknown authority must not render a payment page');

// --- the callback is the only way to paid --------------------------------
r = await request('GET', '/api/payments/callback?token=mock_unknown&status=ok');
check(r.status === 303 && /payment=invalid/.test(r.location), 'an unknown authority must land on invalid');
check(/^https:\/\/example\.com\/\?/.test(r.location), 'the gateway must return to the site root, because deep links 404');

r = await request('GET', `/api/payments/callback?token=${authority}&status=fail`);
check(r.status === 303 && /payment=failed/.test(r.location), 'a cancelled payment must land on failed');
let after = db.prepare('SELECT status, paid_at FROM payments WHERE order_id = ?').get(orderId);
check(after.status === 'failed' && !after.paid_at, 'a cancelled payment must be failed and unpaid');

// retry re-arms the same row and issues a fresh authority
r = await request('POST', `/api/orders/${orderId}/pay`, { body: {}, token: customerToken });
check(r.status === 201, 'a failed payment must be re-armable');
const retryAuthority = String(r.json.redirect_url || '').split('/pay/')[1] || '';
check(retryAuthority && retryAuthority !== authority, 'a retry must use a new authority');
after = db.prepare('SELECT status, authority FROM payments WHERE order_id = ?').get(orderId);
check(after.status === 'pending' && after.authority === retryAuthority, 'the retry must reset the row to pending with the new authority');

r = await request('GET', `/api/payments/callback?token=${retryAuthority}&status=ok`);
check(r.status === 303 && /payment=paid/.test(r.location), 'a confirmed payment must land on paid');
const paid = db.prepare('SELECT status, ref_id, paid_at, callback_status FROM payments WHERE order_id = ?').get(orderId);
check(paid.status === 'paid', 'the callback must mark the payment paid');
check(/^MOCK-/.test(String(paid.ref_id)) && paid.paid_at && paid.callback_status === 'ok', 'a paid payment must store its reference, time and callback status');

const auditRows = db.prepare("SELECT from_status, to_status FROM payment_status_audit WHERE order_id = ?").all(orderId);
check(auditRows.length === 1 && auditRows[0].to_status === 'paid', 'exactly one paid audit entry must be written');

// replaying the callback must not double-write
const replay = await request('GET', `/api/payments/callback?token=${retryAuthority}&status=ok`);
check(replay.status === 303 && /payment=paid/.test(replay.location), 'a replayed callback must still land on paid');
check(db.prepare('SELECT COUNT(*) AS n FROM payment_status_audit WHERE order_id = ?').get(orderId).n === 1, 'a replayed callback must not duplicate the audit trail');

r = await request('POST', `/api/orders/${orderId}/pay`, { body: {}, token: customerToken });
check(r.status === 409 && r.json?.error === 'already_paid', 'a paid order must refuse another payment');

const mine = await request('GET', '/api/orders?limit=5', { token: customerToken });
const listed = (mine.json?.orders || []).find((row) => row.id === orderId);
check(listed && listed.payment_status === 'paid', 'the order list must report the payment as paid');

const status = await request('GET', `/api/payments/${retryAuthority}`, { token: customerToken });
check(status.status === 200 && status.json?.payment?.status === 'paid', 'the owner must be able to read the payment status');
check(status.json?.sandbox === true, 'the payment status must say it came from the sandbox');
r = await request('GET', `/api/payments/${retryAuthority}`, { token: otherToken });
check(r.status === 404, 'another user must not read my payment');

// --- a missing merchant id must never look like a paid gateway -----------
env.PAYMENT_PROVIDER = 'zarinpal';
const second = await request('POST', '/api/orders', { body: { items: [{ product_id: 'pay-p1', quantity: 1 }] }, token: customerToken });
const secondId = second.json?.order?.id;
await request('POST', `/api/admin/orders/${secondId}/status`, { body: { status: 'approved' }, token: adminToken });
r = await request('POST', `/api/orders/${secondId}/pay`, { body: {}, token: customerToken });
check(r.status === 409 && r.json?.error === 'payment_gateway_not_configured', 'zarinpal without a merchant id must refuse instead of pretending');
const secondRow = db.prepare('SELECT COUNT(*) AS n FROM payments WHERE order_id = ?').get(secondId);
check(secondRow.n === 0, 'a refused gateway must not leave a payment row behind');

env.PAYMENT_PROVIDER = 'mock';
r = await request('POST', `/api/orders/${secondId}/pay`, { body: {}, token: customerToken });
check(r.status === 201, 'the sandbox must come back once the provider is mock again');
const secondAuthority = String(r.json.redirect_url || '').split('/pay/')[1] || '';

// an admin still may not mark a payment paid by hand
r = await request('POST', `/api/admin/orders/${secondId}/payment-status`, { body: { status: 'paid' }, token: adminToken });
check(r.status === 409 && r.json?.error === 'payment_gateway_not_configured', 'an admin click must never fake a settled payment');
const untouched = db.prepare('SELECT status FROM payments WHERE order_id = ?').get(secondId);
check(untouched.status === 'pending', 'the refused admin action must leave the payment pending');

// a cancelled order is no longer payable
const third = await request('POST', '/api/orders', { body: { items: [{ product_id: 'pay-p1', quantity: 1 }] }, token: customerToken });
const thirdId = third.json?.order?.id;
r = await request('POST', `/api/orders/${thirdId}/cancel`, { body: {}, token: customerToken });
check(r.status === 200, `a customer must be able to cancel their own pending order (saw ${r.status} ${r.text.slice(0, 100)})`);
r = await request('POST', `/api/orders/${thirdId}/pay`, { body: {}, token: customerToken });
check(r.status === 409 && r.json?.error === 'order_not_payable', 'a cancelled order must not start a payment');
r = await request('GET', `/api/payments/callback?token=${secondAuthority}&status=ok`);
check(/payment=paid/.test(r.location), 'an already-issued authority must still settle through the callback');

// --- the page must reach the gateway -------------------------------------
check(html.includes('async function payMyOrder('), 'the page must offer a pay action');
check(html.includes("apiJson('/api/orders/'+encodeURIComponent(orderId)+'/pay'"), 'the pay action must call the pay endpoint');
check(html.includes('function paymentStatusView(') && html.includes('✅ پرداخت شده'), 'orders must show the payment status');
check(html.includes('💳 پرداخت سفارش'), 'the order row must label the pay button');
check(html.includes('function handlePaymentReturn('), 'the page must read the gateway result from the url');
check(html.includes("target.searchParams.set('payment'") === false, 'the redirect must be built on the server, not the page');

// --- the real provider: amounts and the verify handshake ------------------
const { createGatewayPayment, verifyGatewayPayment, paymentProvider } = await import('./live-v211/core/gateway.js');
check(paymentProvider({}) === 'mock', 'the sandbox is the default provider');
check(paymentProvider({ PAYMENT_PROVIDER: 'zarinpal' }) === null, 'zarinpal without a merchant id must resolve to nothing');
check(paymentProvider({ PAYMENT_PROVIDER: 'zarinpal', ZARINPAL_MERCHANT_ID: 'merchant-1' }) === 'zarinpal', 'a merchant id turns the real provider on');

const calls = [];
globalThis.fetch = async (url, init) => {
  calls.push({ url: String(url), body: JSON.parse(init.body) });
  if (String(url).includes('/request.json')) return new Response(JSON.stringify({ data: { authority: 'A0000000000000000000000000000012345', code: 100 } }), { status: 200 });
  return new Response(JSON.stringify({ data: { code: 100, ref_id: 123456789 } }), { status: 200 });
};
const realEnv = { PAYMENT_PROVIDER: 'zarinpal', ZARINPAL_MERCHANT_ID: 'merchant-1' };
const created = await createGatewayPayment(realEnv, { provider: 'zarinpal', amount: 50000, orderId: 'o-1', callbackUrl: 'https://example.com/api/payments/callback' });
check(created.authority === 'A0000000000000000000000000000012345', 'the authority must come from the provider');
check(created.redirectUrl === 'https://payment.zarinpal.com/pg/StartPay/A0000000000000000000000000000012345', 'the customer must be sent to the bank page');
check(calls[0].body.amount === 500000, 'toman must be billed as rial');
check(calls[0].body.merchant_id === 'merchant-1' && calls[0].body.callback_url === 'https://example.com/api/payments/callback', 'the request must carry the merchant id and callback');
const verified = await verifyGatewayPayment(realEnv, { provider: 'zarinpal', authority: created.authority, amount: 50000 });
check(verified.paid === true && verified.refId === '123456789', 'a code 100 verify must be paid with its reference');
check(calls[1].body.amount === 500000 && calls[1].body.authority === created.authority, 'the verify must repeat the rial amount and authority');
globalThis.fetch = async () => new Response(JSON.stringify({ data: { code: 101, ref_id: 999 } }), { status: 200 });
check((await verifyGatewayPayment(realEnv, { provider: 'zarinpal', authority: 'A1', amount: 1000 })).paid === true, 'code 101 (already verified) must count as paid');
globalThis.fetch = async () => new Response(JSON.stringify({ data: { code: -51 }, errors: { code: -51 } }), { status: 200 });
const failedVerify = await verifyGatewayPayment(realEnv, { provider: 'zarinpal', authority: 'A1', amount: 1000 });
check(failedVerify.paid === false && failedVerify.reason.includes('-51'), 'a failed verify must never be paid and must keep the code');
globalThis.fetch = async () => new Response(JSON.stringify({ errors: { code: -9 } }), { status: 200 });
let threw = '';
try { await createGatewayPayment(realEnv, { provider: 'zarinpal', amount: 1000, orderId: 'o', callbackUrl: 'c' }); } catch (error) { threw = String(error.message); }
check(threw.startsWith('gateway_request_failed'), 'a refused request must throw instead of returning a fake url');

// --- which gateway the worker reports and arms ----------------------------
const health = await request('GET', '/api/payments/health');
check(health.status === 200 && health.json?.provider === 'mock', 'a fresh deployment must report the sandbox provider');
check(health.json?.sandbox === true && health.json?.ready === true, 'the sandbox must be reported as ready and sandboxed');
check(!('merchant_id' in (health.json || {})) && !JSON.stringify(health.json).includes(env.CURSOR_SECRET), 'the health probe must not leak secrets');
const zarinpalEnv = { ...env, PAYMENT_PROVIDER: 'zarinpal' };
const unset = await worker.fetch(new Request('https://example.com/api/payments/health'), zarinpalEnv);
const unsetBody = await unset.json();
check(unsetBody.provider === 'unconfigured' && unsetBody.ready === false && unsetBody.merchant_configured === false, 'zarinpal without a merchant id must report itself as unarmed');
const zarinpalReady = { ...zarinpalEnv, ZARINPAL_MERCHANT_ID: 'merchant-1' };
const armed = await (await worker.fetch(new Request('https://example.com/api/payments/health'), zarinpalReady)).json();
check(armed.provider === 'zarinpal' && armed.ready === true && armed.sandbox === false, 'a merchant id must arm the real gateway');
const armedSandbox = await (await worker.fetch(new Request('https://example.com/api/payments/health'), { ...zarinpalReady, ZARINPAL_SANDBOX: 'true' })).json();
check(armedSandbox.provider === 'zarinpal' && armedSandbox.sandbox === true, 'the sandbox flag must follow ZARINPAL_SANDBOX');

// --- the worker through the real provider -------------------------------
const seen = [];
const realFetch = globalThis.fetch;
globalThis.fetch = async (url, init) => {
  seen.push({ url: String(url), body: init?.body ? JSON.parse(init.body) : null });
  if (String(url).includes('/request.json')) return new Response(JSON.stringify({ data: { code: 100, authority: 'A0000000000000000000000000000000099' } }), { status: 200 });
  return new Response(JSON.stringify({ data: { code: 100, ref_id: 555000 } }), { status: 200 });
};
const realOrder = await request('POST', '/api/orders', { body: { items: [{ product_id: 'pay-p1', quantity: 1 }] }, token: customerToken });
const realOrderId = realOrder.json?.order?.id;
await request('POST', `/api/admin/orders/${realOrderId}/status`, { body: { status: 'approved' }, token: adminToken });
const workerEnv = { ...env, PAYMENT_PROVIDER: 'zarinpal', ZARINPAL_MERCHANT_ID: 'merchant-1' };
const paidStart = await worker.fetch(new Request(`https://example.com/api/orders/${realOrderId}/pay`, {
  method: 'POST', headers: { 'Content-Type': 'application/json', Authorization: `Bearer ${customerToken}` }, body: '{}'
}), workerEnv);
const paidStartBody = await paidStart.json();
check(paidStart.status === 201 && paidStartBody.provider === 'zarinpal', 'an armed worker must start a real payment');
check(paidStartBody.redirect_url === 'https://payment.zarinpal.com/pg/StartPay/A0000000000000000000000000000000099', 'the customer must be sent to the bank page');
check(paidStartBody.sandbox === false, 'a live merchant must not be described as sandbox');
check(seen[0].body.amount === 500000 && seen[0].body.callback_url === 'https://example.com/api/payments/callback', 'the gateway must receive the rial amount and our callback');
globalThis.fetch = async () => new Response(JSON.stringify({ data: { code: -11 } }), { status: 200 });
const refusedOrder = await request('POST', '/api/orders', { body: { items: [{ product_id: 'pay-p1', quantity: 1 }] }, token: customerToken });
const refusedId = refusedOrder.json?.order?.id;
await request('POST', `/api/admin/orders/${refusedId}/status`, { body: { status: 'approved' }, token: adminToken });
const refused = await worker.fetch(new Request(`https://example.com/api/orders/${refusedId}/pay`, {
  method: 'POST', headers: { 'Content-Type': 'application/json', Authorization: `Bearer ${customerToken}` }, body: '{}'
}), workerEnv);
const refusedBody = await refused.json();
check(refused.status === 502 && refusedBody.error === 'gateway_request_failed_-11', 'a refused provider must surface its own code');
check(db.prepare('SELECT COUNT(*) AS n FROM payments WHERE order_id = ?').get(refusedId).n === 0, 'a refused provider must not leave a payment row');
globalThis.fetch = realFetch;

// --- the page tells the truth about which gateway is armed ---------------
check(html.includes('id="gatewayFooterNote"') && html.includes('id="checkoutNotice"') && html.includes('id="gatewaySuccessNote"'), 'the gateway notices must be addressable');
check(html.includes('syncGatewayState') && html.includes("fetch('/api/payments/health'"), 'the page must ask the server which gateway is armed');
check(html.includes('پرداخت از «درگاه آزمایشی» انجام می‌شود'), 'the shipped wording must stay conservative until a live gateway answers');
console.log(`Payment gateway tests: PASS (${assertions} assertions)`);
