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
// --- Bank Melli (Sadad): the cipher and the calls ------------------------
const nodeCrypto = await import('node:crypto');
const des3 = await import('./live-v211/core/des3.js');
const melliKey = nodeCrypto.randomBytes(24);
const melliKeyB64 = melliKey.toString('base64');

for (const blocks of [1, 2, 5, 12]) {
  const plain = nodeCrypto.randomBytes(8 * blocks);
  const cipher = nodeCrypto.createCipheriv('des-ede3-ecb', melliKey, null);
  cipher.setAutoPadding(false);
  const expected = Buffer.concat([cipher.update(plain), cipher.final()]);
  check(Buffer.compare(Buffer.from(des3.tripleDesEcb(new Uint8Array(plain), new Uint8Array(melliKey))), expected) === 0, `3DES must match node:crypto on ${blocks} blocks`);
}
for (const sample of ['1234567890;42;500000', 'A00000000000000000000000000000123', 'x']) {
  const cipher = nodeCrypto.createCipheriv('des-ede3-ecb', melliKey, null);
  const expected = Buffer.concat([cipher.update(sample, 'utf8'), cipher.final()]).toString('base64');
  check(des3.tripleDesSign(melliKeyB64, sample) === expected, 'the SignData shape must match node:crypto PKCS7 + base64');
}

const melliEnv = {
  PAYMENT_PROVIDER: 'melli',
  MELLI_TERMINAL_ID: '24001234',
  MELLI_MERCHANT_ID: '000000000111222',
  MELLI_TERMINAL_KEY: melliKeyB64
};
const gatewayModule = await import('./live-v211/core/gateway.js');
check(gatewayModule.paymentProvider(melliEnv) === 'melli', 'a full Bank Melli config must arm the provider');
check(gatewayModule.paymentProvider({ PAYMENT_PROVIDER: 'melli', MELLI_TERMINAL_ID: '1' }) === null, 'a half Bank Melli config must stay unarmed');
check(/^(0[1-9]|1[0-2])\/(0[1-9]|[12][0-9]|3[01])\/\d{4} \d{1,2}:\d{2}:\d{2} (AM|PM)$/.test(gatewayModule.melliLocalDateTime()), 'the bank timestamp must be MM/DD/YYYY h:mm:ss AM|PM');

const bankCalls = [];
const withBank = async (responder, run) => {
  const original = globalThis.fetch;
  globalThis.fetch = async (url, init) => {
    const call = { url: String(url), body: init?.body ? JSON.parse(init.body) : null };
    bankCalls.push(call);
    return responder(call);
  };
  try { return await run(); } finally { globalThis.fetch = original; }
};

const json = (payload, status = 200) => new Response(JSON.stringify(payload), { status });
const bankCreated = await withBank(() => json({ ResCode: '0', Token: 'TOKEN-ABC-123' }), () => gatewayModule.createGatewayPayment(melliEnv, {
  provider: 'melli', amount: 50000, orderId: 'order-uuid', bankOrderId: '123456789012', callbackUrl: 'https://nejatbede.ir/api/payments/callback'
}));
check(bankCreated.authority === 'TOKEN-ABC-123', 'the bank token must become our authority');
check(bankCreated.redirectUrl === 'https://sadad.shaparak.ir/VPG/Purchase?Token=TOKEN-ABC-123', 'the customer must land on the bank purchase page');
const bankRequest = bankCalls.at(-1);
check(bankRequest.url === 'https://sadad.shaparak.ir/VPG/api/v0/Request/PaymentRequest', 'the request must go to the Sadad endpoint');
check(bankRequest.body.TerminalId === '24001234' && bankRequest.body.MerchantId === '000000000111222', 'the request must carry the terminal and merchant ids');
check(bankRequest.body.Amount === 500000, 'the bank must be billed in rial');
check(bankRequest.body.OrderId === '123456789012', 'the bank must receive its numeric order id');
check(bankRequest.body.ReturnUrl === 'https://nejatbede.ir/api/payments/callback', 'the bank must be told where to call back');
check(bankRequest.body.SignData === des3.tripleDesSign(melliKeyB64, `24001234;123456789012;500000`), 'SignData must sign terminal;order;amount');
check(/^(0[1-9]|1[0-2])\/(0[1-9]|[12][0-9]|3[01])\/\d{4} \d{1,2}:\d{2}:\d{2} (AM|PM)$/.test(bankRequest.body.LocalDateTime), 'LocalDateTime must use the bank format');

let refusal = '';
await withBank(() => json({ ResCode: '105', Description: 'terminal disabled' }), async () => {
  try {
    await gatewayModule.createGatewayPayment(melliEnv, { provider: 'melli', amount: 50000, bankOrderId: '123456789012', callbackUrl: 'c', orderId: 'o' });
  } catch (error) { refusal = String(error.message); }
});
check(refusal === 'gateway_request_failed_105', 'a refused request must keep the bank code');
let tiny = '';
await withBank(() => json({ ResCode: '0', Token: 'T' }), async () => {
  try { await gatewayModule.createGatewayPayment(melliEnv, { provider: 'melli', amount: 500, bankOrderId: '123456789012', callbackUrl: 'c', orderId: 'o' }); }
  catch (error) { tiny = String(error.message); }
});
check(tiny === 'gateway_amount_too_small', 'less than 1,000 toman must be refused before calling the bank');

const verifiedBank = await withBank(() => json({ ResCode: '0', Amount: 500000, OrderId: 123456789012, RetrivalRefNo: '99887766', SystemTraceNo: '55667788' }), () =>
  gatewayModule.verifyGatewayPayment(melliEnv, { provider: 'melli', authority: 'TOKEN-ABC-123', amount: 50000 }));
check(verifiedBank.paid === true && verifiedBank.refId === '99887766', 'a zero ResCode must settle with the retrieval reference');
const verifyCall = bankCalls.at(-1);
check(verifyCall.url === 'https://sadad.shaparak.ir/VPG/api/v0/Advice/Verify', 'the verify must go to the Sadad endpoint');
check(verifyCall.body.Token === 'TOKEN-ABC-123' && verifyCall.body.SignData === des3.tripleDesSign(melliKeyB64, 'TOKEN-ABC-123'), 'the verify must sign the token');
const mismatch = await withBank(() => json({ ResCode: '0', Amount: 900000, RetrivalRefNo: '1' }), () =>
  gatewayModule.verifyGatewayPayment(melliEnv, { provider: 'melli', authority: 'T', amount: 50000 }));
check(mismatch.paid === false && mismatch.reason === 'verify_amount_mismatch', 'a smaller or larger bank amount must not settle');
const notPaid = await withBank(() => json({ ResCode: '17', Description: 'user cancelled' }), () =>
  gatewayModule.verifyGatewayPayment(melliEnv, { provider: 'melli', authority: 'T', amount: 50000 }));
check(notPaid.paid === false && notPaid.reason === 'verify_code_17', 'a non-zero ResCode must never settle');

// --- Bank Melli through the worker, callback included -------------------
const bankEnv = { ...env, ...melliEnv };
const melliHealth = await (await worker.fetch(new Request('https://nejatbede.ir/api/payments/health'), bankEnv)).json();
check(melliHealth.provider === 'melli' && melliHealth.ready === true && melliHealth.sandbox === false && melliHealth.merchant_configured === true, 'the health probe must report the bank gateway');
const bankOrder = await request('POST', '/api/orders', { body: { items: [{ product_id: 'pay-p1', quantity: 1 }] }, token: customerToken });
const bankOrderId = bankOrder.json?.order?.id;
await request('POST', `/api/admin/orders/${bankOrderId}/status`, { body: { status: 'approved' }, token: adminToken });
const bankStart = await withBank((call) => (call.url.includes('Request/PaymentRequest') ? json({ ResCode: '0', Token: 'PX-TOKEN-1' }) : json({ ResCode: '0', Amount: 500000, RetrivalRefNo: 'RRN-77' })), () =>
  worker.fetch(new Request(`https://nejatbede.ir/api/orders/${bankOrderId}/pay`, {
    method: 'POST', headers: { 'Content-Type': 'application/json', Authorization: `Bearer ${customerToken}` }, body: '{}'
  }), bankEnv));
const bankStartBody = await bankStart.json();
check(bankStart.status === 201 && bankStartBody.redirect_url === 'https://sadad.shaparak.ir/VPG/Purchase?Token=PX-TOKEN-1', 'the worker must hand the customer to the bank page');
const bankRow = db.prepare('SELECT provider, authority, gateway_order_id FROM payments WHERE order_id = ?').get(bankOrderId);
check(bankRow.provider === 'melli' && bankRow.authority === 'PX-TOKEN-1', 'the payment row must keep the bank token');
check(/^[0-9]{12}$/.test(String(bankRow.gateway_order_id)), 'the payment row must keep the numeric order id given to the bank');

const bankCallback = await withBank(() => json({ ResCode: '0', Amount: 500000, RetrivalRefNo: 'RRN-77' }), () =>
  worker.fetch(new Request('https://nejatbede.ir/api/payments/callback', {
    method: 'POST',
    headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
    body: new URLSearchParams({ ResCode: '0', Token: 'PX-TOKEN-1', OrderId: String(bankRow.gateway_order_id) }).toString()
  }), bankEnv));
check(bankCallback.status === 303, 'the bank callback must answer with a redirect for the browser');
check(bankCallback.headers.get('location') === `https://nejatbede.ir/?payment=paid&order=${bankOrderId}`, 'a paid bank callback must land on the order');
const bankPaid = db.prepare('SELECT status, ref_id, paid_at FROM payments WHERE order_id = ?').get(bankOrderId);
check(bankPaid.status === 'paid' && bankPaid.ref_id === 'RRN-77' && bankPaid.paid_at, 'the bank callback must settle the payment');
check(db.prepare('SELECT COUNT(*) AS n FROM payment_status_audit WHERE order_id = ?').get(bankOrderId).n === 1, 'the bank callback must write exactly one audit row');

const bankReplay = await withBank(() => json({ ResCode: '0', Amount: 500000, RetrivalRefNo: 'RRN-77' }), () =>
  worker.fetch(new Request('https://nejatbede.ir/api/payments/callback', {
    method: 'POST', headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
    body: 'ResCode=0&Token=PX-TOKEN-1'
  }), bankEnv));
check(bankReplay.status === 303 && /payment=paid/.test(bankReplay.headers.get('location')), 'a replayed bank callback must stay paid');
check(db.prepare('SELECT COUNT(*) AS n FROM payment_status_audit WHERE order_id = ?').get(bankOrderId).n === 1, 'a replayed bank callback must not duplicate the audit row');

const paidThenCancelled = await worker.fetch(new Request('https://nejatbede.ir/api/payments/callback', {
  method: 'POST', headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
  body: 'ResCode=17&Token=PX-TOKEN-1'
}), bankEnv);
check(/payment=paid/.test(paidThenCancelled.headers.get('location') || ''), 'a late cancel must not undo a settled payment');

const cancelOrder = await request('POST', '/api/orders', { body: { items: [{ product_id: 'pay-p1', quantity: 1 }] }, token: customerToken });
const cancelOrderId = cancelOrder.json?.order?.id;
await request('POST', `/api/admin/orders/${cancelOrderId}/status`, { body: { status: 'approved' }, token: adminToken });
await withBank((call) => (call.url.includes('Request/PaymentRequest') ? json({ ResCode: '0', Token: 'PX-TOKEN-2' }) : json({ ResCode: '0', Amount: 500000 })), () =>
  worker.fetch(new Request(`https://nejatbede.ir/api/orders/${cancelOrderId}/pay`, {
    method: 'POST', headers: { 'Content-Type': 'application/json', Authorization: `Bearer ${customerToken}` }, body: '{}'
  }), bankEnv));
const bankRefusedCallback = await worker.fetch(new Request('https://nejatbede.ir/api/payments/callback', {
  method: 'POST', headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
  body: 'ResCode=17&Token=PX-TOKEN-2'
}), bankEnv);
check(/payment=failed/.test(bankRefusedCallback.headers.get('location') || ''), 'a cancelled bank callback must land on failed');
check(db.prepare('SELECT status, callback_status FROM payments WHERE order_id = ?').get(cancelOrderId).status === 'failed', 'a cancelled bank callback must mark the payment failed');
const unknownToken = await worker.fetch(new Request('https://nejatbede.ir/api/payments/callback', {
  method: 'POST', headers: { 'Content-Type': 'application/x-www-form-urlencoded' }, body: 'ResCode=0&Token=NOPE'
}), bankEnv);
check(/payment=invalid/.test(unknownToken.headers.get('location') || ''), 'a token we never issued must be refused');
const hugeBody = await worker.fetch(new Request('https://nejatbede.ir/api/payments/callback', {
  method: 'POST', headers: { 'Content-Type': 'application/x-www-form-urlencoded' }, body: 'x='.padEnd(20000, 'a')
}), bankEnv);
check(hugeBody.status === 413, 'a huge callback body must be refused');

console.log(`Payment gateway tests: PASS (${assertions} assertions)`);
