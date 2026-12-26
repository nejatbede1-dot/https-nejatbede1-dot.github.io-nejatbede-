// Payment gateway adapters. Two providers:
//   mock     - a sandbox page hosted by this worker; no money moves, used until a
//              merchant account is connected. Enabled by default.
//   zarinpal - the real thing. Turns on only when PAYMENT_PROVIDER=zarinpal and a
//              merchant id is present, so a missing key can never look like success.
const ZARINPAL_LIVE = {
  request: 'https://payment.zarinpal.com/pg/v4/payment/request.json',
  verify: 'https://payment.zarinpal.com/pg/v4/payment/verify.json',
  start: 'https://payment.zarinpal.com/pg/StartPay/'
};
const ZARINPAL_SANDBOX = {
  request: 'https://sandbox.zarinpal.com/pg/v4/payment/request.json',
  verify: 'https://sandbox.zarinpal.com/pg/v4/payment/verify.json',
  start: 'https://sandbox.zarinpal.com/pg/StartPay/'
};
// Orders are priced in Toman and the gateway bills in Rial.
const RIAL_PER_TOMAN = 10;

export function gatewayStatus(env) {
  const provider = paymentProvider(env);
  return {
    provider: provider || 'unconfigured',
    ready: Boolean(provider),
    merchant_configured: Boolean(String(env?.ZARINPAL_MERCHANT_ID || '').trim()),
    sandbox: provider === 'zarinpal' ? isSandbox(env) : provider === 'mock'
  };
}

export function paymentProvider(env) {
  const wanted = String(env?.PAYMENT_PROVIDER || '').trim().toLowerCase();
  if (wanted === 'zarinpal') return String(env?.ZARINPAL_MERCHANT_ID || '').trim() ? 'zarinpal' : null;
  return 'mock';
}

function isSandbox(env) {
  return String(env?.ZARINPAL_SANDBOX || '').trim().toLowerCase() === 'true';
}

function hosts(env) {
  return isSandbox(env) ? ZARINPAL_SANDBOX : ZARINPAL_LIVE;
}

export function randomAuthority(prefix = 'mock') {
  const bytes = crypto.getRandomValues(new Uint8Array(16));
  const hex = [...bytes].map((b) => b.toString(16).padStart(2, '0')).join('');
  return `${prefix}_${hex}`;
}

export async function createGatewayPayment(env, { provider, amount, orderId, callbackUrl, description }) {
  if (provider === 'mock') {
    const authority = randomAuthority('mock');
    return { authority, redirectUrl: `/pay/${authority}` };
  }
  if (provider === 'zarinpal') {
    const response = await fetch(hosts(env).request, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', Accept: 'application/json' },
      body: JSON.stringify({
        merchant_id: env.ZARINPAL_MERCHANT_ID,
        amount: amount * RIAL_PER_TOMAN,
        callback_url: callbackUrl,
        description: description || `سفارش ${orderId}`,
        metadata: { order_id: orderId }
      })
    });
    const data = await response.json().catch(() => ({}));
    const authority = data?.data?.authority;
    if (!authority) throw new Error(`gateway_request_failed_${data?.errors?.code ?? data?.data?.code ?? 'unknown'}`);
    return { authority, redirectUrl: `${hosts(env).start}${authority}` };
  }
  throw new Error('gateway_not_configured');
}

export async function verifyGatewayPayment(env, { provider, authority, amount }) {
  if (provider === 'mock') {
    if (!String(authority || '').startsWith('mock_')) return { paid: false, reason: 'invalid_authority' };
    return { paid: true, refId: `MOCK-${authority.slice(-8).toUpperCase()}`, raw: { sandbox: true } };
  }
  if (provider === 'zarinpal') {
    const response = await fetch(hosts(env).verify, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', Accept: 'application/json' },
      body: JSON.stringify({ merchant_id: env.ZARINPAL_MERCHANT_ID, amount: amount * RIAL_PER_TOMAN, authority })
    });
    const data = await response.json().catch(() => ({}));
    const code = data?.data?.code;
    // 100 = verified now, 101 = already verified by an earlier callback.
    if (code === 100 || code === 101) return { paid: true, refId: String(data?.data?.ref_id || ''), raw: data?.data || {} };
    return { paid: false, reason: `verify_code_${code ?? 'unknown'}`, raw: data };
  }
  return { paid: false, reason: 'gateway_not_configured' };
}
