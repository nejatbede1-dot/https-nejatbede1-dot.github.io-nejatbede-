// Payment gateway adapters. Two providers:
//   mock     - a sandbox page hosted by this worker; no money moves, used until a
//              merchant account is connected. Enabled by default.
//   zarinpal - the real thing. Turns on only when PAYMENT_PROVIDER=zarinpal and a
//              merchant id is present, so a missing key can never look like success.
import { tripleDesSign } from './des3.js';

const ZARINPAL_LIVE = {
  request: 'https://payment.zarinpal.com/pg/v4/payment/request.json',
  verify: 'https://payment.zarinpal.com/pg/v4/payment/verify.json',
  start: 'https://payment.zarinpal.com/pg/StartPay/'
};
const MELLI = {
  request: 'https://sadad.shaparak.ir/VPG/api/v0/Request/PaymentRequest',
  verify: 'https://sadad.shaparak.ir/VPG/api/v0/Advice/Verify',
  start: 'https://sadad.shaparak.ir/VPG/Purchase?Token='
};
// Bank Melli bills in Rial and rejects anything below 10,000 Rial (1,000 Toman).
const MELLI_MIN_RIAL = 10000;
const ZARINPAL_SANDBOX = {
  request: 'https://sandbox.zarinpal.com/pg/v4/payment/request.json',
  verify: 'https://sandbox.zarinpal.com/pg/v4/payment/verify.json',
  start: 'https://sandbox.zarinpal.com/pg/StartPay/'
};
// Orders are priced in Toman and the gateway bills in Rial.
const RIAL_PER_TOMAN = 10;

export function gatewayStatus(env) {
  const provider = paymentProvider(env);
  const configured = provider === 'melli' ? melliReady(env) : Boolean(String(env?.ZARINPAL_MERCHANT_ID || '').trim());
  return {
    provider: provider || 'unconfigured',
    ready: Boolean(provider),
    merchant_configured: configured,
    sandbox: provider === 'zarinpal' ? isSandbox(env) : provider === 'mock'
  };
}

function melliConfig(env) {
  return {
    terminalId: String(env?.MELLI_TERMINAL_ID || '').trim(),
    merchantId: String(env?.MELLI_MERCHANT_ID || '').trim(),
    terminalKey: String(env?.MELLI_TERMINAL_KEY || '').trim()
  };
}

function melliReady(env) {
  const config = melliConfig(env);
  return Boolean(config.terminalId && config.merchantId && config.terminalKey);
}

// The gateway expects the Tehran wall clock as MM/DD/YYYY h:mm:ss AM|PM.
export function melliLocalDateTime(now = Date.now()) {
  const parts = new Intl.DateTimeFormat('en-US', {
    timeZone: 'Asia/Tehran', year: 'numeric', month: '2-digit', day: '2-digit',
    hour: '2-digit', minute: '2-digit', second: '2-digit', hour12: true
  }).formatToParts(new Date(now));
  const value = (type) => parts.find((part) => part.type === type)?.value || '';
  return `${value('month')}/${value('day')}/${value('year')} ${Number(value('hour'))}:${value('minute')}:${value('second')} ${value('dayPeriod').toUpperCase()}`;
}

export function paymentProvider(env) {
  const wanted = String(env?.PAYMENT_PROVIDER || '').trim().toLowerCase();
  if (wanted === 'zarinpal') return String(env?.ZARINPAL_MERCHANT_ID || '').trim() ? 'zarinpal' : null;
  if (['melli', 'sadad', 'bank-melli'].includes(wanted)) return melliReady(env) ? 'melli' : null;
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

export async function createGatewayPayment(env, { provider, amount, orderId, bankOrderId, callbackUrl, description }) {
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
  if (provider === 'melli') {
    const config = melliConfig(env);
    const rial = Number(amount) * RIAL_PER_TOMAN;
    if (!Number.isSafeInteger(rial) || rial < MELLI_MIN_RIAL) throw new Error('gateway_amount_too_small');
    const orderRef = String(bankOrderId || '').trim();
    if (!/^[0-9]{1,18}$/.test(orderRef)) throw new Error('gateway_order_id_invalid');
    const response = await fetch(MELLI.request, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', Accept: 'application/json' },
      body: JSON.stringify({
        TerminalId: config.terminalId,
        MerchantId: config.merchantId,
        Amount: rial,
        SignData: tripleDesSign(config.terminalKey, `${config.terminalId};${orderRef};${rial}`),
        ReturnUrl: callbackUrl,
        LocalDateTime: melliLocalDateTime(),
        OrderId: orderRef
      })
    });
    const data = await response.json().catch(() => ({}));
    const code = String(data?.ResCode ?? '');
    const token = String(data?.Token || '').trim();
    if (code !== '0' || !token) throw new Error(`gateway_request_failed_${code || 'unknown'}`);
    return { authority: token, redirectUrl: `${MELLI.start}${encodeURIComponent(token)}`, bankOrderId: orderRef };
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
  if (provider === 'melli') {
    const config = melliConfig(env);
    const response = await fetch(MELLI.verify, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', Accept: 'application/json' },
      body: JSON.stringify({ Token: authority, SignData: tripleDesSign(config.terminalKey, authority) })
    });
    const data = await response.json().catch(() => ({}));
    const code = String(data?.ResCode ?? '');
    const reported = Number(data?.Amount);
    if (code === '0' && Number.isFinite(reported) && reported > 0 && reported !== Number(amount) * RIAL_PER_TOMAN) {
      return { paid: false, reason: 'verify_amount_mismatch', raw: data };
    }
    if (code === '0') {
      return {
        paid: true,
        refId: String(data?.RetrivalRefNo || data?.SystemTraceNo || ''),
        raw: data || {}
      };
    }
    return { paid: false, reason: `verify_code_${code || 'unknown'}`, raw: data };
  }
  return { paid: false, reason: 'gateway_not_configured' };
}
