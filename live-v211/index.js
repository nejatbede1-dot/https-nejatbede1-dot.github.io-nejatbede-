import { allowedOrigins, apiHeaders, jsonResponse, corsHeaders, corsPreflight } from './core/http.js';
import { bytesToHex, randomHex, sha256Hex, hashToken, base64urlEncode, base64urlDecode, hmacSha256, hmacSha256Hex } from './core/crypto.js';
import { hashPassword, needsRehash, parsePasswordHash, verifyPassword } from './core/password.js';
import { paymentProvider, gatewayStatus, createGatewayPayment, verifyGatewayPayment } from './core/gateway.js';
import { handleMonitoringRoutes, healthErrorSummary, recordBoundaryError, runGuardian } from '../shared/monitoring.js';

// Release identity. Every layer that can be cached or pinned (edge, worker,
// service worker, open tabs) carries a version, and they must all agree or an
// update silently serves an old shell. scripts/bump-version.mjs rewrites these
// constants, verification scripts/verify-version.mjs rejects any drift, and
// /api/version publishes them so a client can measure itself against the server.
const RELEASE_VERSION = 'v254';
const SW_RELEASE = 'v254.0';
const RELEASE_DATE = '2026-12-26';
// A carousel post may carry this many images and videos combined, matching what
// Instagram allows. The 50 MB total below still bounds the upload, so the item
// count is a UX limit rather than a storage guarantee.
const SOCIAL_MAX_MEDIA_ITEMS = 20;

const validRequestId = (value) => /^[A-Za-z0-9._:-]{1,100}$/.test(String(value || ''));
const makeRequestId = () => crypto.randomUUID();

const etagForJson = async (body) => `"${await sha256Hex(JSON.stringify(body))}"`;

const ifNoneMatchMatches = (request, etag) => {
  const value = request.headers.get('If-None-Match');
  if (!value) return false;
  if (value.trim() === '*') return true;
  return value.split(',').some((candidate) => candidate.trim().replace(/^W\//i, '') === etag);
};

const productCursorExpiry = () => (Math.floor(Date.now() / 900000) + 1) * 900;

// Public catalog responses are an explicit allow-list. Never pass raw D1 product rows
// to the public API, even if a future query/mock adds internal columns such as
// seller_user_id. This keeps the API boundary safe by construction.
const publicProductView = (product) => ({
  id: product?.id,
  name: product?.name,
  sale_price: Number(product?.sale_price || 0),
  base_sale_price: Number(product?.base_sale_price ?? product?.sale_price ?? 0),
  campaign_id: product?.campaign_id || null,
  campaign_title: product?.campaign_title || null,
  campaign_discount_type: product?.campaign_discount_type || null,
  campaign_discount_value: product?.campaign_discount_value ?? null,
  campaign_ends_at: product?.campaign_ends_at || null,
  original_price: Number(product?.original_price || product?.sale_price || 0),
  remaining: product?.remaining,
  status: product?.status,
  created_at: product?.created_at,
  shop_name: product?.shop_name || '',
  shop_phone: product?.shop_phone || '',
  shop_address: product?.shop_address || '',
  shop_type: product?.shop_type || '',
  shop_city: product?.shop_city || '',
  category: product?.category || 'سایر',
  description: product?.description || '',
  pickup_from: product?.pickup_from || '',
  pickup_to: product?.pickup_to || ''
});


const parseCookie = (request, name) => {
  const raw = request.headers.get('Cookie') || '';
  for (const part of raw.split(';')) {
    const [key, ...rest] = part.trim().split('=');
    if (key === name) return rest.join('=').trim();
  }
  return '';
};

const SESSION_COOKIE = '__Host-NEJAT_SESSION';
const hasValidSessionCookie = (request) => /^[0-9a-f]{64}$/i.test(parseCookie(request, SESSION_COOKIE));

// Cookie-authenticated state changes must prove same-origin intent. Bearer-token
// API clients are not subject to this browser-cookie CSRF check.
const isSameOriginCookieMutation = (request) => {
  const targetOrigin = new URL(request.url).origin;
  if (String(request.headers.get('Sec-Fetch-Site') || '').toLowerCase() === 'cross-site') return false;
  const origin = request.headers.get('Origin');
  if (origin) return origin !== 'null' && origin === targetOrigin;
  const referer = request.headers.get('Referer');
  if (!referer) return false;
  try { return new URL(referer).origin === targetOrigin; } catch { return false; }
};
const authTokenFromRequest = (request) => {
  const cookieToken = parseCookie(request, SESSION_COOKIE);
  if (/^[0-9a-f]{64}$/i.test(cookieToken)) return cookieToken;
  const value = request.headers.get('Authorization') || '';
  if (!/^Bearer\s+/i.test(value)) return '';
  const token = value.replace(/^Bearer\s+/i, '').trim();
  return /^[0-9a-f]{64}$/i.test(token) ? token : '';
};

const sessionCookie = (token) => `${SESSION_COOKIE}=${token}; Max-Age=2592000; Path=/; Secure; HttpOnly; SameSite=Lax`;
const clearSessionCookie = () => `${SESSION_COOKIE}=; Max-Age=0; Path=/; Secure; HttpOnly; SameSite=Lax`;

const authResponsePayload = (request, payload) => {
  // Browser requests already receive the session through an HttpOnly cookie.
  // Do not also expose the raw bearer token to page JavaScript via response JSON.
  // Non-browser API clients without an Origin header retain legacy bearer support.
  if (!request.headers.has('Origin')) return payload;
  const { token, ...safePayload } = payload;
  return safePayload;
};

const cleanupExpiredSessions = async (env) => {
  if (!env.DB || typeof env.DB.prepare !== 'function') return;
  await env.DB.prepare('DELETE FROM sessions WHERE expires_at <= CURRENT_TIMESTAMP').run();
};

// wa.me wants country-coded digits only: a local 09… number becomes 989…, and
// anything that cannot be a phone number returns '' so callers can hide the
// feature instead of opening a broken link.
const whatsappTargetDigits = (value) => {
  const digits = String(value || '').replace(/\D/g, '');
  const normalised = digits.startsWith('0') ? '98' + digits.slice(1) : digits;
  return /^\d{10,15}$/.test(normalised) ? normalised : '';
};

// The owner's own line must never be claimable by someone who signs up first.
// Numbers listed in RESERVED_PHONES are refused unless the request carries the
// OWNER_CLAIM_CODE secret, so the protection works before any SMS provider is
// connected.
const normalisePhoneDigits = (value) => {
  const digits = String(value || '').replace(/\D/g, '');
  return digits.startsWith('0') ? '98' + digits.slice(1) : digits;
};

const reservedPhones = (env) => String(env.RESERVED_PHONES || '')
  .split(',')
  .map((entry) => normalisePhoneDigits(entry))
  .filter((entry) => /^\d{10,15}$/.test(entry));

const isReservedPhone = (env, phone) => {
  const wanted = normalisePhoneDigits(phone);
  return Boolean(wanted) && reservedPhones(env).includes(wanted);
};

const constantTimeEquals = (left, right) => {
  const a = String(left || '');
  const b = String(right || '');
  if (a.length !== b.length || !a.length) return false;
  let diff = 0;
  for (let index = 0; index < a.length; index += 1) diff |= a.charCodeAt(index) ^ b.charCodeAt(index);
  return diff === 0;
};

const mayClaimReservedPhone = (env, claimCode) => {
  const expected = String(env.OWNER_CLAIM_CODE || '');
  if (expected.length < 16) return false;
  return constantTimeEquals(String(claimCode || '').trim(), expected);
};

const getSessionUser = async (request, env) => {
  const token = authTokenFromRequest(request);
  if (!token || !env.DB || typeof env.DB.prepare !== 'function') return null;
  const row = await env.DB.prepare(
    `SELECT u.id, u.phone, u.role, u.status
     FROM sessions s JOIN users u ON u.id = s.user_id
     WHERE s.token_hash = ? AND s.expires_at > CURRENT_TIMESTAMP AND u.status = 'active'
     LIMIT 1`
  ).bind(await hashToken(token)).first();
  return row || null;
};

const SECURITY_AUDIT_RETENTION_DAYS_DEFAULT = 90;

const normalizeSecurityAuditTime = (value) => {
  const raw = String(value || '').trim();
  if (!/^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z$/.test(raw)) return null;
  const parsed = Date.parse(raw);
  if (!Number.isFinite(parsed)) return null;
  const d = new Date(parsed);
  return d.toISOString().slice(0, 19).replace('T', ' ');
};

const securityAuditRetentionDays = (env) => {
  const raw = Number(env?.SECURITY_AUDIT_RETENTION_DAYS);
  return Number.isInteger(raw) && raw >= 30 && raw <= 365 ? raw : SECURITY_AUDIT_RETENTION_DAYS_DEFAULT;
};

const cleanupSecurityAudit = async (env) => {
  if (!env.DB || typeof env.DB.prepare !== 'function') throw new Error('database_not_configured');
  const days = securityAuditRetentionDays(env);
  return env.DB.prepare(
    `DELETE FROM security_audit WHERE created_at < datetime('now', '-' || ? || ' days')`
  ).bind(days).run();
};

// Runs beside the 03:00 retention pass. Ads that outlived their window become
// 'expired', and removed ads are purged after 90 days. A failure here is logged
// and swallowed so it can never stop the retention job from reporting.
const sweepClassifieds = async (env) => {
  if (!env.DB || typeof env.DB.prepare !== 'function') return { expired: 0, purged: 0 };
  const expired = await env.DB.prepare(
    "UPDATE classified_ads SET status = 'expired', updated_at = CURRENT_TIMESTAMP WHERE status = 'active' AND expires_at <= CURRENT_TIMESTAMP"
  ).run();
  const purged = await env.DB.prepare(
    "DELETE FROM classified_ads WHERE status = 'removed' AND updated_at <= datetime('now', '-90 days')"
  ).run();
  return { expired: Number(expired?.meta?.changes || 0), purged: Number(purged?.meta?.changes || 0) };
};

const dailyMaintenance = async (env) => {
  const retention = await cleanupSecurityAudit(env);
  try {
    const swept = await sweepClassifieds(env);
    console.log(JSON.stringify({ event: 'classifieds_sweep', ok: true, ...swept }));
  } catch (error) {
    console.error(JSON.stringify({ event: 'classifieds_sweep', ok: false, error: String(error?.message || 'failed').slice(0, 120) }));
  }
  return retention;
};

const auditSecurityEvent = async (env, { userId, event, requestId }) => {
  if (!env.DB || typeof env.DB.prepare !== 'function') throw new Error('database_not_configured');
  return env.DB.prepare(
    `INSERT INTO security_audit (id, user_id, event, request_id) VALUES (?, ?, ?, ?)`
  ).bind(crypto.randomUUID(), userId, event, requestId).run();
};

const makeOrderCursor = async (token, payload) => {
  const body = JSON.stringify(payload);
  const sessionBinding = await hashToken(token);
  const signature = await sha256Hex(`${sessionBinding}.${body}`);
  return `${base64urlEncode(body)}.${signature}`;
};

const parseOrderCursor = async (token, cursor) => {
  try {
    if (!/^[A-Za-z0-9_-]+\.[0-9a-f]{64}$/i.test(cursor) || cursor.length > 1024) return null;
    const dot = cursor.lastIndexOf('.');
    const encoded = cursor.slice(0, dot);
    const signature = cursor.slice(dot + 1).toLowerCase();
    const body = new TextDecoder().decode(base64urlDecode(encoded));
    const expected = await sha256Hex(`${await hashToken(token)}.${body}`);
    if (signature !== expected) return null;
    const payload = JSON.parse(body);
    if (!payload || payload.v !== 1 || typeof payload.user_id !== 'string' || typeof payload.created_at !== 'string' || typeof payload.id !== 'string') return null;
    if (!Number.isInteger(payload.limit) || payload.limit < 1 || payload.limit > 50) return null;
    if (!Number.isInteger(payload.exp) || payload.exp < Math.floor(Date.now() / 1000)) return null;
    return payload;
  } catch { return null; }
};

const productCursorSecret = (env) => String(env?.CURSOR_SECRET || '');
const configurationError = (env) => {
  if (String(env?.ENVIRONMENT || '').trim().toLowerCase() !== 'production') return null;
  const secret = productCursorSecret(env);
  if (secret.length < 32) return 'cursor_secret_not_configured';
  if (allowedOrigins(env).length === 0) return 'allowed_origins_not_configured';
  return null;
};
const makeDeliveryCode = async (env, orderId) => {
  const secret = String(env?.CURSOR_SECRET || '');
  if (secret.length < 32) throw new Error('delivery_code_secret_not_configured');
  const digest = await hmacSha256Hex(secret, `order-delivery:v1:${orderId}`);
  return String(Number.parseInt(digest.slice(0, 8), 16) % 100000000).padStart(8, '0');
};
const hashDeliveryCode = async (env, code) => {
  const secret = String(env?.CURSOR_SECRET || '');
  if (secret.length < 32) throw new Error('delivery_code_secret_not_configured');
  return hmacSha256Hex(secret, `order-delivery-code:v1:${code}`);
};

const makeProductCursor = async (env, payload) => {
  const secret = productCursorSecret(env);
  if (!secret) return null;
  const body = JSON.stringify(payload);
  const signature = await hmacSha256Hex(secret, body);
  return `${base64urlEncode(body)}.${signature}`;
};
const makeAuditCursor = async (env, payload) => {
  const secret = productCursorSecret(env);
  if (!secret) return null;
  const body = JSON.stringify(payload);
  const signature = await hmacSha256Hex(secret, body);
  return `${base64urlEncode(body)}.${signature}`;
};
const makeSecurityAuditCursor = async (env, payload) => {
  const secret = productCursorSecret(env);
  if (!secret) return null;
  const body = JSON.stringify(payload);
  const signature = await hmacSha256Hex(secret, body);
  return `${base64urlEncode(body)}.${signature}`;
};
const parseSecurityAuditCursor = async (env, cursor) => {
  try {
    const secret = productCursorSecret(env);
    if (!secret || !/^[A-Za-z0-9_-]+\.[0-9a-f]{64}$/i.test(cursor) || cursor.length > 1024) return null;
    const dot = cursor.lastIndexOf('.');
    const encoded = cursor.slice(0, dot);
    const signatureHex = cursor.slice(dot + 1);
    const body = new TextDecoder().decode(base64urlDecode(encoded));
    const { key, data } = await hmacSha256(secret, body);
    const signatureBytes = new Uint8Array(signatureHex.match(/../g).map(x => parseInt(x, 16)));
    if (!await crypto.subtle.verify('HMAC', key, signatureBytes, data)) return null;
    const payload = JSON.parse(body);
    if (!payload || payload.v !== 1 || payload.scope !== 'security-audit' || typeof payload.user_id !== 'string' || typeof payload.created_at !== 'string' || typeof payload.id !== 'string') return null;
    if (!Number.isInteger(payload.limit) || payload.limit < 1 || payload.limit > 50) return null;
    if (!Number.isInteger(payload.exp) || payload.exp < Math.floor(Date.now() / 1000)) return null;
    return payload;
  } catch { return null; }
};
const makeAdminOrdersCursor = async (env, payload) => {
  const secret = productCursorSecret(env);
  if (!secret) return null;
  const body = JSON.stringify(payload);
  const signature = await hmacSha256Hex(secret, body);
  return `${base64urlEncode(body)}.${signature}`;
};
const parseAdminOrdersCursor = async (env, cursor) => {
  try {
    const secret = productCursorSecret(env);
    if (!secret || !/^[A-Za-z0-9_-]+\.[0-9a-f]{64}$/i.test(cursor) || cursor.length > 1024) return null;
    const dot = cursor.lastIndexOf('.');
    const encoded = cursor.slice(0, dot);
    const signatureHex = cursor.slice(dot + 1);
    const body = new TextDecoder().decode(base64urlDecode(encoded));
    const { key, data } = await hmacSha256(secret, body);
    const signatureBytes = new Uint8Array(signatureHex.match(/../g).map(x => parseInt(x, 16)));
    const validSignature = await crypto.subtle.verify('HMAC', key, signatureBytes, data);
    if (!validSignature) return null;
    const payload = JSON.parse(body);
    if (!payload || payload.v !== 1 || payload.scope !== 'admin-orders' || typeof payload.status !== 'string' || typeof payload.created_at !== 'string' || typeof payload.id !== 'string') return null;
    if (!Number.isInteger(payload.limit) || payload.limit < 1 || payload.limit > 50) return null;
    if (!Number.isInteger(payload.exp) || payload.exp < Math.floor(Date.now() / 1000)) return null;
    return payload;
  } catch { return null; }
};

const parseAuditCursor = async (env, cursor) => {
  try {
    const secret = productCursorSecret(env);
    if (!secret || !/^[A-Za-z0-9_-]+\.[0-9a-f]{64}$/i.test(cursor) || cursor.length > 1024) return null;
    const dot = cursor.lastIndexOf('.');
    const encoded = cursor.slice(0, dot);
    const signatureHex = cursor.slice(dot + 1);
    const body = new TextDecoder().decode(base64urlDecode(encoded));
    const { key, data } = await hmacSha256(secret, body);
    const signatureBytes = new Uint8Array(signatureHex.match(/../g).map(x => parseInt(x, 16)));
    const validSignature = await crypto.subtle.verify('HMAC', key, signatureBytes, data);
    if (!validSignature) return null;
    const payload = JSON.parse(body);
    if (!payload || payload.v !== 1 || payload.scope !== 'order-status-history' || typeof payload.admin_user_id !== 'string' || typeof payload.order_id !== 'string' || typeof payload.created_at !== 'string' || !Number.isInteger(payload.id)) return null;
    if (!Number.isInteger(payload.limit) || payload.limit < 1 || payload.limit > 50) return null;
    if (!Number.isInteger(payload.exp) || payload.exp < Math.floor(Date.now() / 1000)) return null;
    return payload;
  } catch { return null; }
};

const parsePaymentAuditCursor = async (env, cursor) => {
  try {
    const secret = productCursorSecret(env);
    if (!secret || !/^[A-Za-z0-9_-]+\.[0-9a-f]{64}$/i.test(cursor) || cursor.length > 1024) return null;
    const dot = cursor.lastIndexOf('.');
    const encoded = cursor.slice(0, dot);
    const signatureHex = cursor.slice(dot + 1);
    const body = new TextDecoder().decode(base64urlDecode(encoded));
    const { key, data } = await hmacSha256(secret, body);
    const signatureBytes = new Uint8Array(signatureHex.match(/../g).map(x => parseInt(x, 16)));
    if (!await crypto.subtle.verify('HMAC', key, signatureBytes, data)) return null;
    const payload = JSON.parse(body);
    if (!payload || payload.v !== 1 || payload.scope !== 'payment-status-history' || typeof payload.admin_user_id !== 'string' || typeof payload.order_id !== 'string' || typeof payload.payment_id !== 'string' || typeof payload.created_at !== 'string' || !Number.isInteger(payload.id)) return null;
    if (!Number.isInteger(payload.limit) || payload.limit < 1 || payload.limit > 50) return null;
    if (!Number.isInteger(payload.exp) || payload.exp < Math.floor(Date.now() / 1000)) return null;
    return payload;
  } catch { return null; }
};

const parseProductCursor = async (env, cursor) => {
  try {
    const secret = productCursorSecret(env);
    if (!secret || !/^[A-Za-z0-9_-]+\.[0-9a-f]{64}$/i.test(cursor) || cursor.length > 1024) return null;
    const dot = cursor.lastIndexOf('.');
    const encoded = cursor.slice(0, dot);
    const signatureHex = cursor.slice(dot + 1);
    const body = new TextDecoder().decode(base64urlDecode(encoded));
    const { key, data } = await hmacSha256(secret, body);
    const signatureBytes = new Uint8Array(signatureHex.match(/../g).map(x => parseInt(x, 16)));
    const validSignature = await crypto.subtle.verify('HMAC', key, signatureBytes, data);
    if (!validSignature) return null;
    const payload = JSON.parse(body);
    if (!payload || payload.v !== 3 || payload.scope !== 'active-in-stock' || typeof payload.created_at !== 'string' || typeof payload.id !== 'string') return null;
    if (!Number.isInteger(payload.limit) || payload.limit < 1 || payload.limit > 100) return null;
    if (!Number.isInteger(payload.exp) || payload.exp < Math.floor(Date.now() / 1000)) return null;
    return payload;
  } catch { return null; }
};

const normalizePhone = (value) => {
  let phone = String(value ?? '').trim().replace(/[۰-۹]/g, (digit) => String(digit.charCodeAt(0) - 0x06f0))
    .replace(/[٠-٩]/g, (digit) => String(digit.charCodeAt(0) - 0x0660))
    .replace(/[\s().-]/g, '');
  if (phone.startsWith('0098')) phone = '+98' + phone.slice(4);
  if (/^\+98[0-9]{10}$/.test(phone) && phone[3] === '9') phone = '0' + phone.slice(3);
  return /^\+?[0-9]{8,15}$/.test(phone) ? phone : '';
};
const validPhone = (phone) => !!normalizePhone(phone);
const phoneLookupCandidates = (phone) => {
  const normalized = normalizePhone(phone);
  if (!normalized) return [];
  const candidates = [normalized];
  if (/^09[0-9]{9}$/.test(normalized)) {
    const international = '+98' + normalized.slice(1);
    candidates.push(international, '0098' + normalized.slice(1), '98' + normalized.slice(1));
  }
  return [...new Set(candidates)];
};
const findUsersByPhone = async (db, phone, fields = 'id, phone, role, password_hash, status') => {
  const candidates = phoneLookupCandidates(phone);
  if (!candidates.length) return [];
  const placeholders = candidates.map(() => '?').join(', ');
  const sql = 'SELECT ' + fields + ' FROM users WHERE phone IN (' + placeholders + ')';
  const result = await db.prepare(sql).bind(...candidates).all();
  return result?.results || [];
};

const normalizeRecoveryCode = (value) => String(value || '').replace(/[\s-]/g, '').toLowerCase();
const recoveryCodeDigest = (secret, userId, code) => hmacSha256Hex(secret, `password-recovery-v1:${userId}:${normalizeRecoveryCode(code)}`);
const createRecoveryCodeSet = async (secret, userId) => {
  const codes = [];
  for (let i = 0; i < 10; i += 1) {
    const raw = randomHex(16);
    const code = raw.match(/.{1,8}/g).join('-');
    codes.push({ code, codeHash: await recoveryCodeDigest(secret, userId, raw) });
  }
  return codes;
};

// Lightweight per-isolate rate limiter. This is a first defense only; production
// should additionally use Cloudflare WAF/Rate Limiting for durable edge enforcement.
const rateBuckets = new Map();
const RATE_WINDOW_MS = 60_000;
// Opportunistic D1 cleanup is throttled per isolate and bounded per run to avoid
// turning every login/register request into an unbounded table-wide DELETE.
const AUTH_RATE_LIMIT_CLEANUP_INTERVAL_SECONDS = 300;
const AUTH_RATE_LIMIT_CLEANUP_BATCH_SIZE = 500;
let lastAuthRateLimitCleanupAt = 0;
const MAX_RATE_BUCKETS = 10_000;
const SOCIAL_NOTIFICATION_KINDS = ['follow','follow_request','like','comment','reply','comment_like','mention'];
const RATE_LIMITS = { register: 5, login: 10, changePassword: 5, recoveryCodes: 3, passwordRecovery: 5, securityRead: 60, orderWrite: 20, adminOrderWrite: 20, adminPaymentWrite: 20, adminDbStatsRead: 30, adminOrderListRead: 60, adminOrderAuditRead: 60, adminPaymentAuditRead: 60, adminAdvertisingTariffRead: 60, adminAdvertisingTariffWrite: 10, sessionRead: 60, sessionRevoke: 20, logout: 20, logoutAll: 5, logoutOthers: 5, cartWrite: 60, couponValidate: 10, socialPost: 20, socialEdit: 20, socialLike: 120, socialComment: 30, socialSave: 60, socialFollow: 40, socialReport: 20, socialPreferences: 30, socialPin: 30, socialBlock: 30, socialAvatar: 20, sellerCouponRead: 60, sellerCouponWrite: 10, adminCouponRead: 60, adminClassifiedRead: 60, adminClassifiedWrite: 30, classifiedReport: 20 };
// Behind Cloudflare, CF-Connecting-IP is the authoritative client address.
// X-Forwarded-For remains only as a local/test fallback.
const clientKey = (request) => request.headers.get('CF-Connecting-IP') || request.headers.get('x-forwarded-for')?.split(',')[0]?.trim() || 'unknown';
// A page of a follower list has a bounded size, but the list itself has no
// ceiling: the cursor is the last row already seen, so row two million is one
// more request away instead of being cut off by OFFSET cost or a hard LIMIT.
const buildSocialFtsQuery = (raw) => String(raw || '').split(/\s+/).filter(Boolean)
  .map((term) => term.replace(/["*^:()\-]/g, '')).filter((term) => /[\p{L}\p{N}]/u.test(term))
  .slice(0, 6).map((term) => `"${term}"*`).join(' ');
const parseSocialCursor = (value) => {
  const raw = String(value || '');
  if (!raw) return { createdAt: '', id: '' };
  let decoded = raw; try { decoded = decodeURIComponent(raw); } catch {}
  if (decoded.length > 100 || !/^[0-9A-Za-z: .\-]{1,32}\|[^|]{1,64}$/.test(decoded)) return null;
  const [createdAt, id] = decoded.split('|');
  return { createdAt, id };
};

const rateLimit = (request, bucket, limit, requestId = '') => {
  const now = Date.now();
  // Remove expired buckets so a long-lived isolate cannot retain stale IP keys forever.
  for (const [key, value] of rateBuckets) {
    if (now - value.start >= RATE_WINDOW_MS) rateBuckets.delete(key);
  }
  const key = `${bucket}:${clientKey(request)}`;
  if (!rateBuckets.has(key) && rateBuckets.size >= MAX_RATE_BUCKETS) {
    // Keep the in-isolate guard bounded. Durable edge rate limiting belongs in Cloudflare WAF/Rate Limiting.
    const oldest = rateBuckets.keys().next().value;
    if (oldest !== undefined) rateBuckets.delete(oldest);
  }
  const current = rateBuckets.get(key);
  if (!current || now - current.start >= RATE_WINDOW_MS) {
    rateBuckets.set(key, { start: now, count: 1 });
    return null;
  }
  current.count += 1;
  if (current.count > limit) {
    const retryAfter = Math.max(1, Math.ceil((RATE_WINDOW_MS - (now - current.start)) / 1000));
    return jsonResponse({ ok: false, error: 'rate_limited' }, 429, { 'Retry-After': String(retryAfter), ...(requestId ? { 'X-Request-ID': requestId } : {}) });
  }
  return null;
};

// Shared D1-backed limiter for authentication. Only keyed HMAC digests are persisted;
// the source IP and phone identifier never enter the database or application logs.
const authRateLimit = async (env, request, bucket, phone, ipLimit, phoneLimit, requestId = '') => {
  if (!env?.DB || typeof env.DB.prepare !== 'function' || String(env.CURSOR_SECRET || '').length < 32) {
    return jsonResponse({ ok: false, error: 'authentication_rate_limit_unavailable' }, 503, requestId ? { 'X-Request-ID': requestId } : {});
  }
  const now = Math.floor(Date.now() / 1000);
  const windowStart = Math.floor(now / 60) * 60;
  const expiresAt = windowStart + 180;
  const ip = request.headers.get('CF-Connecting-IP') || request.headers.get('x-forwarded-for')?.split(',')[0]?.trim() || 'unknown';
  const checks = [
    { scope: 'ip', value: ip, limit: ipLimit },
    { scope: 'phone', value: String(phone || '').trim(), limit: phoneLimit }
  ];
  let failureStage = 'expired_row_cleanup';
  try {
    // Reclaim expired digest rows periodically, in bounded batches. Set the
    // timestamp before awaiting D1 so concurrent requests in this isolate do not
    // all launch the same maintenance query.
    if (now - lastAuthRateLimitCleanupAt >= AUTH_RATE_LIMIT_CLEANUP_INTERVAL_SECONDS) {
      lastAuthRateLimitCleanupAt = now;
      await env.DB.prepare(
        `DELETE FROM auth_rate_limits
         WHERE (bucket, key_hash) IN (
           SELECT bucket, key_hash FROM auth_rate_limits
           WHERE expires_at <= ?
           ORDER BY expires_at ASC
           LIMIT ?
         )`
      ).bind(now, AUTH_RATE_LIMIT_CLEANUP_BATCH_SIZE).run();
    }
    failureStage = 'counter_upsert';
    for (const check of checks) {
      const keyHash = await hmacSha256Hex(env.CURSOR_SECRET, `auth-rate-limit:v1:${bucket}:${check.scope}:${check.value}`);
      const row = await env.DB.prepare(
        `INSERT INTO auth_rate_limits (bucket, key_hash, window_start, request_count, expires_at)
         VALUES (?, ?, ?, 1, ?)
         ON CONFLICT(bucket, key_hash) DO UPDATE SET
           window_start = excluded.window_start,
           request_count = CASE
             WHEN auth_rate_limits.window_start = excluded.window_start THEN auth_rate_limits.request_count + 1
             ELSE 1
           END,
           expires_at = excluded.expires_at
         RETURNING request_count, window_start`
      ).bind(bucket, keyHash, windowStart, expiresAt).first();
      if (!row) return jsonResponse({ ok: false, error: 'authentication_rate_limit_unavailable' }, 503, requestId ? { 'X-Request-ID': requestId } : {});
      if (Number(row.request_count) > check.limit) {
        const retryAfter = Math.max(1, Number(row.window_start) + 60 - now);
        return jsonResponse({ ok: false, error: 'rate_limited' }, 429, { 'Retry-After': String(retryAfter), ...(requestId ? { 'X-Request-ID': requestId } : {}) });
      }
    }
  } catch (error) {
    // Log only a controlled stage and error class; never log phone, IP, digests,
    // SQL parameters, or raw exception messages.
    const errorName = /^[A-Za-z][A-Za-z0-9]{0,40}$/.test(String(error?.name || '')) ? String(error.name) : 'Error';
    console.error(JSON.stringify({
      event: 'auth_rate_limit_failed',
      request_id: requestId,
      stage: failureStage,
      error_name: errorName
    }));
    // Fail closed with a stable API response if D1 or digest operations fail.
    return jsonResponse({ ok: false, error: 'authentication_rate_limit_unavailable' }, 503, requestId ? { 'X-Request-ID': requestId } : {});
  }
  return null;
};

const utf8ByteLength = (value) => new TextEncoder().encode(String(value ?? '')).byteLength;

const jsonBody = async (request, maxBytes = 16 * 1024) => {
  const contentLengthHeader = request.headers.get('Content-Length');
  if (contentLengthHeader !== null && (!/^\d+$/.test(contentLengthHeader.trim()) || Number(contentLengthHeader) > maxBytes)) {
    throw Object.assign(new Error('body_too_large'), { code: 'body_too_large' });
  }
  const raw = await request.text();
  if (!raw) throw Object.assign(new Error('invalid_json'), { code: 'invalid_json' });
  if (utf8ByteLength(raw) > maxBytes) throw Object.assign(new Error('body_too_large'), { code: 'body_too_large' });
  let parsed;
  try { parsed = JSON.parse(raw); } catch { throw Object.assign(new Error('invalid_json'), { code: 'invalid_json' }); }
  if (!parsed || Array.isArray(parsed) || typeof parsed !== 'object') {
    throw Object.assign(new Error('invalid_json'), { code: 'invalid_json' });
  }
  return parsed;
};

// A tab can outlive a deploy. The signature of the served index.html lets the
// page compare itself against what the server currently ships.
let PAGE_SIGNATURE_CACHE = '';
let PAGE_SIGNATURE_TRIED = false;
const pageSignature = async (env, request) => {
  if (PAGE_SIGNATURE_TRIED) return PAGE_SIGNATURE_CACHE;
  PAGE_SIGNATURE_TRIED = true;
  try {
    const assetUrl = new URL('/index.html', request.url).toString();
    const response = await env.ASSETS.fetch(new Request(assetUrl, { headers: { Accept: 'text/html' } }));
    if (!response.ok) return '';
    const html = await response.text();
    const parts = [];
    const block = /<script(?![^>]*\bsrc=)[^>]*>([\s\S]*?)<\/script>/g;
    let match;
    while ((match = block.exec(html)) !== null) parts.push(match[1]);
    const digest = await crypto.subtle.digest('SHA-256', new TextEncoder().encode(parts.join('\u0000')));
    PAGE_SIGNATURE_CACHE = Array.from(new Uint8Array(digest)).slice(0, 6).map((b) => b.toString(16).padStart(2, '0')).join('');
  } catch {
    PAGE_SIGNATURE_CACHE = '';
  }
  return PAGE_SIGNATURE_CACHE;
};

const parseBody = async (request, maxBytes) => {
  try { return { body: await jsonBody(request, maxBytes) }; }
  catch (error) { return { error }; }
};

const requireJsonContentType = (request) => {
  const type = request.headers.get('Content-Type') || '';
  return type.toLowerCase().startsWith('application/json');
};

// Best-effort: a notification must never fail the action that caused it, and an
// unread duplicate of the same event would only spam the bell.
async function notifySocial(env, { userId, actorUserId, kind, postId = null, commentId = null, note = null }) {
  if (!userId || !actorUserId || userId === actorUserId) return false;
  try {
    const blocked = await env.DB.prepare("SELECT 1 AS x FROM user_blocks WHERE (blocker_user_id=? AND blocked_user_id=?) OR (blocker_user_id=? AND blocked_user_id=?) LIMIT 1")
      .bind(userId, actorUserId, actorUserId, userId).first();
    if (blocked) return false;
    const muted = await env.DB.prepare("SELECT 1 AS x FROM notification_mutes WHERE user_id=? AND kind=?").bind(userId, kind).first();
    if (muted) return false;
    const result = await env.DB.prepare(
      "INSERT INTO notifications (id,user_id,actor_user_id,kind,post_id,comment_id,note) " +
      "SELECT ?,?,?,?,?,?,? WHERE NOT EXISTS (SELECT 1 FROM notifications WHERE user_id=? AND actor_user_id=? AND kind=? AND COALESCE(post_id,'')=COALESCE(?,'') AND COALESCE(note,'')=COALESCE(?,'') AND is_read=0)"
    ).bind(crypto.randomUUID(), userId, actorUserId, kind, postId, commentId, note, userId, actorUserId, kind, postId, note).run();
    return Number(result?.meta?.changes || 0) === 1;
  } catch { return false; }
}

// The author hears the decision, reason and all. This never becomes a mute
// option: a removed post is not a notification a reader may switch off.
async function notifyModeration(env, { userId, adminId, postId, note }) {
  return notifySocial(env, { userId, actorUserId: adminId, kind: 'moderation', postId, note });
}

// A mention is @ plus the account id: display names repeat and carry spaces, so
// matching a name would notify the wrong people. Best-effort, never blocking.
async function notifyMentions(env, { actorUserId, postId = null, commentId = null, content }) {
  try {
    const tokens = [...String(content || '').matchAll(/@([A-Za-z0-9_.-]{3,40})/g)].map((m) => m[1]);
    const unique = [...new Set(tokens)].filter((id) => id !== actorUserId).slice(0, 5);
    let sent = 0;
    for (const id of unique) {
      const exists = await env.DB.prepare("SELECT 1 AS x FROM users WHERE id=? AND status='active'").bind(id).first();
      if (exists && await notifySocial(env, { userId: id, actorUserId, kind: 'mention', postId, commentId })) sent += 1;
    }
    return sent;
  } catch { return 0; }
}

export default {
  async scheduled(event, env) {
    const startedAt = Date.now();
    const scheduledTime = Number(event?.scheduledTime) || Date.now();
    try {
      const result = await runGuardian(env, { scheduledTime, cleanupSecurityAudit: dailyMaintenance });
      console.log(JSON.stringify({
        event: 'guardian', ok: true, job: result.job, status: result.status,
        ...(result.deleted !== undefined ? { deleted: result.deleted } : {}),
        ...(result.scanned !== undefined ? { scanned: result.scanned, alerted: result.alerted } : {}),
        duration_ms: Date.now() - startedAt
      }));
    } catch (error) {
      const errorCode = error && typeof error === 'object' && typeof error.code === 'string' && /^[a-z0-9_]{1,64}$/.test(error.code) ? error.code : 'guardian_failed';
      console.error(JSON.stringify({ event: 'guardian', ok: false, error: errorCode, duration_ms: Date.now() - startedAt }));
      throw error;
    }
  },

  async fetch(request, env) {
    const url = new URL(request.url);
    const configError = configurationError(env);
    const suppliedRequestId = request.headers.get('X-Request-ID') || '';
    const requestId = validRequestId(suppliedRequestId) ? suppliedRequestId : makeRequestId();
    const respond = (body, status = 200, extra = {}) => {
      const headers = corsHeaders(request, env, { 'X-Request-ID': requestId, ...extra });
      return Response.json(body, { status, headers });
    };
    const methodNotAllowed = (allow) => respond({ ok: false, error: 'method_not_allowed' }, 405, { Allow: allow });

    // PWA assets are served through the Worker so their Content-Type is explicit
    // - the assets layer labels the manifest application/json - and so sw.js is
    // never cached, because a stale worker would pin clients to an old shell.
    if ((url.pathname === '/manifest.json' || url.pathname === '/sw.js') && (request.method === 'GET' || request.method === 'HEAD')) {
      if (!env.ASSETS || typeof env.ASSETS.fetch !== 'function') return respond({ ok: false, error: 'asset_not_available' }, 503);
      const asset = await env.ASSETS.fetch(request);
      if (!asset.ok) return respond({ ok: false, error: 'asset_not_found' }, 404);
      const headers = new Headers(asset.headers);
      headers.set('Content-Type', url.pathname === '/manifest.json' ? 'application/manifest+json; charset=utf-8' : 'application/javascript; charset=utf-8');
      headers.set('Cache-Control', 'no-cache');
      headers.set('X-Request-ID', requestId);
      return new Response(request.method === 'HEAD' ? null : asset.body, { status: 200, headers });
    }
    // The social feed is a tab inside the single-page app, not a page of its own:
    // v212 linked to /social/ and that path has never existed, so every visit got
    // a 404. Old bookmarks and external links are redirected to the tab instead.
    if (url.pathname === '/social' || url.pathname === '/social/') {
      if (request.method !== 'GET' && request.method !== 'HEAD') return methodNotAllowed('GET, HEAD');
      return new Response(null, { status: 308, headers: apiHeaders({ Location: '/#social', 'Cache-Control': 'public, max-age=3600', 'X-Request-ID': requestId }) });
    }
    if (configError && !((url.pathname === '/api/health' || url.pathname === '/api/version' || url.pathname === '/api/health/config' || url.pathname === '/api/db/stats') && (request.method === 'GET' || request.method === 'HEAD' || request.method === 'OPTIONS'))) {
      return respond({ ok: false, error: 'configuration_not_ready' }, 503);
    }

    try {
      const monitoringResponse = await handleMonitoringRoutes(request, env, {
        respond, getSessionUser, requestId, rateLimit, limit: 30
      });
      if (monitoringResponse) return monitoringResponse;

    // Reject cross-origin state changes whenever browser authentication uses the
    // HttpOnly session cookie. Authorization: Bearer integrations remain supported.
    if (
      ['POST', 'PUT', 'PATCH', 'DELETE'].includes(request.method) &&
      hasValidSessionCookie(request) &&
      !isSameOriginCookieMutation(request)
    ) {
      return respond({ ok: false, error: 'csrf_origin_rejected' }, 403);
    }



    if (url.pathname.startsWith('/api/auth/') && request.method === 'OPTIONS') {
      return corsPreflight(request, env, 'GET, POST, OPTIONS', 'Content-Type, Authorization, Idempotency-Key', requestId);
    }

    if (url.pathname === '/api/auth/register' && request.method === 'POST') {
      const limited = rateLimit(request, 'register', RATE_LIMITS.register, requestId);
      if (limited) return limited;
      if (!requireJsonContentType(request)) return respond({ ok: false, error: 'content_type_required' }, 415);
      if (!env.DB || typeof env.DB.prepare !== 'function') return respond({ ok: false, error: 'database_not_configured' }, 503);
      let body;
      const parsed = await parseBody(request, 8 * 1024);
      if (parsed.error) return respond({ ok: false, error: parsed.error.code || 'invalid_json' }, parsed.error.code === 'body_too_large' ? 413 : 400);
      body = parsed.body;
      const phone = normalizePhone(body?.phone);
      const password = String(body?.password || '');
      if (utf8ByteLength(phone) > 32 || !validPhone(phone)) return respond({ ok: false, error: 'invalid_phone' }, 400);
      if (utf8ByteLength(password) > 128 || password.length < 8 || password.length > 128) return respond({ ok: false, error: 'invalid_password' }, 400);
      // Checked before the uniqueness lookup so the answer for a reserved line
      // does not depend on whether an account already exists on it.
      if (isReservedPhone(env, phone) && !mayClaimReservedPhone(env, body?.claim_code)) {
        return respond({ ok: false, error: 'phone_reserved', hint: 'owner_claim_code_required' }, 403);
      }
      const durableLimit = await authRateLimit(env, request, 'register', phone, RATE_LIMITS.register, RATE_LIMITS.register, requestId);
      if (durableLimit) return durableLimit;
      let registerFailureStage = 'existing_user_lookup';
      try {
        const existing = await findUsersByPhone(env.DB, phone, 'id');
        if (existing.length) return respond({ ok: false, error: 'phone_already_registered' }, 409);
        const userId = crypto.randomUUID();
        registerFailureStage = 'password_hash';
        const passwordHash = await hashPassword(password);
        registerFailureStage = 'expired_session_cleanup';
        await cleanupExpiredSessions(env);
        const token = randomHex(32);
        registerFailureStage = 'session_token_hash';
        const tokenHash = await hashToken(token);
        const sessionId = crypto.randomUUID();
        // Public registration always creates a customer; account, session and audit are atomic.
        registerFailureStage = 'atomic_user_session_audit_batch';
        await env.DB.batch([
          env.DB.prepare(`INSERT INTO users (id, phone, role, password_hash, status) VALUES (?, ?, 'customer', ?, 'active')`).bind(userId, phone, passwordHash),
          env.DB.prepare(`INSERT INTO sessions (id, user_id, token_hash, expires_at) VALUES (?, ?, ?, datetime('now', '+30 days'))`).bind(sessionId, userId, tokenHash),
          env.DB.prepare(`INSERT INTO security_audit (id, user_id, event, request_id, session_id) VALUES (?, ?, ?, ?, ?)`).bind(crypto.randomUUID(), userId, 'login_success', requestId, sessionId)
        ]);
        // A newly created account has exactly one session, so a post-commit
        // per-user session-cap DELETE is unnecessary. Do not let optional cleanup
        // turn an already committed registration into a false 503 response.
        registerFailureStage = 'registration_response';
        return respond(authResponsePayload(request, { ok: true, token, expires_in: 2592000, user: { id: userId, phone, role: 'customer' } }), 201, { 'Set-Cookie': sessionCookie(token) });
      } catch (error) {
        const errorName = /^[A-Za-z][A-Za-z0-9]{0,40}$/.test(String(error?.name || '')) ? String(error.name) : 'Error';
        // Never log phone, password, SQL parameters, token, or raw exception messages.
        const cryptoOperation = ['import_key', 'derive_bits'].includes(error?.passwordCryptoOperation)
          ? error.passwordCryptoOperation
          : null;
        console.error(JSON.stringify({
          event: 'auth_register_failed',
          request_id: requestId,
          stage: registerFailureStage,
          error_name: errorName,
          ...(cryptoOperation ? { crypto_operation: cryptoOperation } : {}),
          ...(error?.runtimeErrorName ? { runtime_error_name: error.runtimeErrorName } : {})
        }));
        if (error?.passwordHashError) return respond({ ok: false, error: 'password_hash_unsupported' }, 500);
        return respond({ ok: false, error: 'database_query_failed' }, 503);
      }
    }

    if (url.pathname === '/api/auth/login' && request.method === 'POST') {
      const limited = rateLimit(request, 'login', RATE_LIMITS.login, requestId);
      if (limited) return limited;
      if (!requireJsonContentType(request)) return respond({ ok: false, error: 'content_type_required' }, 415);
      if (!env.DB || typeof env.DB.prepare !== 'function') return respond({ ok: false, error: 'database_not_configured' }, 503);
      let body;
      const parsed = await parseBody(request, 8 * 1024);
      if (parsed.error) return respond({ ok: false, error: parsed.error.code || 'invalid_json' }, parsed.error.code === 'body_too_large' ? 413 : 400);
      body = parsed.body;
      const phone = normalizePhone(body?.phone);
      const password = String(body?.password || '');
      if (utf8ByteLength(phone) > 32 || !validPhone(phone) || utf8ByteLength(password) > 128 || !password) return respond({ ok: false, error: 'invalid_credentials' }, 401);
      const durableLimit = await authRateLimit(env, request, 'login', phone, RATE_LIMITS.login, 5, requestId);
      if (durableLimit) return durableLimit;
      let loginFailureStage = 'user_lookup';
      try {
        const matchingUsers = await findUsersByPhone(env.DB, phone);
        let user = null;
        loginFailureStage = 'password_verification';
        for (const candidate of matchingUsers) {
          if (candidate.status === 'active' && await verifyPassword(password, candidate.password_hash)) {
            user = candidate;
            break;
          }
        }
        // Keep unknown-account and wrong-password responses indistinguishable;
        // never log credential failures or account-existence information.
        if (!user) return respond({ ok: false, error: 'invalid_credentials' }, 401);
        // The password is known-good at this point, so a stale work factor can be
        // upgraded. A failed upgrade must not turn a valid login into an error.
        if (needsRehash(parsePasswordHash(user.password_hash))) {
          try {
            const upgradedHash = await hashPassword(password);
            await env.DB.prepare('UPDATE users SET password_hash = ? WHERE id = ?').bind(upgradedHash, user.id).run();
          } catch (error) {
            const errorName = /^[A-Za-z][A-Za-z0-9]{0,40}$/.test(String(error?.name || '')) ? String(error.name) : 'Error';
            console.error(JSON.stringify({ event: 'password_rehash_failed', request_id: requestId, error_name: errorName }));
          }
        }
        loginFailureStage = 'expired_session_cleanup';
        await cleanupExpiredSessions(env);
        const token = randomHex(32);
        loginFailureStage = 'session_token_hash';
        const tokenHash = await hashToken(token);
        const sessionId = crypto.randomUUID();
        loginFailureStage = 'session_and_audit_batch';
        await env.DB.batch([
          env.DB.prepare(
            `INSERT INTO sessions (id, user_id, token_hash, expires_at) VALUES (?, ?, ?, datetime('now', '+30 days'))`
          ).bind(sessionId, user.id, tokenHash),
          env.DB.prepare(
            `INSERT INTO security_audit (id, user_id, event, request_id, session_id) VALUES (?, ?, ?, ?, ?)`
          ).bind(crypto.randomUUID(), user.id, 'login_success', requestId, sessionId)
        ]);
        // The D1 insert trigger enforces the five-session cap atomically.
        // Avoid a redundant post-commit write turning a successful login into 503.
        loginFailureStage = 'login_response';
        return respond(authResponsePayload(request, { ok: true, token, expires_in: 2592000, user: { id: user.id, phone: user.phone, role: user.role } }), 200, { 'Set-Cookie': sessionCookie(token) });
      } catch (error) {
        const errorName = /^[A-Za-z][A-Za-z0-9]{0,40}$/.test(String(error?.name || '')) ? String(error.name) : 'Error';
        // Never log phone, password, SQL parameters, token, or raw exception messages.
        console.error(JSON.stringify({ event: 'auth_login_failed', request_id: requestId, stage: loginFailureStage, error_name: errorName }));
        if (error?.passwordHashError) return respond({ ok: false, error: 'password_hash_unsupported' }, 500);
        return respond({ ok: false, error: 'database_query_failed' }, 503);
      }
    }

    if (url.pathname === '/api/auth/change-password' && request.method === 'POST') {
      const limited = rateLimit(request, 'changePassword', RATE_LIMITS.changePassword, requestId);
      if (limited) return limited;
      if (!requireJsonContentType(request)) return respond({ ok: false, error: 'content_type_required' }, 415);
      if (!env.DB || typeof env.DB.prepare !== 'function' || typeof env.DB.batch !== 'function') return respond({ ok: false, error: 'database_not_configured' }, 503);
      const token = authTokenFromRequest(request);
      if (!token) return respond({ ok: false, error: 'unauthorized' }, 401);
      const parsed = await parseBody(request, 8 * 1024);
      if (parsed.error) return respond({ ok: false, error: parsed.error.code || 'invalid_json' }, parsed.error.code === 'body_too_large' ? 413 : 400);
      const currentPassword = String(parsed.body?.current_password || '');
      const newPassword = String(parsed.body?.new_password || '');
      if (utf8ByteLength(currentPassword) > 128 || utf8ByteLength(newPassword) > 128 || newPassword.length < 8 || newPassword.length > 128 || !currentPassword) {
        return respond({ ok: false, error: 'invalid_password' }, 400);
      }
      try {
        const user = await getSessionUser(request, env);
        if (!user) return respond({ ok: false, error: 'unauthorized' }, 401);
        const account = await env.DB.prepare("SELECT password_hash FROM users WHERE id = ? AND status = 'active' LIMIT 1").bind(user.id).first();
        if (!account || !(await verifyPassword(currentPassword, account.password_hash))) return respond({ ok: false, error: 'invalid_current_password' }, 401);
        if (await verifyPassword(newPassword, account.password_hash)) return respond({ ok: false, error: 'password_reuse' }, 400);
        const newPasswordHash = await hashPassword(newPassword);
        await env.DB.batch([
          env.DB.prepare("UPDATE users SET password_hash = ? WHERE id = ? AND status = 'active'").bind(newPasswordHash, user.id),
          env.DB.prepare('DELETE FROM sessions WHERE user_id = ?').bind(user.id),
          env.DB.prepare('INSERT INTO security_audit (id, user_id, event, request_id) VALUES (?, ?, ?, ?)').bind(crypto.randomUUID(), user.id, 'password_changed', requestId)
        ]);
        return respond({ ok: true, sessions_revoked: true, reauthenticate: true }, 200, { 'Set-Cookie': clearSessionCookie() });
      } catch (error) {
        if (error?.passwordHashError) return respond({ ok: false, error: 'password_hash_unsupported' }, 500);
        return respond({ ok: false, error: 'database_query_failed' }, 503);
      }
    }

    if (url.pathname === '/api/auth/recovery-codes' && request.method === 'POST') {
      const limited = rateLimit(request, 'recoveryCodes', RATE_LIMITS.recoveryCodes, requestId);
      if (limited) return limited;
      if (!requireJsonContentType(request)) return respond({ ok: false, error: 'content_type_required' }, 415);
      if (!env.DB || typeof env.DB.prepare !== 'function' || typeof env.DB.batch !== 'function' || String(env.CURSOR_SECRET || '').length < 32) {
        return respond({ ok: false, error: 'database_not_configured' }, 503);
      }
      try {
        const user = await getSessionUser(request, env);
        if (!user) return respond({ ok: false, error: 'unauthorized' }, 401);
        const durableLimit = await authRateLimit(env, request, 'recovery_codes', user.phone, 3, 3, requestId);
        if (durableLimit) return durableLimit;
        const codes = await createRecoveryCodeSet(env.CURSOR_SECRET, user.id);
        const statements = [
          env.DB.prepare('DELETE FROM password_recovery_codes WHERE user_id = ?').bind(user.id),
          ...codes.map(({ codeHash }) => env.DB.prepare(
            'INSERT INTO password_recovery_codes (id, user_id, code_hash) VALUES (?, ?, ?)'
          ).bind(crypto.randomUUID(), user.id, codeHash))
        ];
        await env.DB.batch(statements);
        return respond({ ok: true, count: codes.length, recovery_codes: codes.map(({ code }) => code), shown_once: true }, 200, { 'Cache-Control': 'no-store' });
      } catch { return respond({ ok: false, error: 'database_query_failed' }, 503); }
    }

    if (url.pathname === '/api/auth/forgot-password' && request.method === 'POST') {
      const limited = rateLimit(request, 'passwordRecovery', RATE_LIMITS.passwordRecovery, requestId);
      if (limited) return limited;
      if (!requireJsonContentType(request)) return respond({ ok: false, error: 'content_type_required' }, 415);
      if (!env.DB || typeof env.DB.prepare !== 'function' || typeof env.DB.batch !== 'function' || String(env.CURSOR_SECRET || '').length < 32) {
        return respond({ ok: false, error: 'database_not_configured' }, 503);
      }
      const parsed = await parseBody(request, 8 * 1024);
      if (parsed.error) return respond({ ok: false, error: parsed.error.code || 'invalid_json' }, parsed.error.code === 'body_too_large' ? 413 : 400);
      const phone = normalizePhone(parsed.body?.phone);
      const recoveryCode = normalizeRecoveryCode(parsed.body?.recovery_code);
      const newPassword = String(parsed.body?.new_password || '');
      if (utf8ByteLength(phone) > 32 || !validPhone(phone) || !/^[0-9a-f]{32}$/.test(recoveryCode) ||
          utf8ByteLength(newPassword) > 128 || newPassword.length < 8 || newPassword.length > 128) {
        return respond({ ok: false, error: 'invalid_recovery_details' }, 400);
      }
      const durableLimit = await authRateLimit(env, request, 'password_recovery', phone, 5, 5, requestId);
      if (durableLimit) return durableLimit;
      try {
        const matchingUsers = await findUsersByPhone(env.DB, phone, 'id');
        let user = null;
        let codeHash = '';
        for (const candidate of matchingUsers) {
          const candidateHash = await recoveryCodeDigest(env.CURSOR_SECRET, candidate.id, recoveryCode);
          const matchingCode = await env.DB.prepare(
            'SELECT id FROM password_recovery_codes WHERE user_id = ? AND code_hash = ? AND used_at IS NULL AND redemption_id IS NULL LIMIT 1'
          ).bind(candidate.id, candidateHash).first();
          if (matchingCode) {
            user = candidate;
            codeHash = candidateHash;
            break;
          }
        }
        const userId = user?.id || 'unknown-account';
        if (!codeHash) codeHash = await recoveryCodeDigest(env.CURSOR_SECRET, userId, recoveryCode);
        const newPasswordHash = await hashPassword(newPassword);
        const replacementCodes = user ? await createRecoveryCodeSet(env.CURSOR_SECRET, user.id) : [];
        const redemptionId = crypto.randomUUID();
        const statements = [
          env.DB.prepare(
            'UPDATE password_recovery_codes SET redemption_id = ? WHERE user_id = ? AND code_hash = ? AND used_at IS NULL AND redemption_id IS NULL'
          ).bind(redemptionId, userId, codeHash),
          env.DB.prepare(
            "UPDATE users SET password_hash = ? WHERE id = ? AND status = 'active' AND EXISTS (SELECT 1 FROM password_recovery_codes WHERE user_id = ? AND code_hash = ? AND redemption_id = ?)"
          ).bind(newPasswordHash, userId, userId, codeHash, redemptionId),
          env.DB.prepare(
            'UPDATE password_recovery_codes SET used_at = CURRENT_TIMESTAMP WHERE user_id = ? AND redemption_id = ? AND used_at IS NULL'
          ).bind(userId, redemptionId),
          env.DB.prepare(
            'DELETE FROM sessions WHERE user_id = ? AND EXISTS (SELECT 1 FROM password_recovery_codes WHERE user_id = ? AND redemption_id = ? AND used_at IS NOT NULL)'
          ).bind(userId, userId, redemptionId),
          env.DB.prepare(
            'DELETE FROM password_recovery_codes WHERE user_id = ? AND redemption_id IS NULL AND EXISTS (SELECT 1 FROM password_recovery_codes WHERE user_id = ? AND redemption_id = ? AND used_at IS NOT NULL)'
          ).bind(userId, userId, redemptionId),
          ...replacementCodes.map(({ codeHash: replacementHash }) => env.DB.prepare(
            'INSERT INTO password_recovery_codes (id, user_id, code_hash) SELECT ?, ?, ? WHERE EXISTS (SELECT 1 FROM password_recovery_codes WHERE user_id = ? AND redemption_id = ? AND used_at IS NOT NULL)'
          ).bind(crypto.randomUUID(), userId, replacementHash, userId, redemptionId)),
          env.DB.prepare(
            "INSERT INTO security_audit (id, user_id, event, request_id) SELECT ?, ?, 'password_changed', ? WHERE EXISTS (SELECT 1 FROM password_recovery_codes WHERE user_id = ? AND redemption_id = ? AND used_at IS NOT NULL)"
          ).bind(crypto.randomUUID(), userId, requestId, userId, redemptionId),
          env.DB.prepare(
            'DELETE FROM password_recovery_codes WHERE user_id = ? AND redemption_id = ?'
          ).bind(userId, redemptionId)
        ];
        await env.DB.batch(statements);
        const updated = user ? await env.DB.prepare('SELECT password_hash FROM users WHERE id = ? LIMIT 1').bind(user.id).first() : null;
        if (!updated || updated.password_hash !== newPasswordHash) {
          return respond({ ok: false, error: 'invalid_recovery_details' }, 401);
        }
        return respond({
          ok: true,
          password_reset: true,
          sessions_revoked: true,
          recovery_codes: replacementCodes.map(({ code }) => code),
          shown_once: true,
          reauthenticate: true
        }, 200, { 'Set-Cookie': clearSessionCookie(), 'Cache-Control': 'no-store' });
      } catch (error) {
        if (error?.passwordHashError) return respond({ ok: false, error: 'password_hash_unsupported' }, 500);
        return respond({ ok: false, error: 'database_query_failed' }, 503);
      }
    }

    if (url.pathname === '/api/auth/me' && request.method === 'GET') {
      if (!env.DB || typeof env.DB.prepare !== 'function') return respond({ ok: false, error: 'database_not_configured' }, 503);
      try {
        const user = await getSessionUser(request, env);
        if (!user) return respond({ ok: false, error: 'unauthorized' }, 401);
        return respond({ ok: true, user });
      } catch { return respond({ ok: false, error: 'database_query_failed' }, 503); }
    }

    if (url.pathname === '/api/auth/logout' && request.method === 'POST') {
      const limited = rateLimit(request, 'logout', RATE_LIMITS.logout, requestId);
      if (limited) return limited;
      if (!env.DB || typeof env.DB.prepare !== 'function') return respond({ ok: false, error: 'database_not_configured' }, 503);
      const token = authTokenFromRequest(request);
      if (!token) return respond({ ok: false, error: 'unauthorized' }, 401);
      try {
        const user = await getSessionUser(request, env);
        if (!user) return respond({ ok: true });
        const tokenHash = await hashToken(token);
        const currentSession = await env.DB.prepare('SELECT id FROM sessions WHERE token_hash = ? AND user_id = ? LIMIT 1').bind(tokenHash, user.id).first();
        await env.DB.batch([
          env.DB.prepare('DELETE FROM sessions WHERE token_hash = ?').bind(tokenHash),
          env.DB.prepare('INSERT INTO security_audit (id, user_id, event, request_id, session_id) VALUES (?, ?, ?, ?, ?)').bind(crypto.randomUUID(), user.id, 'logout', requestId, currentSession?.id || null)
        ]);
        return respond({ ok: true }, 200, { 'Set-Cookie': clearSessionCookie() });
      } catch { return respond({ ok: false, error: 'database_query_failed' }, 503); }
    }

    if (url.pathname === '/api/auth/logout-all' && request.method === 'POST') {
      const limited = rateLimit(request, 'logoutAll', RATE_LIMITS.logoutAll, requestId);
      if (limited) return limited;
      if (!env.DB || typeof env.DB.prepare !== 'function') return respond({ ok: false, error: 'database_not_configured' }, 503);
      const token = authTokenFromRequest(request);
      if (!token) return respond({ ok: false, error: 'unauthorized' }, 401);
      try {
        const user = await getSessionUser(request, env);
        if (!user) return respond({ ok: false, error: 'unauthorized' }, 401);
        const activeSessions = await env.DB.prepare('SELECT COUNT(*) AS count FROM sessions WHERE user_id = ?').bind(user.id).first();
        const revokedSessions = Number(activeSessions?.count || 0);
        await env.DB.batch([
          env.DB.prepare('DELETE FROM sessions WHERE user_id = ?').bind(user.id),
          env.DB.prepare('INSERT INTO security_audit (id, user_id, event, request_id) VALUES (?, ?, ?, ?)').bind(crypto.randomUUID(), user.id, 'logout_all', requestId)
        ]);
        return respond({ ok: true, revoked_sessions: revokedSessions }, 200, { 'Set-Cookie': clearSessionCookie() });
      } catch { return respond({ ok: false, error: 'database_query_failed' }, 503); }
    }

    if (url.pathname === '/api/auth/logout-others' && request.method === 'POST') {
      const limited = rateLimit(request, 'logoutOthers', RATE_LIMITS.logoutOthers, requestId);
      if (limited) return limited;
      if (!env.DB || typeof env.DB.prepare !== 'function' || typeof env.DB.batch !== 'function') return respond({ ok: false, error: 'database_not_configured' }, 503);
      const token = authTokenFromRequest(request);
      if (!token) return respond({ ok: false, error: 'unauthorized' }, 401);
      try {
        const user = await getSessionUser(request, env);
        if (!user) return respond({ ok: false, error: 'unauthorized' }, 401);
        const tokenHash = await hashToken(token);
        const currentSession = await env.DB.prepare('SELECT id FROM sessions WHERE token_hash = ? AND user_id = ? AND expires_at > CURRENT_TIMESTAMP LIMIT 1').bind(tokenHash, user.id).first();
        if (!currentSession?.id) return respond({ ok: false, error: 'unauthorized' }, 401);
        const others = await env.DB.prepare('SELECT COUNT(*) AS count FROM sessions WHERE user_id = ? AND id <> ? AND expires_at > CURRENT_TIMESTAMP').bind(user.id, currentSession.id).first();
        const revokedSessions = Number(others?.count || 0);
        await env.DB.batch([
          env.DB.prepare('DELETE FROM sessions WHERE user_id = ? AND id <> ?').bind(user.id, currentSession.id),
          env.DB.prepare('INSERT INTO security_audit (id, user_id, event, request_id, session_id) VALUES (?, ?, ?, ?, ?)').bind(crypto.randomUUID(), user.id, 'logout_others', requestId, currentSession.id)
        ]);
        return respond({ ok: true, revoked_sessions: revokedSessions, current_session_preserved: true });
      } catch { return respond({ ok: false, error: 'database_query_failed' }, 503); }
    }

    if (url.pathname === '/api/auth/sessions' && request.method === 'GET') {
      if (!env.DB || typeof env.DB.prepare !== 'function') return respond({ ok: false, error: 'database_not_configured' }, 503);
      const user = await getSessionUser(request, env);
      if (!user) return respond({ ok: false, error: 'unauthorized' }, 401);
      const limited = rateLimit(request, 'sessionRead', RATE_LIMITS.sessionRead, requestId);
      if (limited) return limited;
      try {
        const token = authTokenFromRequest(request);
        const tokenHash = await hashToken(token);
        const rows = await env.DB.prepare(
          `SELECT id, created_at, expires_at, CASE WHEN token_hash = ? THEN 1 ELSE 0 END AS current
           FROM sessions WHERE user_id = ? AND expires_at > CURRENT_TIMESTAMP
           ORDER BY created_at DESC, id DESC`
        ).bind(tokenHash, user.id).all();
        return respond({ ok: true, sessions: (rows?.results || []).map((row) => ({
          id: row.id, created_at: row.created_at, expires_at: row.expires_at, current: Number(row.current) === 1
        })) });
      } catch { return respond({ ok: false, error: 'database_query_failed' }, 503); }
    }

    if (url.pathname.startsWith('/api/auth/sessions/') && request.method === 'POST') {
      if (!env.DB || typeof env.DB.prepare !== 'function' || typeof env.DB.batch !== 'function') return respond({ ok: false, error: 'database_not_configured' }, 503);
      const user = await getSessionUser(request, env);
      if (!user) return respond({ ok: false, error: 'unauthorized' }, 401);
      const limited = rateLimit(request, 'sessionRevoke', RATE_LIMITS.sessionRevoke, requestId);
      if (limited) return limited;
      const sessionId = decodeURIComponent(url.pathname.slice('/api/auth/sessions/'.length));
      if (!/^[0-9a-f-]{36}$/i.test(sessionId)) return respond({ ok: false, error: 'invalid_session_id' }, 400);
      try {
        const target = await env.DB.prepare(
          `SELECT id FROM sessions WHERE id = ? AND user_id = ? AND expires_at > CURRENT_TIMESTAMP LIMIT 1`
        ).bind(sessionId, user.id).first();
        if (!target) return respond({ ok: false, error: 'session_not_found' }, 404);
        const currentTokenHash = await hashToken(authTokenFromRequest(request));
        const current = await env.DB.prepare('SELECT id FROM sessions WHERE token_hash = ? AND user_id = ? LIMIT 1').bind(currentTokenHash, user.id).first();
        if (current?.id === sessionId) return respond({ ok: false, error: 'cannot_revoke_current_session' }, 400);
        await env.DB.batch([
          env.DB.prepare('DELETE FROM sessions WHERE id = ? AND user_id = ?').bind(sessionId, user.id),
          env.DB.prepare('INSERT INTO security_audit (id, user_id, event, request_id, session_id) VALUES (?, ?, ?, ?, ?)').bind(crypto.randomUUID(), user.id, 'session_revoked', requestId, sessionId)
        ]);
        return respond({ ok: true, revoked_session_id: sessionId });
      } catch { return respond({ ok: false, error: 'database_query_failed' }, 503); }
    }

    if (url.pathname === '/api/auth/security-events' && request.method === 'GET') {
      if (!env.DB || typeof env.DB.prepare !== 'function') return respond({ ok: false, error: 'database_not_configured' }, 503);
      const user = await getSessionUser(request, env);
      if (!user) return respond({ ok: false, error: 'unauthorized' }, 401);
      const limited = rateLimit(request, 'securityRead', RATE_LIMITS.securityRead, requestId);
      if (limited) return limited;
      const rawLimit = url.searchParams.get('limit');
      const rawOffset = url.searchParams.get('offset');
      const rawCursor = url.searchParams.get('cursor');
      const rawEvent = url.searchParams.get('event');
      const rawSessionId = url.searchParams.get('session_id');
      const rawSince = url.searchParams.get('since');
      const rawUntil = url.searchParams.get('until');
      const event = rawEvent === null || rawEvent === '' ? '' : String(rawEvent).trim();
      const sessionId = rawSessionId === null || rawSessionId === '' ? '' : String(rawSessionId).trim();
      const since = rawSince === null || rawSince === '' ? '' : normalizeSecurityAuditTime(rawSince);
      const until = rawUntil === null || rawUntil === '' ? '' : normalizeSecurityAuditTime(rawUntil);
      if ((rawSince !== null && rawSince !== '' && !since) || (rawUntil !== null && rawUntil !== '' && !until)) return respond({ ok: false, error: 'invalid_time_filter' }, 400);
      if (since && until && since > until) return respond({ ok: false, error: 'invalid_time_filter' }, 400);
      const securityAuditEvents = ['password_changed', 'logout_all', 'login_success', 'logout', 'session_revoked', 'logout_others'];
      const eventFilters = event ? [...new Set(event.split(',').map((value) => value.trim()).filter(Boolean))] : [];
      if (eventFilters.some((value) => !securityAuditEvents.includes(value))) return respond({ ok: false, error: 'invalid_event_filter' }, 400);
      if (event && eventFilters.length === 0) return respond({ ok: false, error: 'invalid_event_filter' }, 400);
      if (sessionId && !/^[0-9a-f-]{36}$/i.test(sessionId)) return respond({ ok: false, error: 'invalid_session_filter' }, 400);
      const normalizedEvent = eventFilters.join(',');
      const limit = rawLimit === null || rawLimit === '' ? 20 : Number(rawLimit);
      if (!Number.isInteger(limit) || limit < 1 || limit > 50) return respond({ ok: false, error: 'invalid_pagination' }, 400);
      if (rawCursor && rawOffset !== null) return respond({ ok: false, error: 'invalid_pagination' }, 400);
      try {
        let rows;
        let nextCursor = null;
        let nextOffset = null;
        if (rawCursor) {
          const cursor = await parseSecurityAuditCursor(env, rawCursor);
          if (!cursor || cursor.user_id !== user.id || cursor.limit !== limit || (cursor.event || '') !== normalizedEvent || (cursor.session_id || '') !== sessionId || (cursor.since || '') !== since || (cursor.until || '') !== until) return respond({ ok: false, error: 'invalid_cursor' }, 400);
          const eventClause = eventFilters.length ? `AND event IN (${eventFilters.map(() => '?').join(', ')})` : '';
          const sessionClause = sessionId ? 'AND session_id = ?' : '';
          const sinceClause = since ? 'AND created_at >= ?' : '';
          const untilClause = until ? 'AND created_at <= ?' : '';
          const binds = [user.id, ...(eventFilters.length ? eventFilters : []), ...(sessionId ? [sessionId] : []), ...(since ? [since] : []), ...(until ? [until] : []), cursor.created_at, cursor.created_at, cursor.id, limit + 1];
          rows = await env.DB.prepare(
            `SELECT id, event, request_id, session_id, created_at FROM security_audit
             WHERE user_id = ? ${eventClause} ${sessionClause} ${sinceClause} ${untilClause} AND (created_at < ? OR (created_at = ? AND id < ?))
             ORDER BY created_at DESC, id DESC LIMIT ?`
          ).bind(...binds).all();
          if ((rows.results || []).length > limit) {
            const page = rows.results.slice(0, limit);
            const last = page[page.length - 1];
            nextCursor = await makeSecurityAuditCursor(env, { v: 1, scope: 'security-audit', user_id: user.id, event: normalizedEvent, session_id: sessionId, since, until, created_at: last.created_at, id: last.id, limit, exp: Math.floor(Date.now() / 1000) + 900 });
            rows.results = page;
          }
        } else {
          const offset = rawOffset === null || rawOffset === '' ? 0 : Number(rawOffset);
          if (!Number.isInteger(offset) || offset < 0 || offset > 10000) return respond({ ok: false, error: 'invalid_pagination' }, 400);
          const eventClause = eventFilters.length ? `AND event IN (${eventFilters.map(() => '?').join(', ')})` : '';
          const sessionClause = sessionId ? 'AND session_id = ?' : '';
          const sinceClause = since ? 'AND created_at >= ?' : '';
          const untilClause = until ? 'AND created_at <= ?' : '';
          const binds = [user.id, ...(eventFilters.length ? eventFilters : []), ...(sessionId ? [sessionId] : []), ...(since ? [since] : []), ...(until ? [until] : []), limit + 1, offset];
          rows = await env.DB.prepare(
            `SELECT id, event, request_id, session_id, created_at FROM security_audit
             WHERE user_id = ? ${eventClause} ${sessionClause} ${sinceClause} ${untilClause} ORDER BY created_at DESC, id DESC LIMIT ? OFFSET ?`
          ).bind(...binds).all();
          if ((rows.results || []).length > limit) {
            rows.results = rows.results.slice(0, limit);
            nextOffset = offset + limit;
          }
        }
        const items = rows.results || [];
        return respond({ ok: true, items, pagination: { limit, event: normalizedEvent || null, session_id: sessionId || null, since: since || null, until: until || null, has_more: Boolean(nextCursor || nextOffset !== null), cursor: rawCursor || null, next_cursor: nextCursor, offset: rawOffset === null || rawOffset === '' ? 0 : Number(rawOffset), next_offset: nextOffset } });
      } catch { return respond({ ok: false, error: 'database_query_failed' }, 503); }
    }

    // The owner's WhatsApp number is a Worker secret, never a file in the public
    // repository, so the alert button has to ask the server who to message.
    if (url.pathname === '/api/admin/alert-recipient' && request.method === 'OPTIONS') {
      return corsPreflight(request, env, 'GET, OPTIONS', 'Content-Type, Authorization', requestId);
    }

    if (url.pathname === '/api/admin/alert-recipient') {
      if (request.method !== 'GET') return methodNotAllowed('GET, OPTIONS');
      let user;
      try { user = await getSessionUser(request, env); } catch { user = null; }
      const noStore = { 'Cache-Control': 'no-store' };
      if (!user) return respond({ ok: false, error: 'unauthorized' }, 401, noStore);
      if (user.role !== 'admin') return respond({ ok: false, error: 'forbidden' }, 403, noStore);
      const name = String(env.ALERT_OWNER_NAME || '').trim();
      const digits = whatsappTargetDigits(env.ALERT_WHATSAPP_TO);
      if (!digits) return respond({ ok: true, configured: false, name }, 200, noStore);
      return respond({ ok: true, configured: true, name, wa_number: digits }, 200, noStore);
    }

    if (url.pathname === '/api/admin/orders' && request.method === 'OPTIONS') {
      return corsPreflight(request, env, 'GET, OPTIONS', 'Content-Type, Authorization', requestId);
    }

    if (url.pathname === '/api/admin/orders' && request.method === 'GET') {
      if (!env.DB || typeof env.DB.prepare !== 'function') return respond({ ok: false, error: 'database_not_configured' }, 503);
      let user;
      try { user = await getSessionUser(request, env); } catch { user = null; }
      if (!user) return respond({ ok: false, error: 'unauthorized' }, 401);
      if (user.role !== 'admin') return respond({ ok: false, error: 'forbidden' }, 403);
      const limited = rateLimit(request, 'adminOrderListRead', RATE_LIMITS.adminOrderListRead, requestId);
      if (limited) return limited;
      const rawLimit = url.searchParams.get('limit');
      const rawOffset = url.searchParams.get('offset');
      const rawCursor = url.searchParams.get('cursor');
      const rawStatus = url.searchParams.get('status');
      const status = rawStatus === null || rawStatus === '' ? '' : String(rawStatus).trim();
      if (status && !['pending', 'approved', 'rejected', 'cancelled'].includes(status)) return respond({ ok: false, error: 'invalid_order_status_filter' }, 400);
      const limit = rawLimit === null || rawLimit === '' ? 20 : Number(rawLimit);
      if (!Number.isInteger(limit) || limit < 1 || limit > 50) return respond({ ok: false, error: 'invalid_pagination' }, 400);
      if (rawCursor && rawOffset !== null) return respond({ ok: false, error: 'invalid_pagination' }, 400);
      try {
        let rows;
        let nextCursor = null;
        if (rawCursor) {
          const cursor = await parseAdminOrdersCursor(env, rawCursor);
          if (!cursor || cursor.status !== status || cursor.limit !== limit) return respond({ ok: false, error: 'invalid_cursor' }, 400);
          const statusClause = status ? 'AND o.status = ?' : '';
          const binds = status
            ? [status, cursor.created_at, cursor.created_at, cursor.id, limit + 1]
            : [cursor.created_at, cursor.created_at, cursor.id, limit + 1];
          rows = await env.DB.prepare(
            `SELECT o.id, o.customer_user_id, u.phone AS customer_phone, o.total_amount, o.status, o.created_at
             FROM orders o JOIN users u ON u.id = o.customer_user_id
             WHERE 1=1 ${statusClause}
               AND (o.created_at < ? OR (o.created_at = ? AND o.id < ?))
             ORDER BY o.created_at DESC, o.id DESC LIMIT ?`
          ).bind(...binds).all();
        } else {
          const offset = rawOffset === null || rawOffset === '' ? 0 : Number(rawOffset);
          if (!Number.isInteger(offset) || offset < 0 || offset > 10000) return respond({ ok: false, error: 'invalid_pagination' }, 400);
          const statusClause = status ? 'WHERE o.status = ?' : '';
          const binds = status ? [status, limit + 1, offset] : [limit + 1, offset];
          rows = await env.DB.prepare(
            `SELECT o.id, o.customer_user_id, u.phone AS customer_phone, o.total_amount, o.status, o.created_at
             FROM orders o JOIN users u ON u.id = o.customer_user_id
             ${statusClause}
             ORDER BY o.created_at DESC, o.id DESC LIMIT ? OFFSET ?`
          ).bind(...binds).all();
        }
        const resultRows = rows.results || [];
        const hasMore = resultRows.length > limit;
        const orders = hasMore ? resultRows.slice(0, limit) : resultRows;
        if (hasMore) {
          const last = orders[orders.length - 1];
          nextCursor = await makeAdminOrdersCursor(env, { v: 1, scope: 'admin-orders', status, created_at: last.created_at, id: last.id, limit, exp: Math.floor(Date.now() / 1000) + 900 });
        }
        const offset = rawOffset === null || rawOffset === '' ? 0 : Number(rawOffset);
        return respond({ ok: true, orders, pagination: { limit, status: status || null, has_more: hasMore, cursor: rawCursor || null, next_cursor: nextCursor, offset: rawCursor ? null : offset, next_offset: rawCursor ? null : (hasMore ? offset + limit : null) } });
      } catch { return respond({ ok: false, error: 'database_query_failed' }, 503); }
    }

    if (url.pathname.startsWith('/api/admin/orders/') && request.method === 'OPTIONS') {
      return corsPreflight(request, env, 'GET, POST, OPTIONS', 'Content-Type, Authorization', requestId);
    }

    if (url.pathname.startsWith('/api/admin/orders/') && request.method === 'GET' && url.pathname.endsWith('/status-history')) {
      if (!env.DB || typeof env.DB.prepare !== 'function') return respond({ ok: false, error: 'database_not_configured' }, 503);
      let user;
      try { user = await getSessionUser(request, env); } catch { user = null; }
      if (!user) return respond({ ok: false, error: 'unauthorized' }, 401);
      if (user.role !== 'admin') return respond({ ok: false, error: 'forbidden' }, 403);
      const limited = rateLimit(request, 'adminOrderAuditRead', RATE_LIMITS.adminOrderAuditRead, requestId);
      if (limited) return limited;
      const orderId = url.pathname.slice('/api/admin/orders/'.length, -'/status-history'.length);
      if (!orderId || orderId.includes('/') || orderId.includes('%')) return respond({ ok: false, error: 'invalid_order_id' }, 400);
      try {
        const order = await env.DB.prepare('SELECT id FROM orders WHERE id = ? LIMIT 1').bind(orderId).first();
        if (!order) return respond({ ok: false, error: 'order_not_found' }, 404);
        const rawLimit = url.searchParams.get('limit');
        const rawOffset = url.searchParams.get('offset');
        const rawCursor = url.searchParams.get('cursor');
        const limit = rawLimit === null || rawLimit === '' ? 20 : Number(rawLimit);
        if (!Number.isInteger(limit) || limit < 1 || limit > 50) return respond({ ok: false, error: 'invalid_pagination' }, 400);
        if (rawCursor && rawOffset !== null) return respond({ ok: false, error: 'invalid_pagination' }, 400);
        let rows;
        let nextCursor = null;
        if (rawCursor) {
          const cursor = await parseAuditCursor(env, rawCursor);
          if (!cursor || cursor.order_id !== orderId || cursor.admin_user_id !== user.id || cursor.limit !== limit) return respond({ ok: false, error: 'invalid_cursor' }, 400);
          rows = await env.DB.prepare(
            `SELECT a.id, a.order_id, a.actor_user_id, u.phone AS actor_phone, a.from_status, a.to_status, a.created_at
             FROM order_status_audit a JOIN users u ON u.id = a.actor_user_id
             WHERE a.order_id = ? AND (a.created_at > ? OR (a.created_at = ? AND a.id > ?))
             ORDER BY a.created_at ASC, a.id ASC LIMIT ?`
          ).bind(orderId, cursor.created_at, cursor.created_at, cursor.id, limit + 1).all();
        } else {
          const offset = rawOffset === null || rawOffset === '' ? 0 : Number(rawOffset);
          if (!Number.isInteger(offset) || offset < 0 || offset > 10000) return respond({ ok: false, error: 'invalid_pagination' }, 400);
          rows = await env.DB.prepare(
            `SELECT a.id, a.order_id, a.actor_user_id, u.phone AS actor_phone, a.from_status, a.to_status, a.created_at
             FROM order_status_audit a JOIN users u ON u.id = a.actor_user_id
             WHERE a.order_id = ? ORDER BY a.created_at ASC, a.id ASC LIMIT ? OFFSET ?`
          ).bind(orderId, limit + 1, offset).all();
        }
        const resultRows = rows.results || [];
        const hasMore = resultRows.length > limit;
        const history = hasMore ? resultRows.slice(0, limit) : resultRows;
        if (hasMore) {
          const last = history[history.length - 1];
          nextCursor = await makeAuditCursor(env, { v: 1, scope: 'order-status-history', admin_user_id: user.id, order_id: orderId, created_at: last.created_at, id: Number(last.id), limit, exp: Math.floor(Date.now() / 1000) + 900 });
        }
        const offset = rawOffset === null || rawOffset === '' ? 0 : Number(rawOffset);
        return respond({ ok: true, history, pagination: { limit, has_more: hasMore, cursor: rawCursor || null, next_cursor: nextCursor, offset: rawCursor ? null : offset, next_offset: rawCursor ? null : (hasMore ? offset + limit : null) } });
      } catch { return respond({ ok: false, error: 'database_query_failed' }, 503); }
    }

    if (url.pathname.startsWith('/api/admin/orders/') && request.method === 'POST' && url.pathname.endsWith('/status')) {
      if (!env.DB || typeof env.DB.prepare !== 'function') return respond({ ok: false, error: 'database_not_configured' }, 503);
      let user;
      try { user = await getSessionUser(request, env); } catch { user = null; }
      if (!user) return respond({ ok: false, error: 'unauthorized' }, 401);
      if (user.role !== 'admin') return respond({ ok: false, error: 'forbidden' }, 403);
      const limited = rateLimit(request, 'adminOrderWrite', RATE_LIMITS.adminOrderWrite, requestId);
      if (limited) return limited;
      const orderId = url.pathname.slice('/api/admin/orders/'.length, -'/status'.length);
      if (!orderId || orderId.includes('/') || orderId.includes('%')) return respond({ ok: false, error: 'invalid_order_id' }, 400);
      if (!requireJsonContentType(request)) return respond({ ok: false, error: 'content_type_required' }, 415);
      const parsed = await parseBody(request, 8 * 1024);
      if (parsed.error) return respond({ ok: false, error: parsed.error.code || 'invalid_json' }, parsed.error.code === 'body_too_large' ? 413 : 400);
      const nextStatus = String(parsed.body?.status || '').trim();
      if (!['approved', 'rejected'].includes(nextStatus)) return respond({ ok: false, error: 'invalid_order_status' }, 400);
      try {
        const order = await env.DB.prepare('SELECT id, total_amount, status, created_at FROM orders WHERE id = ? LIMIT 1').bind(orderId).first();
        if (!order) return respond({ ok: false, error: 'order_not_found' }, 404);
        if (order.status !== 'pending') return respond({ ok: false, error: 'order_not_reviewable', status: order.status }, 409);
        if (typeof env.DB.batch !== 'function') return respond({ ok: false, error: 'database_not_configured' }, 503);
        const batchResult = await env.DB.batch([
          env.DB.prepare("UPDATE orders SET status = ? WHERE id = ? AND status = 'pending'").bind(nextStatus, orderId),
          env.DB.prepare(
            'INSERT INTO order_status_audit (order_id, actor_user_id, from_status, to_status) VALUES (?, ?, ?, ?)'
          ).bind(orderId, user.id, 'pending', nextStatus)
        ]);
        if (Number(batchResult?.[0]?.meta?.changes || 0) !== 1) return respond({ ok: false, error: 'order_not_reviewable' }, 409);
        const updated = await env.DB.prepare('SELECT id, total_amount, status, created_at FROM orders WHERE id = ? LIMIT 1').bind(orderId).first();
        return respond({ ok: true, order: updated });
      } catch (error) {
        const message = String(error?.message || '');
        if (message.includes('invalid_order_status_transition')) return respond({ ok: false, error: 'order_status_transition_invalid' }, 409);
        return respond({ ok: false, error: 'database_query_failed' }, 503);
      }
    }


    // Classified listings: public discovery with authenticated owner management.
    const classifiedMatch = url.pathname.match(/^\/api\/classifieds\/([^/]+)$/);
    if ((url.pathname === '/api/classifieds' || classifiedMatch) && request.method === 'OPTIONS') {
      return corsPreflight(request, env, 'GET, POST, PATCH, DELETE, OPTIONS', 'Content-Type, Authorization', requestId);
    }
    const normalizeClassifiedInput = (body, current = {}) => {
      const title = String(body.title ?? current.title ?? '').trim();
      const description = String(body.description ?? current.description ?? '').trim();
      const category = String(body.category ?? current.category ?? '').trim();
      const location = String(body.location ?? current.location ?? '').trim();
      const rawPrice = body.price === undefined ? current.price : body.price;
      const price = rawPrice === null || rawPrice === '' ? null : Number(rawPrice);
      const negotiableValue = body.is_negotiable === undefined ? current.is_negotiable : body.is_negotiable;
      const isNegotiable = negotiableValue === true || negotiableValue === 1 ? 1 : negotiableValue === false || negotiableValue === 0 ? 0 : null;
      const rawImages = body.image_urls === undefined ? (() => { try { return JSON.parse(current.image_urls || '[]'); } catch { return []; } })() : body.image_urls;
      const images = Array.isArray(rawImages) ? rawImages : null;
      const contactPhone = String(body.contact_phone ?? current.contact_phone ?? '').trim();
      const contactValue = body.contact_visible === undefined ? current.contact_visible : body.contact_visible;
      const contactVisible = contactValue === true || contactValue === 1 ? 1 : contactValue === false || contactValue === 0 ? 0 : null;
      const validImages = images && images.length <= 5 && images.every((value) => {
        if (typeof value !== 'string' || value.length > 500) return false;
        try { return new URL(value).protocol === 'https:'; } catch { return false; }
      });
      if (utf8ByteLength(title) < 3 || utf8ByteLength(title) > 120 ||
          utf8ByteLength(description) < 1 || utf8ByteLength(description) > 4000 ||
          utf8ByteLength(category) < 2 || utf8ByteLength(category) > 80 ||
          utf8ByteLength(location) < 2 || utf8ByteLength(location) > 160 ||
          (price !== null && (!Number.isSafeInteger(price) || price < 0)) ||
          isNegotiable === null || contactVisible === null ||
          (contactPhone && !/^\+?[0-9 ()-]{7,20}$/.test(contactPhone)) || !validImages) return null;
      return { title, description, category, location, price, is_negotiable: isNegotiable,
        image_urls: JSON.stringify(images), contact_phone: contactPhone || null, contact_visible: contactVisible };
    };

    if (url.pathname === '/api/classifieds' && request.method === 'GET') {
      const limit = Number(url.searchParams.get('limit') || 20), offset = Number(url.searchParams.get('offset') || 0);
      const q = String(url.searchParams.get('q') || '').trim().slice(0, 100);
      const category = String(url.searchParams.get('category') || '').trim().slice(0, 80);
      const location = String(url.searchParams.get('location') || '').trim().slice(0, 160);
      if (!Number.isInteger(limit) || limit < 1 || limit > 50 || !Number.isInteger(offset) || offset < 0 || offset > 10000) return respond({ ok: false, error: 'invalid_pagination' }, 400);
      try {
        const rows = await env.DB.prepare("SELECT a.id,a.user_id,a.title,a.description,a.category,a.price,a.is_negotiable,a.location,a.image_urls,a.contact_phone,a.contact_visible,a.created_at,a.expires_at,CASE WHEN a.contact_visible=1 THEN a.contact_phone ELSE NULL END AS public_contact_phone FROM classified_ads a JOIN users u ON u.id=a.user_id AND u.status='active' WHERE a.status='active' AND a.expires_at>CURRENT_TIMESTAMP AND (?='' OR instr(lower(a.title || ' ' || a.description),lower(?))>0) AND (?='' OR a.category=?) AND (?='' OR instr(lower(a.location),lower(?))>0) ORDER BY a.created_at DESC,a.id DESC LIMIT ? OFFSET ?")
          .bind(q,q,category,category,location,location,limit,offset).all();
        const ads = (rows.results || []).map((row) => ({ ...row, image_urls: (() => { try { return JSON.parse(row.image_urls || '[]'); } catch { return []; } })(), contact_phone: row.public_contact_phone, contact_visible: undefined, public_contact_phone: undefined }));
        return respond({ ok: true, ads, pagination: { limit, offset } });
      } catch { return respond({ ok: false, error: 'database_query_failed' }, 503); }
    }

    if (classifiedMatch && request.method === 'GET') {
      let id = ''; try { id = decodeURIComponent(classifiedMatch[1]); } catch { return respond({ ok: false, error: 'invalid_ad_id' }, 400); }
      try {
        const row = await env.DB.prepare("SELECT a.id,a.user_id,a.title,a.description,a.category,a.price,a.is_negotiable,a.location,a.image_urls,a.created_at,a.expires_at,CASE WHEN a.contact_visible=1 THEN a.contact_phone ELSE NULL END AS contact_phone FROM classified_ads a JOIN users u ON u.id=a.user_id AND u.status='active' WHERE a.id=? AND a.status='active' AND a.expires_at>CURRENT_TIMESTAMP").bind(id).first();
        if (!row) return respond({ ok: false, error: 'ad_not_found' }, 404);
        row.image_urls = (() => { try { return JSON.parse(row.image_urls || '[]'); } catch { return []; } })();
        return respond({ ok: true, ad: row });
      } catch { return respond({ ok: false, error: 'database_query_failed' }, 503); }
    }

    if (url.pathname === '/api/classifieds' && request.method === 'POST') {
      const user = await getSessionUser(request, env);
      if (!user) return respond({ ok: false, error: 'unauthorized' }, 401);
      if (!requireJsonContentType(request)) return respond({ ok: false, error: 'content_type_required' }, 415);
      const parsed = await parseBody(request, 12288);
      if (parsed.error) return respond({ ok: false, error: parsed.error.code || 'invalid_json' }, parsed.error.code === 'body_too_large' ? 413 : 400);
      const input = normalizeClassifiedInput(parsed.body);
      if (!input) return respond({ ok: false, error: 'invalid_classified_ad' }, 400);
      const id = crypto.randomUUID();
      try {
        const recent = await env.DB.prepare(
          "SELECT COUNT(*) AS n FROM classified_ads WHERE user_id = ? AND created_at >= datetime('now', '-1 day')"
        ).bind(user.id).first();
        if (Number(recent?.n || 0) >= 5) return respond({ ok: false, error: 'classified_daily_limit' }, 429);
        // Moderation only gates production; staging and tests publish directly.
        const status = env.ENVIRONMENT === 'production' ? 'pending' : 'active';
        await env.DB.prepare("INSERT INTO classified_ads (id,user_id,title,description,category,price,is_negotiable,location,image_urls,contact_phone,contact_visible,status) VALUES (?,?,?,?,?,?,?,?,?,?,?,?)")
          .bind(id,user.id,input.title,input.description,input.category,input.price,input.is_negotiable,input.location,input.image_urls,input.contact_phone,input.contact_visible,status).run();
        return respond({ ok: true, ad: { id, user_id: user.id, ...input, image_urls: JSON.parse(input.image_urls), status } }, 201);
      } catch { return respond({ ok: false, error: 'database_query_failed' }, 503); }
    }

    if (classifiedMatch && (request.method === 'PATCH' || request.method === 'DELETE')) {
      const user = await getSessionUser(request, env);
      if (!user) return respond({ ok: false, error: 'unauthorized' }, 401);
      let id = ''; try { id = decodeURIComponent(classifiedMatch[1]); } catch { return respond({ ok: false, error: 'invalid_ad_id' }, 400); }
      try {
        const current = await env.DB.prepare("SELECT * FROM classified_ads WHERE id=? AND user_id=? AND status='active'").bind(id,user.id).first();
        if (!current) return respond({ ok: false, error: 'ad_not_found' }, 404);
        if (request.method === 'DELETE') {
          await env.DB.prepare("UPDATE classified_ads SET status='removed',updated_at=CURRENT_TIMESTAMP WHERE id=? AND user_id=?").bind(id,user.id).run();
          return respond({ ok: true, removed: true });
        }
        if (!requireJsonContentType(request)) return respond({ ok: false, error: 'content_type_required' }, 415);
        const parsed = await parseBody(request, 12288);
        if (parsed.error) return respond({ ok: false, error: parsed.error.code || 'invalid_json' }, parsed.error.code === 'body_too_large' ? 413 : 400);
        const input = normalizeClassifiedInput(parsed.body,current);
        if (!input) return respond({ ok: false, error: 'invalid_classified_ad' }, 400);
        await env.DB.prepare("UPDATE classified_ads SET title=?,description=?,category=?,price=?,is_negotiable=?,location=?,image_urls=?,contact_phone=?,contact_visible=?,updated_at=CURRENT_TIMESTAMP,expires_at=datetime('now','+30 days') WHERE id=? AND user_id=?")
          .bind(input.title,input.description,input.category,input.price,input.is_negotiable,input.location,input.image_urls,input.contact_phone,input.contact_visible,id,user.id).run();
        return respond({ ok: true, ad: { id, user_id: user.id, ...input, image_urls: JSON.parse(input.image_urls), status: 'active' } });
      } catch { return respond({ ok: false, error: 'database_query_failed' }, 503); }
    }


    // Classifieds moderation: user reports, an admin queue, and audited decisions.
    const classifiedReportMatch = url.pathname.match(/^\/api\/classifieds\/([^/]+)\/report$/);
    const classifiedModerateMatch = url.pathname.match(/^\/api\/admin\/classifieds\/([^/]+)\/moderate$/);
    if ((classifiedReportMatch || classifiedModerateMatch || url.pathname === '/api/admin/classifieds' || url.pathname === '/api/admin/classified-reports') && request.method === 'OPTIONS') {
      const allow = classifiedReportMatch ? 'POST, OPTIONS' : classifiedModerateMatch ? 'POST, OPTIONS' : 'GET, OPTIONS';
      return corsPreflight(request, env, allow, 'Content-Type, Authorization', requestId);
    }

    if (classifiedReportMatch && request.method === 'POST') {
      if (!env.DB || typeof env.DB.prepare !== 'function') return respond({ ok: false, error: 'database_not_configured' }, 503);
      let user;
      try { user = await getSessionUser(request, env); } catch { user = null; }
      if (!user) return respond({ ok: false, error: 'unauthorized' }, 401);
      const reportLimited = rateLimit(request, 'classifiedReport', RATE_LIMITS.classifiedReport, requestId);
      if (reportLimited) return reportLimited;
      let adId = '';
      try { adId = decodeURIComponent(classifiedReportMatch[1]); } catch { return respond({ ok: false, error: 'invalid_ad_id' }, 400); }
      if (!adId || adId.includes('/')) return respond({ ok: false, error: 'invalid_ad_id' }, 400);
      if (!requireJsonContentType(request)) return respond({ ok: false, error: 'content_type_required' }, 415);
      const parsed = await parseBody(request, 4096);
      if (parsed.error) return respond({ ok: false, error: parsed.error.code || 'invalid_json' }, parsed.error.code === 'body_too_large' ? 413 : 400);
      const reason = String(parsed.body?.reason || '').trim();
      if (!['spam', 'fraud', 'prohibited', 'wrong_category', 'other'].includes(reason)) return respond({ ok: false, error: 'invalid_report_reason' }, 400);
      const note = parsed.body?.note === undefined || parsed.body?.note === null ? null : String(parsed.body.note).trim();
      if (note !== null && utf8ByteLength(note) > 500) return respond({ ok: false, error: 'invalid_report_note' }, 400);
      try {
        const ad = await env.DB.prepare("SELECT id, user_id FROM classified_ads WHERE id = ? AND status = 'active' AND expires_at > CURRENT_TIMESTAMP LIMIT 1").bind(adId).first();
        if (!ad) return respond({ ok: false, error: 'ad_not_found' }, 404);
        if (ad.user_id === user.id) return respond({ ok: false, error: 'cannot_report_own_ad' }, 400);
        const reportId = crypto.randomUUID();
        await env.DB.prepare('INSERT INTO classified_reports (id, ad_id, reporter_user_id, reason, note) VALUES (?, ?, ?, ?, ?)')
          .bind(reportId, adId, user.id, reason, note).run();
        return respond({ ok: true, report: { id: reportId, ad_id: adId, reason, status: 'open' } }, 201);
      } catch (error) {
        if (String(error?.message || '').includes('UNIQUE constraint failed')) return respond({ ok: false, error: 'already_reported' }, 409);
        return respond({ ok: false, error: 'database_query_failed' }, 503);
      }
    }

    if (url.pathname === '/api/admin/classifieds' && request.method === 'GET') {
      if (!env.DB || typeof env.DB.prepare !== 'function') return respond({ ok: false, error: 'database_not_configured' }, 503);
      let user;
      try { user = await getSessionUser(request, env); } catch { user = null; }
      if (!user) return respond({ ok: false, error: 'unauthorized' }, 401);
      if (user.role !== 'admin') return respond({ ok: false, error: 'forbidden' }, 403);
      const queueLimited = rateLimit(request, 'adminClassifiedRead', RATE_LIMITS.adminClassifiedRead, requestId);
      if (queueLimited) return queueLimited;
      const status = String(url.searchParams.get('status') || 'pending');
      if (!['pending', 'active', 'rejected', 'removed', 'expired'].includes(status)) return respond({ ok: false, error: 'invalid_status_filter' }, 400);
      const limit = Number(url.searchParams.get('limit') || 20);
      const offset = Number(url.searchParams.get('offset') || 0);
      if (!Number.isInteger(limit) || limit < 1 || limit > 50 || !Number.isInteger(offset) || offset < 0 || offset > 100000) return respond({ ok: false, error: 'invalid_pagination' }, 400);
      try {
        const rows = await env.DB.prepare(
          `SELECT a.id, a.user_id, a.title, a.description, a.category, a.price, a.location, a.status,
                  a.moderation_note, a.reviewed_by, a.reviewed_at, a.created_at, a.expires_at,
                  u.phone AS owner_phone,
                  (SELECT COUNT(*) FROM classified_reports r WHERE r.ad_id = a.id AND r.status = 'open') AS open_reports
           FROM classified_ads a LEFT JOIN users u ON u.id = a.user_id
           WHERE a.status = ? ORDER BY a.created_at DESC, a.id DESC LIMIT ? OFFSET ?`
        ).bind(status, limit, offset).all();
        return respond({ ok: true, ads: rows.results || [], pagination: { status, limit, offset } });
      } catch { return respond({ ok: false, error: 'database_query_failed' }, 503); }
    }

    if (classifiedModerateMatch && request.method === 'POST') {
      if (!env.DB || typeof env.DB.prepare !== 'function') return respond({ ok: false, error: 'database_not_configured' }, 503);
      let user;
      try { user = await getSessionUser(request, env); } catch { user = null; }
      if (!user) return respond({ ok: false, error: 'unauthorized' }, 401);
      if (user.role !== 'admin') return respond({ ok: false, error: 'forbidden' }, 403);
      const moderateLimited = rateLimit(request, 'adminClassifiedWrite', RATE_LIMITS.adminClassifiedWrite, requestId);
      if (moderateLimited) return moderateLimited;
      let adId = '';
      try { adId = decodeURIComponent(classifiedModerateMatch[1]); } catch { return respond({ ok: false, error: 'invalid_ad_id' }, 400); }
      if (!adId || adId.includes('/')) return respond({ ok: false, error: 'invalid_ad_id' }, 400);
      if (!requireJsonContentType(request)) return respond({ ok: false, error: 'content_type_required' }, 415);
      const parsed = await parseBody(request, 4096);
      if (parsed.error) return respond({ ok: false, error: parsed.error.code || 'invalid_json' }, parsed.error.code === 'body_too_large' ? 413 : 400);
      const decision = String(parsed.body?.decision || '').trim();
      if (!['approve', 'reject'].includes(decision)) return respond({ ok: false, error: 'invalid_decision' }, 400);
      const note = parsed.body?.note === undefined || parsed.body?.note === null ? null : String(parsed.body.note).trim();
      if (note !== null && utf8ByteLength(note) > 500) return respond({ ok: false, error: 'invalid_moderation_note' }, 400);
      const nextStatus = decision === 'approve' ? 'active' : 'rejected';
      try {
        const ad = await env.DB.prepare('SELECT id, user_id, status FROM classified_ads WHERE id = ? LIMIT 1').bind(adId).first();
        if (!ad) return respond({ ok: false, error: 'ad_not_found' }, 404);
        // An admin who owns the ad must not rule on it; another admin has to.
        if (ad.user_id === user.id) return respond({ ok: false, error: 'cannot_moderate_own_ad' }, 403);
        // Approving only makes sense for an ad that is not already live; rejecting
        // also covers a live ad, which is how a reported listing is taken down.
        const moderatableFrom = decision === 'approve' ? ['pending', 'rejected'] : ['pending', 'active', 'rejected'];
        if (!moderatableFrom.includes(ad.status)) return respond({ ok: false, error: 'ad_not_moderatable', status: ad.status }, 409);
        const updated = await env.DB.prepare(
          "UPDATE classified_ads SET status = ?, moderation_note = ?, reviewed_by = ?, reviewed_at = CURRENT_TIMESTAMP, updated_at = CURRENT_TIMESTAMP WHERE id = ? AND status = ?"
        ).bind(nextStatus, note, user.id, adId, ad.status).run();
        if (Number(updated?.meta?.changes || 0) !== 1) return respond({ ok: false, error: 'ad_not_moderatable' }, 409);
        // The status change is committed before the audit row, so a concurrent
        // moderator can never produce an audit record for a decision that lost.
        await env.DB.batch([
          env.DB.prepare('INSERT INTO classified_moderation_audit (ad_id, actor_user_id, from_status, to_status, note) VALUES (?, ?, ?, ?, ?)')
            .bind(adId, user.id, ad.status, nextStatus, note),
          env.DB.prepare('UPDATE classified_reports SET status = ? WHERE ad_id = ? AND status = ?')
            .bind(decision === 'approve' ? 'dismissed' : 'actioned', adId, 'open')
        ]);
        return respond({ ok: true, ad: { id: adId, status: nextStatus, moderation_note: note, reviewed_by: user.id } });
      } catch { return respond({ ok: false, error: 'database_query_failed' }, 503); }
    }

    if (url.pathname === '/api/admin/classified-reports' && request.method === 'GET') {
      if (!env.DB || typeof env.DB.prepare !== 'function') return respond({ ok: false, error: 'database_not_configured' }, 503);
      let user;
      try { user = await getSessionUser(request, env); } catch { user = null; }
      if (!user) return respond({ ok: false, error: 'unauthorized' }, 401);
      if (user.role !== 'admin') return respond({ ok: false, error: 'forbidden' }, 403);
      const reportsLimited = rateLimit(request, 'adminClassifiedRead', RATE_LIMITS.adminClassifiedRead, requestId);
      if (reportsLimited) return reportsLimited;
      const status = String(url.searchParams.get('status') || 'open');
      if (!['open', 'dismissed', 'actioned'].includes(status)) return respond({ ok: false, error: 'invalid_status_filter' }, 400);
      const limit = Number(url.searchParams.get('limit') || 20);
      const offset = Number(url.searchParams.get('offset') || 0);
      if (!Number.isInteger(limit) || limit < 1 || limit > 50 || !Number.isInteger(offset) || offset < 0 || offset > 100000) return respond({ ok: false, error: 'invalid_pagination' }, 400);
      try {
        const rows = await env.DB.prepare(
          `SELECT r.id, r.ad_id, r.reporter_user_id, r.reason, r.note, r.status, r.created_at,
                  a.title AS ad_title, a.status AS ad_status
           FROM classified_reports r JOIN classified_ads a ON a.id = r.ad_id
           WHERE r.status = ? ORDER BY r.created_at DESC, r.id DESC LIMIT ? OFFSET ?`
        ).bind(status, limit, offset).all();
        return respond({ ok: true, reports: rows.results || [], pagination: { status, limit, offset } });
      } catch { return respond({ ok: false, error: 'database_query_failed' }, 503); }
    }

    // Social API: profile, feed, text posts, follows, likes and comments.
    const socialProfileMatch = url.pathname.match(/^\/api\/social\/profiles\/([^/]+)$/);
    const socialFollowMatch = url.pathname.match(/^\/api\/social\/follow\/([^/]+)$/);
    const socialFollowRequestActionMatch = url.pathname.match(/^\/api\/social\/follow-requests\/([^/]+)\/(accept|reject)$/);
    const socialPostMatch = url.pathname.match(/^\/api\/social\/posts\/([^/]+)(?:\/(like|comments))?$/);
    const socialMediaMatch = url.pathname.match(/^\/api\/social\/media\/([^/]+)$/);
    const socialAvatarUserMatch = url.pathname.match(/^\/api\/social\/avatars\/([^/]+)$/);
    const socialCommentMatch = url.pathname.match(/^\/api\/social\/posts\/([^/]+)\/comments\/([^/]+)$/);
    const socialCommentLikeMatch = url.pathname.match(/^\/api\/social\/posts\/([^/]+)\/comments\/([^/]+)\/like$/);
    const socialReportMatch = url.pathname.match(/^\/api\/social\/posts\/([^/]+)\/report$/);
    const socialSaveMatch = url.pathname.match(/^\/api\/social\/posts\/([^/]+)\/save$/);
    const socialBlockMatch = url.pathname.match(/^\/api\/social\/blocks\/([^/]+)$/);
    const socialUserMatch = url.pathname.match(/^\/api\/social\/users\/([^/]+)\/(report|mute)$/);
    const adminSocialReportMatch = url.pathname.match(/^\/api\/admin\/social-reports\/([^/]+)\/resolve$/);
    const socialCommentReportMatch = url.pathname.match(/^\/api\/social\/posts\/([^/]+)\/comments\/([^/]+)\/report$/);
    const socialPinMatch = url.pathname.match(/^\/api\/social\/posts\/([^/]+)\/pin$/);
    const adminCommentReportMatch = url.pathname.match(/^\/api\/admin\/comment-reports\/([^/]+)\/resolve$/);
    const adminUserReportMatch = url.pathname.match(/^\/api\/admin\/user-reports\/([^/]+)\/resolve$/);
    const adminSocialPostRestoreMatch = url.pathname.match(/^\/api\/admin\/social-posts\/([^/]+)\/restore$/);
    if ((url.pathname.startsWith('/api/social/') || url.pathname.startsWith('/api/admin/social-reports') || url.pathname.startsWith('/api/admin/user-reports') || url.pathname.startsWith('/api/admin/social-posts')) && request.method === 'OPTIONS') return corsPreflight(request, env, 'GET, POST, PATCH, DELETE, OPTIONS', 'Content-Type, Authorization', requestId);

    // R2 is the intended home for post media, but it has to be enabled on the
    // account first. Until then the same interface is served from a KV namespace so
    // photos and videos can be published today; moving to R2 later is a binding
    // change, not a code change.
    const socialMediaStore = (env) => {
      if (env.SOCIAL_MEDIA) return env.SOCIAL_MEDIA;
      if (!env.SOCIAL_KV) return null;
      const kv = env.SOCIAL_KV;
      return {
        async put(key, bytes, options) {
          await kv.put(key, bytes, { metadata: { contentType: options?.httpMetadata?.contentType || 'application/octet-stream' } });
        },
        async get(key) {
          const stored = await kv.getWithMetadata(key, 'arrayBuffer');
          if (!stored || !stored.value) return null;
          const body = stored.value;
          return { body, size: body.byteLength ?? body.length ?? 0, httpMetadata: { contentType: stored.metadata?.contentType || 'application/octet-stream' } };
        },
        async delete(key) { await kv.delete(key); }
      };
    };

    if (socialMediaMatch && request.method === 'GET') {
      const mediaStore = socialMediaStore(env);
      if (!mediaStore) return respond({ ok: false, error: 'social_media_storage_unavailable' }, 503);
      let mediaId = '';
      try { mediaId = decodeURIComponent(socialMediaMatch[1]); } catch { return respond({ ok: false, error: 'media_not_found' }, 404); }
      let viewer = null; try { viewer = await getSessionUser(request, env); } catch {}
      try {
        const media = await env.DB.prepare(
          "SELECT m.storage_key,m.mime_type,p.user_id,p.visibility,p.is_published,p.is_deleted,COALESCE(pr.is_private,0) AS is_private FROM post_media m JOIN posts p ON p.id=m.post_id LEFT JOIN profiles pr ON pr.user_id=p.user_id WHERE m.id=?"
        ).bind(mediaId).first();
        if (!media || !Number(media.is_published) || Number(media.is_deleted)) return respond({ ok: false, error: 'media_not_found' }, 404);
        if (viewer) {
          const blocked = await env.DB.prepare("SELECT 1 AS x FROM user_blocks WHERE (blocker_user_id=? AND blocked_user_id=?) OR (blocker_user_id=? AND blocked_user_id=?) LIMIT 1").bind(viewer.id, media.user_id, media.user_id, viewer.id).first();
          if (blocked) return respond({ ok: false, error: 'media_not_found' }, 404);
        }
        const access = await env.DB.prepare(
          "SELECT 1 AS allowed WHERE ?=? OR (?='public' AND (?=0 OR EXISTS(SELECT 1 FROM follows WHERE follower_user_id=? AND followed_user_id=?))) OR (?='followers' AND EXISTS(SELECT 1 FROM follows WHERE follower_user_id=? AND followed_user_id=?))"
        ).bind(viewer?.id || '',media.user_id,media.visibility,Number(media.is_private),viewer?.id || '',media.user_id,media.visibility,viewer?.id || '',media.user_id).first();
        if (!access) return respond({ ok: false, error: 'media_not_found' }, 404);
        const object = await mediaStore.get(media.storage_key);
        if (!object) return respond({ ok: false, error: 'media_not_found' }, 404);
        const mime = ['image/jpeg','image/png','image/webp','video/mp4','video/webm'].includes(media.mime_type) ? media.mime_type : 'application/octet-stream';
        return new Response(object.body, { status: 200, headers: corsHeaders(request, env, {
          'Content-Type': mime, 'Content-Disposition': 'inline', 'Cache-Control': 'private, no-store',
          'X-Content-Type-Options': 'nosniff', 'X-Request-ID': requestId
        }) });
      } catch { return respond({ ok: false, error: 'social_media_read_failed' }, 503); }
    }


    // The profile is a collection member: /api/social/profiles/:id. PATCH only
    // ever targets the caller's own profile, so a foreign id is refused instead
    // of silently editing someone else's. The singular form stays as a
    // deprecated alias for older tabs still open on v212.
    if ((url.pathname === '/api/social/profile' || socialProfileMatch) && request.method === 'PATCH') {
      const user = await getSessionUser(request, env);
      if (!user) return respond({ ok: false, error: 'unauthorized' }, 401);
      if (socialProfileMatch) {
        let targetId = '';
        try { targetId = decodeURIComponent(socialProfileMatch[1]); } catch { return respond({ ok: false, error: 'invalid_profile_target' }, 400); }
        if (targetId !== user.id) return respond({ ok: false, error: 'forbidden_profile_target' }, 403);
      }
      if (!requireJsonContentType(request)) return respond({ ok: false, error: 'content_type_required' }, 415);
      const parsed = await parseBody(request, 4096);
      if (parsed.error) return respond({ ok: false, error: parsed.error.code || 'invalid_json' }, parsed.error.code === 'body_too_large' ? 413 : 400);
      const b = parsed.body || {}, name = String(b.display_name || '').trim(), bio = String(b.bio || '').trim(), website = String(b.website || '').trim();
      const privacy = b.is_private === true || b.is_private === 1 ? 1 : b.is_private === false || b.is_private === 0 ? 0 : null;
      if (utf8ByteLength(name) < 2 || utf8ByteLength(name) > 80 || utf8ByteLength(bio) > 500 || utf8ByteLength(website) > 200 || privacy === null || (website && !/^https:\/\/[^\s]{3,190}$/i.test(website))) return respond({ ok: false, error: 'invalid_profile' }, 400);
      try {
        await env.DB.prepare("INSERT INTO profiles (id,user_id,display_name,bio,website,is_private) VALUES (?,?,?,?,?,?) ON CONFLICT(user_id) DO UPDATE SET display_name=excluded.display_name,bio=excluded.bio,website=excluded.website,is_private=excluded.is_private,updated_at=CURRENT_TIMESTAMP").bind(crypto.randomUUID(),user.id,name,bio || null,website || null,privacy).run();
        const profile = await env.DB.prepare("SELECT user_id,display_name,bio,avatar_url,website,is_private,follower_count,following_count,post_count,created_at,updated_at FROM profiles WHERE user_id=?").bind(user.id).first();
        return respond({ ok: true, profile });
      } catch { return respond({ ok: false, error: 'database_query_failed' }, 503); }
    }

    // An avatar lives at one deterministic key per user, so replacing it is one
    // write and deleting it is one delete. The public route re-checks the block
    // edge, because a photo is part of the person you blocked.
    if (socialAvatarUserMatch && (request.method === 'GET' || request.method === 'HEAD')) {
      const mediaStore = socialMediaStore(env);
      if (!mediaStore) return respond({ ok:false, error:'social_media_storage_unavailable' }, 503);
      let targetId = '';
      try { targetId = decodeURIComponent(socialAvatarUserMatch[1]); } catch { return respond({ ok:false, error:'avatar_not_found' }, 404); }
      let viewer = null; try { viewer = await getSessionUser(request, env); } catch {}
      try {
        const owner = await env.DB.prepare("SELECT p.user_id,p.avatar_url FROM profiles p JOIN users u ON u.id=p.user_id AND u.status='active' WHERE p.user_id=?").bind(targetId).first();
        if (!owner || !owner.avatar_url) return respond({ ok:false, error:'avatar_not_found' }, 404);
        if (viewer) {
          const blocked = await env.DB.prepare("SELECT 1 AS x FROM user_blocks WHERE (blocker_user_id=? AND blocked_user_id=?) OR (blocker_user_id=? AND blocked_user_id=?) LIMIT 1").bind(viewer.id, targetId, targetId, viewer.id).first();
          if (blocked) return respond({ ok:false, error:'avatar_not_found' }, 404);
        }
        const object = await mediaStore.get('social/avatars/' + targetId);
        if (!object) return respond({ ok:false, error:'avatar_not_found' }, 404);
        const mime = ['image/jpeg','image/png','image/webp'].includes(object.httpMetadata?.contentType) ? object.httpMetadata.contentType : 'image/jpeg';
        return new Response(request.method === 'HEAD' ? null : object.body, { status: 200, headers: corsHeaders(request, env, {
          'Content-Type': mime, 'Content-Disposition': 'inline', 'Cache-Control': 'public, max-age=3600',
          'X-Content-Type-Options': 'nosniff', 'X-Request-ID': requestId
        }) });
      } catch { return respond({ ok:false, error:'database_query_failed' }, 503); }
    }

    if (url.pathname === '/api/social/profile/avatar' && (request.method === 'POST' || request.method === 'DELETE')) {
      const user = await getSessionUser(request, env);
      if (!user) return respond({ ok:false, error:'unauthorized' }, 401);
      const limited = rateLimit(request, 'socialAvatar', RATE_LIMITS.socialAvatar, requestId);
      if (limited) return limited;
      const mediaStore = socialMediaStore(env);
      if (!mediaStore) return respond({ ok:false, error:'social_media_storage_unavailable' }, 503);
      const avatarKey = 'social/avatars/' + user.id;
      if (request.method === 'DELETE') {
        try {
          await mediaStore.delete(avatarKey).catch(() => {});
          await env.DB.prepare("UPDATE profiles SET avatar_url=NULL,updated_at=CURRENT_TIMESTAMP WHERE user_id=?").bind(user.id).run();
          return respond({ ok:true, avatar_url:null });
        } catch { return respond({ ok:false, error:'database_query_failed' }, 503); }
      }
      const contentType = String(request.headers.get('Content-Type') || '').toLowerCase();
      if (!contentType.startsWith('multipart/form-data')) return respond({ ok:false, error:'content_type_required' }, 415);
      if (Number(request.headers.get('Content-Length') || 0) > 4 * 1024 * 1024) return respond({ ok:false, error:'body_too_large' }, 413);
      let form;
      try { form = await request.formData(); } catch { return respond({ ok:false, error:'invalid_media_form' }, 400); }
      const file = form.get('avatar');
      if (!file || typeof file === 'string' || typeof file.arrayBuffer !== 'function' || !file.size) return respond({ ok:false, error:'invalid_avatar' }, 400);
      if (file.size > 2 * 1024 * 1024) return respond({ ok:false, error:'avatar_too_large' }, 400);
      const type = String(file.type || '').toLowerCase();
      if (!['image/jpeg','image/png','image/webp'].includes(type)) return respond({ ok:false, error:'unsupported_avatar' }, 400);
      const view = new Uint8Array(await file.arrayBuffer());
      const signatureOk = type === 'image/jpeg' ? view[0] === 0xff && view[1] === 0xd8 && view[2] === 0xff
        : type === 'image/png' ? view[0] === 0x89 && view[1] === 0x50 && view[2] === 0x4e && view[3] === 0x47
        : String.fromCharCode(...view.slice(0, 4)) === 'RIFF' && String.fromCharCode(...view.slice(8, 12)) === 'WEBP';
      if (!signatureOk) return respond({ ok:false, error:'invalid_media_content' }, 400);
      try {
        await mediaStore.put(avatarKey, view, { httpMetadata: { contentType: type } });
        const avatarUrl = '/api/social/avatars/' + encodeURIComponent(user.id) + '?v=' + Date.now();
        await env.DB.batch([
          env.DB.prepare("INSERT INTO profiles (id,user_id,display_name) VALUES (?,?,'کاربر نجات بده') ON CONFLICT(user_id) DO NOTHING").bind(crypto.randomUUID(), user.id),
          env.DB.prepare("UPDATE profiles SET avatar_url=?,updated_at=CURRENT_TIMESTAMP WHERE user_id=?").bind(avatarUrl, user.id)
        ]);
        return respond({ ok:true, avatar_url:avatarUrl }, 201);
      } catch { return respond({ ok:false, error:'database_query_failed' }, 503); }
    }

    // People discovery: who exists on the network, who I already follow, and
    // whether the profile is mine. Only public profiles are listed here; a
    // private profile stays reachable by id so a follow request can be sent.
    if (url.pathname === '/api/social/people' && request.method === 'GET') {
      let viewer = null; try { viewer = await getSessionUser(request, env); } catch {}
      const viewerId = viewer?.id || '';
      const q = String(url.searchParams.get('q') || '').trim().slice(0, 60);
      const limit = Number(url.searchParams.get('limit') || 12), offset = Number(url.searchParams.get('offset') || 0);
      if (!Number.isInteger(limit) || limit < 1 || limit > 24) return respond({ ok: false, error: 'invalid_limit' }, 400);
      if (!Number.isInteger(offset) || offset < 0 || offset > 10000) return respond({ ok: false, error: 'invalid_pagination' }, 400);
      const pattern = `%${q.replace(/[\\%_]/g, (ch) => `\\${ch}`)}%`;
      try {
        const rows = await env.DB.prepare(
          "SELECT pr.user_id,pr.display_name,pr.bio,pr.avatar_url,pr.follower_count,pr.following_count,pr.post_count," +
          "CASE WHEN EXISTS(SELECT 1 FROM follows f WHERE f.follower_user_id=? AND f.followed_user_id=pr.user_id) THEN 1 ELSE 0 END AS is_following," +
          "CASE WHEN ?=pr.user_id THEN 1 ELSE 0 END AS is_me " +
          "FROM profiles pr JOIN users u ON u.id=pr.user_id AND u.status='active' " +
          "WHERE pr.is_private=0 AND pr.user_id<>? AND (?='' OR pr.display_name LIKE ? ESCAPE '\\') " +
          "ORDER BY pr.post_count DESC,pr.follower_count DESC,pr.display_name LIMIT ? OFFSET ?"
        ).bind(viewerId, viewerId, viewerId, q, pattern, limit + 1, offset).all();
        const page = (rows.results || []).slice(0, limit);
        return respond({ ok: true, people: page, query: q, pagination: { limit, offset, has_more: (rows.results || []).length > limit } });
      } catch { return respond({ ok: false, error: 'database_query_failed' }, 503); }
    }

    // The accounts the signed-in user follows, so they can prune the list.
    if (url.pathname === '/api/social/following' && request.method === 'GET') {
      const user = await getSessionUser(request, env);
      if (!user) return respond({ ok: false, error: 'unauthorized' }, 401);
      const limit = Number(url.searchParams.get('limit') || 30);
      const cursor = parseSocialCursor(url.searchParams.get('cursor'));
      const qText = String(url.searchParams.get('q') || '').trim().slice(0, 80);
      const qPattern = qText ? '%' + qText.replace(/[\\%_]/g, '\\$&') + '%' : '';
      if (!Number.isInteger(limit) || limit < 1 || limit > 100 || !cursor) return respond({ ok:false, error:'invalid_pagination' }, 400);
      try {
        const rows = await env.DB.prepare(
          "SELECT pr.user_id,pr.display_name,pr.avatar_url,pr.post_count,pr.follower_count,f.created_at AS followed_at FROM follows f " +
          "JOIN profiles pr ON pr.user_id=f.followed_user_id JOIN users u ON u.id=pr.user_id AND u.status='active' " +
          "WHERE f.follower_user_id=? AND (?='' OR f.created_at<? OR (f.created_at=? AND f.followed_user_id<?)) " +
          "AND (?='' OR pr.display_name LIKE ? ESCAPE '\\' OR pr.user_id LIKE ? ESCAPE '\\') " +
          "ORDER BY f.created_at DESC, f.followed_user_id DESC LIMIT ?"
        ).bind(user.id, cursor.createdAt, cursor.createdAt, cursor.createdAt, cursor.id, qText, qPattern, qPattern, limit + 1).all();
        const page = (rows.results || []).slice(0, limit), hasMore = (rows.results || []).length > limit, last = page[page.length - 1];
        const count = qText
          ? await env.DB.prepare("SELECT COUNT(*) AS n FROM follows f JOIN profiles pr ON pr.user_id=f.followed_user_id JOIN users u ON u.id=pr.user_id AND u.status='active' WHERE f.follower_user_id=? AND (pr.display_name LIKE ? ESCAPE '\\' OR pr.user_id LIKE ? ESCAPE '\\')").bind(user.id, qPattern, qPattern).first()
          : await env.DB.prepare("SELECT following_count AS n FROM profiles WHERE user_id=?").bind(user.id).first();
        return respond({ ok: true, following: page, total: Number(count?.n || 0), query: qText, pagination: { limit, has_more: hasMore, next_cursor: hasMore && last ? `${last.followed_at}|${last.user_id}` : null } });
      } catch { return respond({ ok: false, error: 'database_query_failed' }, 503); }
    }

    if (socialProfileMatch && request.method === 'GET') {
      const targetId = decodeURIComponent(socialProfileMatch[1]);
      let viewer = null; try { viewer = await getSessionUser(request, env); } catch {}
      try {
        const activeUser = await env.DB.prepare("SELECT id FROM users WHERE id=? AND status='active'").bind(targetId).first();
        if (!activeUser) return respond({ ok:false,error:'profile_not_found' },404);
        const blockEdge = viewer ? await env.DB.prepare("SELECT 1 AS x FROM user_blocks WHERE (blocker_user_id=? AND blocked_user_id=?) OR (blocker_user_id=? AND blocked_user_id=?) LIMIT 1").bind(viewer.id,targetId,targetId,viewer.id).first() : null;
        if (blockEdge) return respond({ ok:false,error:'profile_not_found' },404);
        await env.DB.prepare("INSERT INTO profiles (id,user_id,display_name) VALUES (?,?,'کاربر نجات بده') ON CONFLICT(user_id) DO NOTHING").bind(crypto.randomUUID(),targetId).run();
        const p = await env.DB.prepare("SELECT p.user_id,p.display_name,p.bio,p.avatar_url,p.website,p.is_private,p.follower_count,p.following_count,p.post_count,CASE WHEN ?=p.user_id THEN 1 ELSE 0 END AS is_me,CASE WHEN EXISTS(SELECT 1 FROM follows f WHERE f.follower_user_id=? AND f.followed_user_id=p.user_id) THEN 1 ELSE 0 END AS is_following,CASE WHEN EXISTS(SELECT 1 FROM follow_requests fr WHERE fr.follower_user_id=? AND fr.followed_user_id=p.user_id) THEN 1 ELSE 0 END AS request_pending,CASE WHEN EXISTS(SELECT 1 FROM user_mutes um WHERE um.muter_user_id=? AND um.muted_user_id=p.user_id) THEN 1 ELSE 0 END AS is_muted FROM profiles p JOIN users u ON u.id=p.user_id AND u.status='active' WHERE p.user_id=?").bind(viewer?.id || '',viewer?.id || '',viewer?.id || '',viewer?.id || '',targetId).first();
        if (!p) return respond({ ok: false, error: 'profile_not_found' }, 404);
        if (Number(p.is_private) && !Number(p.is_me) && !Number(p.is_following)) return respond({ ok: true, profile: { user_id:p.user_id,display_name:p.display_name,is_private:1,follower_count:p.follower_count,following_count:p.following_count,post_count:p.post_count,is_following:false,request_pending:Number(p.request_pending)===1 }, posts:[] });
        const limit = Number(url.searchParams.get('limit') || 20), offset = Number(url.searchParams.get('offset') || 0);
        if (!Number.isInteger(limit) || limit < 1 || limit > 50 || !Number.isInteger(offset) || offset < 0 || offset > 10000) return respond({ ok:false, error:'invalid_pagination' }, 400);
        const pinned = offset === 0 ? await env.DB.prepare("SELECT posts.id,posts.user_id,? AS display_name,posts.content,posts.post_type,posts.visibility,posts.like_count,posts.edited_at,posts.comment_count,posts.created_at,posts.is_pinned,(SELECT json_group_array(json_object('id',m.id,'media_type',m.media_type)) FROM post_media m WHERE m.post_id=posts.id) AS media_json,CASE WHEN EXISTS(SELECT 1 FROM post_likes l WHERE l.post_id=posts.id AND l.user_id=?) THEN 1 ELSE 0 END AS liked_by_me,CASE WHEN EXISTS(SELECT 1 FROM post_saves sv WHERE sv.post_id=posts.id AND sv.user_id=?) THEN 1 ELSE 0 END AS saved_by_me FROM posts WHERE posts.user_id=? AND posts.is_published=1 AND posts.is_deleted=0 AND posts.is_pinned=1 AND (posts.visibility='public' OR ?=1 OR (posts.visibility='followers' AND ?=1)) ORDER BY posts.created_at DESC,posts.id DESC LIMIT 1")
          .bind(p.display_name || 'کاربر نجات بده',viewer?.id || '',viewer?.id || '',targetId,Number(p.is_me),Number(p.is_following)).first() : null;
        const posts = await env.DB.prepare("SELECT posts.id,posts.user_id,? AS display_name,posts.content,posts.post_type,posts.visibility,posts.like_count,posts.edited_at,posts.comment_count,posts.created_at,posts.is_pinned,(SELECT json_group_array(json_object('id',m.id,'media_type',m.media_type)) FROM post_media m WHERE m.post_id=posts.id) AS media_json,CASE WHEN EXISTS(SELECT 1 FROM post_likes l WHERE l.post_id=posts.id AND l.user_id=?) THEN 1 ELSE 0 END AS liked_by_me,CASE WHEN EXISTS(SELECT 1 FROM post_saves sv WHERE sv.post_id=posts.id AND sv.user_id=?) THEN 1 ELSE 0 END AS saved_by_me FROM posts WHERE posts.user_id=? AND posts.is_published=1 AND posts.is_deleted=0 AND posts.is_pinned=0 AND (posts.visibility='public' OR ?=1 OR (posts.visibility='followers' AND ?=1)) ORDER BY posts.created_at DESC,posts.id DESC LIMIT ? OFFSET ?").bind(p.display_name || 'کاربر نجات بده',viewer?.id || '',viewer?.id || '',targetId,Number(p.is_me),Number(p.is_following),limit,offset).all();
        return respond({ ok:true,profile:p,pinned:pinned?{...pinned,media:JSON.parse(pinned.media_json || '[]')}:null,posts:(posts.results || []).map(row=>({...row,media:JSON.parse(row.media_json || '[]')})),pagination:{limit,offset}});
      } catch { return respond({ ok:false,error:'database_query_failed' },503); }
    }

    // Three rivers, Instagram's order. "برای تو" puts the relationship first, then
    // how much the post moved people, then freshness; "دنبال‌شده‌ها" keeps only the
    // people I follow; "تازه" is the plain keyset timeline. A guest has no graph,
    // so a guest defaults to the timeline.
    if (url.pathname === '/api/social/feed' && request.method === 'GET') {
      let viewer = null; try { viewer = await getSessionUser(request, env); } catch {}
      const limit=Number(url.searchParams.get('limit') || 20), offset=Number(url.searchParams.get('offset') || 0);
      const cursor=parseSocialCursor(url.searchParams.get('before'));
      if (!Number.isInteger(limit)||limit<1||limit>50||!Number.isInteger(offset)||offset<0||offset>10000||!cursor) return respond({ok:false,error:'invalid_pagination'},400);
      const requested = String(url.searchParams.get('sort') || '');
      const sort = ['top','following','recent'].includes(requested) ? requested : (viewer ? 'top' : 'recent');
      const viewerId = viewer?.id || '';
      const ranked = sort === 'top';
      const rankScore = ranked
        ? "(CASE WHEN EXISTS(SELECT 1 FROM follows f0 WHERE f0.follower_user_id=? AND f0.followed_user_id=p.user_id) THEN 90 ELSE 0 END" +
          " + (p.like_count*4 + p.comment_count*8)" +
          " + MAX(0, 72 - CAST((julianday('now') - julianday(p.created_at)) * 24 AS INTEGER))) AS rank_score"
        : '0 AS rank_score';
      const binds = [viewerId, viewerId];
      if (ranked) binds.push(viewerId);
      binds.push(viewerId, viewerId, viewerId, viewerId, viewerId, viewerId);
      let where = "p.is_published=1 AND p.is_deleted=0" +
        " AND NOT EXISTS(SELECT 1 FROM user_blocks b WHERE (b.blocker_user_id=? AND b.blocked_user_id=p.user_id) OR (b.blocker_user_id=p.user_id AND b.blocked_user_id=?))" +
        " AND (p.user_id=? OR (p.visibility='public' AND (COALESCE(pr.is_private,0)=0 OR EXISTS(SELECT 1 FROM follows f WHERE f.follower_user_id=? AND f.followed_user_id=p.user_id))) OR (p.visibility='followers' AND EXISTS(SELECT 1 FROM follows f WHERE f.follower_user_id=? AND f.followed_user_id=p.user_id)))" +
        " AND NOT EXISTS(SELECT 1 FROM user_mutes mu WHERE mu.muter_user_id=? AND mu.muted_user_id=p.user_id)";
      if (sort === 'following') {
        where += " AND EXISTS(SELECT 1 FROM follows f1 WHERE f1.follower_user_id=? AND f1.followed_user_id=p.user_id)";
        binds.push(viewerId);
      }
      if (ranked) {
        binds.push(limit + 1, offset);
      } else {
        where += " AND (?='' OR p.created_at<? OR (p.created_at=? AND p.id<?))";
        binds.push(cursor.createdAt, cursor.createdAt, cursor.createdAt, cursor.id, limit + 1, offset);
      }
      const orderBy = ranked ? 'rank_score DESC, p.created_at DESC, p.id DESC' : 'p.created_at DESC, p.id DESC';
      try {
        const rows=await env.DB.prepare("SELECT p.id,p.user_id,p.content,p.post_type,p.visibility,p.like_count,p.comment_count,p.created_at,p.edited_at,pr.display_name,pr.avatar_url,(SELECT json_group_array(json_object('id',m.id,'media_type',m.media_type)) FROM post_media m WHERE m.post_id=p.id) AS media_json,CASE WHEN EXISTS(SELECT 1 FROM post_likes l WHERE l.post_id=p.id AND l.user_id=?) THEN 1 ELSE 0 END AS liked_by_me," +
          "CASE WHEN EXISTS(SELECT 1 FROM post_saves sv WHERE sv.post_id=p.id AND sv.user_id=?) THEN 1 ELSE 0 END AS saved_by_me," +
          rankScore + " FROM posts p JOIN users u ON u.id=p.user_id AND u.status='active' LEFT JOIN profiles pr ON pr.user_id=p.user_id WHERE " + where +
          " ORDER BY " + orderBy + " LIMIT ? OFFSET ?").bind(...binds).all();
        const page=(rows.results || []).slice(0,limit), hasMore=(rows.results || []).length>limit, last=page[page.length-1];
        return respond({ok:true,sort,posts:page.map(row=>({...row,media:JSON.parse(row.media_json || '[]')})),pagination:{limit,offset,has_more:hasMore,next_cursor:!ranked&&hasMore&&last?`${last.created_at}|${last.id}`:null}});
      } catch { return respond({ok:false,error:'database_query_failed'},503); }
    }


    if (url.pathname === '/api/social/posts' && request.method === 'POST') {
      const user=await getSessionUser(request,env); if(!user)return respond({ok:false,error:'unauthorized'},401);
      const limited=rateLimit(request,'socialPost',RATE_LIMITS.socialPost,requestId); if(limited)return limited;
      const contentType = String(request.headers.get('Content-Type') || '').toLowerCase();
      if (contentType.startsWith('multipart/form-data')) {
        const mediaStore = socialMediaStore(env);
        if (!mediaStore) return respond({ok:false,error:'social_media_storage_unavailable'},503);
        const length = Number(request.headers.get('Content-Length') || 0);
        if (length > 52 * 1024 * 1024) return respond({ok:false,error:'body_too_large'},413);
        let form;
        try { form = await request.formData(); } catch { return respond({ok:false,error:'invalid_media_form'},400); }
        const content = String(form.get('content') || '').trim();
        const visibility = String(form.get('visibility') || 'public');
        const files = form.getAll('media').filter(file => file && typeof file !== 'string' && typeof file.arrayBuffer === 'function' && file.size > 0);
        if (!['public','followers','private'].includes(visibility) || utf8ByteLength(content)>2000 || (!content && !files.length)) return respond({ok:false,error:'invalid_post'},400);
        if (files.length > SOCIAL_MAX_MEDIA_ITEMS) return respond({ok:false,error:'too_many_media',limit:SOCIAL_MAX_MEDIA_ITEMS},400);
        const media = [];
        let totalBytes = 0;
        for (const file of files) {
          const type = String(file.type || '').toLowerCase();
          const isImage = ['image/jpeg','image/png','image/webp'].includes(type);
          const isVideo = ['video/mp4','video/webm'].includes(type);
          // KV holds at most 25MB per value, so a clip that only R2 could store must be
          // refused here instead of failing halfway through the write.
          const storageCap = env.SOCIAL_MEDIA ? 50*1024*1024 : 24*1024*1024;
          const max = isVideo ? storageCap : Math.min(10*1024*1024, storageCap);
          if ((!isImage && !isVideo) || file.size>max) return respond({ok:false,error: file.size>max && (isImage||isVideo) ? 'media_too_large' : 'unsupported_media'},400);
          totalBytes += file.size;
          if (totalBytes > 50*1024*1024) return respond({ok:false,error:'body_too_large'},413);
          const bytes = await file.arrayBuffer();
          const view = new Uint8Array(bytes);
          const signatureOk = type==='image/jpeg' ? view[0]===0xff && view[1]===0xd8 && view[2]===0xff
            : type==='image/png' ? view[0]===0x89 && view[1]===0x50 && view[2]===0x4e && view[3]===0x47
            : type==='image/webp' ? String.fromCharCode(...view.slice(0,4))==='RIFF' && String.fromCharCode(...view.slice(8,12))==='WEBP'
            : type==='video/mp4' ? String.fromCharCode(...view.slice(4,8))==='ftyp'
            : type==='video/webm' ? view[0]===0x1a && view[1]===0x45 && view[2]===0xdf && view[3]===0xa3 : false;
          if (!signatureOk) return respond({ok:false,error:'invalid_media_content'},400);
          const ext = ({'image/jpeg':'jpg','image/png':'png','image/webp':'webp','video/mp4':'mp4','video/webm':'webm'})[type];
          media.push({ id:crypto.randomUUID(), key:'social/'+user.id+'/'+crypto.randomUUID()+'.'+ext, type:isVideo?'video':'image', mime:type, size:file.size, bytes });
        }
        const stored = [];
        try {
          for (const item of media) {
            await mediaStore.put(item.key,item.bytes,{httpMetadata:{contentType:item.mime}});
            stored.push(item.key);
          }
          const id=crypto.randomUUID();
          const kinds=new Set(media.map(item=>item.type));
          const postType=media.length ? (kinds.size>1 ? 'mixed' : (kinds.has('video') ? 'video' : 'image')) : 'text';
          const statements=[
            env.DB.prepare("INSERT INTO profiles (id,user_id,display_name) VALUES (?,?,'کاربر نجات بده') ON CONFLICT(user_id) DO NOTHING").bind(crypto.randomUUID(),user.id),
            env.DB.prepare("INSERT INTO posts (id,user_id,content,post_type,visibility,is_published) VALUES (?,?,?,?,?,1)").bind(id,user.id,content||null,postType,visibility),
            ...media.map((item,index)=>env.DB.prepare("INSERT INTO post_media (id,post_id,media_type,storage_key,file_size,mime_type,sort_order) VALUES (?,?,?,?,?,?,?)").bind(item.id,id,item.type,item.key,item.size,item.mime,index)),
            env.DB.prepare("UPDATE profiles SET post_count=post_count+1,updated_at=CURRENT_TIMESTAMP WHERE user_id=?").bind(user.id)
          ];
          await env.DB.batch(statements);
          await notifyMentions(env,{actorUserId:user.id,postId:id,content});
          return respond({ok:true,post:{id,user_id:user.id,content,post_type:postType,visibility,media:media.map(item=>({id:item.id,media_type:item.type}))}},201);
        } catch {
          await Promise.all(stored.map(key=>mediaStore.delete(key).catch(()=>{})));
          return respond({ok:false,error:'database_query_failed'},503);
        }
      }
      if(!requireJsonContentType(request))return respond({ok:false,error:'content_type_required'},415);
      const parsed=await parseBody(request,8192); if(parsed.error)return respond({ok:false,error:parsed.error.code || 'invalid_json'},parsed.error.code==='body_too_large'?413:400);
      const content=String(parsed.body?.content || '').trim(), visibility=String(parsed.body?.visibility || 'public');
      if(!content||utf8ByteLength(content)>2000||!['public','followers','private'].includes(visibility))return respond({ok:false,error:'invalid_post'},400);
      try {
        const id=crypto.randomUUID();
        await env.DB.batch([
          env.DB.prepare("INSERT INTO profiles (id,user_id,display_name) VALUES (?,?,'کاربر نجات بده') ON CONFLICT(user_id) DO NOTHING").bind(crypto.randomUUID(),user.id),
          env.DB.prepare("INSERT INTO posts (id,user_id,content,post_type,visibility,is_published) VALUES (?,?,?,'text',?,1)").bind(id,user.id,content,visibility),
          env.DB.prepare("UPDATE profiles SET post_count=post_count+1,updated_at=CURRENT_TIMESTAMP WHERE user_id=?").bind(user.id)
        ]);
        await notifyMentions(env,{actorUserId:user.id,postId:id,content});
        return respond({ok:true,post:{id,user_id:user.id,content,post_type:'text',visibility,like_count:0,comment_count:0}},201);
      } catch { return respond({ok:false,error:'database_query_failed'},503); }
    }

    if (url.pathname === '/api/social/follow-requests' && request.method === 'GET') {
      const owner=await getSessionUser(request,env); if(!owner)return respond({ok:false,error:'unauthorized'},401);
      const limit = Number(url.searchParams.get('limit') || 30);
      const cursor = parseSocialCursor(url.searchParams.get('cursor'));
      if (!Number.isInteger(limit) || limit < 1 || limit > 100 || !cursor) return respond({ ok:false, error:'invalid_pagination' }, 400);
      try {
        const rows=await env.DB.prepare("SELECT r.follower_user_id,r.created_at,p.display_name,p.avatar_url FROM follow_requests r LEFT JOIN profiles p ON p.user_id=r.follower_user_id WHERE r.followed_user_id=? AND (?='' OR r.created_at>? OR (r.created_at=? AND r.follower_user_id>?)) ORDER BY r.created_at ASC,r.follower_user_id ASC LIMIT ?").bind(owner.id, cursor.createdAt, cursor.createdAt, cursor.createdAt, cursor.id, limit + 1).all();
        const page=(rows.results||[]).slice(0,limit),hasMore=(rows.results||[]).length>limit,last=page[page.length-1];
        const count=await env.DB.prepare("SELECT COUNT(*) AS n FROM follow_requests WHERE followed_user_id=?").bind(owner.id).first();
        return respond({ok:true,requests:page,total:Number(count?.n||0),pagination:{limit,has_more:hasMore,next_cursor:hasMore&&last?`${last.created_at}|${last.follower_user_id}`:null}});
      } catch { return respond({ok:false,error:'database_query_failed'},503); }
    }

    if (socialFollowRequestActionMatch && request.method==='POST') {
      const owner=await getSessionUser(request,env); if(!owner)return respond({ok:false,error:'unauthorized'},401);
      const followerId=decodeURIComponent(socialFollowRequestActionMatch[1]), action=socialFollowRequestActionMatch[2];
      if(!followerId||followerId===owner.id)return respond({ok:false,error:'invalid_follow_request'},400);
      try {
        if(action==='reject') {
          const results=await env.DB.batch([
            env.DB.prepare("DELETE FROM follow_requests WHERE follower_user_id=? AND followed_user_id=?").bind(followerId,owner.id)
          ]);
          if(Number(results?.[0]?.meta?.changes||0)!==1)return respond({ok:false,error:'follow_request_not_found'},404);
          return respond({ok:true,accepted:false});
        }
        const results=await env.DB.batch([
          env.DB.prepare("INSERT OR IGNORE INTO follows (follower_user_id,followed_user_id) SELECT ?,? WHERE EXISTS (SELECT 1 FROM follow_requests WHERE follower_user_id=? AND followed_user_id=?)").bind(followerId,owner.id,followerId,owner.id),
          env.DB.prepare("DELETE FROM follow_requests WHERE follower_user_id=? AND followed_user_id=?").bind(followerId,owner.id),
          env.DB.prepare("UPDATE profiles SET follower_count=(SELECT COUNT(*) FROM follows WHERE followed_user_id=?) WHERE user_id=?").bind(owner.id,owner.id),
          env.DB.prepare("UPDATE profiles SET following_count=(SELECT COUNT(*) FROM follows WHERE follower_user_id=?) WHERE user_id=?").bind(followerId,followerId)
        ]);
        if(Number(results?.[1]?.meta?.changes||0)!==1)return respond({ok:false,error:'follow_request_not_found'},404);
        if(Number(results?.[0]?.meta?.changes||0)===1) await notifySocial(env,{userId:followerId,actorUserId:owner.id,kind:'follow'});
        return respond({ok:true,accepted:true,already_following:Number(results?.[0]?.meta?.changes||0)===0});
      } catch { return respond({ok:false,error:'database_query_failed'},503); }
    }

    if (socialFollowMatch && (request.method==='POST'||request.method==='DELETE')) {
      const user=await getSessionUser(request,env); if(!user)return respond({ok:false,error:'unauthorized'},401);
      const limited=rateLimit(request,'socialFollow',RATE_LIMITS.socialFollow,requestId); if(limited)return limited;
      const target=decodeURIComponent(socialFollowMatch[1]); if(!target||target===user.id)return respond({ok:false,error:'invalid_follow_target'},400);
      try {
        const exists=await env.DB.prepare("SELECT p.user_id FROM profiles p JOIN users u ON u.id=p.user_id AND u.status='active' WHERE p.user_id=?").bind(target).first();
        if(!exists)return respond({ok:false,error:'profile_not_found'},404);
        if(request.method==='POST'){
          const targetProfile=await env.DB.prepare("SELECT is_private FROM profiles WHERE user_id=?").bind(target).first();
          const already=await env.DB.prepare("SELECT 1 AS yes FROM follows WHERE follower_user_id=? AND followed_user_id=?").bind(user.id,target).first();
          if(already)return respond({ok:true,following:true,already_following:true});
          if(Number(targetProfile?.is_private)===1) {
            const asked=await env.DB.prepare("INSERT OR IGNORE INTO follow_requests (follower_user_id,followed_user_id) VALUES (?,?)").bind(user.id,target).run();
            if(Number(asked?.meta?.changes||0)===1) await notifySocial(env,{userId:target,actorUserId:user.id,kind:'follow_request'});
            return respond({ok:true,following:false,request_pending:true});
          }
          const r=await env.DB.prepare("INSERT OR IGNORE INTO follows (follower_user_id,followed_user_id) VALUES (?,?)").bind(user.id,target).run();
          if(Number(r?.meta?.changes||0)===1) await env.DB.batch([env.DB.prepare("UPDATE profiles SET follower_count=follower_count+1 WHERE user_id=?").bind(target),env.DB.prepare("UPDATE profiles SET following_count=following_count+1 WHERE user_id=?").bind(user.id)]);
          if(Number(r?.meta?.changes||0)===1) await notifySocial(env,{userId:target,actorUserId:user.id,kind:'follow'});
          return respond({ok:true,following:true,already_following:Number(r?.meta?.changes||0)===0});
        }
        const r=await env.DB.prepare("DELETE FROM follows WHERE follower_user_id=? AND followed_user_id=?").bind(user.id,target).run();
        await env.DB.prepare("DELETE FROM follow_requests WHERE follower_user_id=? AND followed_user_id=?").bind(user.id,target).run();
        if(Number(r?.meta?.changes||0)===1) await env.DB.batch([env.DB.prepare("UPDATE profiles SET follower_count=MAX(0,follower_count-1) WHERE user_id=?").bind(target),env.DB.prepare("UPDATE profiles SET following_count=MAX(0,following_count-1) WHERE user_id=?").bind(user.id)]);
        return respond({ok:true,following:false,request_cancelled:true});
      } catch { return respond({ok:false,error:'database_query_failed'},503); }
    }

    // One post, addressed by id: the bell and a shared link must reach a post
    // without hoping it sits on the first feed page.
    if (socialPostMatch && !socialPostMatch[2] && request.method === 'GET') {
      let viewer = null; try { viewer = await getSessionUser(request, env); } catch {}
      const viewerId = viewer?.id || '';
      let postId = '';
      try { postId = decodeURIComponent(socialPostMatch[1]); } catch { return respond({ok:false,error:'post_not_found'},404); }
      try {
        const row = await env.DB.prepare(
          "SELECT p.id,p.user_id,p.content,p.post_type,p.visibility,p.like_count,p.comment_count,p.created_at,p.edited_at,pr.display_name,pr.avatar_url," +
          "(SELECT json_group_array(json_object('id',m.id,'media_type',m.media_type)) FROM post_media m WHERE m.post_id=p.id) AS media_json," +
          "CASE WHEN EXISTS(SELECT 1 FROM post_likes l WHERE l.post_id=p.id AND l.user_id=?) THEN 1 ELSE 0 END AS liked_by_me," +
          "CASE WHEN EXISTS(SELECT 1 FROM post_saves sv WHERE sv.post_id=p.id AND sv.user_id=?) THEN 1 ELSE 0 END AS saved_by_me " +
          "FROM posts p JOIN users u ON u.id=p.user_id AND u.status='active' LEFT JOIN profiles pr ON pr.user_id=p.user_id " +
          "WHERE p.id=? AND p.is_published=1 AND p.is_deleted=0 " +
          "AND NOT EXISTS(SELECT 1 FROM user_blocks b WHERE (b.blocker_user_id=? AND b.blocked_user_id=p.user_id) OR (b.blocker_user_id=p.user_id AND b.blocked_user_id=?)) " +
          "AND (p.user_id=? OR (p.visibility='public' AND (COALESCE(pr.is_private,0)=0 OR EXISTS(SELECT 1 FROM follows f WHERE f.follower_user_id=? AND f.followed_user_id=p.user_id))) OR (p.visibility='followers' AND EXISTS(SELECT 1 FROM follows f WHERE f.follower_user_id=? AND f.followed_user_id=p.user_id))) LIMIT 1"
        ).bind(viewerId, viewerId, postId, viewerId, viewerId, viewerId, viewerId, viewerId).first();
        if (!row) return respond({ok:false,error:'post_not_found'},404);
        return respond({ok:true, post:{...row, media: JSON.parse(row.media_json || '[]')}});
      } catch { return respond({ok:false,error:'database_query_failed'},503); }
    }

    // Only the author may remove a post. The row is soft-deleted so likes and
    // comments keep their history, while the media objects leave R2 because
    // nothing can reach them through a hidden post anymore.
    if (socialPostMatch && !socialPostMatch[2] && request.method === 'DELETE') {
      const user = await getSessionUser(request, env);
      if (!user) return respond({ ok:false, error:'unauthorized' }, 401);
      const limited = rateLimit(request, 'socialEdit', RATE_LIMITS.socialEdit, requestId); if (limited) return limited;
      const postId = decodeURIComponent(socialPostMatch[1]);
      try {
        const post = await env.DB.prepare("SELECT id,user_id FROM posts WHERE id=? AND is_deleted=0").bind(postId).first();
        if (!post) return respond({ ok:false, error:'post_not_found' }, 404);
        if (post.user_id !== user.id) return respond({ ok:false, error:'forbidden_post_target' }, 403);
        const media = await env.DB.prepare("SELECT storage_key FROM post_media WHERE post_id=?").bind(postId).all();
        await env.DB.batch([
          env.DB.prepare("UPDATE posts SET is_published=0,is_deleted=1 WHERE id=?").bind(postId),
          env.DB.prepare("UPDATE profiles SET post_count=MAX(0,post_count-1),updated_at=CURRENT_TIMESTAMP WHERE user_id=?").bind(user.id)
        ]);
        const keys = (media?.results || []).map(row => row.storage_key).filter(Boolean);
        const mediaStore = socialMediaStore(env);
        if (mediaStore && keys.length) await Promise.all(keys.map(key => mediaStore.delete(key).catch(() => {})));
        return respond({ ok:true, deleted:true, id:postId, removed_media:keys.length });
      } catch { return respond({ ok:false, error:'database_query_failed' }, 503); }
    }

    if (socialPostMatch && socialPostMatch[2]==='like' && (request.method==='POST'||request.method==='DELETE')) {
      const user=await getSessionUser(request,env); if(!user)return respond({ok:false,error:'unauthorized'},401);
      const limited=rateLimit(request,'socialLike',RATE_LIMITS.socialLike,requestId); if(limited)return limited;
      const postId=decodeURIComponent(socialPostMatch[1]);
      try {
        const post=await env.DB.prepare("SELECT id,user_id,visibility FROM posts WHERE id=? AND is_published=1 AND is_deleted=0").bind(postId).first();
        if(!post)return respond({ok:false,error:'post_not_found'},404);
        const access=await env.DB.prepare("SELECT 1 AS allowed FROM posts p LEFT JOIN profiles pr ON pr.user_id=p.user_id WHERE p.id=? AND NOT EXISTS(SELECT 1 FROM user_blocks b WHERE (b.blocker_user_id=? AND b.blocked_user_id=p.user_id) OR (b.blocker_user_id=p.user_id AND b.blocked_user_id=?)) AND (p.user_id=? OR (p.visibility='public' AND (COALESCE(pr.is_private,0)=0 OR EXISTS(SELECT 1 FROM follows WHERE follower_user_id=? AND followed_user_id=p.user_id))) OR (p.visibility='followers' AND EXISTS(SELECT 1 FROM follows WHERE follower_user_id=? AND followed_user_id=p.user_id)))").bind(postId,user.id,user.id,user.id,user.id,user.id).first();
        if(!access)return respond({ok:false,error:'post_not_found'},404);
        if(request.method==='POST'){
          const r=await env.DB.prepare("INSERT OR IGNORE INTO post_likes (post_id,user_id) VALUES (?,?)").bind(postId,user.id).run();
          if(Number(r?.meta?.changes||0)===1){
            await env.DB.prepare("UPDATE posts SET like_count=like_count+1 WHERE id=?").bind(postId).run();
            await notifySocial(env,{userId:post.user_id,actorUserId:user.id,kind:'like',postId});
          }
          return respond({ok:true,liked:true,already_liked:Number(r?.meta?.changes||0)===0});
        }
        const r=await env.DB.prepare("DELETE FROM post_likes WHERE post_id=? AND user_id=?").bind(postId,user.id).run();
        if(Number(r?.meta?.changes||0)===1)await env.DB.prepare("UPDATE posts SET like_count=MAX(0,like_count-1) WHERE id=?").bind(postId).run();
        return respond({ok:true,liked:false});
      } catch { return respond({ok:false,error:'database_query_failed'},503); }
    }

    if (socialPostMatch && socialPostMatch[2]==='comments' && (request.method==='GET'||request.method==='POST')) {
      let user=null; try{user=await getSessionUser(request,env)}catch{}
      const postId=decodeURIComponent(socialPostMatch[1]);
      if(request.method==='POST'&&!user)return respond({ok:false,error:'unauthorized'},401);
      if(request.method==='POST'){const limited=rateLimit(request,'socialComment',RATE_LIMITS.socialComment,requestId);if(limited)return limited;}
      if(request.method==='POST'&&!requireJsonContentType(request))return respond({ok:false,error:'content_type_required'},415);
      let content='',parentId=null;
      if(request.method==='POST'){
        const parsed=await parseBody(request,4096);
        if(parsed.error)return respond({ok:false,error:parsed.error.code||'invalid_json'},parsed.error.code==='body_too_large'?413:400);
        content=String(parsed.body?.content||'').trim();
        if(!content||utf8ByteLength(content)>1000)return respond({ok:false,error:'invalid_comment'},400);
        if(parsed.body?.parent_id!==undefined&&parsed.body?.parent_id!==null){
          parentId=String(parsed.body.parent_id).trim();
          if(!parentId)return respond({ok:false,error:'invalid_parent_comment'},400);
        }
      }
      try {
        const post=await env.DB.prepare("SELECT id,user_id,visibility FROM posts WHERE id=? AND is_published=1 AND is_deleted=0").bind(postId).first();
        if(!post)return respond({ok:false,error:'post_not_found'},404);
        const access=await env.DB.prepare("SELECT 1 AS allowed FROM posts p LEFT JOIN profiles pr ON pr.user_id=p.user_id WHERE p.id=? AND NOT EXISTS(SELECT 1 FROM user_blocks b WHERE (b.blocker_user_id=? AND b.blocked_user_id=p.user_id) OR (b.blocker_user_id=p.user_id AND b.blocked_user_id=?)) AND (p.user_id=? OR (p.visibility='public' AND (COALESCE(pr.is_private,0)=0 OR EXISTS(SELECT 1 FROM follows WHERE follower_user_id=? AND followed_user_id=p.user_id))) OR (p.visibility='followers' AND EXISTS(SELECT 1 FROM follows WHERE follower_user_id=? AND followed_user_id=p.user_id)))").bind(postId,user?.id || '',user?.id || '',user?.id || '',user?.id || '',user?.id || '').first();
        if(!access)return respond({ok:false,error:'post_not_found'},404);
        // Replies are one level deep: a reply cannot be answered by another reply,
        // otherwise a thread turns into an unbounded tree nobody can read.
        let parentAuthorId=null;
        if(parentId){
          const parent=await env.DB.prepare("SELECT id,user_id,parent_comment_id FROM post_comments WHERE id=? AND post_id=? AND is_deleted=0").bind(parentId,postId).first();
          if(!parent||parent.parent_comment_id)return respond({ok:false,error:'invalid_parent_comment'},400);
          parentAuthorId=parent.user_id;
        }
        if(request.method==='GET'){
          const limit=Number(url.searchParams.get('limit')||30),offset=Number(url.searchParams.get('offset')||0);
          if(!Number.isInteger(limit)||limit<1||limit>50||!Number.isInteger(offset)||offset<0||offset>10000)return respond({ok:false,error:'invalid_pagination'},400);
          const viewerId=user?.id||'';
          // Only root comments count toward the page; their replies ride along, so a
          // post with a year of chat can still be read from the top down.
          const roots=await env.DB.prepare("SELECT c.id,c.post_id,c.user_id,c.content,c.parent_comment_id,c.created_at,c.like_count,pr.display_name," +
            "CASE WHEN EXISTS(SELECT 1 FROM comment_likes cl WHERE cl.comment_id=c.id AND cl.user_id=?) THEN 1 ELSE 0 END AS liked_by_me " +
            "FROM post_comments c LEFT JOIN profiles pr ON pr.user_id=c.user_id WHERE c.post_id=? AND c.is_deleted=0 AND c.parent_comment_id IS NULL " +
            "AND NOT EXISTS(SELECT 1 FROM user_mutes mu WHERE mu.muter_user_id=? AND mu.muted_user_id=c.user_id) ORDER BY c.created_at ASC,c.id ASC LIMIT ? OFFSET ?").bind(viewerId,postId,viewerId,limit+1,offset).all();
          const page=(roots.results||[]).slice(0,limit),hasMore=(roots.results||[]).length>limit;
          let comments=page;
          if(page.length){
            const replies=await env.DB.prepare("SELECT c.id,c.post_id,c.user_id,c.content,c.parent_comment_id,c.created_at,c.like_count,pr.display_name," +
              "CASE WHEN EXISTS(SELECT 1 FROM comment_likes cl WHERE cl.comment_id=c.id AND cl.user_id=?) THEN 1 ELSE 0 END AS liked_by_me " +
              "FROM post_comments c LEFT JOIN profiles pr ON pr.user_id=c.user_id WHERE c.parent_comment_id IN ("+page.map(()=>'?').join(',')+") AND c.is_deleted=0 " +
              "AND NOT EXISTS(SELECT 1 FROM user_mutes mu WHERE mu.muter_user_id=? AND mu.muted_user_id=c.user_id) ORDER BY c.created_at ASC,c.id ASC").bind(viewerId,...page.map(root=>root.id),viewerId).all();
            const byParent=new Map();
            for(const reply of replies.results||[]){const list=byParent.get(reply.parent_comment_id)||[];list.push(reply);byParent.set(reply.parent_comment_id,list);}
            comments=page.flatMap(root=>[root,...(byParent.get(root.id)||[])]);
          }
          return respond({ok:true,comments,pagination:{limit,offset,has_more:hasMore}});
        }
        const id=crypto.randomUUID();
        await env.DB.batch([
          env.DB.prepare("INSERT INTO profiles (id,user_id,display_name) VALUES (?,?,'کاربر نجات بده') ON CONFLICT(user_id) DO NOTHING").bind(crypto.randomUUID(),user.id),
          env.DB.prepare("INSERT INTO post_comments (id,post_id,user_id,content,parent_comment_id) VALUES (?,?,?,?,?)").bind(id,postId,user.id,content,parentId),
          env.DB.prepare("UPDATE posts SET comment_count=comment_count+1 WHERE id=?").bind(postId)
        ]);
        // A reply belongs to the person it answers; the post owner hears about it
        // too unless that is the same person.
        if(parentAuthorId){
          await notifySocial(env,{userId:parentAuthorId,actorUserId:user.id,kind:'reply',postId,commentId:id});
          if(post.user_id!==parentAuthorId) await notifySocial(env,{userId:post.user_id,actorUserId:user.id,kind:'comment',postId,commentId:id});
        } else {
          await notifySocial(env,{userId:post.user_id,actorUserId:user.id,kind:'comment',postId,commentId:id});
        }
        await notifyMentions(env,{actorUserId:user.id,postId,commentId:id,content});
        return respond({ok:true,comment:{id,post_id:postId,user_id:user.id,content,parent_id:parentId}},201);
      } catch { return respond({ok:false,error:'database_query_failed'},503); }
    }

    // Reporting a person shouts to the admins; muting one is a private volume
    // knob the other side never learns about.
    if (socialUserMatch) {
      const user = await getSessionUser(request, env);
      if (!user) return respond({ ok:false, error:'unauthorized' }, 401);
      let targetId = '';
      try { targetId = decodeURIComponent(socialUserMatch[1]); } catch { return respond({ ok:false, error:'user_not_found' }, 404); }
      const action = socialUserMatch[2];
      if (!targetId || targetId === user.id) return respond({ ok:false, error:'invalid_target' }, 400);
      const allowed = action === 'report' ? request.method === 'POST' : (request.method === 'POST' || request.method === 'DELETE');
      if (!allowed) return respond({ ok:false, error:'method_not_allowed' }, 405);
      try {
        const target = await env.DB.prepare("SELECT id FROM users WHERE id=? AND status='active'").bind(targetId).first();
        if (!target) return respond({ ok:false, error:'user_not_found' }, 404);
        if (action === 'report') {
          const limited = rateLimit(request, 'socialReport', RATE_LIMITS.socialReport, requestId); if (limited) return limited;
          let body = {}; try { body = await request.json(); } catch { return respond({ ok:false, error:'invalid_body' }, 400); }
          const reason = String(body?.reason || '').trim();
          if (!['spam','abuse','impersonation','harassment','other'].includes(reason)) return respond({ ok:false, error:'invalid_reason' }, 400);
          const note = body?.note ? String(body.note).trim().slice(0, 500) : null;
          const inserted = await env.DB.prepare("INSERT OR IGNORE INTO user_reports (id,reporter_user_id,reported_user_id,reason,note) VALUES (?,?,?,?,?)")
            .bind(crypto.randomUUID(), user.id, targetId, reason, note).run();
          const changed = Number(inserted?.meta?.changes || 0) === 1;
          return respond({ ok:true, reported:true, already_reported:!changed }, changed ? 201 : 200);
        }
        if (request.method === 'POST') {
          const inserted = await env.DB.prepare("INSERT OR IGNORE INTO user_mutes (muter_user_id,muted_user_id) VALUES (?,?)").bind(user.id, targetId).run();
          return respond({ ok:true, muted:true, changed: Number(inserted?.meta?.changes || 0) === 1 });
        }
        const removed = await env.DB.prepare("DELETE FROM user_mutes WHERE muter_user_id=? AND muted_user_id=?").bind(user.id, targetId).run();
        return respond({ ok:true, muted:false, changed: Number(removed?.meta?.changes || 0) === 1 });
      } catch { return respond({ ok:false, error:'database_query_failed' }, 503); }
    }

    if (url.pathname === '/api/social/mutes' && request.method === 'GET') {
      const user = await getSessionUser(request, env);
      if (!user) return respond({ ok:false, error:'unauthorized' }, 401);
      const limit = Number(url.searchParams.get('limit') || 50);
      const cursor = parseSocialCursor(url.searchParams.get('cursor'));
      if (!Number.isInteger(limit) || limit < 1 || limit > 100 || !cursor) return respond({ ok:false, error:'invalid_pagination' }, 400);
      try {
        const rows = await env.DB.prepare(
          "SELECT m.muted_user_id,pr.display_name,m.created_at FROM user_mutes m LEFT JOIN profiles pr ON pr.user_id=m.muted_user_id " +
          "WHERE m.muter_user_id=? AND (?='' OR m.created_at<? OR (m.created_at=? AND m.muted_user_id<?)) ORDER BY m.created_at DESC, m.muted_user_id DESC LIMIT ?"
        ).bind(user.id, cursor.createdAt, cursor.createdAt, cursor.createdAt, cursor.id, limit + 1).all();
        const page = (rows.results || []).slice(0, limit), hasMore = (rows.results || []).length > limit, last = page[page.length - 1];
        const count = await env.DB.prepare("SELECT COUNT(*) AS n FROM user_mutes WHERE muter_user_id=?").bind(user.id).first();
        return respond({ ok:true, mutes: page, total: Number(count?.n || 0), pagination:{ limit, has_more:hasMore, next_cursor: hasMore && last ? `${last.created_at}|${last.muted_user_id}` : null } });
      } catch { return respond({ ok:false, error:'database_query_failed' }, 503); }
    }

    if (url.pathname === '/api/admin/user-reports' && request.method === 'GET') {
      const user = await getSessionUser(request, env);
      if (!user) return respond({ ok:false, error:'unauthorized' }, 401);
      if (user.role !== 'admin') return respond({ ok:false, error:'forbidden' }, 403);
      const status = String(url.searchParams.get('status') || 'open');
      if (!['open','resolved','dismissed','all'].includes(status)) return respond({ ok:false, error:'invalid_status_filter' }, 400);
      const limit = Number(url.searchParams.get('limit') || 20), offset = Number(url.searchParams.get('offset') || 0);
      if (!Number.isInteger(limit) || limit < 1 || limit > 50 || !Number.isInteger(offset) || offset < 0 || offset > 10000) return respond({ ok:false, error:'invalid_pagination' }, 400);
      try {
        const rows = await env.DB.prepare(
          "SELECT r.id,r.reporter_user_id,r.reported_user_id,r.reason,r.note,r.status,r.created_at," +
          "pr.display_name AS reported_name,pr.avatar_url AS reported_avatar,er.display_name AS reporter_name " +
          "FROM user_reports r LEFT JOIN profiles pr ON pr.user_id=r.reported_user_id LEFT JOIN profiles er ON er.user_id=r.reporter_user_id " +
          "WHERE (?='all' OR r.status=?) ORDER BY r.created_at DESC, r.id DESC LIMIT ? OFFSET ?"
        ).bind(status, status, limit, offset).all();
        const open = await env.DB.prepare("SELECT COUNT(*) AS n FROM user_reports WHERE status='open'").first();
        return respond({ ok:true, reports: rows.results || [], open: Number(open?.n || 0), status, pagination:{ limit, offset } });
      } catch { return respond({ ok:false, error:'database_query_failed' }, 503); }
    }

    if (adminUserReportMatch && request.method === 'POST') {
      const user = await getSessionUser(request, env);
      if (!user) return respond({ ok:false, error:'unauthorized' }, 401);
      if (user.role !== 'admin') return respond({ ok:false, error:'forbidden' }, 403);
      let body = {}; try { body = await request.json(); } catch { return respond({ ok:false, error:'invalid_body' }, 400); }
      const decision = String(body?.status || 'resolved');
      if (!['resolved','dismissed'].includes(decision)) return respond({ ok:false, error:'invalid_status' }, 400);
      const reportId = decodeURIComponent(adminUserReportMatch[1]);
      try {
        const updated = await env.DB.prepare("UPDATE user_reports SET status=?,reviewed_by=?,reviewed_at=CURRENT_TIMESTAMP WHERE id=? AND status='open'").bind(decision, user.id, reportId).run();
        if (Number(updated?.meta?.changes || 0) !== 1) return respond({ ok:false, error:'report_not_found' }, 404);
        return respond({ ok:true, report:{ id: reportId, status: decision } });
      } catch { return respond({ ok:false, error:'database_query_failed' }, 503); }
    }

    // The bell: what happened to me, newest first, plus the unread count.
    if (url.pathname === '/api/social/notifications' && request.method === 'GET') {
      const user = await getSessionUser(request, env);
      if (!user) return respond({ ok:false, error:'unauthorized' }, 401);
      const limit = Number(url.searchParams.get('limit') || 30), offset = Number(url.searchParams.get('offset') || 0);
      if (!Number.isInteger(limit) || limit < 1 || limit > 50 || !Number.isInteger(offset) || offset < 0 || offset > 10000) return respond({ ok:false, error:'invalid_pagination' }, 400);
      try {
        const rows = await env.DB.prepare(
          "SELECT n.id,n.kind,n.post_id,n.comment_id,n.note,n.is_read,n.created_at,n.actor_user_id,pr.display_name AS actor_name," +
          "pr.avatar_url AS actor_avatar,(SELECT substr(COALESCE(p.content,''),1,80) FROM posts p WHERE p.id=n.post_id) AS post_snippet " +
          "FROM notifications n LEFT JOIN profiles pr ON pr.user_id=n.actor_user_id " +
          // A moderation notice is the one thing a block or a mute must not hide:
          // hiding the admin who judged the post would hide the judgement itself.
          "WHERE n.user_id=? AND (n.kind='moderation' OR (NOT EXISTS(SELECT 1 FROM user_blocks b WHERE (b.blocker_user_id=n.user_id AND b.blocked_user_id=n.actor_user_id) OR (b.blocker_user_id=n.actor_user_id AND b.blocked_user_id=n.user_id)) AND NOT EXISTS(SELECT 1 FROM user_mutes mu WHERE mu.muter_user_id=n.user_id AND mu.muted_user_id=n.actor_user_id))) ORDER BY n.created_at DESC, n.id DESC LIMIT ? OFFSET ?"
        ).bind(user.id, limit + 1, offset).all();
        const notifications = (rows.results || []).slice(0, limit);
        const unread = await env.DB.prepare("SELECT COUNT(*) AS n FROM notifications WHERE user_id=? AND is_read=0 AND (kind='moderation' OR (NOT EXISTS(SELECT 1 FROM user_blocks b WHERE (b.blocker_user_id=notifications.user_id AND b.blocked_user_id=notifications.actor_user_id) OR (b.blocker_user_id=notifications.actor_user_id AND b.blocked_user_id=notifications.user_id)) AND NOT EXISTS(SELECT 1 FROM user_mutes mu WHERE mu.muter_user_id=notifications.user_id AND mu.muted_user_id=notifications.actor_user_id)))").bind(user.id).first();
        return respond({ ok:true, notifications, unread: Number(unread?.n || 0), pagination:{ limit, offset, has_more:(rows.results || []).length > limit } });
      } catch { return respond({ ok:false, error:'database_query_failed' }, 503); }
    }

    if (url.pathname === '/api/social/notifications/read' && request.method === 'POST') {
      const user = await getSessionUser(request, env);
      if (!user) return respond({ ok:false, error:'unauthorized' }, 401);
      try {
        const result = await env.DB.prepare("UPDATE notifications SET is_read=1 WHERE user_id=? AND is_read=0").bind(user.id).run();
        return respond({ ok:true, marked: Number(result?.meta?.changes || 0) });
      } catch { return respond({ ok:false, error:'database_query_failed' }, 503); }
    }

    // Reporting is the door to moderation: one open report per person per post,
    // and the queue is drained by an admin, never by the reporter.
    if (socialReportMatch && request.method === 'POST') {
      const user = await getSessionUser(request, env);
      if (!user) return respond({ ok:false, error:'unauthorized' }, 401);
      const limited = rateLimit(request, 'socialReport', RATE_LIMITS.socialReport, requestId);
      if (limited) return limited;
      if (!requireJsonContentType(request)) return respond({ ok:false, error:'content_type_required' }, 415);
      const parsed = await parseBody(request, 4096);
      if (parsed.error) return respond({ ok:false, error: parsed.error.code || 'invalid_json' }, parsed.error.code === 'body_too_large' ? 413 : 400);
      const reason = String(parsed.body?.reason || '').trim();
      if (!['spam','abuse','fraud','other'].includes(reason)) return respond({ ok:false, error:'invalid_report_reason' }, 400);
      const note = parsed.body?.note === undefined || parsed.body?.note === null ? null : String(parsed.body.note).trim();
      if (note !== null && utf8ByteLength(note) > 500) return respond({ ok:false, error:'invalid_report_note' }, 400);
      let postId = '';
      try { postId = decodeURIComponent(socialReportMatch[1]); } catch { return respond({ ok:false, error:'invalid_post_target' }, 400); }
      try {
        const post = await env.DB.prepare("SELECT p.id,p.user_id FROM posts p WHERE p.id=? AND p.is_published=1 AND p.is_deleted=0 AND NOT EXISTS(SELECT 1 FROM user_blocks b WHERE (b.blocker_user_id=? AND b.blocked_user_id=p.user_id) OR (b.blocker_user_id=p.user_id AND b.blocked_user_id=?)) LIMIT 1").bind(postId, user.id, user.id).first();
        if (!post) return respond({ ok:false, error:'post_not_found' }, 404);
        if (post.user_id === user.id) return respond({ ok:false, error:'cannot_report_own_post' }, 400);
        const reportId = crypto.randomUUID();
        await env.DB.prepare("INSERT INTO post_reports (id,post_id,reporter_user_id,reason,note) VALUES (?,?,?,?,?)")
          .bind(reportId, postId, user.id, reason, note).run();
        return respond({ ok:true, report:{ id:reportId, post_id:postId, reason, status:'open' } }, 201);
      } catch (error) {
        if (String(error?.message || '').includes('UNIQUE constraint failed')) return respond({ ok:false, error:'already_reported' }, 409);
        return respond({ ok:false, error:'database_query_failed' }, 503);
      }
    }

    // A comment is reportable on its own: the post may be fine while the reply is
    // not. One open file per reporter, so pressing twice cannot bury the queue.
    // A pinned post sits above the profile's timeline. One per person: pinning a
    // second post releases the first, so "pinned" always means exactly one.
    if (socialPinMatch && (request.method === 'POST' || request.method === 'DELETE')) {
      const user = await getSessionUser(request, env);
      if (!user) return respond({ ok:false, error:'unauthorized' }, 401);
      const limited = rateLimit(request, 'socialPin', RATE_LIMITS.socialPin, requestId);
      if (limited) return limited;
      let postId = '';
      try { postId = decodeURIComponent(socialPinMatch[1]); } catch { return respond({ ok:false, error:'post_not_found' }, 404); }
      try {
        const post = await env.DB.prepare("SELECT id,user_id FROM posts WHERE id=? AND is_published=1 AND is_deleted=0").bind(postId).first();
        if (!post) return respond({ ok:false, error:'post_not_found' }, 404);
        if (post.user_id !== user.id) return respond({ ok:false, error:'not_your_post' }, 403);
        if (request.method === 'DELETE') {
          const result = await env.DB.prepare("UPDATE posts SET is_pinned=0,updated_at=CURRENT_TIMESTAMP WHERE id=? AND is_pinned=1").bind(postId).run();
          return respond({ ok:true, pinned:false, changed:Number(result?.meta?.changes || 0) === 1 });
        }
        await env.DB.batch([
          env.DB.prepare("UPDATE posts SET is_pinned=0,updated_at=CURRENT_TIMESTAMP WHERE user_id=? AND is_pinned=1 AND id<>?").bind(user.id, postId),
          env.DB.prepare("UPDATE posts SET is_pinned=1,updated_at=CURRENT_TIMESTAMP WHERE id=?").bind(postId)
        ]);
        return respond({ ok:true, pinned:true, post_id:postId });
      } catch { return respond({ ok:false, error:'database_query_failed' }, 503); }
    }

    // Notification preferences: silence one kind without losing the rest. Old
    // notifications stay; the switch only stops new ones from being written.
    if (url.pathname === '/api/social/notification-preferences' && (request.method === 'GET' || request.method === 'PUT')) {
      const user = await getSessionUser(request, env);
      if (!user) return respond({ ok:false, error:'unauthorized' }, 401);
      if (request.method === 'GET') {
        try {
          const rows = await env.DB.prepare("SELECT kind FROM notification_mutes WHERE user_id=? ORDER BY kind").bind(user.id).all();
          return respond({ ok:true, muted:(rows.results || []).map((row) => row.kind), kinds:SOCIAL_NOTIFICATION_KINDS });
        } catch { return respond({ ok:false, error:'database_query_failed' }, 503); }
      }
      const limited = rateLimit(request, 'socialPreferences', RATE_LIMITS.socialPreferences, requestId);
      if (limited) return limited;
      if (!requireJsonContentType(request)) return respond({ ok:false, error:'content_type_required' }, 415);
      const parsed = await parseBody(request, 4096);
      if (parsed.error) return respond({ ok:false, error: parsed.error.code || 'invalid_json' }, parsed.error.code === 'body_too_large' ? 413 : 400);
      const raw = parsed.body?.muted;
      if (!Array.isArray(raw)) return respond({ ok:false, error:'invalid_muted_list' }, 400);
      if (raw.some((kind) => !SOCIAL_NOTIFICATION_KINDS.includes(kind))) return respond({ ok:false, error:'invalid_notification_kind' }, 400);
      const muted = [...new Set(raw)];
      try {
        const statements = [env.DB.prepare("DELETE FROM notification_mutes WHERE user_id=?").bind(user.id)];
        for (const kind of muted) statements.push(env.DB.prepare("INSERT INTO notification_mutes (user_id,kind) VALUES (?,?)").bind(user.id, kind));
        await env.DB.batch(statements);
        return respond({ ok:true, muted, kinds:SOCIAL_NOTIFICATION_KINDS });
      } catch { return respond({ ok:false, error:'database_query_failed' }, 503); }
    }

    if (socialCommentReportMatch && request.method === 'POST') {
      const user = await getSessionUser(request, env);
      if (!user) return respond({ ok:false, error:'unauthorized' }, 401);
      const limited = rateLimit(request, 'socialReport', RATE_LIMITS.socialReport, requestId);
      if (limited) return limited;
      if (!requireJsonContentType(request)) return respond({ ok:false, error:'content_type_required' }, 415);
      const parsed = await parseBody(request, 4096);
      if (parsed.error) return respond({ ok:false, error: parsed.error.code || 'invalid_json' }, parsed.error.code === 'body_too_large' ? 413 : 400);
      const reason = String(parsed.body?.reason || '').trim();
      if (!['spam','abuse','fraud','other'].includes(reason)) return respond({ ok:false, error:'invalid_report_reason' }, 400);
      const note = parsed.body?.note === undefined || parsed.body?.note === null ? null : String(parsed.body.note).trim();
      if (note !== null && utf8ByteLength(note) > 500) return respond({ ok:false, error:'invalid_report_note' }, 400);
      let postId = '', commentId = '';
      try { postId = decodeURIComponent(socialCommentReportMatch[1]); commentId = decodeURIComponent(socialCommentReportMatch[2]); } catch { return respond({ ok:false, error:'comment_not_found' }, 404); }
      try {
        const row = await env.DB.prepare(
          "SELECT c.id,c.user_id FROM post_comments c JOIN posts p ON p.id=c.post_id JOIN users u ON u.id=p.user_id AND u.status='active' LEFT JOIN profiles pr ON pr.user_id=p.user_id " +
          "WHERE c.id=? AND c.post_id=? AND c.is_deleted=0 AND p.is_published=1 AND p.is_deleted=0 " +
          "AND NOT EXISTS(SELECT 1 FROM user_blocks b WHERE (b.blocker_user_id=? AND b.blocked_user_id=p.user_id) OR (b.blocker_user_id=p.user_id AND b.blocked_user_id=?)) " +
          "AND (p.user_id=? OR (p.visibility='public' AND (COALESCE(pr.is_private,0)=0 OR EXISTS(SELECT 1 FROM follows f WHERE f.follower_user_id=? AND f.followed_user_id=p.user_id))) OR (p.visibility='followers' AND EXISTS(SELECT 1 FROM follows f WHERE f.follower_user_id=? AND f.followed_user_id=p.user_id))) " +
          "AND NOT EXISTS(SELECT 1 FROM user_mutes mu WHERE mu.muter_user_id=? AND mu.muted_user_id=c.user_id)"
        ).bind(commentId, postId, user.id, user.id, user.id, user.id, user.id, user.id).first();
        if (!row) return respond({ ok:false, error:'comment_not_found' }, 404);
        if (row.user_id === user.id) return respond({ ok:false, error:'cannot_report_own_comment' }, 400);
        const reportId = crypto.randomUUID();
        await env.DB.prepare("INSERT INTO comment_reports (id,comment_id,post_id,reporter_user_id,reason,note) VALUES (?,?,?,?,?,?)")
          .bind(reportId, commentId, postId, user.id, reason, note).run();
        return respond({ ok:true, report:{ id:reportId, comment_id:commentId, post_id:postId, reason, status:'open' } }, 201);
      } catch (error) {
        if (String(error?.message || '').includes('UNIQUE constraint failed')) return respond({ ok:false, error:'already_reported' }, 409);
        return respond({ ok:false, error:'database_query_failed' }, 503);
      }
    }

    if (url.pathname === '/api/admin/comment-reports' && request.method === 'GET') {
      const user = await getSessionUser(request, env);
      if (!user) return respond({ ok:false, error:'unauthorized' }, 401);
      if (user.role !== 'admin') return respond({ ok:false, error:'forbidden' }, 403);
      const status = String(url.searchParams.get('status') || 'open');
      if (!['open','hidden','dismissed','all'].includes(status)) return respond({ ok:false, error:'invalid_status_filter' }, 400);
      const limit = Number(url.searchParams.get('limit') || 20), offset = Number(url.searchParams.get('offset') || 0);
      if (!Number.isInteger(limit) || limit < 1 || limit > 50 || !Number.isInteger(offset) || offset < 0 || offset > 10000) return respond({ ok:false, error:'invalid_pagination' }, 400);
      try {
        const rows = await env.DB.prepare(
          "SELECT r.id,r.comment_id,r.post_id,r.reporter_user_id,r.reason,r.note,r.status,r.created_at,r.reviewed_by,r.reviewed_at," +
          "c.content AS comment_content,c.is_deleted,p.content AS post_content,pr.display_name AS author_name " +
          "FROM comment_reports r JOIN post_comments c ON c.id=r.comment_id JOIN posts p ON p.id=r.post_id LEFT JOIN profiles pr ON pr.user_id=c.user_id " +
          "WHERE (?='all' OR r.status=?) ORDER BY r.created_at DESC, r.id DESC LIMIT ? OFFSET ?"
        ).bind(status, status, limit, offset).all();
        const open = await env.DB.prepare("SELECT COUNT(*) AS n FROM comment_reports WHERE status='open'").first();
        return respond({ ok:true, reports: rows.results || [], open: Number(open?.n || 0), status, pagination:{ limit, offset } });
      } catch { return respond({ ok:false, error:'database_query_failed' }, 503); }
    }

    if (adminCommentReportMatch && request.method === 'POST') {
      const user = await getSessionUser(request, env);
      if (!user) return respond({ ok:false, error:'unauthorized' }, 401);
      if (user.role !== 'admin') return respond({ ok:false, error:'forbidden' }, 403);
      const limited = rateLimit(request, 'adminOrderWrite', RATE_LIMITS.adminOrderWrite, requestId);
      if (limited) return limited;
      if (!requireJsonContentType(request)) return respond({ ok:false, error:'content_type_required' }, 415);
      const parsed = await parseBody(request, 2048);
      if (parsed.error) return respond({ ok:false, error: parsed.error.code || 'invalid_json' }, parsed.error.code === 'body_too_large' ? 413 : 400);
      const action = String(parsed.body?.action || '').trim();
      if (!['hide','dismiss'].includes(action)) return respond({ ok:false, error:'invalid_moderation_action' }, 400);
      let reportId = '';
      try { reportId = decodeURIComponent(adminCommentReportMatch[1]); } catch { return respond({ ok:false, error:'report_not_found' }, 404); }
      try {
        const report = await env.DB.prepare("SELECT id,comment_id,post_id,status FROM comment_reports WHERE id=?").bind(reportId).first();
        if (!report) return respond({ ok:false, error:'report_not_found' }, 404);
        if (report.status !== 'open') return respond({ ok:false, error:'already_reviewed', status:report.status }, 409);
        if (action === 'dismiss') {
          await env.DB.prepare("UPDATE comment_reports SET status='dismissed',reviewed_by=?,reviewed_at=CURRENT_TIMESTAMP WHERE id=?").bind(user.id, reportId).run();
          return respond({ ok:true, action:'dismiss', hidden:false, comment_id:report.comment_id });
        }
        const comment = await env.DB.prepare("SELECT id,post_id,is_deleted FROM post_comments WHERE id=?").bind(report.comment_id).first();
        const statements = [
          env.DB.prepare("UPDATE post_comments SET is_deleted=1,updated_at=CURRENT_TIMESTAMP WHERE id=?").bind(report.comment_id),
          env.DB.prepare("UPDATE comment_reports SET status='hidden',reviewed_by=?,reviewed_at=CURRENT_TIMESTAMP WHERE comment_id=? AND status='open'").bind(user.id, report.comment_id)
        ];
        // The counter must fall with the row, or the post claims words it no longer shows.
        if (comment && Number(comment.is_deleted) === 0) {
          statements.push(env.DB.prepare("UPDATE posts SET comment_count=MAX(0,comment_count-1),updated_at=CURRENT_TIMESTAMP WHERE id=?").bind(comment.post_id));
        }
        await env.DB.batch(statements);
        return respond({ ok:true, action:'hide', hidden:true, comment_id:report.comment_id });
      } catch { return respond({ ok:false, error:'database_query_failed' }, 503); }
    }

    if (url.pathname === '/api/admin/social-reports' && request.method === 'GET') {
      const user = await getSessionUser(request, env);
      if (!user) return respond({ ok:false, error:'unauthorized' }, 401);
      if (user.role !== 'admin') return respond({ ok:false, error:'forbidden' }, 403);
      const status = String(url.searchParams.get('status') || 'open');
      if (!['open','hidden','dismissed','all'].includes(status)) return respond({ ok:false, error:'invalid_status_filter' }, 400);
      const limit = Number(url.searchParams.get('limit') || 20), offset = Number(url.searchParams.get('offset') || 0);
      if (!Number.isInteger(limit) || limit < 1 || limit > 50 || !Number.isInteger(offset) || offset < 0 || offset > 10000) return respond({ ok:false, error:'invalid_pagination' }, 400);
      try {
        const rows = await env.DB.prepare(
          "SELECT r.id,r.post_id,r.reporter_user_id,r.reason,r.note,r.status,r.created_at,r.reviewed_by,r.reviewed_at," +
          "p.content AS post_content,p.is_published,p.is_deleted,p.user_id AS author_user_id,pr.display_name AS author_name " +
          "FROM post_reports r JOIN posts p ON p.id=r.post_id LEFT JOIN profiles pr ON pr.user_id=p.user_id " +
          "WHERE (?='all' OR r.status=?) ORDER BY r.created_at DESC, r.id DESC LIMIT ? OFFSET ?"
        ).bind(status, status, limit, offset).all();
        const open = await env.DB.prepare("SELECT COUNT(*) AS n FROM post_reports WHERE status='open'").first();
        return respond({ ok:true, reports: rows.results || [], open: Number(open?.n || 0), status, pagination:{ limit, offset } });
      } catch { return respond({ ok:false, error:'database_query_failed' }, 503); }
    }

    if (adminSocialReportMatch && request.method === 'POST') {
      const user = await getSessionUser(request, env);
      if (!user) return respond({ ok:false, error:'unauthorized' }, 401);
      if (user.role !== 'admin') return respond({ ok:false, error:'forbidden' }, 403);
      const limited = rateLimit(request, 'adminOrderWrite', RATE_LIMITS.adminOrderWrite, requestId);
      if (limited) return limited;
      if (!requireJsonContentType(request)) return respond({ ok:false, error:'content_type_required' }, 415);
      const parsed = await parseBody(request, 2048);
      if (parsed.error) return respond({ ok:false, error: parsed.error.code || 'invalid_json' }, parsed.error.code === 'body_too_large' ? 413 : 400);
      const action = String(parsed.body?.action || '').trim();
      if (!['hide','dismiss'].includes(action)) return respond({ ok:false, error:'invalid_moderation_action' }, 400);
      let reportId = '';
      try { reportId = decodeURIComponent(adminSocialReportMatch[1]); } catch { return respond({ ok:false, error:'report_not_found' }, 404); }
      try {
        const report = await env.DB.prepare("SELECT id,post_id,status,reason FROM post_reports WHERE id=?").bind(reportId).first();
        if (!report) return respond({ ok:false, error:'report_not_found' }, 404);
        if (report.status !== 'open') return respond({ ok:false, error:'already_reviewed', status:report.status }, 409);
        if (action === 'dismiss') {
          await env.DB.prepare("UPDATE post_reports SET status='dismissed',reviewed_by=?,reviewed_at=CURRENT_TIMESTAMP WHERE id=?").bind(user.id, reportId).run();
          return respond({ ok:true, action:'dismiss', hidden:false, post_id:report.post_id });
        }
        const post = await env.DB.prepare("SELECT id,user_id,is_published,is_deleted FROM posts WHERE id=?").bind(report.post_id).first();
        const statements = [
          env.DB.prepare("UPDATE posts SET is_published=0,updated_at=CURRENT_TIMESTAMP WHERE id=?").bind(report.post_id),
          env.DB.prepare("UPDATE post_reports SET status='hidden',reviewed_by=?,reviewed_at=CURRENT_TIMESTAMP WHERE post_id=? AND status='open'").bind(user.id, report.post_id)
        ];
        // A hidden post must stop counting toward the author's profile, otherwise
        // the number and the list disagree forever.
        if (post && Number(post.is_published) === 1 && Number(post.is_deleted) === 0) {
          statements.push(env.DB.prepare("UPDATE profiles SET post_count=MAX(0,post_count-1),updated_at=CURRENT_TIMESTAMP WHERE user_id=?").bind(post.user_id));
        }
        await env.DB.batch(statements);
        if (post) await notifyModeration(env, { userId: post.user_id, adminId: user.id, postId: report.post_id, note: report.reason });
        return respond({ ok:true, action:'hide', hidden:true, post_id:report.post_id });
      } catch { return respond({ ok:false, error:'database_query_failed' }, 503); }
    }

    // Hiding is a decision, not a life sentence: an admin can put the post back.
    // The report rows stay as history, so the same post cannot be reported twice
    // for the same reason and the log still explains what happened.
    if (adminSocialPostRestoreMatch && request.method === 'POST') {
      const user = await getSessionUser(request, env);
      if (!user) return respond({ ok:false, error:'unauthorized' }, 401);
      if (user.role !== 'admin') return respond({ ok:false, error:'forbidden' }, 403);
      const limited = rateLimit(request, 'adminOrderWrite', RATE_LIMITS.adminOrderWrite, requestId);
      if (limited) return limited;
      let postId = '';
      try { postId = decodeURIComponent(adminSocialPostRestoreMatch[1]); } catch { return respond({ ok:false, error:'post_not_found' }, 404); }
      try {
        const post = await env.DB.prepare("SELECT id,user_id,is_published,is_deleted FROM posts WHERE id=?").bind(postId).first();
        if (!post) return respond({ ok:false, error:'post_not_found' }, 404);
        if (Number(post.is_deleted) === 1) return respond({ ok:false, error:'post_deleted' }, 409);
        if (Number(post.is_published) === 1) return respond({ ok:true, published:true, changed:false, post_id:postId });
        await env.DB.batch([
          env.DB.prepare("UPDATE posts SET is_published=1,updated_at=CURRENT_TIMESTAMP WHERE id=?").bind(postId),
          env.DB.prepare("UPDATE profiles SET post_count=post_count+1,updated_at=CURRENT_TIMESTAMP WHERE user_id=?").bind(post.user_id)
        ]);
        await notifyModeration(env, { userId: post.user_id, adminId: user.id, postId, note: 'restored' });
        return respond({ ok:true, published:true, changed:true, post_id:postId });
      } catch { return respond({ ok:false, error:'database_query_failed' }, 503); }
    }

    // Blocking is mutual invisibility: two people stop seeing each other's posts,
    // and the follow edges between them are cut in both directions.
    if (socialBlockMatch && (request.method === 'POST' || request.method === 'DELETE')) {
      const user = await getSessionUser(request, env);
      if (!user) return respond({ ok:false, error:'unauthorized' }, 401);
      const limited = rateLimit(request, 'socialBlock', RATE_LIMITS.socialBlock, requestId);
      if (limited) return limited;
      let target = '';
      try { target = decodeURIComponent(socialBlockMatch[1]); } catch { return respond({ ok:false, error:'invalid_block_target' }, 400); }
      if (!target || target === user.id) return respond({ ok:false, error:'invalid_block_target' }, 400);
      try {
        const exists = await env.DB.prepare("SELECT id FROM users WHERE id=? AND status='active'").bind(target).first();
        if (!exists) return respond({ ok:false, error:'profile_not_found' }, 404);
        if (request.method === 'DELETE') {
          const result = await env.DB.prepare("DELETE FROM user_blocks WHERE blocker_user_id=? AND blocked_user_id=?").bind(user.id, target).run();
          return respond({ ok:true, blocked:false, removed:Number(result?.meta?.changes || 0) === 1 });
        }
        await env.DB.batch([
          env.DB.prepare("INSERT OR IGNORE INTO user_blocks (blocker_user_id,blocked_user_id) VALUES (?,?)").bind(user.id, target),
          env.DB.prepare("DELETE FROM follows WHERE (follower_user_id=? AND followed_user_id=?) OR (follower_user_id=? AND followed_user_id=?)").bind(user.id, target, target, user.id),
          env.DB.prepare("DELETE FROM follow_requests WHERE (follower_user_id=? AND followed_user_id=?) OR (follower_user_id=? AND followed_user_id=?)").bind(user.id, target, target, user.id),
          env.DB.prepare(
            "UPDATE profiles SET follower_count=(SELECT COUNT(*) FROM follows WHERE followed_user_id=user_id)," +
            "following_count=(SELECT COUNT(*) FROM follows WHERE follower_user_id=user_id) WHERE user_id IN (?,?)"
          ).bind(user.id, target)
        ]);
        return respond({ ok:true, blocked:true, already_blocked:false });
      } catch { return respond({ ok:false, error:'database_query_failed' }, 503); }
    }

    if (url.pathname === '/api/social/blocks' && request.method === 'GET') {
      const user = await getSessionUser(request, env);
      if (!user) return respond({ ok:false, error:'unauthorized' }, 401);
      const limit = Number(url.searchParams.get('limit') || 50);
      const cursor = parseSocialCursor(url.searchParams.get('cursor'));
      if (!Number.isInteger(limit) || limit < 1 || limit > 100 || !cursor) return respond({ ok:false, error:'invalid_pagination' }, 400);
      try {
        const rows = await env.DB.prepare(
          "SELECT b.blocked_user_id,pr.display_name,b.created_at FROM user_blocks b LEFT JOIN profiles pr ON pr.user_id=b.blocked_user_id " +
          "WHERE b.blocker_user_id=? AND (?='' OR b.created_at<? OR (b.created_at=? AND b.blocked_user_id<?)) ORDER BY b.created_at DESC, b.blocked_user_id DESC LIMIT ?"
        ).bind(user.id, cursor.createdAt, cursor.createdAt, cursor.createdAt, cursor.id, limit + 1).all();
        const page = (rows.results || []).slice(0, limit), hasMore = (rows.results || []).length > limit, last = page[page.length - 1];
        const count = await env.DB.prepare("SELECT COUNT(*) AS n FROM user_blocks WHERE blocker_user_id=?").bind(user.id).first();
        return respond({ ok:true, blocks: page, total: Number(count?.n || 0), pagination:{ limit, has_more:hasMore, next_cursor: hasMore && last ? `${last.created_at}|${last.blocked_user_id}` : null } });
      } catch { return respond({ ok:false, error:'database_query_failed' }, 503); }
    }

    // Saving is private: the list is mine, and it keeps the post even after the
    // author's audience narrows (the reader saved it while it was visible).
    if (socialSaveMatch && (request.method === 'POST' || request.method === 'DELETE')) {
      const user = await getSessionUser(request, env);
      if (!user) return respond({ ok:false, error:'unauthorized' }, 401);
      const limited = rateLimit(request, 'socialSave', RATE_LIMITS.socialSave, requestId); if (limited) return limited;
      let postId = '';
      try { postId = decodeURIComponent(socialSaveMatch[1]); } catch { return respond({ ok:false, error:'invalid_post_target' }, 400); }
      try {
        const post = await env.DB.prepare(
          "SELECT p.id FROM posts p LEFT JOIN profiles pr ON pr.user_id=p.user_id WHERE p.id=? AND p.is_published=1 AND p.is_deleted=0 AND NOT EXISTS(SELECT 1 FROM user_blocks b WHERE (b.blocker_user_id=? AND b.blocked_user_id=p.user_id) OR (b.blocker_user_id=p.user_id AND b.blocked_user_id=?)) AND (p.user_id=? OR (p.visibility='public' AND (COALESCE(pr.is_private,0)=0 OR EXISTS(SELECT 1 FROM follows f WHERE f.follower_user_id=? AND f.followed_user_id=p.user_id))) OR (p.visibility='followers' AND EXISTS(SELECT 1 FROM follows f WHERE f.follower_user_id=? AND f.followed_user_id=p.user_id))) LIMIT 1"
        ).bind(postId, user.id, user.id, user.id, user.id, user.id).first();
        if (!post) return respond({ ok:false, error:'post_not_found' }, 404);
        if (request.method === 'POST') {
          const result = await env.DB.prepare("INSERT OR IGNORE INTO post_saves (post_id,user_id) VALUES (?,?)").bind(postId, user.id).run();
          return respond({ ok:true, saved:true, already_saved:Number(result?.meta?.changes || 0) === 0 });
        }
        const result = await env.DB.prepare("DELETE FROM post_saves WHERE post_id=? AND user_id=?").bind(postId, user.id).run();
        return respond({ ok:true, saved:false, removed:Number(result?.meta?.changes || 0) === 1 });
      } catch { return respond({ ok:false, error:'database_query_failed' }, 503); }
    }

    if (url.pathname === '/api/social/saved' && request.method === 'GET') {
      const user = await getSessionUser(request, env);
      if (!user) return respond({ ok:false, error:'unauthorized' }, 401);
      const limit = Number(url.searchParams.get('limit') || 20), offset = Number(url.searchParams.get('offset') || 0);
      if (!Number.isInteger(limit) || limit < 1 || limit > 50 || !Number.isInteger(offset) || offset < 0 || offset > 10000) return respond({ ok:false, error:'invalid_pagination' }, 400);
      try {
        const rows = await env.DB.prepare(
          "SELECT p.id,p.user_id,p.content,p.post_type,p.visibility,p.like_count,p.comment_count,p.created_at,p.edited_at,pr.display_name,pr.avatar_url," +
          "(SELECT json_group_array(json_object('id',m.id,'media_type',m.media_type)) FROM post_media m WHERE m.post_id=p.id) AS media_json," +
          "1 AS saved_by_me FROM post_saves sv JOIN posts p ON p.id=sv.post_id JOIN users u ON u.id=p.user_id AND u.status='active' " +
          "LEFT JOIN profiles pr ON pr.user_id=p.user_id WHERE sv.user_id=? AND p.is_published=1 AND p.is_deleted=0 " +
          "AND NOT EXISTS(SELECT 1 FROM user_blocks b WHERE (b.blocker_user_id=? AND b.blocked_user_id=p.user_id) OR (b.blocker_user_id=p.user_id AND b.blocked_user_id=?)) " +
          "ORDER BY sv.created_at DESC, p.id DESC LIMIT ? OFFSET ?"
        ).bind(user.id, user.id, user.id, limit + 1, offset).all();
        const page = (rows.results || []).slice(0, limit);
        return respond({ ok:true, posts:page.map(row => ({ ...row, media: JSON.parse(row.media_json || '[]') })), pagination:{ limit, offset, has_more:(rows.results || []).length > limit } });
      } catch { return respond({ ok:false, error:'database_query_failed' }, 503); }
    }

    // Search stays on public ground: a private profile's words are not indexed,
    // and a `#tag` query matches the hashtag inside the text.
    if (url.pathname === '/api/social/search' && request.method === 'GET') {
      let viewer = null; try { viewer = await getSessionUser(request, env); } catch {}
      const raw = String(url.searchParams.get('q') || '').trim().slice(0, 60);
      if (!raw) return respond({ ok:false, error:'invalid_query' }, 400);
      const limit = Number(url.searchParams.get('limit') || 20), offset = Number(url.searchParams.get('offset') || 0);
      if (!Number.isInteger(limit) || limit < 1 || limit > 50 || !Number.isInteger(offset) || offset < 0 || offset > 10000) return respond({ ok:false, error:'invalid_pagination' }, 400);
      const isTag = raw.startsWith('#');
      const needle = isTag ? raw.replace(/^#+/, '') : raw;
      if (!needle) return respond({ ok:false, error:'invalid_query' }, 400);
      const escaped = needle.replace(/[\\%_]/g, (ch) => `\\${ch}`);
      const pattern = `%${isTag ? '#' : ''}${escaped}%`;
      // A body search asks FTS5 with quoted prefix terms; a tag search stays a
      // literal LIKE so '#' keeps meaning the tag itself.
      const matchExpr = isTag ? '' : buildSocialFtsQuery(needle);
      if (!isTag && !matchExpr) return respond({ ok:true, query:raw, kind:'text', posts:[], pagination:{ limit, offset, has_more:false } });
      const viewerId = viewer?.id || '';
      try {
        const rows = await env.DB.prepare(
          "SELECT p.id,p.user_id,p.content,p.post_type,p.visibility,p.like_count,p.comment_count,p.created_at,p.edited_at,pr.display_name,pr.avatar_url," +
          "(SELECT json_group_array(json_object('id',m.id,'media_type',m.media_type)) FROM post_media m WHERE m.post_id=p.id) AS media_json," +
          "CASE WHEN EXISTS(SELECT 1 FROM post_likes l WHERE l.post_id=p.id AND l.user_id=?) THEN 1 ELSE 0 END AS liked_by_me," +
          "CASE WHEN EXISTS(SELECT 1 FROM post_saves sv WHERE sv.post_id=p.id AND sv.user_id=?) THEN 1 ELSE 0 END AS saved_by_me " +
          "FROM posts p JOIN users u ON u.id=p.user_id AND u.status='active' LEFT JOIN profiles pr ON pr.user_id=p.user_id " +
          "WHERE p.is_published=1 AND p.is_deleted=0 AND p.visibility='public' AND COALESCE(pr.is_private,0)=0 AND " +
          (isTag ? "p.content LIKE ? ESCAPE '\\' " : "p.rowid IN (SELECT rowid FROM post_search WHERE post_search MATCH ?) ") +
          "AND NOT EXISTS(SELECT 1 FROM user_blocks b WHERE (b.blocker_user_id=? AND b.blocked_user_id=p.user_id) OR (b.blocker_user_id=p.user_id AND b.blocked_user_id=?)) " +
          "AND NOT EXISTS(SELECT 1 FROM user_mutes mu WHERE mu.muter_user_id=? AND mu.muted_user_id=p.user_id) " +
          "ORDER BY p.created_at DESC, p.id DESC LIMIT ? OFFSET ?"
        ).bind(viewerId, viewerId, isTag ? pattern : matchExpr, viewerId, viewerId, viewerId, limit + 1, offset).all();
        const page = (rows.results || []).slice(0, limit);
        return respond({ ok:true, query: raw, kind: isTag ? 'tag' : 'text', posts:page.map(row => ({ ...row, media: JSON.parse(row.media_json || '[]') })), pagination:{ limit, offset, has_more:(rows.results || []).length > limit } });
      } catch { return respond({ ok:false, error:'database_query_failed' }, 503); }
    }

    // Discussions are searchable too: a word often lives in the comments, not
    // in the post. Same visibility, block and mute rules as the thread itself.
    if (url.pathname === '/api/social/comments/search' && request.method === 'GET') {
      let viewer = null; try { viewer = await getSessionUser(request, env); } catch {}
      const raw = String(url.searchParams.get('q') || '').trim().slice(0, 60);
      if (!raw) return respond({ ok:false, error:'invalid_query' }, 400);
      const limit = Number(url.searchParams.get('limit') || 20);
      const cursor = parseSocialCursor(url.searchParams.get('before'));
      if (!Number.isInteger(limit) || limit < 1 || limit > 50 || !cursor) return respond({ ok:false, error:'invalid_pagination' }, 400);
      const matchExpr = buildSocialFtsQuery(raw);
      if (!matchExpr) return respond({ ok:true, query:raw, comments:[], pagination:{ limit, has_more:false, next_cursor:null } });
      const viewerId = viewer?.id || '';
      try {
        const rows = await env.DB.prepare(
          "SELECT c.id,c.post_id,c.user_id,c.content,c.created_at,pr.display_name,pr.avatar_url,p.content AS post_snippet " +
          "FROM post_comments c JOIN posts p ON p.id=c.post_id " +
          "JOIN users u ON u.id=p.user_id AND u.status='active' " +
          "JOIN users cu ON cu.id=c.user_id AND cu.status='active' " +
          "LEFT JOIN profiles pr ON pr.user_id=c.user_id LEFT JOIN profiles pp ON pp.user_id=p.user_id " +
          "WHERE c.is_deleted=0 AND p.is_published=1 AND p.is_deleted=0 " +
          "AND (p.user_id=? OR (p.visibility='public' AND (COALESCE(pp.is_private,0)=0 OR EXISTS(SELECT 1 FROM follows f WHERE f.follower_user_id=? AND f.followed_user_id=p.user_id))) OR (p.visibility='followers' AND EXISTS(SELECT 1 FROM follows f WHERE f.follower_user_id=? AND f.followed_user_id=p.user_id))) " +
          "AND NOT EXISTS(SELECT 1 FROM user_blocks b WHERE (b.blocker_user_id=? AND b.blocked_user_id=c.user_id) OR (b.blocker_user_id=c.user_id AND b.blocked_user_id=?)) " +
          "AND NOT EXISTS(SELECT 1 FROM user_blocks b WHERE (b.blocker_user_id=? AND b.blocked_user_id=p.user_id) OR (b.blocker_user_id=p.user_id AND b.blocked_user_id=?)) " +
          "AND NOT EXISTS(SELECT 1 FROM user_mutes mu WHERE mu.muter_user_id=? AND mu.muted_user_id=c.user_id) " +
          "AND c.rowid IN (SELECT rowid FROM comment_search WHERE comment_search MATCH ?) " +
          "AND (?='' OR c.created_at<? OR (c.created_at=? AND c.id<?)) " +
          "ORDER BY c.created_at DESC,c.id DESC LIMIT ?"
        ).bind(viewerId, viewerId, viewerId, viewerId, viewerId, viewerId, viewerId, viewerId, matchExpr, cursor.createdAt, cursor.createdAt, cursor.createdAt, cursor.id, limit + 1).all();
        const page = (rows.results || []).slice(0, limit), hasMore = (rows.results || []).length > limit, last = page[page.length - 1];
        return respond({ ok:true, query:raw, comments:page, pagination:{ limit, has_more:hasMore, next_cursor: hasMore && last ? `${last.created_at}|${last.id}` : null } });
      } catch { return respond({ ok:false, error:'database_query_failed' }, 503); }
    }

    // Liking a comment is its own gesture; the counter travels with the row so a
    // thread read never has to count likes.
    if (socialCommentLikeMatch && (request.method === 'POST' || request.method === 'DELETE')) {
      const user = await getSessionUser(request, env);
      if (!user) return respond({ ok:false, error:'unauthorized' }, 401);
      const limited = rateLimit(request, 'socialLike', RATE_LIMITS.socialLike, requestId); if (limited) return limited;
      let postId = '', commentId = '';
      try { postId = decodeURIComponent(socialCommentLikeMatch[1]); commentId = decodeURIComponent(socialCommentLikeMatch[2]); } catch { return respond({ ok:false, error:'comment_not_found' }, 404); }
      try {
        const row = await env.DB.prepare(
          "SELECT c.id,c.user_id FROM post_comments c JOIN posts p ON p.id=c.post_id JOIN users u ON u.id=p.user_id AND u.status='active' LEFT JOIN profiles pr ON pr.user_id=p.user_id " +
          "WHERE c.id=? AND c.post_id=? AND c.is_deleted=0 AND p.is_published=1 AND p.is_deleted=0 " +
          "AND NOT EXISTS(SELECT 1 FROM user_blocks b WHERE (b.blocker_user_id=? AND b.blocked_user_id=p.user_id) OR (b.blocker_user_id=p.user_id AND b.blocked_user_id=?)) " +
          "AND (p.user_id=? OR (p.visibility='public' AND (COALESCE(pr.is_private,0)=0 OR EXISTS(SELECT 1 FROM follows f WHERE f.follower_user_id=? AND f.followed_user_id=p.user_id))) OR (p.visibility='followers' AND EXISTS(SELECT 1 FROM follows f WHERE f.follower_user_id=? AND f.followed_user_id=p.user_id))) LIMIT 1"
        ).bind(commentId, postId, user.id, user.id, user.id, user.id, user.id).first();
        if (!row) return respond({ ok:false, error:'comment_not_found' }, 404);
        let liked = true, changed = false;
        if (request.method === 'POST') {
          const inserted = await env.DB.prepare("INSERT OR IGNORE INTO comment_likes (comment_id,user_id) VALUES (?,?)").bind(commentId, user.id).run();
          changed = Number(inserted?.meta?.changes || 0) === 1;
          if (changed) {
            await env.DB.prepare("UPDATE post_comments SET like_count=like_count+1 WHERE id=?").bind(commentId).run();
            await notifySocial(env, { userId: row.user_id, actorUserId: user.id, kind: 'comment_like', postId, commentId });
          }
        } else {
          liked = false;
          const removed = await env.DB.prepare("DELETE FROM comment_likes WHERE comment_id=? AND user_id=?").bind(commentId, user.id).run();
          changed = Number(removed?.meta?.changes || 0) === 1;
          if (changed) await env.DB.prepare("UPDATE post_comments SET like_count=MAX(0,like_count-1) WHERE id=?").bind(commentId).run();
        }
        const after = await env.DB.prepare("SELECT like_count FROM post_comments WHERE id=?").bind(commentId).first();
        return respond({ ok:true, liked, changed, like_count:Number(after?.like_count || 0) });
      } catch { return respond({ ok:false, error:'database_query_failed' }, 503); }
    }

    // A comment leaves on the author's word or the post owner's; the row stays so
    // the thread keeps its history and only the counter moves.
    if (socialCommentMatch && request.method === 'DELETE') {
      const user = await getSessionUser(request, env);
      if (!user) return respond({ ok:false, error:'unauthorized' }, 401);
      const postId = decodeURIComponent(socialCommentMatch[1]);
      const commentId = decodeURIComponent(socialCommentMatch[2]);
      try {
        const comment = await env.DB.prepare(
          "SELECT c.id,c.user_id,c.is_deleted,p.user_id AS post_user_id FROM post_comments c JOIN posts p ON p.id=c.post_id WHERE c.id=? AND c.post_id=? LIMIT 1"
        ).bind(commentId, postId).first();
        if (!comment) return respond({ ok:false, error:'comment_not_found' }, 404);
        if (comment.user_id !== user.id && comment.post_user_id !== user.id) return respond({ ok:false, error:'forbidden_comment_target' }, 403);
        if (Number(comment.is_deleted)) return respond({ ok:true, deleted:true, already_deleted:true });
        const result = await env.DB.prepare("UPDATE post_comments SET is_deleted=1, updated_at=CURRENT_TIMESTAMP WHERE (id=? OR parent_comment_id=?) AND is_deleted=0").bind(commentId, commentId).run();
        const removedComments = Number(result?.meta?.changes || 0);
        if (removedComments > 0) await env.DB.prepare("UPDATE posts SET comment_count=MAX(0,comment_count-?) WHERE id=?").bind(removedComments, postId).run();
        return respond({ ok:true, deleted:removedComments > 0, already_deleted:removedComments === 0, removed:removedComments, id:commentId });
      } catch { return respond({ ok:false, error:'database_query_failed' }, 503); }
    }

    // Who follows me. Only my own list is exposed, so a private profile does not
    // leak its audience through a sibling endpoint.
    if (url.pathname === '/api/social/followers' && request.method === 'GET') {
      const user = await getSessionUser(request, env);
      if (!user) return respond({ ok:false, error:'unauthorized' }, 401);
      const limit = Number(url.searchParams.get('limit') || 30);
      const cursor = parseSocialCursor(url.searchParams.get('cursor'));
      const qText = String(url.searchParams.get('q') || '').trim().slice(0, 80);
      const qPattern = qText ? '%' + qText.replace(/[\\%_]/g, '\\$&') + '%' : '';
      if (!Number.isInteger(limit) || limit < 1 || limit > 100 || !cursor) return respond({ ok:false, error:'invalid_pagination' }, 400);
      try {
        const rows = await env.DB.prepare(
          "SELECT pr.user_id,pr.display_name,pr.avatar_url,pr.post_count,pr.follower_count,f.created_at AS followed_at," +
          "CASE WHEN EXISTS(SELECT 1 FROM follows f2 WHERE f2.follower_user_id=? AND f2.followed_user_id=f.follower_user_id) THEN 1 ELSE 0 END AS is_following " +
          "FROM follows f JOIN profiles pr ON pr.user_id=f.follower_user_id JOIN users u ON u.id=pr.user_id AND u.status='active' " +
          "WHERE f.followed_user_id=? AND (?='' OR f.created_at<? OR (f.created_at=? AND f.follower_user_id<?)) " +
          "AND (?='' OR pr.display_name LIKE ? ESCAPE '\\' OR pr.user_id LIKE ? ESCAPE '\\') " +
          "ORDER BY f.created_at DESC, f.follower_user_id DESC LIMIT ?"
        ).bind(user.id, user.id, cursor.createdAt, cursor.createdAt, cursor.createdAt, cursor.id, qText, qPattern, qPattern, limit + 1).all();
        const page = (rows.results || []).slice(0, limit), hasMore = (rows.results || []).length > limit, last = page[page.length - 1];
        const count = qText
          ? await env.DB.prepare("SELECT COUNT(*) AS n FROM follows f JOIN profiles pr ON pr.user_id=f.follower_user_id JOIN users u ON u.id=pr.user_id AND u.status='active' WHERE f.followed_user_id=? AND (pr.display_name LIKE ? ESCAPE '\\' OR pr.user_id LIKE ? ESCAPE '\\')").bind(user.id, qPattern, qPattern).first()
          : await env.DB.prepare("SELECT follower_count AS n FROM profiles WHERE user_id=?").bind(user.id).first();
        return respond({ ok:true, followers: page, total: Number(count?.n || 0), query: qText, pagination:{ limit, has_more:hasMore, next_cursor: hasMore && last ? `${last.followed_at}|${last.user_id}` : null } });
      } catch { return respond({ ok:false, error:'database_query_failed' }, 503); }
    }

    // Editing changes the words and the audience of a post, never its media: a
    // photo post that loses its text stays a photo post.
    if (socialPostMatch && !socialPostMatch[2] && request.method === 'PATCH') {
      const user = await getSessionUser(request, env);
      if (!user) return respond({ ok:false, error:'unauthorized' }, 401);
      const limited = rateLimit(request, 'socialEdit', RATE_LIMITS.socialEdit, requestId); if (limited) return limited;
      if (!requireJsonContentType(request)) return respond({ ok:false, error:'content_type_required' }, 415);
      const parsed = await parseBody(request, 8192);
      if (parsed.error) return respond({ ok:false, error: parsed.error.code || 'invalid_json' }, parsed.error.code === 'body_too_large' ? 413 : 400);
      const postId = decodeURIComponent(socialPostMatch[1]);
      const body = parsed.body || {};
      const content = String(body.content ?? '').trim();
      const wantedVisibility = String(body.visibility ?? '').trim();
      if (!content || utf8ByteLength(content) > 2000) return respond({ ok:false, error:'invalid_post' }, 400);
      if (wantedVisibility && !['public','followers','private'].includes(wantedVisibility)) return respond({ ok:false, error:'invalid_post' }, 400);
      try {
        const post = await env.DB.prepare("SELECT id,user_id,post_type,content,visibility FROM posts WHERE id=? AND is_published=1 AND is_deleted=0").bind(postId).first();
        if (!post) return respond({ ok:false, error:'post_not_found' }, 404);
        if (post.user_id !== user.id) return respond({ ok:false, error:'forbidden_post_target' }, 403);
        const visibility = wantedVisibility || post.visibility;
        if (content === String(post.content || '') && visibility === post.visibility) {
          return respond({ ok:true, edited:false, post:{ id:postId, content, visibility, post_type:post.post_type } });
        }
        await env.DB.prepare("UPDATE posts SET content=?, visibility=?, edited_at=CURRENT_TIMESTAMP, updated_at=CURRENT_TIMESTAMP WHERE id=?")
          .bind(content, visibility, postId).run();
        return respond({ ok:true, edited:true, post:{ id:postId, content, visibility, post_type:post.post_type } });
      } catch { return respond({ ok:false, error:'database_query_failed' }, 503); }
    }

    // Seller-managed discount campaigns. Prices are calculated server-side and snapshotted at checkout.
    const sellerCampaignMatch = url.pathname.match(/^\/api\/seller\/discount-campaigns\/([^/]+)$/);
    if (url.pathname === '/api/discount-campaigns' && request.method === 'OPTIONS') {
      return corsPreflight(request, env, 'GET, OPTIONS', 'Content-Type', requestId);
    }
    if ((url.pathname === '/api/seller/discount-campaigns' || sellerCampaignMatch) && request.method === 'OPTIONS') {
      return corsPreflight(request, env, 'GET, POST, PATCH, DELETE, OPTIONS', 'Content-Type, Authorization', requestId);
    }
    if (url.pathname === '/api/discount-campaigns' && request.method === 'GET') {
      try {
        const rows = await env.DB.prepare(
          `SELECT c.id,c.title,c.description,c.discount_type,c.discount_value,c.starts_at,c.ends_at,
                  p.id AS product_id,p.name AS product_name,p.sale_price AS base_sale_price,
                  CASE WHEN c.discount_type='percentage' THEN MAX(0,p.sale_price-CAST((p.sale_price*c.discount_value)/100 AS INTEGER)) ELSE MAX(0,p.sale_price-c.discount_value) END AS sale_price,
                  p.original_price,p.remaining,p.category,sa.shop_name,sa.city AS shop_city
           FROM discount_campaigns c
           JOIN products p ON p.discount_campaign_id=c.id AND p.status='active' AND p.remaining>0
           JOIN seller_applications sa ON sa.user_id=c.seller_user_id AND sa.status='approved'
           JOIN users u ON u.id=c.seller_user_id AND u.role='seller' AND u.status='active'
           WHERE c.status='active' AND c.starts_at<=CURRENT_TIMESTAMP AND c.ends_at>CURRENT_TIMESTAMP
           ORDER BY c.ends_at ASC,c.created_at DESC,p.created_at DESC`
        ).all();
        const campaigns = new Map();
        for (const row of rows.results || []) {
          if (!campaigns.has(row.id)) campaigns.set(row.id, {
            id: row.id, title: row.title, description: row.description, discount_type: row.discount_type,
            discount_value: row.discount_value, starts_at: row.starts_at, ends_at: row.ends_at,
            shop_name: row.shop_name, shop_city: row.shop_city, products: []
          });
          campaigns.get(row.id).products.push({
            id: row.product_id, name: row.product_name, base_sale_price: Number(row.base_sale_price),
            sale_price: Number(row.sale_price), original_price: Number(row.original_price),
            remaining: Number(row.remaining), category: row.category
          });
        }
        return respond({ ok: true, campaigns: [...campaigns.values()] });
      } catch { return respond({ ok: false, error: 'database_query_failed' }, 503); }
    }
    if (url.pathname === '/api/seller/discount-campaigns' && request.method === 'GET') {
      const user = await getSessionUser(request, env);
      if (!user) return respond({ ok: false, error: 'unauthorized' }, 401);
      if (user.role !== 'seller') return respond({ ok: false, error: 'seller_only' }, 403);
      try {
        const rows = await env.DB.prepare(
          `SELECT c.id,c.title,c.description,c.discount_type,c.discount_value,c.starts_at,c.ends_at,c.status,c.created_at,
                  p.id AS product_id,p.name AS product_name,p.sale_price,p.remaining
           FROM discount_campaigns c LEFT JOIN products p ON p.discount_campaign_id=c.id
           WHERE c.seller_user_id=? ORDER BY c.created_at DESC,c.id DESC,p.name ASC`
        ).bind(user.id).all();
        const campaigns = new Map();
        for (const row of rows.results || []) {
          if (!campaigns.has(row.id)) campaigns.set(row.id, {
            id: row.id, title: row.title, description: row.description, discount_type: row.discount_type,
            discount_value: Number(row.discount_value), starts_at: row.starts_at, ends_at: row.ends_at,
            status: row.status, created_at: row.created_at, products: []
          });
          if (row.product_id) campaigns.get(row.id).products.push({
            id: row.product_id, name: row.product_name, sale_price: Number(row.sale_price), remaining: Number(row.remaining)
          });
        }
        return respond({ ok: true, campaigns: [...campaigns.values()] });
      } catch { return respond({ ok: false, error: 'database_query_failed' }, 503); }
    }
    if (url.pathname === '/api/seller/discount-campaigns' && request.method === 'POST') {
      const user = await getSessionUser(request, env);
      if (!user) return respond({ ok: false, error: 'unauthorized' }, 401);
      if (user.role !== 'seller') return respond({ ok: false, error: 'seller_only' }, 403);
      if (!requireJsonContentType(request)) return respond({ ok: false, error: 'content_type_required' }, 415);
      const parsed = await parseBody(request, 12 * 1024);
      if (parsed.error) return respond({ ok: false, error: parsed.error.code || 'invalid_json' }, parsed.error.code === 'body_too_large' ? 413 : 400);
      const body = parsed.body || {};
      const title = String(body.title || '').trim();
      const description = String(body.description || '').trim();
      const discountType = String(body.discount_type || '').trim();
      const discountValue = Number(body.discount_value);
      const productIds = Array.isArray(body.product_ids) ? [...new Set(body.product_ids.map(x => String(x).trim()).filter(Boolean))] : [];
      const startsAtDate = new Date(body.starts_at);
      const endsAtDate = new Date(body.ends_at);
      const validDate = (d) => Number.isFinite(d.getTime());
      if (utf8ByteLength(title) < 3 || utf8ByteLength(title) > 100 || utf8ByteLength(description) > 500 ||
          !['percentage','fixed_amount'].includes(discountType) || !Number.isSafeInteger(discountValue) ||
          discountValue < 1 || (discountType === 'percentage' && discountValue > 90) ||
          productIds.length < 1 || productIds.length > 30 || productIds.some(id => utf8ByteLength(id) > 128 || id.includes('/')) ||
          !validDate(startsAtDate) || !validDate(endsAtDate) || startsAtDate >= endsAtDate || endsAtDate <= new Date()) {
        return respond({ ok: false, error: 'invalid_discount_campaign' }, 400);
      }
      const startsAt = startsAtDate.toISOString().slice(0,19).replace('T',' ');
      const endsAt = endsAtDate.toISOString().slice(0,19).replace('T',' ');
      try {
        const placeholders = productIds.map(() => '?').join(',');
        const result = await env.DB.prepare(
          `SELECT id,sale_price,discount_campaign_id FROM products
           WHERE seller_user_id=? AND status='active' AND id IN (${placeholders})`
        ).bind(user.id,...productIds).all();
        const products = result.results || [];
        if (products.length !== productIds.length) return respond({ ok: false, error: 'campaign_products_not_owned' }, 403);
        if (products.some(p => p.discount_campaign_id)) return respond({ ok: false, error: 'product_already_in_campaign' }, 409);
        if (discountType === 'fixed_amount' && products.some(p => Number(p.sale_price) <= discountValue)) return respond({ ok: false, error: 'invalid_discount_value' }, 400);
        const id = crypto.randomUUID();
        const statements = [env.DB.prepare(
          `INSERT INTO discount_campaigns (id,seller_user_id,title,description,discount_type,discount_value,starts_at,ends_at,status)
           VALUES (?,?,?,?,?,?,?,?,'active')`
        ).bind(id,user.id,title,description,discountType,discountValue,startsAt,endsAt)];
        for (const productId of productIds) {
          statements.push(env.DB.prepare(
            `UPDATE products SET discount_campaign_id=? WHERE id=? AND seller_user_id=? AND discount_campaign_id IS NULL`
          ).bind(id,productId,user.id));
        }
        await env.DB.batch(statements);
        return respond({ ok: true, campaign: { id,title,description,discount_type:discountType,discount_value:discountValue,starts_at:startsAt,ends_at:endsAt,status:'active',product_ids:productIds } }, 201);
      } catch (error) {
        const message = String(error?.message || '');
        if (message.includes('product_already_in_campaign')) return respond({ ok: false, error: 'product_already_in_campaign' }, 409);
        return respond({ ok: false, error: 'database_query_failed' }, 503);
      }
    }
    if (sellerCampaignMatch && (request.method === 'PATCH' || request.method === 'DELETE')) {
      const user = await getSessionUser(request, env);
      if (!user) return respond({ ok: false, error: 'unauthorized' }, 401);
      if (user.role !== 'seller') return respond({ ok: false, error: 'seller_only' }, 403);
      let campaignId = '';
      try { campaignId = decodeURIComponent(sellerCampaignMatch[1]); } catch { return respond({ ok: false, error: 'invalid_campaign_id' }, 400); }
      try {
        const campaign = await env.DB.prepare('SELECT id,status,ends_at FROM discount_campaigns WHERE id=? AND seller_user_id=?').bind(campaignId,user.id).first();
        if (!campaign) return respond({ ok: false, error: 'campaign_not_found' }, 404);
        if (request.method === 'DELETE') {
          await env.DB.batch([
            env.DB.prepare(`UPDATE discount_campaigns SET status='paused',updated_at=CURRENT_TIMESTAMP WHERE id=? AND seller_user_id=?`).bind(campaignId,user.id),
            env.DB.prepare('UPDATE products SET discount_campaign_id=NULL WHERE discount_campaign_id=? AND seller_user_id=?').bind(campaignId,user.id)
          ]);
          return respond({ ok: true, paused: true, detached_products: true });
        }
        if (!requireJsonContentType(request)) return respond({ ok: false, error: 'content_type_required' }, 415);
        const parsed = await parseBody(request, 2048);
        if (parsed.error) return respond({ ok: false, error: parsed.error.code || 'invalid_json' }, 400);
        const status = String(parsed.body?.status || '').trim();
        if (!['active','paused'].includes(status)) return respond({ ok: false, error: 'invalid_campaign_status' }, 400);
        if (status === 'active' && new Date(campaign.ends_at.replace(' ','T')+'Z') <= new Date()) return respond({ ok: false, error: 'campaign_expired' }, 409);
        await env.DB.prepare('UPDATE discount_campaigns SET status=?,updated_at=CURRENT_TIMESTAMP WHERE id=? AND seller_user_id=?').bind(status,campaignId,user.id).run();
        return respond({ ok: true, campaign: { id: campaignId, status } });
      } catch { return respond({ ok: false, error: 'database_query_failed' }, 503); }
    }

const attachOrderItems = async (orders) => {
  if (!orders.length) return orders;
  const orderIds = orders.map((order) => order.id);
  const placeholders = orderIds.map(() => '?').join(',');
  const itemResult = await env.DB.prepare(
    `SELECT oi.order_id, oi.product_id, p.name, oi.quantity, oi.unit_price,
            COALESCE(sa.shop_name, '') AS shop_name,
            COALESCE(p.pickup_from, '') AS pickup_from,
            COALESCE(p.pickup_to, '') AS pickup_to,
            CASE WHEN f.order_item_id IS NULL THEN 0 ELSE 1 END AS delivered,
            f.delivered_at
     FROM order_items oi
     JOIN products p ON p.id = oi.product_id
     LEFT JOIN seller_applications sa ON sa.user_id = p.seller_user_id AND sa.status = 'approved'
     LEFT JOIN order_item_fulfillments f ON f.order_item_id = oi.id
     WHERE oi.order_id IN (${placeholders})
     ORDER BY oi.order_id, oi.id`
  ).bind(...orderIds).all();
  const itemsByOrder = new Map(orderIds.map((id) => [id, []]));
  for (const item of itemResult.results || []) {
    const { order_id, ...view } = item;
    itemsByOrder.get(order_id)?.push(view);
  }
  return Promise.all(orders.map(async (order) => {
    const { delivery_code_hash, ...view } = order;
    return { ...view, payment_status: order.payment_status || 'unpaid', delivery_code: order.status === 'approved' && order.payment_status === 'paid' && delivery_code_hash ? await makeDeliveryCode(env, order.id) : null, items: itemsByOrder.get(order.id) || [] };
  }));
};

// Prices and validates a basket once, so POST /api/orders, POST /api/cart/checkout
// and POST /api/coupons/validate cannot disagree about what it costs.
const priceItems = async (env, normalized) => {
  const placeholders = normalized.map(() => '?').join(',');
  const productResult = await env.DB.prepare(
    `SELECT p.id,p.seller_user_id,p.name,p.sale_price AS base_sale_price,CASE WHEN dc.id IS NOT NULL AND dc.status='active' AND dc.starts_at<=CURRENT_TIMESTAMP AND dc.ends_at>CURRENT_TIMESTAMP THEN CASE WHEN dc.discount_type='percentage' THEN MAX(0,p.sale_price-CAST((p.sale_price*dc.discount_value)/100 AS INTEGER)) ELSE MAX(0,p.sale_price-dc.discount_value) END ELSE p.sale_price END AS sale_price,p.remaining,p.status,p.discount_campaign_id,CASE WHEN dc.id IS NOT NULL AND dc.status='active' AND dc.starts_at<=CURRENT_TIMESTAMP AND dc.ends_at>CURRENT_TIMESTAMP THEN dc.id ELSE NULL END AS campaign_id FROM products p LEFT JOIN discount_campaigns dc ON dc.id=p.discount_campaign_id WHERE p.id IN (${placeholders})`
  ).bind(...normalized.map(x => x.productId)).all();
  const products = new Map((productResult.results || []).map(p => [p.id, p]));
  for (const item of normalized) {
    const product = products.get(item.productId);
    if (!product || product.status !== 'active') return { error: 'product_not_found', status: 404, extra: { product_id: item.productId } };
    if (!Number.isSafeInteger(Number(product.remaining)) || Number(product.remaining) < 0) return { error: 'product_data_invalid', status: 503 };
    const unitPrice = Number(product.sale_price);
    if (!Number.isSafeInteger(unitPrice) || unitPrice < 0 || unitPrice > Math.floor(Number.MAX_SAFE_INTEGER / item.quantity)) return { error: 'product_price_invalid', status: 503 };
    if (Number(product.remaining) < item.quantity) return { error: 'insufficient_stock', status: 409, extra: { product_id: item.productId } };
  }
  const lines = normalized.map((item) => ({
    productId: item.productId,
    quantity: item.quantity,
    unitPrice: Number(products.get(item.productId).sale_price),
    baseUnitPrice: Number(products.get(item.productId).base_sale_price),
    campaignId: products.get(item.productId).campaign_id || null,
    sellerUserId: products.get(item.productId).seller_user_id
  }));
  const subtotal = lines.reduce((sum, line) => sum + line.unitPrice * line.quantity, 0);
  if (!Number.isSafeInteger(subtotal) || subtotal < 0) return { error: 'invalid_total', status: 400 };
  return { lines, subtotal };
};

// One place that decides whether a code applies and what it is worth. Validate
// calls it without side effects; checkout calls it again and then writes the
// redemption, so a code that stops being valid between the two calls is caught.
const resolveCoupon = async (env, user, code, lines, subtotal) => {
  const normalizedCode = String(code || '').trim().toUpperCase();
  if (!normalizedCode) return { ok: false, reason: 'invalid_code' };
  const coupon = await env.DB.prepare(
    `SELECT c.*,
            (c.starts_at <= CURRENT_TIMESTAMP) AS started,
            (c.ends_at > CURRENT_TIMESTAMP) AS not_ended,
            (SELECT COUNT(*) FROM coupon_redemptions r WHERE r.coupon_id = c.id) AS redemptions,
            (SELECT COUNT(*) FROM coupon_redemptions r WHERE r.coupon_id = c.id AND r.user_id = ?) AS user_redemptions
     FROM coupons c WHERE c.code = ? LIMIT 1`
  ).bind(user.id, normalizedCode).first();
  if (!coupon) return { ok: false, reason: 'invalid_code' };
  if (coupon.status !== 'active') return { ok: false, reason: coupon.status === 'expired' ? 'coupon_expired' : 'coupon_paused' };
  if (!Number(coupon.started)) return { ok: false, reason: 'coupon_not_started' };
  if (!Number(coupon.not_ended)) return { ok: false, reason: 'coupon_expired' };
  if (subtotal < Number(coupon.min_subtotal)) return { ok: false, reason: 'coupon_min_subtotal', min_subtotal: Number(coupon.min_subtotal) };
  if (coupon.seller_user_id && lines.some((line) => line.sellerUserId !== coupon.seller_user_id)) {
    return { ok: false, reason: 'coupon_seller_scope' };
  }
  if (Number(coupon.user_redemptions) >= Number(coupon.per_user_limit)) return { ok: false, reason: 'coupon_user_limit_reached' };
  if (coupon.total_redemption_limit !== null && Number(coupon.redemptions) >= Number(coupon.total_redemption_limit)) {
    return { ok: false, reason: 'coupon_exhausted' };
  }
  let discount = coupon.discount_type === 'percentage'
    ? Math.floor((subtotal * Number(coupon.discount_value)) / 100)
    : Number(coupon.discount_value);
  if (coupon.discount_type === 'percentage' && coupon.max_discount_amount !== null) {
    discount = Math.min(discount, Number(coupon.max_discount_amount));
  }
  discount = Math.max(0, Math.min(discount, subtotal));
  return { ok: true, coupon, discount };
};

const COUPON_CODE_PATTERN = /^[A-Z0-9_-]{3,32}$/;
const normalizeCouponCode = (value) => String(value || '').trim().toUpperCase();
const isCouponTimestamp = (value) => {
  const raw = String(value || '').trim();
  if (!/^\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2}$/.test(raw)) return false;
  return !Number.isNaN(Date.parse(raw.replace(' ', 'T') + 'Z'));
};

// Seller input arrives as JSON, so every field is validated in one place and
// PATCH re-validates the merged row instead of trusting the submitted fragment.
const normalizeCouponInput = (body, { requireAll = false } = {}) => {
  const out = {};
  const has = (key) => Boolean(body) && Object.prototype.hasOwnProperty.call(body, key);

  if (requireAll || has('code')) {
    const code = normalizeCouponCode(body?.code);
    if (!COUPON_CODE_PATTERN.test(code)) return { error: 'invalid_coupon_code' };
    out.code = code;
  }
  if (requireAll || has('discount_type')) {
    const type = String(body?.discount_type || '');
    if (!['percentage', 'fixed'].includes(type)) return { error: 'invalid_discount_type' };
    out.discountType = type;
  }
  if (requireAll || has('discount_value')) {
    const value = Number(body?.discount_value);
    if (!Number.isInteger(value) || value < 1 || value > 100000000) return { error: 'invalid_discount_value' };
    if (out.discountType === 'percentage' && value > 100) return { error: 'invalid_discount_value' };
    out.discountValue = value;
  }
  if (requireAll || has('max_discount_amount')) {
    const raw = body?.max_discount_amount;
    if (raw === undefined || raw === null) {
      out.maxDiscountAmount = null;
    } else {
      const max = Number(raw);
      if (!Number.isInteger(max) || max < 1) return { error: 'invalid_max_discount_amount' };
      out.maxDiscountAmount = max;
    }
    if (out.maxDiscountAmount !== null && out.discountType && out.discountType !== 'percentage') {
      return { error: 'invalid_max_discount_amount' };
    }
  }
  if (requireAll || has('min_subtotal')) {
    const min = body?.min_subtotal === undefined || body?.min_subtotal === null ? 0 : Number(body.min_subtotal);
    if (!Number.isInteger(min) || min < 0) return { error: 'invalid_min_subtotal' };
    out.minSubtotal = min;
  }
  if (requireAll || has('starts_at')) {
    if (!isCouponTimestamp(body?.starts_at)) return { error: 'invalid_coupon_window' };
    out.startsAt = String(body.starts_at).trim();
  }
  if (requireAll || has('ends_at')) {
    if (!isCouponTimestamp(body?.ends_at)) return { error: 'invalid_coupon_window' };
    out.endsAt = String(body.ends_at).trim();
  }
  if (out.startsAt && out.endsAt && Date.parse(out.startsAt.replace(' ', 'T') + 'Z') >= Date.parse(out.endsAt.replace(' ', 'T') + 'Z')) {
    return { error: 'invalid_coupon_window' };
  }
  if (requireAll || has('total_redemption_limit')) {
    const raw = body?.total_redemption_limit;
    if (raw === undefined || raw === null) {
      out.totalRedemptionLimit = null;
    } else {
      const limit = Number(raw);
      if (!Number.isInteger(limit) || limit < 1) return { error: 'invalid_total_redemption_limit' };
      out.totalRedemptionLimit = limit;
    }
  }
  if (requireAll || has('per_user_limit')) {
    const raw = body?.per_user_limit === undefined || body?.per_user_limit === null ? 1 : Number(body.per_user_limit);
    if (!Number.isInteger(raw) || raw < 1 || raw > 1000) return { error: 'invalid_per_user_limit' };
    out.perUserLimit = raw;
  }
  if (requireAll || has('status')) {
    const status = String(body?.status || 'active');
    if (!['active', 'paused'].includes(status)) return { error: 'invalid_coupon_status' };
    out.status = status;
  }
  return out;
};

// Shared by POST /api/orders and POST /api/cart/checkout: one place that prices
// items, applies a coupon, checks stock and honours Idempotency-Key, so the two
// paths cannot drift.
const placeOrder = async (respond, env, user, normalized, { idempotencyKey = '', couponCode = '', extraStatements = [] } = {}) => {
  const normalizedCouponCode = String(couponCode || '').trim().toUpperCase();
  // Coupon-less orders keep the original fingerprint, so retries issued before
  // this change still replay instead of tripping idempotency_key_reused.
  const requestFingerprint = idempotencyKey
    ? await sha256Hex(normalizedCouponCode ? JSON.stringify({ items: normalized, coupon_code: normalizedCouponCode }) : JSON.stringify(normalized))
    : null;
  try {
    if (idempotencyKey) {
      const existing = await env.DB.prepare(
        `SELECT id, total_amount, status, created_at, idempotency_request_hash FROM orders WHERE customer_user_id = ? AND idempotency_key = ? LIMIT 1`
      ).bind(user.id, idempotencyKey).first();
      if (existing) {
        if (existing.idempotency_request_hash !== requestFingerprint) {
          return respond({ ok: false, error: 'idempotency_key_reused' }, 409);
        }
        const { id, total_amount, status, created_at } = existing;
        return respond({ ok: true, replay: true, order: { id, total_amount, status, created_at } }, 200);
      }
    }
    const priced = await priceItems(env, normalized);
    if (priced.error) return respond({ ok: false, error: priced.error, ...(priced.extra || {}) }, priced.status);

    let coupon = null;
    let discount = 0;
    if (normalizedCouponCode) {
      const resolved = await resolveCoupon(env, user, normalizedCouponCode, priced.lines, priced.subtotal);
      if (!resolved.ok) {
        return respond({ ok: false, error: resolved.reason, ...(resolved.min_subtotal !== undefined ? { min_subtotal: resolved.min_subtotal } : {}) }, 409);
      }
      coupon = resolved.coupon;
      discount = resolved.discount;
    }

    const total = priced.subtotal - discount;
    if (!Number.isSafeInteger(total) || total < 0) return respond({ ok: false, error: 'invalid_total' }, 400);
    const orderId = crypto.randomUUID();
    const deliveryCode = await makeDeliveryCode(env, orderId);
    const deliveryCodeHash = await hashDeliveryCode(env, deliveryCode);
    const statements = [env.DB.prepare(
      `INSERT INTO orders (id, customer_user_id, total_amount, status, idempotency_key, idempotency_request_hash, delivery_code_hash, coupon_id, coupon_code, discount_total) VALUES (?, ?, ?, 'pending', ?, ?, ?, ?, ?, ?)`
    ).bind(orderId, user.id, total, idempotencyKey || null, requestFingerprint, deliveryCodeHash, coupon ? coupon.id : null, coupon ? coupon.code : null, discount)];
    for (const line of priced.lines) {
      statements.push(env.DB.prepare(
        `INSERT INTO order_items (order_id, product_id, quantity, unit_price, original_unit_price, discount_amount, discount_campaign_id) VALUES (?, ?, ?, ?, ?, ?, ?)`
      ).bind(orderId, line.productId, line.quantity, line.unitPrice, line.baseUnitPrice, Math.max(0, line.baseUnitPrice - line.unitPrice), line.campaignId));
    }
    if (coupon) {
      // The counter's CHECK is what holds total_redemption_limit when two
      // checkouts race: this UPDATE fails and the batch rolls back with it.
      statements.push(env.DB.prepare('UPDATE coupons SET redemption_count = redemption_count + 1, updated_at = CURRENT_TIMESTAMP WHERE id = ?').bind(coupon.id));
      statements.push(env.DB.prepare('INSERT INTO coupon_redemptions (id, coupon_id, user_id, order_id, amount) VALUES (?, ?, ?, ?, ?)').bind(crypto.randomUUID(), coupon.id, user.id, orderId, discount));
      // Same trick for per_user_limit: the CHECK fails and the batch rolls back
      // when this user is already at the limit.
      statements.push(env.DB.prepare(
        `INSERT INTO coupon_user_usage (coupon_id, user_id, used, limit_snapshot) VALUES (?, ?, 1, (SELECT per_user_limit FROM coupons WHERE id = ?))
         ON CONFLICT(coupon_id, user_id) DO UPDATE SET used = used + 1, limit_snapshot = (SELECT per_user_limit FROM coupons WHERE id = ?), updated_at = CURRENT_TIMESTAMP`
      ).bind(coupon.id, user.id, coupon.id, coupon.id));
    }
    await env.DB.batch([...statements, ...extraStatements]);
    return respond({ ok: true, order: { id: orderId, total_amount: total, discount_total: discount, coupon_code: coupon ? coupon.code : null, status: 'pending' } }, 201);
  } catch (error) {
    const message = String(error?.message || '');
    if (idempotencyKey && (message.includes('UNIQUE constraint failed') || message.includes('orders.customer_user_id, orders.idempotency_key'))) {
      const existing = await env.DB.prepare(
        `SELECT id, total_amount, status, created_at, idempotency_request_hash FROM orders WHERE customer_user_id = ? AND idempotency_key = ? LIMIT 1`
      ).bind(user.id, idempotencyKey).first();
      if (existing) {
        if (existing.idempotency_request_hash !== requestFingerprint) return respond({ ok: false, error: 'idempotency_key_reused' }, 409);
        const { id, total_amount, status, created_at } = existing;
        return respond({ ok: true, replay: true, order: { id, total_amount, status, created_at } }, 200);
      }
    }
    if (message.includes('CHECK constraint failed')) {
      if (message.includes('coupon_user_limit')) return respond({ ok: false, error: 'coupon_user_limit_reached' }, 409);
      if (message.includes('coupon')) return respond({ ok: false, error: 'coupon_exhausted' }, 409);
    }
    if (message.includes('UNIQUE constraint failed') && message.includes('coupon_redemptions')) return respond({ ok: false, error: 'coupon_already_applied' }, 409);
    if (message.includes('insufficient_stock')) return respond({ ok: false, error: 'insufficient_stock' }, 409);
    if (message.includes('product_not_found') || message.includes('product_not_active')) return respond({ ok: false, error: 'product_not_found' }, 404);
    if (message.includes('product_data_invalid') || message.includes('product_price_invalid')) return respond({ ok: false, error: 'product_data_invalid' }, 503);
    return respond({ ok: false, error: 'database_query_failed' }, 503);
  }
};

const MAX_CART_LINES = 20;

// Reads the cart with live pricing. A cart row is created lazily on first add,
// so a user who never used the cart has no row and an empty view.
const readCartRows = async (env, userId) => {
  const cart = await env.DB.prepare('SELECT id FROM carts WHERE user_id = ? LIMIT 1').bind(userId).first();
  if (!cart) return { cartId: null, items: [] };
  const result = await env.DB.prepare(
    `SELECT ci.product_id, ci.quantity, ci.created_at, p.name, p.status, p.remaining,
            CASE WHEN dc.id IS NOT NULL AND dc.status = 'active' AND dc.starts_at <= CURRENT_TIMESTAMP AND dc.ends_at > CURRENT_TIMESTAMP
                 THEN CASE WHEN dc.discount_type = 'percentage' THEN MAX(0, p.sale_price - CAST((p.sale_price * dc.discount_value) / 100 AS INTEGER))
                           ELSE MAX(0, p.sale_price - dc.discount_value) END
                 ELSE p.sale_price END AS sale_price
     FROM cart_items ci
     JOIN products p ON p.id = ci.product_id
     LEFT JOIN discount_campaigns dc ON dc.id = p.discount_campaign_id
     WHERE ci.cart_id = ?
     ORDER BY ci.created_at, ci.id`
  ).bind(cart.id).all();
  return { cartId: cart.id, items: result.results || [] };
};

const cartView = async (env, userId) => {
  const { cartId, items } = await readCartRows(env, userId);
  const lines = items.map((item) => {
    const unitPrice = Number(item.sale_price);
    const quantity = Number(item.quantity);
    return {
      product_id: item.product_id,
      name: item.name,
      quantity,
      unit_price: unitPrice,
      line_total: unitPrice * quantity,
      available: Number(item.remaining),
      status: item.status
    };
  });
  return {
    id: cartId,
    items: lines,
    line_count: lines.length,
    item_count: lines.reduce((sum, line) => sum + line.quantity, 0),
    subtotal: lines.reduce((sum, line) => sum + line.line_total, 0)
  };
};

    if (url.pathname === '/api/orders' && request.method === 'OPTIONS') {
      return corsPreflight(request, env, 'GET, POST, OPTIONS', 'Content-Type, Authorization, Idempotency-Key', requestId);
    }

    if (url.pathname === '/api/orders' && (request.method === 'POST' || request.method === 'GET')) {
      if (!env.DB || typeof env.DB.prepare !== 'function') return respond({ ok: false, error: 'database_not_configured' }, 503);
      let user;
      try { user = await getSessionUser(request, env); } catch { user = null; }
      if (!user) return respond({ ok: false, error: 'unauthorized' }, 401);

      if (request.method === 'GET') {
        const rawLimit = url.searchParams.get('limit');
        const rawOffset = url.searchParams.get('offset');
        const rawCursor = url.searchParams.get('cursor');
        const limit = rawLimit === null || rawLimit === '' ? 20 : Number(rawLimit);
        if (!Number.isInteger(limit) || limit < 1 || limit > 50) return respond({ ok: false, error: 'invalid_pagination' }, 400);
        if (rawCursor && rawOffset) return respond({ ok: false, error: 'invalid_pagination' }, 400);
        const token = authTokenFromRequest(request);
        if (!token) return respond({ ok: false, error: 'unauthorized' }, 401);
        try {
          if (rawCursor) {
            const cursor = await parseOrderCursor(token, rawCursor);
            if (!cursor || cursor.user_id !== user.id || cursor.limit !== limit) return respond({ ok: false, error: 'invalid_cursor' }, 400);
            const result = await env.DB.prepare(
              `SELECT id, total_amount, status, created_at, delivery_code_hash, coupon_code, discount_total,
                     COALESCE((SELECT p.status FROM payments p WHERE p.order_id = orders.id LIMIT 1), 'unpaid') AS payment_status
               FROM orders WHERE customer_user_id = ?
                 AND (created_at < ? OR (created_at = ? AND id < ?))
               ORDER BY created_at DESC, id DESC LIMIT ?`
            ).bind(user.id, cursor.created_at, cursor.created_at, cursor.id, limit + 1).all();
            const rows = result.results || [];
            const hasMore = rows.length > limit;
            const orders = hasMore ? rows.slice(0, limit) : rows;
            const last = orders[orders.length - 1];
            const nextCursor = hasMore && last ? await makeOrderCursor(token, { v: 1, user_id: user.id, created_at: last.created_at, id: last.id, limit, exp: Math.floor(Date.now() / 1000) + 900 }) : null;
            const ordersWithItems = await attachOrderItems(orders);
            return respond({ ok: true, orders: ordersWithItems, pagination: { limit, has_more: hasMore, cursor: rawCursor, next_cursor: nextCursor, offset: null, next_offset: null } });
          }
          const offset = rawOffset === null || rawOffset === '' ? 0 : Number(rawOffset);
          if (!Number.isInteger(offset) || offset < 0 || offset > 1000000) return respond({ ok: false, error: 'invalid_pagination' }, 400);
          const result = await env.DB.prepare(
            `SELECT id, total_amount, status, created_at, delivery_code_hash, coupon_code, discount_total,
                     COALESCE((SELECT p.status FROM payments p WHERE p.order_id = orders.id LIMIT 1), 'unpaid') AS payment_status
             FROM orders WHERE customer_user_id = ? ORDER BY created_at DESC, id DESC LIMIT ? OFFSET ?`
          ).bind(user.id, limit + 1, offset).all();
          const rows = result.results || [];
          const hasMore = rows.length > limit;
          const orders = hasMore ? rows.slice(0, limit) : rows;
          const last = orders[orders.length - 1];
          const nextCursor = hasMore && last ? await makeOrderCursor(token, { v: 1, user_id: user.id, created_at: last.created_at, id: last.id, limit, exp: Math.floor(Date.now() / 1000) + 900 }) : null;
          const ordersWithItems = await attachOrderItems(orders);
          return respond({ ok: true, orders: ordersWithItems, pagination: { limit, offset, has_more: hasMore, next_offset: hasMore ? offset + limit : null, next_cursor: nextCursor } });
        } catch { return respond({ ok: false, error: 'database_query_failed' }, 503); }
      }

      const limited = rateLimit(request, 'orderWrite', RATE_LIMITS.orderWrite, requestId);
      if (limited) return limited;
      if (!requireJsonContentType(request)) return respond({ ok: false, error: 'content_type_required' }, 415);
      const idempotencyKey = request.headers.get('Idempotency-Key')?.trim() || '';
      if (idempotencyKey && !/^[A-Za-z0-9._:-]{1,128}$/.test(idempotencyKey)) {
        return respond({ ok: false, error: 'invalid_idempotency_key' }, 400);
      }
      let body;
      const parsed = await parseBody(request, 24 * 1024);
      if (parsed.error) return respond({ ok: false, error: parsed.error.code || 'invalid_json' }, parsed.error.code === 'body_too_large' ? 413 : 400);
      body = parsed.body;
      const items = Array.isArray(body?.items) ? body.items : null;
      if (!items || items.length < 1 || items.length > 20) return respond({ ok: false, error: 'invalid_items' }, 400);

      const normalized = [];
      const seen = new Set();
      for (const item of items) {
        const productId = String(item?.product_id || '').trim();
        const quantity = Number(item?.quantity);
        if (!productId || utf8ByteLength(productId) > 128 || productId.includes('/') || !Number.isInteger(quantity) || quantity < 1 || quantity > 1000) {
          return respond({ ok: false, error: 'invalid_item' }, 400);
        }
        if (seen.has(productId)) return respond({ ok: false, error: 'duplicate_product' }, 400);
        seen.add(productId);
        normalized.push({ productId, quantity });
      }

      const couponCode = typeof body?.coupon_code === 'string' ? body.coupon_code.trim() : '';
      if (couponCode && !/^[A-Za-z0-9_-]{1,32}$/.test(couponCode)) return respond({ ok: false, error: 'invalid_coupon_code' }, 400);
      return placeOrder(respond, env, user, normalized, { idempotencyKey, couponCode });
    }

    if ((url.pathname === '/api/cart' || url.pathname === '/api/cart/checkout') && request.method === 'OPTIONS') {
      return corsPreflight(request, env, url.pathname === '/api/cart' ? 'GET, POST, PATCH, DELETE, OPTIONS' : 'POST, OPTIONS', 'Content-Type, Authorization, Idempotency-Key', requestId);
    }

    if (url.pathname === '/api/cart' || url.pathname === '/api/cart/checkout') {
      if (!env.DB || typeof env.DB.prepare !== 'function') return respond({ ok: false, error: 'database_not_configured' }, 503);
      let user;
      try { user = await getSessionUser(request, env); } catch { user = null; }
      if (!user) return respond({ ok: false, error: 'unauthorized' }, 401);

      if (url.pathname === '/api/cart' && request.method === 'GET') {
        try { return respond({ ok: true, cart: await cartView(env, user.id) }); }
        catch { return respond({ ok: false, error: 'database_query_failed' }, 503); }
      }

      if (url.pathname === '/api/cart/checkout') {
        if (request.method !== 'POST') return methodNotAllowed('POST, OPTIONS');
        const checkoutLimited = rateLimit(request, 'orderWrite', RATE_LIMITS.orderWrite, requestId);
        if (checkoutLimited) return checkoutLimited;
        if (!requireJsonContentType(request)) return respond({ ok: false, error: 'content_type_required' }, 415);
        const idempotencyKey = request.headers.get('Idempotency-Key')?.trim() || '';
        if (idempotencyKey && !/^[A-Za-z0-9._:-]{1,128}$/.test(idempotencyKey)) return respond({ ok: false, error: 'invalid_idempotency_key' }, 400);
        const checkoutBody = await parseBody(request, 8 * 1024);
        if (checkoutBody.error) return respond({ ok: false, error: checkoutBody.error.code || 'invalid_json' }, checkoutBody.error.code === 'body_too_large' ? 413 : 400);
        const couponCode = typeof checkoutBody.body?.coupon_code === 'string' ? checkoutBody.body.coupon_code.trim() : '';
        if (couponCode && !/^[A-Za-z0-9_-]{1,32}$/.test(couponCode)) return respond({ ok: false, error: 'invalid_coupon_code' }, 400);
        try {
          const cart = await readCartRows(env, user.id);
          if (!cart.cartId || !cart.items.length) return respond({ ok: false, error: 'cart_empty' }, 409);
          if (cart.items.length > MAX_CART_LINES) return respond({ ok: false, error: 'invalid_items' }, 400);
          const normalized = cart.items.map((item) => ({ productId: item.product_id, quantity: Number(item.quantity) }));
          return await placeOrder(respond, env, user, normalized, {
            idempotencyKey,
            couponCode,
            extraStatements: [env.DB.prepare('DELETE FROM cart_items WHERE cart_id = ?').bind(cart.cartId)]
          });
        } catch { return respond({ ok: false, error: 'database_query_failed' }, 503); }
      }

      if (!['POST', 'PATCH', 'DELETE'].includes(request.method)) return methodNotAllowed('GET, POST, PATCH, DELETE, OPTIONS');
      const cartLimited = rateLimit(request, 'cartWrite', RATE_LIMITS.cartWrite, requestId);
      if (cartLimited) return cartLimited;

      if (request.method === 'DELETE') {
        // ?product_id= removes one line; without it the whole cart is cleared.
        const removeId = String(url.searchParams.get('product_id') || '').trim();
        if (removeId && (utf8ByteLength(removeId) > 128 || removeId.includes('/'))) return respond({ ok: false, error: 'invalid_product_id' }, 400);
        try {
          const cart = await readCartRows(env, user.id);
          if (!cart.cartId) return respond({ ok: true, cart: { id: null, items: [], line_count: 0, item_count: 0, subtotal: 0 } });
          if (removeId) {
            await env.DB.prepare('DELETE FROM cart_items WHERE cart_id = ? AND product_id = ?').bind(cart.cartId, removeId).run();
          } else {
            await env.DB.prepare('DELETE FROM cart_items WHERE cart_id = ?').bind(cart.cartId).run();
          }
          return respond({ ok: true, cart: await cartView(env, user.id) });
        } catch { return respond({ ok: false, error: 'database_query_failed' }, 503); }
      }

      if (!requireJsonContentType(request)) return respond({ ok: false, error: 'content_type_required' }, 415);
      const parsed = await parseBody(request, 8 * 1024);
      if (parsed.error) return respond({ ok: false, error: parsed.error.code || 'invalid_json' }, parsed.error.code === 'body_too_large' ? 413 : 400);
      const productId = String(parsed.body?.product_id || '').trim();
      if (!productId || utf8ByteLength(productId) > 128 || productId.includes('/')) return respond({ ok: false, error: 'invalid_product_id' }, 400);
      const requestedQuantity = request.method === 'POST' && parsed.body?.quantity === undefined ? 1 : Number(parsed.body?.quantity);
      if (!Number.isInteger(requestedQuantity) || requestedQuantity < 1 || requestedQuantity > 1000) return respond({ ok: false, error: 'invalid_quantity' }, 400);

      try {
        const product = await env.DB.prepare('SELECT id, status, remaining FROM products WHERE id = ? LIMIT 1').bind(productId).first();
        if (!product || product.status !== 'active') return respond({ ok: false, error: 'product_not_found', product_id: productId }, 404);
        const available = Number(product.remaining);
        if (!Number.isSafeInteger(available) || available < 0) return respond({ ok: false, error: 'product_data_invalid' }, 503);
        const cart = await readCartRows(env, user.id);
        const existing = cart.items.find((item) => item.product_id === productId);
        if (request.method === 'PATCH' && !existing) return respond({ ok: false, error: 'cart_item_not_found', product_id: productId }, 404);
        if (!existing && cart.items.length >= MAX_CART_LINES) return respond({ ok: false, error: 'cart_full' }, 409);
        // POST increments, PATCH sets the absolute quantity; both are checked
        // against live stock before anything is written.
        const quantity = request.method === 'PATCH' ? requestedQuantity : Number(existing?.quantity || 0) + requestedQuantity;
        if (quantity > available) return respond({ ok: false, error: 'insufficient_stock', product_id: productId, available }, 409);
        const cartId = cart.cartId || crypto.randomUUID();
        const statements = [];
        if (!cart.cartId) {
          statements.push(env.DB.prepare('INSERT INTO carts (id, user_id) VALUES (?, ?) ON CONFLICT(user_id) DO NOTHING').bind(cartId, user.id));
        }
        statements.push(env.DB.prepare(
          `INSERT INTO cart_items (id, cart_id, product_id, quantity) VALUES (?, ?, ?, ?)
           ON CONFLICT(cart_id, product_id) DO UPDATE SET quantity = excluded.quantity, updated_at = CURRENT_TIMESTAMP`
        ).bind(crypto.randomUUID(), cartId, productId, quantity));
        await env.DB.batch(statements);
        return respond({ ok: true, cart: await cartView(env, user.id) });
      } catch { return respond({ ok: false, error: 'database_query_failed' }, 503); }
    }


    if (url.pathname === '/api/coupons/validate' && request.method === 'OPTIONS') {
      return corsPreflight(request, env, 'POST, OPTIONS', 'Content-Type, Authorization', requestId);
    }

    if (url.pathname === '/api/coupons/validate' && request.method === 'POST') {
      if (!env.DB || typeof env.DB.prepare !== 'function') return respond({ ok: false, error: 'database_not_configured' }, 503);
      let user;
      try { user = await getSessionUser(request, env); } catch { user = null; }
      if (!user) return respond({ ok: false, error: 'unauthorized' }, 401);
      const validateLimited = rateLimit(request, 'couponValidate', RATE_LIMITS.couponValidate, requestId);
      if (validateLimited) return validateLimited;
      if (!requireJsonContentType(request)) return respond({ ok: false, error: 'content_type_required' }, 415);
      const parsed = await parseBody(request, 24 * 1024);
      if (parsed.error) return respond({ ok: false, error: parsed.error.code || 'invalid_json' }, parsed.error.code === 'body_too_large' ? 413 : 400);
      const items = Array.isArray(parsed.body?.items) ? parsed.body.items : null;
      if (!items || items.length < 1 || items.length > 20) return respond({ ok: false, error: 'invalid_items' }, 400);
      const normalized = [];
      const seen = new Set();
      for (const item of items) {
        const productId = String(item?.product_id || '').trim();
        const quantity = Number(item?.quantity);
        if (!productId || utf8ByteLength(productId) > 128 || productId.includes('/') || !Number.isInteger(quantity) || quantity < 1 || quantity > 1000) {
          return respond({ ok: false, error: 'invalid_item' }, 400);
        }
        if (seen.has(productId)) return respond({ ok: false, error: 'duplicate_product' }, 400);
        seen.add(productId);
        normalized.push({ productId, quantity });
      }
      const submittedCode = typeof parsed.body?.code === 'string' ? parsed.body.code.trim() : '';
      if (utf8ByteLength(submittedCode) > 32) return respond({ ok: false, error: 'invalid_coupon_code' }, 400);
      try {
        const priced = await priceItems(env, normalized);
        if (priced.error) return respond({ ok: false, error: priced.error, ...(priced.extra || {}) }, priced.status);
        const resolved = await resolveCoupon(env, user, submittedCode, priced.lines, priced.subtotal);
        if (!resolved.ok) {
          return respond({
            ok: true,
            valid: false,
            code: normalizeCouponCode(submittedCode),
            reason: resolved.reason,
            subtotal: priced.subtotal,
            discount: 0,
            total: priced.subtotal,
            ...(resolved.min_subtotal !== undefined ? { min_subtotal: resolved.min_subtotal } : {})
          });
        }
        return respond({
          ok: true,
          valid: true,
          code: resolved.coupon.code,
          subtotal: priced.subtotal,
          discount: resolved.discount,
          total: priced.subtotal - resolved.discount
        });
      } catch { return respond({ ok: false, error: 'database_query_failed' }, 503); }
    }

    const sellerCouponMatch = url.pathname.match(/^\/api\/seller\/coupons\/([^/]+)$/);
    if ((url.pathname === '/api/seller/coupons' || sellerCouponMatch) && request.method === 'OPTIONS') {
      return corsPreflight(request, env, sellerCouponMatch ? 'PATCH, DELETE, OPTIONS' : 'GET, POST, OPTIONS', 'Content-Type, Authorization', requestId);
    }

    if (url.pathname === '/api/seller/coupons' || sellerCouponMatch) {
      if (!env.DB || typeof env.DB.prepare !== 'function') return respond({ ok: false, error: 'database_not_configured' }, 503);
      let user;
      try { user = await getSessionUser(request, env); } catch { user = null; }
      if (!user) return respond({ ok: false, error: 'unauthorized' }, 401);
      if (user.role !== 'seller') return respond({ ok: false, error: 'seller_only' }, 403);
      const couponId = sellerCouponMatch ? sellerCouponMatch[1] : null;
      if (couponId && (utf8ByteLength(couponId) > 64 || couponId.includes('/'))) return respond({ ok: false, error: 'invalid_coupon_id' }, 400);

      if (!couponId && request.method === 'GET') {
        const listLimited = rateLimit(request, 'sellerCouponRead', RATE_LIMITS.sellerCouponRead, requestId);
        if (listLimited) return listLimited;
        try {
          const rows = await env.DB.prepare(
            `SELECT c.*, (SELECT COUNT(*) FROM coupon_redemptions r WHERE r.coupon_id = c.id) AS redemptions
             FROM coupons c WHERE c.seller_user_id = ? ORDER BY c.created_at DESC, c.id DESC LIMIT 100`
          ).bind(user.id).all();
          return respond({ ok: true, coupons: rows.results || [] });
        } catch { return respond({ ok: false, error: 'database_query_failed' }, 503); }
      }

      if (!couponId && request.method === 'POST') {
        const writeLimited = rateLimit(request, 'sellerCouponWrite', RATE_LIMITS.sellerCouponWrite, requestId);
        if (writeLimited) return writeLimited;
        if (!requireJsonContentType(request)) return respond({ ok: false, error: 'content_type_required' }, 415);
        const parsed = await parseBody(request, 8 * 1024);
        if (parsed.error) return respond({ ok: false, error: parsed.error.code || 'invalid_json' }, parsed.error.code === 'body_too_large' ? 413 : 400);
        const fields = normalizeCouponInput(parsed.body, { requireAll: true });
        if (fields.error) return respond({ ok: false, error: fields.error }, 400);
        try {
          const id = crypto.randomUUID();
          await env.DB.prepare(
            `INSERT INTO coupons (id, code, seller_user_id, discount_type, discount_value, max_discount_amount, min_subtotal, starts_at, ends_at, total_redemption_limit, per_user_limit, status)
             VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`
          ).bind(id, fields.code, user.id, fields.discountType, fields.discountValue, fields.maxDiscountAmount, fields.minSubtotal, fields.startsAt, fields.endsAt, fields.totalRedemptionLimit, fields.perUserLimit, fields.status).run();
          return respond({ ok: true, coupon: { id, ...fields, seller_user_id: user.id, redemption_count: 0 } }, 201);
        } catch (error) {
          if (String(error?.message || '').includes('UNIQUE constraint failed')) return respond({ ok: false, error: 'coupon_code_taken' }, 409);
          return respond({ ok: false, error: 'database_query_failed' }, 503);
        }
      }

      if (couponId && request.method === 'PATCH') {
        const writeLimited = rateLimit(request, 'sellerCouponWrite', RATE_LIMITS.sellerCouponWrite, requestId);
        if (writeLimited) return writeLimited;
        if (!requireJsonContentType(request)) return respond({ ok: false, error: 'content_type_required' }, 415);
        const parsed = await parseBody(request, 8 * 1024);
        if (parsed.error) return respond({ ok: false, error: parsed.error.code || 'invalid_json' }, parsed.error.code === 'body_too_large' ? 413 : 400);
        try {
          const existing = await env.DB.prepare('SELECT * FROM coupons WHERE id = ? AND seller_user_id = ? LIMIT 1').bind(couponId, user.id).first();
          if (!existing) return respond({ ok: false, error: 'coupon_not_found' }, 404);
          if (parsed.body?.code !== undefined && normalizeCouponCode(parsed.body.code) !== existing.code) {
            return respond({ ok: false, error: 'coupon_code_immutable' }, 400);
          }
          const merged = {
            code: existing.code,
            discount_type: parsed.body?.discount_type === undefined ? existing.discount_type : parsed.body.discount_type,
            discount_value: parsed.body?.discount_value === undefined ? existing.discount_value : parsed.body.discount_value,
            max_discount_amount: parsed.body?.max_discount_amount === undefined ? existing.max_discount_amount : parsed.body.max_discount_amount,
            min_subtotal: parsed.body?.min_subtotal === undefined ? existing.min_subtotal : parsed.body.min_subtotal,
            starts_at: parsed.body?.starts_at === undefined ? existing.starts_at : parsed.body.starts_at,
            ends_at: parsed.body?.ends_at === undefined ? existing.ends_at : parsed.body.ends_at,
            total_redemption_limit: parsed.body?.total_redemption_limit === undefined ? existing.total_redemption_limit : parsed.body.total_redemption_limit,
            per_user_limit: parsed.body?.per_user_limit === undefined ? existing.per_user_limit : parsed.body.per_user_limit,
            status: parsed.body?.status === undefined ? existing.status : parsed.body.status
          };
          const fields = normalizeCouponInput(merged, { requireAll: true });
          if (fields.error) return respond({ ok: false, error: fields.error }, 400);
          if (fields.totalRedemptionLimit !== null && fields.totalRedemptionLimit < Number(existing.redemption_count)) {
            return respond({ ok: false, error: 'coupon_limit_below_redemptions', redemptions: Number(existing.redemption_count) }, 409);
          }
          await env.DB.prepare(
            `UPDATE coupons SET discount_type = ?, discount_value = ?, max_discount_amount = ?, min_subtotal = ?, starts_at = ?, ends_at = ?, total_redemption_limit = ?, per_user_limit = ?, status = ?, updated_at = CURRENT_TIMESTAMP WHERE id = ? AND seller_user_id = ?`
          ).bind(fields.discountType, fields.discountValue, fields.maxDiscountAmount, fields.minSubtotal, fields.startsAt, fields.endsAt, fields.totalRedemptionLimit, fields.perUserLimit, fields.status, couponId, user.id).run();
          return respond({ ok: true, coupon: { id: couponId, ...fields, seller_user_id: user.id } });
        } catch { return respond({ ok: false, error: 'database_query_failed' }, 503); }
      }

      if (couponId && request.method === 'DELETE') {
        const writeLimited = rateLimit(request, 'sellerCouponWrite', RATE_LIMITS.sellerCouponWrite, requestId);
        if (writeLimited) return writeLimited;
        try {
          const existing = await env.DB.prepare('SELECT id, redemption_count FROM coupons WHERE id = ? AND seller_user_id = ? LIMIT 1').bind(couponId, user.id).first();
          if (!existing) return respond({ ok: false, error: 'coupon_not_found' }, 404);
          if (Number(existing.redemption_count) > 0) {
            return respond({ ok: false, error: 'coupon_has_redemptions', redemptions: Number(existing.redemption_count) }, 409);
          }
          await env.DB.prepare('DELETE FROM coupons WHERE id = ? AND seller_user_id = ?').bind(couponId, user.id).run();
          return respond({ ok: true, deleted: couponId });
        } catch (error) {
          if (String(error?.message || '').includes('FOREIGN KEY')) return respond({ ok: false, error: 'coupon_has_redemptions' }, 409);
          return respond({ ok: false, error: 'database_query_failed' }, 503);
        }
      }

      return methodNotAllowed('GET, POST, OPTIONS');
    }

    if (url.pathname === '/api/admin/coupons' && request.method === 'OPTIONS') {
      return corsPreflight(request, env, 'GET, OPTIONS', 'Content-Type, Authorization', requestId);
    }

    if (url.pathname === '/api/admin/coupons' && request.method === 'GET') {
      if (!env.DB || typeof env.DB.prepare !== 'function') return respond({ ok: false, error: 'database_not_configured' }, 503);
      let user;
      try { user = await getSessionUser(request, env); } catch { user = null; }
      if (!user) return respond({ ok: false, error: 'unauthorized' }, 401);
      if (user.role !== 'admin') return respond({ ok: false, error: 'forbidden' }, 403);
      const adminLimited = rateLimit(request, 'adminCouponRead', RATE_LIMITS.adminCouponRead, requestId);
      if (adminLimited) return adminLimited;
      try {
        const rows = await env.DB.prepare(
          `SELECT c.*, u.phone AS seller_phone,
                  (SELECT COUNT(*) FROM coupon_redemptions r WHERE r.coupon_id = c.id) AS redemptions
           FROM coupons c LEFT JOIN users u ON u.id = c.seller_user_id
           ORDER BY c.created_at DESC, c.id DESC LIMIT 200`
        ).all();
        return respond({ ok: true, coupons: rows.results || [] });
      } catch { return respond({ ok: false, error: 'database_query_failed' }, 503); }
    }


    if ((url.pathname === '/api/seller/orders' || url.pathname === '/api/orders/deliver') && request.method === 'OPTIONS') {
      return corsPreflight(request, env, url.pathname === '/api/seller/orders' ? 'GET, OPTIONS' : 'POST, OPTIONS', 'Content-Type, Authorization', requestId);
    }
    if (url.pathname === '/api/seller/orders' && request.method === 'GET') {
      if (!env.DB || typeof env.DB.prepare !== 'function') return respond({ ok: false, error: 'database_not_configured' }, 503);
      let user; try { user = await getSessionUser(request, env); } catch { user = null; }
      if (!user) return respond({ ok: false, error: 'unauthorized' }, 401);
      if (user.role !== 'seller') return respond({ ok: false, error: 'forbidden' }, 403);
      try {
        const application = await env.DB.prepare("SELECT id FROM seller_applications WHERE user_id = ? AND status = 'approved' LIMIT 1").bind(user.id).first();
        if (!application) return respond({ ok: false, error: 'seller_not_approved' }, 403);
        const result = await env.DB.prepare(
          `SELECT o.id AS order_id, o.status AS order_status, o.created_at,
                  oi.id AS order_item_id, oi.product_id, p.name, oi.quantity, oi.unit_price,
                  CASE WHEN f.order_item_id IS NULL THEN 0 ELSE 1 END AS delivered, f.delivered_at
           FROM orders o
           JOIN payments pay ON pay.order_id=o.id AND pay.status='paid'
           JOIN order_items oi ON oi.order_id=o.id
           JOIN products p ON p.id=oi.product_id AND p.seller_user_id=?
           LEFT JOIN order_item_fulfillments f ON f.order_item_id=oi.id
           WHERE o.status='approved'
           ORDER BY o.created_at DESC,o.id DESC,oi.id ASC LIMIT 500`
        ).bind(user.id).all();
        const byOrder=new Map();
        for(const row of result.results||[]){
          if(!byOrder.has(row.order_id))byOrder.set(row.order_id,{id:row.order_id,status:row.order_status,created_at:row.created_at,items:[]});
          byOrder.get(row.order_id).items.push({order_item_id:row.order_item_id,product_id:row.product_id,name:row.name,quantity:row.quantity,unit_price:row.unit_price,delivered:Boolean(row.delivered),delivered_at:row.delivered_at||null});
        }
        return respond({ok:true,orders:[...byOrder.values()]});
      } catch { return respond({ok:false,error:'database_query_failed'},503); }
    }
    if (url.pathname === '/api/orders/deliver' && request.method === 'POST') {
      if (!env.DB || typeof env.DB.prepare !== 'function') return respond({ok:false,error:'database_not_configured'},503);
      let user; try { user=await getSessionUser(request,env); } catch { user=null; }
      if (!user) return respond({ok:false,error:'unauthorized'},401);
      if (user.role!=='seller') return respond({ok:false,error:'forbidden'},403);
      const limited=rateLimit(request,'orderWrite',RATE_LIMITS.orderWrite,requestId); if(limited)return limited;
      if(!requireJsonContentType(request))return respond({ok:false,error:'content_type_required'},415);
      const parsed=await parseBody(request,2048); if(parsed.error)return respond({ok:false,error:parsed.error.code||'invalid_json'},400);
      const code=String(parsed.body?.code||'').trim(); if(!/^\d{8}$/.test(code))return respond({ok:false,error:'invalid_delivery_code'},400);
      try{
        const application=await env.DB.prepare("SELECT id FROM seller_applications WHERE user_id=? AND status='approved' LIMIT 1").bind(user.id).first();
        if(!application)return respond({ok:false,error:'seller_not_approved'},403);
        const codeHash=await hashDeliveryCode(env,code);
        const order=await env.DB.prepare("SELECT o.id FROM orders o JOIN payments pay ON pay.order_id=o.id AND pay.status='paid' WHERE o.delivery_code_hash=? AND o.status='approved' LIMIT 1").bind(codeHash).first();
        if(!order)return respond({ok:false,error:'delivery_code_not_found'},404);
        const inserted=await env.DB.prepare(
          `INSERT OR IGNORE INTO order_item_fulfillments(order_item_id,seller_user_id,delivered_by)
           SELECT oi.id,p.seller_user_id,? FROM order_items oi JOIN products p ON p.id=oi.product_id
           WHERE oi.order_id=? AND p.seller_user_id=?
             AND NOT EXISTS(SELECT 1 FROM order_item_fulfillments f WHERE f.order_item_id=oi.id)`
        ).bind(user.id,order.id,user.id).run();
        if(Number(inserted?.meta?.changes||0)<1)return respond({ok:false,error:'no_pending_items_for_seller'},409);
        const delivered=await env.DB.prepare(
          `SELECT COUNT(*) AS delivered_count FROM order_item_fulfillments f JOIN order_items oi ON oi.id=f.order_item_id
           WHERE oi.order_id=? AND f.seller_user_id=?`
        ).bind(order.id,user.id).first();
        return respond({ok:true,orderId:order.id,deliveredItems:Number(inserted.meta.changes||0),sellerDeliveredTotal:Number(delivered?.delivered_count||0)});
      }catch{return respond({ok:false,error:'database_query_failed'},503);}
    }

    if (url.pathname.startsWith('/api/orders/') && request.method === 'OPTIONS') {
      return corsPreflight(request, env, 'GET, POST, OPTIONS', 'Content-Type, Authorization, Idempotency-Key', requestId);
    }

    // Internal payment record lifecycle. This endpoint never charges an external gateway.
    if (url.pathname.startsWith('/api/orders/') && request.method === 'POST' && url.pathname.endsWith('/payment')) {
      if (!env.DB || typeof env.DB.prepare !== 'function') return respond({ ok: false, error: 'database_not_configured' }, 503);
      let user;
      try { user = await getSessionUser(request, env); } catch { user = null; }
      if (!user) return respond({ ok: false, error: 'unauthorized' }, 401);
      const orderId = url.pathname.slice('/api/orders/'.length, -'/payment'.length);
      if (!orderId || orderId.includes('/') || orderId.includes('%')) return respond({ ok: false, error: 'invalid_order_id' }, 400);
      try {
        const order = await env.DB.prepare('SELECT id, total_amount, status, created_at FROM orders WHERE id = ? AND customer_user_id = ? LIMIT 1').bind(orderId, user.id).first();
        if (!order) return respond({ ok: false, error: 'order_not_found' }, 404);
        if (order.status === 'cancelled' || order.status === 'rejected') return respond({ ok: false, error: 'order_not_payable', status: order.status }, 409);
        const existing = await env.DB.prepare('SELECT id, order_id, amount, status, created_at FROM payments WHERE order_id = ? LIMIT 1').bind(orderId).first();
        if (existing) return respond({ ok: true, payment: existing, replay: true }, 200);
        const paymentId = randomHex(16);
        await env.DB.prepare("INSERT INTO payments (id, order_id, amount, status) VALUES (?, ?, ?, 'pending')").bind(paymentId, order.id, order.total_amount).run();
        const payment = await env.DB.prepare('SELECT id, order_id, amount, status, created_at FROM payments WHERE id = ? LIMIT 1').bind(paymentId).first();
        return respond({ ok: true, payment });
      } catch (error) {
        const message = String(error?.message || '');
        if (message.includes('UNIQUE constraint failed') || message.includes('payment_order')) {
          const payment = await env.DB.prepare('SELECT id, order_id, amount, status, created_at FROM payments WHERE order_id = ? LIMIT 1').bind(orderId).first();
          if (payment) return respond({ ok: true, payment, replay: true }, 200);
        }
        return respond({ ok: false, error: 'database_query_failed' }, 503);
      }
    }

    if (url.pathname.startsWith('/api/orders/') && request.method === 'GET' && url.pathname.endsWith('/payment')) {
      if (!env.DB || typeof env.DB.prepare !== 'function') return respond({ ok: false, error: 'database_not_configured' }, 503);
      let user;
      try { user = await getSessionUser(request, env); } catch { user = null; }
      if (!user) return respond({ ok: false, error: 'unauthorized' }, 401);
      const orderId = url.pathname.slice('/api/orders/'.length, -'/payment'.length);
      if (!orderId || orderId.includes('/') || orderId.includes('%')) return respond({ ok: false, error: 'invalid_order_id' }, 400);
      try {
        const payment = await env.DB.prepare(
          `SELECT p.id, p.order_id, p.amount, p.status, p.created_at
           FROM payments p JOIN orders o ON o.id = p.order_id
           WHERE p.order_id = ? AND o.customer_user_id = ? LIMIT 1`
        ).bind(orderId, user.id).first();
        if (!payment) return respond({ ok: false, error: 'payment_not_found' }, 404);
        return respond({ ok: true, payment });
      } catch { return respond({ ok: false, error: 'database_query_failed' }, 503); }
    }

    // --- gateway: which provider is armed ---------------------------------
    // Public and secret-free: tells the owner whether the real gateway is on.
    if (url.pathname === '/api/payments/health' && request.method === 'GET') {
      const status = gatewayStatus(env);
      return respond({
        ok: true,
        provider: status.provider,
        ready: status.ready,
        sandbox: status.sandbox,
        merchant_configured: status.merchant_configured,
        callback_path: '/api/payments/callback'
      });
    }

    // --- gateway: start a payment -----------------------------------------
    // Creates (or re-arms) the single payment row of an order and hands back the
    // provider URL. Nothing here can mark a payment paid; only the callback can.
    if (url.pathname.startsWith('/api/orders/') && request.method === 'POST' && url.pathname.endsWith('/pay')) {
      if (!env.DB || typeof env.DB.prepare !== 'function') return respond({ ok: false, error: 'database_not_configured' }, 503);
      const limited = rateLimit(request, 'orderWrite', RATE_LIMITS.orderWrite, requestId);
      if (limited) return limited;
      let user;
      try { user = await getSessionUser(request, env); } catch { user = null; }
      if (!user) return respond({ ok: false, error: 'unauthorized' }, 401);
      const orderId = url.pathname.slice('/api/orders/'.length, -'/pay'.length);
      if (!orderId || orderId.includes('/')) return respond({ ok: false, error: 'invalid_order_id' }, 400);
      const provider = paymentProvider(env);
      if (!provider) return respond({ ok: false, error: 'payment_gateway_not_configured' }, 409);
      try {
        const order = await env.DB.prepare('SELECT id, total_amount, status FROM orders WHERE id = ? AND customer_user_id = ? LIMIT 1').bind(orderId, user.id).first();
        if (!order) return respond({ ok: false, error: 'order_not_found' }, 404);
        if (['cancelled', 'rejected', 'delivered'].includes(String(order.status))) return respond({ ok: false, error: 'order_not_payable', status: order.status }, 409);
        // The schema only lets an approved order settle, so pay must wait for that approval.
        if (String(order.status) !== 'approved') return respond({ ok: false, error: 'payment_order_not_approved', status: order.status }, 409);
        if (!(Number(order.total_amount) > 0)) return respond({ ok: false, error: 'order_amount_invalid' }, 409);
        const existing = await env.DB.prepare('SELECT id, order_id, amount, status FROM payments WHERE order_id = ? LIMIT 1').bind(orderId).first();
        if (existing && existing.status === 'paid') return respond({ ok: false, error: 'already_paid' }, 409);
        if (existing && existing.status === 'refunded') return respond({ ok: false, error: 'payment_refunded' }, 409);
        // The bank wants a numeric order id it can echo back on the callback.
        const bankOrderId = provider === 'melli' ? String(100000000000 + (randomHex(8).slice(0, 12).match(/./g).reduce((acc, digit) => (acc * 7 + parseInt(digit, 16)) % 900000000000, 0))) : '';
        const gateway = await createGatewayPayment(env, {
          provider,
          amount: Number(order.total_amount),
          orderId: order.id,
          bankOrderId,
          callbackUrl: new URL('/api/payments/callback', url.origin).toString(),
          description: `سفارش ${order.id}`
        });
        if (existing) {
          await env.DB.prepare("UPDATE payments SET provider = ?, authority = ?, gateway_order_id = ?, status = 'pending', callback_status = NULL WHERE id = ?")
            .bind(provider, gateway.authority, gateway.bankOrderId || null, existing.id).run();
        } else {
          await env.DB.prepare("INSERT INTO payments (id, order_id, amount, status, provider, authority, gateway_order_id) VALUES (?, ?, ?, 'pending', ?, ?, ?)")
            .bind(randomHex(16), order.id, Number(order.total_amount), provider, gateway.authority, gateway.bankOrderId || null).run();
        }
        return respond({ ok: true, provider, sandbox: gatewayStatus(env).sandbox, redirect_url: gateway.redirectUrl, amount: Number(order.total_amount), order_id: order.id }, 201);
      } catch (error) {
        const message = String(error?.message || '');
        if (message.startsWith('gateway')) return respond({ ok: false, error: message }, 502);
        if (message.includes('UNIQUE constraint failed')) return respond({ ok: false, error: 'payment_conflict' }, 409);
        return respond({ ok: false, error: 'database_query_failed' }, 503);
      }
    }

    // --- gateway: provider callback ---------------------------------------
    // The one place a payment becomes paid. The authority must exist in our own
    // table and the provider must confirm settlement server to server.
    if (url.pathname === '/api/payments/callback' && (request.method === 'GET' || request.method === 'POST')) {
      // Bank Melli posts a form back to ReturnUrl; the other providers use the query string.
      let fields = url.searchParams;
      if (request.method === 'POST') {
        const declared = Number(request.headers.get('content-length') || 0);
        if (declared > 16 * 1024) return respond({ ok: false, error: 'payload_too_large' }, 413);
        let raw = '';
        try { raw = await request.text(); } catch { raw = ''; }
        if (raw.length > 16 * 1024) return respond({ ok: false, error: 'payload_too_large' }, 413);
        fields = new URLSearchParams(raw);
      }
      const readField = (names) => {
        for (const name of names) {
          const direct = fields.get(name);
          if (direct) return direct;
        }
        for (const [key, value] of fields.entries()) {
          if (value && names.some((name) => name.toLowerCase() === key.toLowerCase())) return value;
        }
        return '';
      };
      const authority = readField(['Authority', 'authority', 'token', 'Token']).trim();
      const resCode = readField(['ResCode', 'rescode']).trim();
      const providerStatus = String(readField(['Status', 'status']) || '').trim().toLowerCase();
      let paymentOrderId = '';
      // The site is a single page; /orders is not a route, so land on the root and
      // let the page open the order tab itself.
      const land = (state) => {
        const target = new URL('/', url.origin);
        target.searchParams.set('payment', state);
        if (paymentOrderId) target.searchParams.set('order', paymentOrderId);
        return Response.redirect(target.toString(), 303);
      };
      if (!authority) return land('invalid');
      let payment = null;
      try {
        payment = await env.DB.prepare('SELECT id, order_id, amount, status, provider FROM payments WHERE authority = ? LIMIT 1').bind(authority).first();
      } catch { return land('error'); }
      if (!payment) return land('invalid');
      paymentOrderId = payment.order_id;
      if (payment.status === 'paid') return land('paid');
      if (payment.status === 'refunded') return land('refunded');
      const provider = payment.provider || 'mock';
      // Sadad reports a non-zero ResCode when the customer never paid, so skip the verify call.
      const bankRefused = String(provider || '') === 'melli' && resCode !== '' && resCode !== '0';
      const cancelled = bankRefused || ['nok', 'cancel', 'cancelled', 'fail', 'failed', 'false'].includes(providerStatus);
      let verified = { paid: false, reason: bankRefused ? `bank_rescode_${resCode}` : 'cancelled_by_user' };
      if (!cancelled) {
        try { verified = await verifyGatewayPayment(env, { provider, authority, amount: Number(payment.amount) }); }
        catch { verified = { paid: false, reason: 'verify_request_failed' }; }
      }
      try {
        if (verified.paid) {
          const batch = await env.DB.batch([
            env.DB.prepare("UPDATE payments SET status = 'paid', ref_id = ?, paid_at = CURRENT_TIMESTAMP, callback_status = 'ok' WHERE id = ? AND status <> 'paid'")
              .bind(String(verified.refId || ''), payment.id),
            env.DB.prepare("INSERT INTO payment_status_audit (payment_id, order_id, actor_user_id, from_status, to_status) SELECT ?, ?, o.customer_user_id, ?, 'paid' FROM orders o WHERE o.id = ?")
              .bind(payment.id, payment.order_id, payment.status, payment.order_id)
          ]);
          const changed = Number(batch?.[0]?.meta?.changes || 0);
          return land(changed === 1 ? 'paid' : 'paid');
        }
        await env.DB.prepare("UPDATE payments SET status = 'failed', callback_status = ? WHERE id = ? AND status = 'pending'")
          .bind(String(verified.reason || 'verify_failed').slice(0, 80), payment.id).run();
        return land('failed');
      } catch { return land('error'); }
    }

    // --- sandbox bank page -------------------------------------------------
    // Served only while the mock provider is active, so a real deployment can
    // never be talked into marking a payment paid from a web page.
    if (url.pathname.startsWith('/pay/') && (request.method === 'GET' || request.method === 'HEAD')) {
      const token = decodeURIComponent(url.pathname.slice('/pay/'.length));
      const mockOn = paymentProvider(env) === 'mock';
      const page = (title, bodyHtml, status = 200) => new Response(
        `<!doctype html><html lang="fa" dir="rtl"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>${title}</title>` +
        '<style>body{font-family:Tahoma,Arial,sans-serif;background:#0b3b26;color:#fff;margin:0;padding:24px;display:flex;min-height:100vh;align-items:center;justify-content:center}' +
        '.card{background:#fff;color:#12231a;border-radius:22px;padding:24px;max-width:420px;width:100%;box-shadow:0 20px 50px rgba(0,0,0,.35)}' +
        'h1{font-size:19px;margin:0 0 6px}.muted{color:#5b6b62;font-size:13px;line-height:1.9}' +
        '.amount{font-size:30px;font-weight:700;margin:14px 0;text-align:center}' +
        'a.btn{display:block;text-align:center;padding:14px;border-radius:14px;text-decoration:none;font-weight:700;margin-top:10px}' +
        '.ok{background:#176b3a;color:#fff}.no{background:#f1f5f2;color:#7a2b2b}' +
        '.badge{display:inline-block;background:#fff3cd;color:#7a5b00;border-radius:999px;padding:4px 12px;font-size:12px}</style></head><body><div class="card">' +
        bodyHtml + '</div></body></html>',
        { status, headers: { 'Content-Type': 'text/html; charset=UTF-8', 'Cache-Control': 'no-store', 'X-Robots-Tag': 'noindex' } }
      );
      if (!mockOn) return page('درگاه غیرفعال', '<h1>درگاه آزمایشی خاموش است</h1><p class="muted">این نشانی فقط در حالت آزمایشی کار می‌کند.</p>', 404);
      let payment = null;
      try {
        payment = await env.DB.prepare('SELECT p.id, p.order_id, p.amount, p.status, p.authority FROM payments p WHERE p.authority = ? LIMIT 1').bind(token).first();
      } catch { payment = null; }
      if (!payment) return page('پرداخت پیدا نشد', '<h1>این پرداخت پیدا نشد</h1><p class="muted">لینک منقضی شده یا پرداخت تازه‌ای ساخته شده است. از بخش سفارش‌ها دوباره پرداخت را شروع کنید.</p>', 404);
      if (payment.status === 'paid') return page('پرداخت انجام شده', '<h1>این سفارش قبلاً پرداخت شده است</h1><p class="muted">نیازی به پرداخت دوباره نیست.</p><a class="btn ok" href="/orders?payment=paid&order=' + encodeURIComponent(payment.order_id) + '">بازگشت به سفارش‌ها</a>');
      const amount = Number(payment.amount || 0).toLocaleString('fa-IR');
      return page('درگاه آزمایشی نجات بده',
        '<span class="badge">درگاه آزمایشی · پول واقعی جابه‌جا نمی‌شود</span>' +
        '<h1>پرداخت سفارش</h1><p class="muted">شناسهٔ سفارش: ' + String(payment.order_id).slice(-8) + '</p>' +
        '<div class="amount">' + amount + ' تومان</div>' +
        '<p class="muted">این صفحه شبیه‌ساز درگاه بانک است تا مسیر خرید تا آخر تست شود. پس از اتصال درگاه رسمی، همین دکمه شما را به صفحهٔ بانک می‌برد.</p>' +
        '<a class="btn ok" href="/api/payments/callback?token=' + encodeURIComponent(payment.authority) + '&status=ok">پرداخت موفق</a>' +
        '<a class="btn no" href="/api/payments/callback?token=' + encodeURIComponent(payment.authority) + '&status=fail">انصراف از پرداخت</a>');
    }

    // --- payment status for the page --------------------------------------
    const paymentStatusMatch = url.pathname.match(/^\/api\/payments\/([^/]+)$/);
    if (paymentStatusMatch && request.method === 'GET') {
      if (!env.DB || typeof env.DB.prepare !== 'function') return respond({ ok: false, error: 'database_not_configured' }, 503);
      let user;
      try { user = await getSessionUser(request, env); } catch { user = null; }
      if (!user) return respond({ ok: false, error: 'unauthorized' }, 401);
      const token = decodeURIComponent(paymentStatusMatch[1]);
      try {
        const payment = await env.DB.prepare(
          `SELECT p.id, p.order_id, p.amount, p.status, p.provider, p.ref_id, p.paid_at, o.status AS order_status
           FROM payments p JOIN orders o ON o.id = p.order_id
           WHERE p.authority = ? AND o.customer_user_id = ? LIMIT 1`
        ).bind(token, user.id).first();
        if (!payment) return respond({ ok: false, error: 'payment_not_found' }, 404);
        return respond({ ok: true, payment, provider: paymentProvider(env), sandbox: paymentProvider(env) === 'mock' });
      } catch { return respond({ ok: false, error: 'database_query_failed' }, 503); }
    }

    if (url.pathname.startsWith('/api/admin/orders/') && request.method === 'GET' && url.pathname.endsWith('/payment-history')) {
      if (!env.DB || typeof env.DB.prepare !== 'function') return respond({ ok: false, error: 'database_not_configured' }, 503);
      let user;
      try { user = await getSessionUser(request, env); } catch { user = null; }
      if (!user) return respond({ ok: false, error: 'unauthorized' }, 401);
      if (user.role !== 'admin') return respond({ ok: false, error: 'forbidden' }, 403);
      const limited = rateLimit(request, 'adminPaymentAuditRead', RATE_LIMITS.adminPaymentAuditRead, requestId);
      if (limited) return limited;
      const orderId = url.pathname.slice('/api/admin/orders/'.length, -'/payment-history'.length);
      if (!orderId || orderId.includes('/') || orderId.includes('%')) return respond({ ok: false, error: 'invalid_order_id' }, 400);
      try {
        const payment = await env.DB.prepare('SELECT id FROM payments WHERE order_id = ? LIMIT 1').bind(orderId).first();
        if (!payment) return respond({ ok: false, error: 'payment_not_found' }, 404);
        const rawLimit = url.searchParams.get('limit');
        const rawOffset = url.searchParams.get('offset');
        const rawCursor = url.searchParams.get('cursor');
        const limit = rawLimit === null || rawLimit === '' ? 20 : Number(rawLimit);
        if (!Number.isInteger(limit) || limit < 1 || limit > 50) return respond({ ok: false, error: 'invalid_pagination' }, 400);
        if (rawCursor && rawOffset !== null) return respond({ ok: false, error: 'invalid_pagination' }, 400);
        let rows;
        let nextCursor = null;
        if (rawCursor) {
          const cursor = await parsePaymentAuditCursor(env, rawCursor);
          if (!cursor || cursor.admin_user_id !== user.id || cursor.order_id !== orderId || cursor.payment_id !== payment.id || cursor.limit !== limit) return respond({ ok: false, error: 'invalid_cursor' }, 400);
          rows = await env.DB.prepare(
            `SELECT a.id, a.payment_id, a.order_id, a.actor_user_id, u.phone AS actor_phone, a.from_status, a.to_status, a.created_at
             FROM payment_status_audit a JOIN users u ON u.id = a.actor_user_id
             WHERE a.payment_id = ? AND a.order_id = ? AND (a.created_at > ? OR (a.created_at = ? AND a.id > ?))
             ORDER BY a.created_at ASC, a.id ASC LIMIT ?`
          ).bind(payment.id, orderId, cursor.created_at, cursor.created_at, cursor.id, limit + 1).all();
        } else {
          const offset = rawOffset === null || rawOffset === '' ? 0 : Number(rawOffset);
          if (!Number.isInteger(offset) || offset < 0 || offset > 10000) return respond({ ok: false, error: 'invalid_pagination' }, 400);
          rows = await env.DB.prepare(
            `SELECT a.id, a.payment_id, a.order_id, a.actor_user_id, u.phone AS actor_phone, a.from_status, a.to_status, a.created_at
             FROM payment_status_audit a JOIN users u ON u.id = a.actor_user_id
             WHERE a.payment_id = ? AND a.order_id = ? ORDER BY a.created_at ASC, a.id ASC LIMIT ? OFFSET ?`
          ).bind(payment.id, orderId, limit + 1, offset).all();
        }
        const resultRows = rows.results || [];
        const hasMore = resultRows.length > limit;
        const history = hasMore ? resultRows.slice(0, limit) : resultRows;
        if (hasMore) {
          const last = history[history.length - 1];
          nextCursor = await makeAuditCursor(env, { v: 1, scope: 'payment-status-history', admin_user_id: user.id, order_id: orderId, payment_id: payment.id, created_at: last.created_at, id: Number(last.id), limit, exp: Math.floor(Date.now() / 1000) + 900 });
        }
        const offset = rawOffset === null || rawOffset === '' ? 0 : Number(rawOffset);
        return respond({ ok: true, history, pagination: { limit, has_more: hasMore, cursor: rawCursor || null, next_cursor: nextCursor, offset: rawCursor ? null : offset, next_offset: rawCursor ? null : (hasMore ? offset + limit : null) } });
      } catch { return respond({ ok: false, error: 'database_query_failed' }, 503); }
    }

    if (url.pathname.startsWith('/api/admin/orders/') && request.method === 'POST' && url.pathname.endsWith('/payment-status')) {
      if (!env.DB || typeof env.DB.prepare !== 'function') return respond({ ok: false, error: 'database_not_configured' }, 503);
      let user;
      try { user = await getSessionUser(request, env); } catch { user = null; }
      if (!user) return respond({ ok: false, error: 'unauthorized' }, 401);
      if (user.role !== 'admin') return respond({ ok: false, error: 'forbidden' }, 403);
      const limited = rateLimit(request, 'adminPaymentWrite', RATE_LIMITS.adminPaymentWrite, requestId);
      if (limited) return limited;
      const orderId = url.pathname.slice('/api/admin/orders/'.length, -'/payment-status'.length);
      if (!orderId || orderId.includes('/') || orderId.includes('%')) return respond({ ok: false, error: 'invalid_order_id' }, 400);
      if (!requireJsonContentType(request)) return respond({ ok: false, error: 'content_type_required' }, 415);
      const parsed = await parseBody(request, 8 * 1024);
      if (parsed.error) return respond({ ok: false, error: parsed.error.code || 'invalid_json' }, parsed.error.code === 'body_too_large' ? 413 : 400);
      const nextStatus = String(parsed.body?.status || '').trim();
      if (!['paid','failed','refunded'].includes(nextStatus)) return respond({ ok: false, error: 'invalid_payment_status' }, 400);
      // A manual admin action is not proof of settlement. Only a verified provider callback may mark a payment paid.
      if (nextStatus === 'paid') return respond({ ok: false, error: 'payment_gateway_not_configured' }, 409);
      try {
        const payment = await env.DB.prepare(
          `SELECT p.id, p.order_id, p.amount, p.status, p.created_at, o.status AS order_status
           FROM payments p JOIN orders o ON o.id = p.order_id WHERE p.order_id = ? LIMIT 1`
        ).bind(orderId).first();
        if (!payment) return respond({ ok: false, error: 'payment_not_found' }, 404);
        if (payment.status === nextStatus) return respond({ ok: true, payment: { id: payment.id, order_id: payment.order_id, amount: payment.amount, status: payment.status, created_at: payment.created_at }, replay: true });
        if (nextStatus === 'paid' && payment.order_status !== 'approved') return respond({ ok: false, error: 'payment_order_not_approved' }, 409);
        if (payment.status === 'refunded') return respond({ ok: false, error: 'payment_status_transition_invalid' }, 409);
        if (nextStatus === 'refunded' && payment.status !== 'paid') return respond({ ok: false, error: 'payment_status_transition_invalid' }, 409);
        if (nextStatus === 'failed' && payment.status !== 'pending') return respond({ ok: false, error: 'payment_status_transition_invalid' }, 409);
        if (typeof env.DB.batch !== 'function') return respond({ ok: false, error: 'database_not_configured' }, 503);
        const batchResult = await env.DB.batch([
          env.DB.prepare('UPDATE payments SET status = ? WHERE id = ? AND status = ?').bind(nextStatus, payment.id, payment.status),
          env.DB.prepare(
            'INSERT INTO payment_status_audit (payment_id, order_id, actor_user_id, from_status, to_status) VALUES (?, ?, ?, ?, ?)'
          ).bind(payment.id, payment.order_id, user.id, payment.status, nextStatus)
        ]);
        if (Number(batchResult?.[0]?.meta?.changes || 0) !== 1) return respond({ ok: false, error: 'payment_status_transition_invalid' }, 409);
        const updated = await env.DB.prepare('SELECT id, order_id, amount, status, created_at FROM payments WHERE id = ? LIMIT 1').bind(payment.id).first();
        return respond({ ok: true, payment: updated });
      } catch (error) {
        const message = String(error?.message || '');
        if (message.includes('payment_status_transition_invalid')) return respond({ ok: false, error: 'payment_status_transition_invalid' }, 409);
        if (message.includes('payment_order_not_approved')) return respond({ ok: false, error: 'payment_order_not_approved' }, 409);
        return respond({ ok: false, error: 'database_query_failed' }, 503);
      }
    }

    if (url.pathname.startsWith('/api/orders/') && request.method === 'POST' && url.pathname.endsWith('/cancel')) {
      if (!env.DB || typeof env.DB.prepare !== 'function') return respond({ ok: false, error: 'database_not_configured' }, 503);
      let user;
      try { user = await getSessionUser(request, env); } catch { user = null; }
      if (!user) return respond({ ok: false, error: 'unauthorized' }, 401);
      const orderId = url.pathname.slice('/api/orders/'.length, -'/cancel'.length);
      if (!orderId || orderId.includes('/') || orderId.includes('%')) return respond({ ok: false, error: 'invalid_order_id' }, 400);
      try {
        const order = await env.DB.prepare(
          `SELECT id, total_amount, status, created_at FROM orders WHERE id = ? AND customer_user_id = ? LIMIT 1`
        ).bind(orderId, user.id).first();
        if (!order) return respond({ ok: false, error: 'order_not_found' }, 404);
        if (order.status !== 'pending') return respond({ ok: false, error: 'order_not_cancellable', status: order.status }, 409);
        if (typeof env.DB.batch !== 'function') return respond({ ok: false, error: 'database_not_configured' }, 503);
        const batchResult = await env.DB.batch([
          env.DB.prepare(`UPDATE orders SET status = 'cancelled' WHERE id = ? AND customer_user_id = ? AND status = 'pending'`).bind(orderId, user.id),
          env.DB.prepare(
            'INSERT INTO order_status_audit (order_id, actor_user_id, from_status, to_status) VALUES (?, ?, ?, ?)'
          ).bind(orderId, user.id, 'pending', 'cancelled')
        ]);
        if (Number(batchResult?.[0]?.meta?.changes || 0) !== 1) return respond({ ok: false, error: 'order_not_cancellable' }, 409);
        const updated = await env.DB.prepare(
          `SELECT id, total_amount, status, created_at FROM orders WHERE id = ? AND customer_user_id = ? LIMIT 1`
        ).bind(orderId, user.id).first();
        return respond({ ok: true, order: updated });
      } catch (error) {
        const message = String(error?.message || '');
        if (message.includes('invalid_order_status_transition')) return respond({ ok: false, error: 'order_status_transition_invalid' }, 409);
        return respond({ ok: false, error: 'database_query_failed' }, 503);
      }
    }

    if (url.pathname.startsWith('/api/orders/') && request.method === 'GET') {
      if (!env.DB || typeof env.DB.prepare !== 'function') return respond({ ok: false, error: 'database_not_configured' }, 503);
      let user;
      try { user = await getSessionUser(request, env); } catch { user = null; }
      if (!user) return respond({ ok: false, error: 'unauthorized' }, 401);
      let orderId = '';
      try { orderId = decodeURIComponent(url.pathname.slice('/api/orders/'.length)); } catch { return respond({ ok: false, error: 'invalid_order_id' }, 400); }
      if (!orderId || orderId.includes('/')) return respond({ ok: false, error: 'invalid_order_id' }, 400);
      try {
        const order = await env.DB.prepare(
          `SELECT id, total_amount, status, created_at, delivery_code_hash, coupon_code, discount_total,
                     COALESCE((SELECT p.status FROM payments p WHERE p.order_id = orders.id LIMIT 1), 'unpaid') AS payment_status FROM orders WHERE id = ? AND customer_user_id = ? LIMIT 1`
        ).bind(orderId, user.id).first();
        if (!order) return respond({ ok: false, error: 'order_not_found' }, 404);
        const result = await env.DB.prepare(
          `SELECT oi.product_id, p.name, oi.quantity, oi.unit_price,
                  CASE WHEN f.order_item_id IS NULL THEN 0 ELSE 1 END AS delivered,
                  f.delivered_at
           FROM order_items oi JOIN products p ON p.id = oi.product_id
           LEFT JOIN order_item_fulfillments f ON f.order_item_id = oi.id
           WHERE oi.order_id = ? ORDER BY oi.id`
        ).bind(orderId).all();
        return respond({ ok: true, order: { id: order.id, total_amount: order.total_amount, discount_total: order.discount_total, coupon_code: order.coupon_code, status: order.status, created_at: order.created_at, delivery_code: order.status === 'approved' && order.payment_status === 'paid' && order.delivery_code_hash ? await makeDeliveryCode(env, order.id) : null, items: result.results || [] } });
      } catch { return respond({ ok: false, error: 'database_query_failed' }, 503); }
    }

    if ((url.pathname === '/api/products' || url.pathname.startsWith('/api/products/')) && request.method === 'OPTIONS') {
      return corsPreflight(request, env, 'GET, OPTIONS', 'Content-Type', requestId);
    }

    if (url.pathname.startsWith('/api/products/') && (request.method === 'GET' || request.method === 'HEAD')) {
      let productId = '';
      try {
        productId = decodeURIComponent(url.pathname.slice('/api/products/'.length));
      } catch (error) {
        return respond({ ok: false, error: 'invalid_product_id' }, 400);
      }
      if (!productId) {
        return respond({ ok: false, error: 'product_id_required' }, 400);
      }
      if (productId.includes('/')) {
        return respond({ ok: false, error: 'invalid_product_id' }, 400);
      }
      if (!env.DB || typeof env.DB.prepare !== 'function') {
        return respond({ ok: false, error: 'database_not_configured' }, 503);
      }
      try {
        const product = await env.DB.prepare(
          `SELECT p.id,p.name,CASE WHEN dc.id IS NOT NULL AND dc.status='active' AND dc.starts_at<=CURRENT_TIMESTAMP AND dc.ends_at>CURRENT_TIMESTAMP THEN CASE WHEN dc.discount_type='percentage' THEN MAX(0,p.sale_price-CAST((p.sale_price*dc.discount_value)/100 AS INTEGER)) ELSE MAX(0,p.sale_price-dc.discount_value) END ELSE p.sale_price END AS sale_price,p.sale_price AS base_sale_price,CASE WHEN dc.id IS NOT NULL AND dc.status='active' AND dc.starts_at<=CURRENT_TIMESTAMP AND dc.ends_at>CURRENT_TIMESTAMP THEN dc.id ELSE NULL END AS campaign_id,CASE WHEN dc.id IS NOT NULL AND dc.status='active' AND dc.starts_at<=CURRENT_TIMESTAMP AND dc.ends_at>CURRENT_TIMESTAMP THEN dc.title ELSE NULL END AS campaign_title,CASE WHEN dc.id IS NOT NULL AND dc.status='active' AND dc.starts_at<=CURRENT_TIMESTAMP AND dc.ends_at>CURRENT_TIMESTAMP THEN dc.discount_type ELSE NULL END AS campaign_discount_type,CASE WHEN dc.id IS NOT NULL AND dc.status='active' AND dc.starts_at<=CURRENT_TIMESTAMP AND dc.ends_at>CURRENT_TIMESTAMP THEN dc.discount_value ELSE NULL END AS campaign_discount_value,CASE WHEN dc.id IS NOT NULL AND dc.status='active' AND dc.starts_at<=CURRENT_TIMESTAMP AND dc.ends_at>CURRENT_TIMESTAMP THEN dc.ends_at ELSE NULL END AS campaign_ends_at,p.original_price,p.remaining,p.status,p.created_at,p.category,p.description,p.pickup_from,p.pickup_to,
                 COALESCE(sa.shop_name,'') AS shop_name,COALESCE(sa.address,'') AS shop_address,
                 COALESCE(sa.shop_type,'') AS shop_type,COALESCE(sa.city,'') AS shop_city,COALESCE(u.phone,'') AS shop_phone
           FROM products p
           LEFT JOIN discount_campaigns dc ON dc.id=p.discount_campaign_id
           JOIN seller_applications sa ON sa.user_id=p.seller_user_id AND sa.status='approved'
           JOIN users u ON u.id=p.seller_user_id AND u.role='seller' AND u.status='active'
           WHERE p.id = ? AND p.status = 'active' AND p.remaining > 0
           LIMIT 1`
        ).bind(productId).first();
        if (!product) {
          return respond({ ok: false, error: 'product_not_found' }, 404);
        }
        const responseBody = { ok: true, product: publicProductView(product) };
        const etag = await etagForJson(responseBody);
        const cacheHeaders = { 'Cache-Control': 'public, max-age=30, stale-while-revalidate=30', 'ETag': etag, 'Vary': 'Origin' };
        if (ifNoneMatchMatches(request, etag)) {
          return new Response(null, { status: 304, headers: corsHeaders(request, env, { 'X-Request-ID': requestId, ...cacheHeaders }) });
        }
        if (request.method === 'HEAD') {
          return new Response(null, { status: 200, headers: corsHeaders(request, env, { 'X-Request-ID': requestId, ...cacheHeaders }) });
        }
        return respond(responseBody, 200, cacheHeaders);
      } catch (error) {
        return respond({ ok: false, error: 'database_query_failed' }, 503);
      }
    }


    // v207 — real seller/application/product management. The browser is no longer
    // allowed to invent seller approval or catalog state; D1 is authoritative.
    if (url.pathname === '/api/seller/apply' && request.method === 'OPTIONS') {
      return corsPreflight(request, env, 'POST, OPTIONS', 'Content-Type, Authorization', requestId);
    }
    if (url.pathname === '/api/seller/application' && request.method === 'OPTIONS') {
      return corsPreflight(request, env, 'GET, OPTIONS', 'Content-Type, Authorization', requestId);
    }
    if (url.pathname === '/api/seller/application' && request.method === 'GET') {
      const user = await getSessionUser(request, env);
      if (!user) return respond({ ok: false, error: 'unauthorized' }, 401);
      try {
        const application = await env.DB.prepare(
          `SELECT id,shop_name,owner_name,shop_type,city,address,open_time,close_time,description,status,created_at
           FROM seller_applications WHERE user_id=? ORDER BY created_at DESC,id DESC LIMIT 1`
        ).bind(user.id).first();
        return respond({ ok: true, application: application || null });
      } catch { return respond({ ok: false, error: 'database_query_failed' }, 503); }
    }

    if (url.pathname === '/api/seller/apply' && request.method === 'POST') {
      const user = await getSessionUser(request, env);
      if (!user) return respond({ ok: false, error: 'unauthorized' }, 401);
      if (user.role === 'seller') return respond({ ok: false, error: 'seller_already_approved' }, 409);
      if (user.role !== 'customer') return respond({ ok: false, error: 'seller_application_not_allowed' }, 403);
      if (!requireJsonContentType(request)) return respond({ ok: false, error: 'content_type_required' }, 415);
      const parsed = await parseBody(request, 8 * 1024);
      if (parsed.error) return respond({ ok: false, error: parsed.error.code || 'invalid_json' }, 400);
      const body = parsed.body || {};
      const shopName = String(body.shop_name || '').trim();
      const ownerName = String(body.owner_name || '').trim();
      const shopType = String(body.shop_type || '').trim();
      const city = String(body.city || '').trim();
      const address = String(body.address || '').trim();
      const openTime = String(body.open_time || '').trim();
      const closeTime = String(body.close_time || '').trim();
      const description = String(body.description || '').trim();
      if (utf8ByteLength(shopName) < 2 || utf8ByteLength(shopName) > 160) return respond({ ok: false, error: 'invalid_shop_name' }, 400);
      if (utf8ByteLength(ownerName) < 2 || utf8ByteLength(ownerName) > 160 ||
          utf8ByteLength(shopType) < 2 || utf8ByteLength(shopType) > 80 ||
          utf8ByteLength(city) < 2 || utf8ByteLength(city) > 120 ||
          utf8ByteLength(address) < 3 || utf8ByteLength(address) > 500 ||
          utf8ByteLength(description) > 2000) return respond({ ok: false, error: 'invalid_application_details' }, 400);
      if ((openTime && !/^([01]\d|2[0-3]):[0-5]\d$/.test(openTime)) || (closeTime && !/^([01]\d|2[0-3]):[0-5]\d$/.test(closeTime))) return respond({ ok: false, error: 'invalid_business_hours' }, 400);
      const sellerLimit = await authRateLimit(env, request, 'seller_apply', user.phone, 5, 3, requestId);
      if (sellerLimit) return sellerLimit;
      try {
        // INSERT ... SELECT makes the one-application guard and duplicate-shop risk
        // decision part of the same atomic D1 batch as seller-role promotion.
        const id = crypto.randomUUID();
        await env.DB.batch([
          env.DB.prepare(
            `INSERT INTO seller_applications (id,user_id,shop_name,owner_name,shop_type,city,address,open_time,close_time,description,status)
             SELECT ?,?,?,?,?,?,?,?,?,?,
               CASE WHEN EXISTS (
                 SELECT 1 FROM seller_applications
                 WHERE user_id<>? AND status IN ('pending','approved')
                   AND lower(trim(shop_name))=lower(?) AND lower(trim(city))=lower(?)
               ) THEN 'pending' ELSE 'approved' END
             WHERE NOT EXISTS (
               SELECT 1 FROM seller_applications WHERE user_id=? AND status IN ('pending','approved')
             )`
          ).bind(id,user.id,shopName,ownerName,shopType,city,address,openTime || null,closeTime || null,description,user.id,shopName,city,user.id),
          env.DB.prepare(
            `UPDATE users SET role='seller' WHERE id=? AND role='customer' AND status='active'
             AND EXISTS (SELECT 1 FROM seller_applications WHERE user_id=? AND status='approved')`
          ).bind(user.id,user.id)
        ]);
        const saved = await env.DB.prepare(
          `SELECT id,shop_name,owner_name,shop_type,city,address,open_time,close_time,description,status,created_at
           FROM seller_applications WHERE id=? LIMIT 1`
        ).bind(id).first();
        if (!saved) {
          const existing = await env.DB.prepare(
            `SELECT status FROM seller_applications WHERE user_id=? ORDER BY created_at DESC,id DESC LIMIT 1`
          ).bind(user.id).first();
          if (existing?.status === 'approved') return respond({ ok: false, error: 'seller_already_approved' }, 409);
          if (existing?.status === 'pending') return respond({ ok: false, error: 'application_pending' }, 409);
          return respond({ ok: false, error: 'seller_application_save_failed' }, 503);
        }
        return respond({
          ok: true,
          application: saved,
          activation: saved.status === 'approved' ? 'automatic' : 'manual_review'
        }, 201);
      } catch { return respond({ ok: false, error: 'database_query_failed' }, 503); }
    }

    if (url.pathname === '/api/admin/seller-applications' && request.method === 'OPTIONS') {
      return corsPreflight(request, env, 'GET, OPTIONS', 'Content-Type, Authorization', requestId);
    }
    if (url.pathname === '/api/admin/seller-applications' && request.method === 'GET') {
      const user = await getSessionUser(request, env);
      if (!user) return respond({ ok: false, error: 'unauthorized' }, 401);
      if (user.role !== 'admin') return respond({ ok: false, error: 'forbidden' }, 403);
      try {
        const rows = await env.DB.prepare(`SELECT sa.id,sa.user_id,sa.shop_name,sa.owner_name,sa.shop_type,sa.city,sa.address,sa.open_time,sa.close_time,sa.description,sa.status,sa.created_at,u.phone FROM seller_applications sa JOIN users u ON u.id=sa.user_id ORDER BY sa.created_at DESC,sa.id DESC LIMIT 100`).all();
        return respond({ ok: true, applications: rows.results || [] });
      } catch { return respond({ ok: false, error: 'database_query_failed' }, 503); }
    }

    const sellerDecision = url.pathname.match(/^\/api\/admin\/seller-applications\/([^/]+)\/(approve|reject)$/);
    if (sellerDecision && request.method === 'OPTIONS') return corsPreflight(request, env, 'POST, OPTIONS', 'Content-Type, Authorization', requestId);
    if (sellerDecision && request.method === 'POST') {
      const user = await getSessionUser(request, env);
      if (!user) return respond({ ok: false, error: 'unauthorized' }, 401);
      if (user.role !== 'admin') return respond({ ok: false, error: 'forbidden' }, 403);
      const applicationId = decodeURIComponent(sellerDecision[1]);
      const decision = sellerDecision[2];
      try {
        const app = await env.DB.prepare(`SELECT id,user_id,status FROM seller_applications WHERE id=? LIMIT 1`).bind(applicationId).first();
        if (!app) return respond({ ok: false, error: 'application_not_found' }, 404);
        if (app.status !== 'pending') return respond({ ok: false, error: 'application_already_reviewed' }, 409);
        if (decision === 'approve') {
          await env.DB.batch([
            env.DB.prepare(`UPDATE seller_applications SET status='approved' WHERE id=?`).bind(applicationId),
            env.DB.prepare(`UPDATE users SET role='seller' WHERE id=? AND status='active'`).bind(app.user_id)
          ]);
        } else {
          await env.DB.prepare(`UPDATE seller_applications SET status='rejected' WHERE id=?`).bind(applicationId).run();
        }
        return respond({ ok: true, status: decision === 'approve' ? 'approved' : 'rejected' });
      } catch { return respond({ ok: false, error: 'database_query_failed' }, 503); }
    }

    if (url.pathname === '/api/seller/products' && request.method === 'OPTIONS') return corsPreflight(request, env, 'GET, POST, OPTIONS', 'Content-Type, Authorization', requestId);
    if (url.pathname === '/api/seller/products' && (request.method === 'GET' || request.method === 'POST')) {
      const user = await getSessionUser(request, env);
      if (!user) return respond({ ok: false, error: 'unauthorized' }, 401);
      if (user.role !== 'seller') return respond({ ok: false, error: 'seller_only' }, 403);
      if (request.method === 'GET') {
        try {
          const rows = await env.DB.prepare(`SELECT p.id,p.name,CASE WHEN dc.id IS NOT NULL AND dc.status='active' AND dc.starts_at<=CURRENT_TIMESTAMP AND dc.ends_at>CURRENT_TIMESTAMP THEN CASE WHEN dc.discount_type='percentage' THEN MAX(0,p.sale_price-CAST((p.sale_price*dc.discount_value)/100 AS INTEGER)) ELSE MAX(0,p.sale_price-dc.discount_value) END ELSE p.sale_price END AS sale_price,p.sale_price AS base_sale_price,CASE WHEN dc.id IS NOT NULL AND dc.status='active' AND dc.starts_at<=CURRENT_TIMESTAMP AND dc.ends_at>CURRENT_TIMESTAMP THEN dc.id ELSE NULL END AS campaign_id,CASE WHEN dc.id IS NOT NULL AND dc.status='active' AND dc.starts_at<=CURRENT_TIMESTAMP AND dc.ends_at>CURRENT_TIMESTAMP THEN dc.title ELSE NULL END AS campaign_title,CASE WHEN dc.id IS NOT NULL AND dc.status='active' AND dc.starts_at<=CURRENT_TIMESTAMP AND dc.ends_at>CURRENT_TIMESTAMP THEN dc.discount_type ELSE NULL END AS campaign_discount_type,CASE WHEN dc.id IS NOT NULL AND dc.status='active' AND dc.starts_at<=CURRENT_TIMESTAMP AND dc.ends_at>CURRENT_TIMESTAMP THEN dc.discount_value ELSE NULL END AS campaign_discount_value,CASE WHEN dc.id IS NOT NULL AND dc.status='active' AND dc.starts_at<=CURRENT_TIMESTAMP AND dc.ends_at>CURRENT_TIMESTAMP THEN dc.ends_at ELSE NULL END AS campaign_ends_at,p.original_price,p.remaining,p.status,p.created_at,p.category,p.description,p.pickup_from,p.pickup_to,
                  COALESCE(sa.shop_name,'') AS shop_name,COALESCE(sa.address,'') AS shop_address,
                  COALESCE(sa.shop_type,'') AS shop_type,COALESCE(sa.city,'') AS shop_city,u.phone AS shop_phone
           FROM products p
           LEFT JOIN discount_campaigns dc ON dc.id=p.discount_campaign_id
           JOIN seller_applications sa ON sa.user_id=p.seller_user_id AND sa.status='approved'
           JOIN users u ON u.id=p.seller_user_id
           WHERE p.seller_user_id=? ORDER BY p.created_at DESC LIMIT 100`).bind(user.id).all();
          return respond({ ok: true, products: rows.results || [] });
        } catch { return respond({ ok: false, error: 'database_query_failed' }, 503); }
      }
      if (!requireJsonContentType(request)) return respond({ ok: false, error: 'content_type_required' }, 415);
      const parsed = await parseBody(request, 8 * 1024);
      if (parsed.error) return respond({ ok: false, error: parsed.error.code || 'invalid_json' }, 400);
      const body = parsed.body || {};
      const name = String(body.name || '').trim();
      const salePrice = Number(body.sale_price);
      const originalPrice = Number(body.original_price ?? body.sale_price);
      const remaining = Number(body.remaining ?? 0);
      const category = String(body.category || 'سایر').trim();
      const description = String(body.description || '').trim();
      const pickupFrom = String(body.pickup_from || '').trim();
      const pickupTo = String(body.pickup_to || '').trim();
      const validTime = (value) => !value || /^([01]\d|2[0-3]):[0-5]\d$/.test(value);
      if (utf8ByteLength(name) < 2 || utf8ByteLength(name) > 200 ||
          !Number.isSafeInteger(salePrice) || salePrice < 0 ||
          !Number.isSafeInteger(originalPrice) || originalPrice < salePrice ||
          !Number.isSafeInteger(remaining) || remaining < 0 ||
          utf8ByteLength(category) < 1 || utf8ByteLength(category) > 80 ||
          utf8ByteLength(description) > 2000 || !validTime(pickupFrom) || !validTime(pickupTo)) {
        return respond({ ok: false, error: 'invalid_product' }, 400);
      }
      try {
        const id = crypto.randomUUID();
        await env.DB.prepare(
          `INSERT INTO products (id,seller_user_id,name,sale_price,original_price,remaining,status,category,description,pickup_from,pickup_to)
           VALUES (?,?,?,?,?,?,'active',?,?,?,?)`
        ).bind(id,user.id,name,salePrice,originalPrice,remaining,category,description,pickupFrom || null,pickupTo || null).run();
        return respond({ ok: true, product: { id, name, sale_price: salePrice, original_price: originalPrice, remaining, status: 'active', category, description, pickup_from: pickupFrom || null, pickup_to: pickupTo || null } }, 201);
      } catch { return respond({ ok: false, error: 'database_query_failed' }, 503); }
    }

    const sellerProduct = url.pathname.match(/^\/api\/seller\/products\/([^/]+)(?:\/(stock))?$/);
    if (sellerProduct && request.method === 'OPTIONS') return corsPreflight(request, env, 'POST, DELETE, OPTIONS', 'Content-Type, Authorization', requestId);
    if (sellerProduct && (request.method === 'POST' || request.method === 'DELETE')) {
      const user = await getSessionUser(request, env);
      if (!user) return respond({ ok: false, error: 'unauthorized' }, 401);
      if (user.role !== 'seller') return respond({ ok: false, error: 'seller_only' }, 403);
      const id = decodeURIComponent(sellerProduct[1]);
      try {
        const product = await env.DB.prepare(`SELECT id,name,sale_price,remaining,status FROM products WHERE id=? AND seller_user_id=? LIMIT 1`).bind(id,user.id).first();
        if (!product) return respond({ ok: false, error: 'product_not_found' }, 404);
        if (request.method === 'DELETE') {
          if (product.remaining < 0) return respond({ ok: false, error: 'invalid_stock' }, 409);
          await env.DB.prepare(`UPDATE products SET status='inactive' WHERE id=? AND seller_user_id=?`).bind(id,user.id).run();
          return respond({ ok: true });
        }
        if (!sellerProduct[2]) return respond({ ok: false, error: 'stock_endpoint_required' }, 400);
        if (!requireJsonContentType(request)) return respond({ ok: false, error: 'content_type_required' }, 415);
        const parsed = await parseBody(request, 2048);
        if (parsed.error) return respond({ ok: false, error: parsed.error.code || 'invalid_json' }, 400);
        const delta = Number(parsed.body?.delta);
        if (!Number.isSafeInteger(delta) || delta === 0 || Math.abs(delta) > 100000) return respond({ ok: false, error: 'invalid_stock_delta' }, 400);
        const next = Number(product.remaining) + delta;
        if (!Number.isSafeInteger(next) || next < 0) return respond({ ok: false, error: 'insufficient_stock' }, 409);
        await env.DB.prepare(`UPDATE products SET remaining=?, status='active' WHERE id=? AND seller_user_id=?`).bind(next,id,user.id).run();
        return respond({ ok: true, product: { ...product, remaining: next, status: 'active' } });
      } catch { return respond({ ok: false, error: 'database_query_failed' }, 503); }
    }

    if (url.pathname === '/api/products' && (request.method === 'GET' || request.method === 'HEAD')) {
      if (!env.DB || typeof env.DB.prepare !== 'function') {
        return respond({ ok: false, error: 'database_not_configured' }, 503);
      }
      const rawLimit = Number(url.searchParams.get('limit') || 50);
      if (!Number.isInteger(rawLimit) || rawLimit < 1 || rawLimit > 100) {
        return respond({ ok: false, error: 'invalid_pagination' }, 400);
      }
      const limit = rawLimit;
      const cursorRaw = url.searchParams.get('cursor');
      const offsetRaw = url.searchParams.get('offset');
      if (cursorRaw && offsetRaw !== null) return respond({ ok: false, error: 'invalid_pagination' }, 400);
      try {
        if (cursorRaw) {
          const cursor = await parseProductCursor(env, cursorRaw);
          if (!cursor || cursor.limit !== limit) return respond({ ok: false, error: 'invalid_cursor' }, 400);
          const result = await env.DB.prepare(
            `SELECT p.id,p.name,CASE WHEN dc.id IS NOT NULL AND dc.status='active' AND dc.starts_at<=CURRENT_TIMESTAMP AND dc.ends_at>CURRENT_TIMESTAMP THEN CASE WHEN dc.discount_type='percentage' THEN MAX(0,p.sale_price-CAST((p.sale_price*dc.discount_value)/100 AS INTEGER)) ELSE MAX(0,p.sale_price-dc.discount_value) END ELSE p.sale_price END AS sale_price,p.sale_price AS base_sale_price,CASE WHEN dc.id IS NOT NULL AND dc.status='active' AND dc.starts_at<=CURRENT_TIMESTAMP AND dc.ends_at>CURRENT_TIMESTAMP THEN dc.id ELSE NULL END AS campaign_id,CASE WHEN dc.id IS NOT NULL AND dc.status='active' AND dc.starts_at<=CURRENT_TIMESTAMP AND dc.ends_at>CURRENT_TIMESTAMP THEN dc.title ELSE NULL END AS campaign_title,CASE WHEN dc.id IS NOT NULL AND dc.status='active' AND dc.starts_at<=CURRENT_TIMESTAMP AND dc.ends_at>CURRENT_TIMESTAMP THEN dc.discount_type ELSE NULL END AS campaign_discount_type,CASE WHEN dc.id IS NOT NULL AND dc.status='active' AND dc.starts_at<=CURRENT_TIMESTAMP AND dc.ends_at>CURRENT_TIMESTAMP THEN dc.discount_value ELSE NULL END AS campaign_discount_value,CASE WHEN dc.id IS NOT NULL AND dc.status='active' AND dc.starts_at<=CURRENT_TIMESTAMP AND dc.ends_at>CURRENT_TIMESTAMP THEN dc.ends_at ELSE NULL END AS campaign_ends_at,p.original_price,p.remaining,p.status,p.created_at,p.category,p.description,p.pickup_from,p.pickup_to,
                    COALESCE(sa.shop_name,'') AS shop_name,COALESCE(sa.address,'') AS shop_address,
                    COALESCE(sa.shop_type,'') AS shop_type,COALESCE(sa.city,'') AS shop_city,COALESCE(u.phone,'') AS shop_phone
             FROM products p
           LEFT JOIN discount_campaigns dc ON dc.id=p.discount_campaign_id
             JOIN seller_applications sa ON sa.user_id=p.seller_user_id AND sa.status='approved'
             JOIN users u ON u.id=p.seller_user_id AND u.role='seller' AND u.status='active'
             WHERE p.status = 'active' AND p.remaining > 0
               AND (p.created_at < ? OR (p.created_at = ? AND p.id < ?))
             ORDER BY p.created_at DESC, p.id DESC LIMIT ?`
          ).bind(cursor.created_at, cursor.created_at, cursor.id, limit + 1).all();
          const rows = result.results || [];
          const hasMore = rows.length > limit;
          const products = rows.slice(0, limit).map(publicProductView);
          const last = products[products.length - 1];
          const nextCursor = hasMore && last ? await makeProductCursor(env, { v: 3, scope: 'active-in-stock', created_at: last.created_at, id: last.id, limit, exp: productCursorExpiry() }) : null;
          const responseBody = { ok: true, products, pagination: { limit, has_more: hasMore, cursor: cursorRaw, next_cursor: nextCursor } };
          const etag = await etagForJson(responseBody);
          const cacheHeaders = { 'Cache-Control': 'public, max-age=30, stale-while-revalidate=30', 'ETag': etag, 'Vary': 'Origin' };
          if (ifNoneMatchMatches(request, etag)) return new Response(null, { status: 304, headers: corsHeaders(request, env, { 'X-Request-ID': requestId, ...cacheHeaders }) });
          if (request.method === 'HEAD') return new Response(null, { status: 200, headers: corsHeaders(request, env, { 'X-Request-ID': requestId, ...cacheHeaders }) });
          return respond(responseBody, 200, cacheHeaders);
        }
        const offset = offsetRaw === null ? 0 : Number(offsetRaw);
        if (!Number.isInteger(offset) || offset < 0 || offset > 1000000) return respond({ ok: false, error: 'invalid_pagination' }, 400);
        const result = await env.DB.prepare(
          `SELECT p.id,p.name,CASE WHEN dc.id IS NOT NULL AND dc.status='active' AND dc.starts_at<=CURRENT_TIMESTAMP AND dc.ends_at>CURRENT_TIMESTAMP THEN CASE WHEN dc.discount_type='percentage' THEN MAX(0,p.sale_price-CAST((p.sale_price*dc.discount_value)/100 AS INTEGER)) ELSE MAX(0,p.sale_price-dc.discount_value) END ELSE p.sale_price END AS sale_price,p.sale_price AS base_sale_price,CASE WHEN dc.id IS NOT NULL AND dc.status='active' AND dc.starts_at<=CURRENT_TIMESTAMP AND dc.ends_at>CURRENT_TIMESTAMP THEN dc.id ELSE NULL END AS campaign_id,CASE WHEN dc.id IS NOT NULL AND dc.status='active' AND dc.starts_at<=CURRENT_TIMESTAMP AND dc.ends_at>CURRENT_TIMESTAMP THEN dc.title ELSE NULL END AS campaign_title,CASE WHEN dc.id IS NOT NULL AND dc.status='active' AND dc.starts_at<=CURRENT_TIMESTAMP AND dc.ends_at>CURRENT_TIMESTAMP THEN dc.discount_type ELSE NULL END AS campaign_discount_type,CASE WHEN dc.id IS NOT NULL AND dc.status='active' AND dc.starts_at<=CURRENT_TIMESTAMP AND dc.ends_at>CURRENT_TIMESTAMP THEN dc.discount_value ELSE NULL END AS campaign_discount_value,CASE WHEN dc.id IS NOT NULL AND dc.status='active' AND dc.starts_at<=CURRENT_TIMESTAMP AND dc.ends_at>CURRENT_TIMESTAMP THEN dc.ends_at ELSE NULL END AS campaign_ends_at,p.original_price,p.remaining,p.status,p.created_at,p.category,p.description,p.pickup_from,p.pickup_to,
                  COALESCE(sa.shop_name,'') AS shop_name,COALESCE(sa.address,'') AS shop_address,
                  COALESCE(sa.shop_type,'') AS shop_type,COALESCE(sa.city,'') AS shop_city,COALESCE(u.phone,'') AS shop_phone
           FROM products p
           LEFT JOIN discount_campaigns dc ON dc.id=p.discount_campaign_id
           JOIN seller_applications sa ON sa.user_id=p.seller_user_id AND sa.status='approved'
           JOIN users u ON u.id=p.seller_user_id AND u.role='seller' AND u.status='active'
           WHERE p.status = 'active' AND p.remaining > 0
           ORDER BY p.created_at DESC, p.id DESC LIMIT ? OFFSET ?`
        ).bind(limit + 1, offset).all();
        const rows = result.results || [];
        const hasMore = rows.length > limit;
        const products = rows.slice(0, limit).map(publicProductView);
        const last = products[products.length - 1];
        const nextCursor = hasMore && last ? await makeProductCursor(env, { v: 3, scope: 'active-in-stock', created_at: last.created_at, id: last.id, limit, exp: productCursorExpiry() }) : null;
        const responseBody = { ok: true, products, pagination: { limit, has_more: hasMore, next_cursor: nextCursor, offset, next_offset: hasMore ? offset + limit : null } };
        const etag = await etagForJson(responseBody);
        const cacheHeaders = { 'Cache-Control': 'public, max-age=30, stale-while-revalidate=30', 'ETag': etag, 'Vary': 'Origin' };
        if (ifNoneMatchMatches(request, etag)) return new Response(null, { status: 304, headers: corsHeaders(request, env, { 'X-Request-ID': requestId, ...cacheHeaders }) });
        if (request.method === 'HEAD') return new Response(null, { status: 200, headers: corsHeaders(request, env, { 'X-Request-ID': requestId, ...cacheHeaders }) });
        return respond(responseBody, 200, cacheHeaders);
      } catch (error) {
        return respond({ ok: false, error: 'database_query_failed' }, 503);
      }
    }


    // Paid advertising tariff catalog. Draft creation and publication are admin-only;
    // public consumers can only read the currently effective published version.
    if (url.pathname === '/api/advertising/tariffs' && request.method === 'OPTIONS') {
      return corsPreflight(request, env, 'GET, OPTIONS', 'Content-Type, Authorization', requestId);
    }
    if (url.pathname === '/api/advertising/tariffs' && request.method === 'GET') {
      if (!env.DB || typeof env.DB.prepare !== 'function') return respond({ ok: false, error: 'database_not_configured' }, 503);
      const section = String(url.searchParams.get('section') || '').trim();
      const segment = String(url.searchParams.get('business_segment') || '').trim();
      const allowedSections = new Set(['discounts','classifieds','online_shops','kalabarg','social']);
      if ((section && !allowedSections.has(section)) || (segment && !/^[a-z0-9_-]{2,80}$/.test(segment))) {
        return respond({ ok: false, error: 'invalid_tariff_filter' }, 400);
      }
      try {
        let sql = `SELECT t.id,t.section_code,t.business_segment,t.placement_code,t.billing_unit,t.duration_count,t.price_toman,
                          s.version,s.effective_from,s.effective_to
                   FROM advertising_tariffs t
                   JOIN advertising_tariff_sets s ON s.id=t.tariff_set_id
                   WHERE s.status='published' AND datetime(s.effective_from)<=CURRENT_TIMESTAMP
                     AND (s.effective_to IS NULL OR datetime(s.effective_to)>CURRENT_TIMESTAMP)`;
        const params = [];
        if (section) { sql += ' AND t.section_code=?'; params.push(section); }
        if (segment) { sql += ' AND t.business_segment=?'; params.push(segment); }
        sql += ' ORDER BY t.section_code,t.business_segment,t.placement_code,t.billing_unit,t.duration_count LIMIT 500';
        const rows = await env.DB.prepare(sql).bind(...params).all();
        return respond({ ok: true, tariffs: rows.results || [] }, 200, { 'Cache-Control': 'public, max-age=30, stale-while-revalidate=30' });
      } catch { return respond({ ok: false, error: 'database_query_failed' }, 503); }
    }

    if (url.pathname === '/api/admin/advertising/tariff-sets' && request.method === 'OPTIONS') {
      return corsPreflight(request, env, 'GET, POST, OPTIONS', 'Content-Type, Authorization', requestId);
    }
    if (url.pathname === '/api/admin/advertising/tariff-sets' && (request.method === 'GET' || request.method === 'POST')) {
      const limited = rateLimit(request, 'adminAdvertisingTariff' + (request.method === 'GET' ? 'Read' : 'Write'),
        request.method === 'GET' ? RATE_LIMITS.adminAdvertisingTariffRead : RATE_LIMITS.adminAdvertisingTariffWrite, requestId);
      if (limited) return limited;
      if (!env.DB || typeof env.DB.prepare !== 'function') return respond({ ok: false, error: 'database_not_configured' }, 503);
      const user = await getSessionUser(request, env);
      if (!user) return respond({ ok: false, error: 'unauthorized' }, 401);
      if (user.role !== 'admin') return respond({ ok: false, error: 'forbidden' }, 403);
      if (request.method === 'GET') {
        try {
          const sets = await env.DB.prepare(`SELECT id,version,status,currency_code,effective_from,effective_to,created_at,published_at
            FROM advertising_tariff_sets ORDER BY version DESC LIMIT 50`).all();
          const tariffs = await env.DB.prepare(`SELECT t.id,t.tariff_set_id,t.section_code,t.business_segment,t.placement_code,t.billing_unit,t.duration_count,t.price_toman
            FROM advertising_tariffs t JOIN advertising_tariff_sets s ON s.id=t.tariff_set_id
            ORDER BY s.version DESC,t.section_code,t.business_segment,t.placement_code LIMIT 500`).all();
          return respond({ ok: true, sets: sets.results || [], tariffs: tariffs.results || [] });
        } catch { return respond({ ok: false, error: 'database_query_failed' }, 503); }
      }
      if (!requireJsonContentType(request)) return respond({ ok: false, error: 'content_type_required' }, 415);
      const parsed = await parseBody(request, 32 * 1024);
      if (parsed.error) return respond({ ok: false, error: parsed.error.code || 'invalid_json' }, parsed.error.code === 'body_too_large' ? 413 : 400);
      const body = parsed.body || {};
      const parseUtc = (value) => {
        if (typeof value !== 'string' || !/^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d{1,3})?Z$/.test(value)) return null;
        const stamp = Date.parse(value);
        return Number.isFinite(stamp) ? new Date(stamp).toISOString().slice(0,19).replace('T',' ') : null;
      };
      const effectiveFrom = parseUtc(body.effective_from);
      const effectiveTo = body.effective_to === null || body.effective_to === undefined || body.effective_to === '' ? null : parseUtc(body.effective_to);
      if (!effectiveFrom || (body.effective_to && !effectiveTo) || (effectiveTo && effectiveTo <= effectiveFrom)) {
        return respond({ ok: false, error: 'invalid_effective_period' }, 400);
      }
      const rows = body.tariffs;
      const sections = new Set(['discounts','classifieds','online_shops','kalabarg','social']);
      const units = new Set(['day','week','month']);
      if (!Array.isArray(rows) || rows.length < 1 || rows.length > 100) return respond({ ok: false, error: 'invalid_tariff_rows' }, 400);
      const normalized = [];
      for (const row of rows) {
        const section = String(row?.section_code || '').trim();
        const segment = String(row?.business_segment || 'general').trim();
        const placement = String(row?.placement_code || '').trim();
        const unit = String(row?.billing_unit || '').trim();
        const duration = Number(row?.duration_count);
        const price = Number(row?.price_toman);
        if (!sections.has(section) || !/^[a-z0-9_-]{2,80}$/.test(segment) ||
            !/^[a-z0-9_-]{2,80}$/.test(placement) || !units.has(unit) ||
            !Number.isInteger(duration) || duration < 1 || duration > 365 ||
            !Number.isSafeInteger(price) || price < 1 || price > 1000000000000) {
          return respond({ ok: false, error: 'invalid_tariff_row' }, 400);
        }
        normalized.push({ id: crypto.randomUUID(), section, segment, placement, unit, duration, price });
      }
      const setId = crypto.randomUUID();
      try {
        const statements = [
          env.DB.prepare(`INSERT INTO advertising_tariff_sets
            (id,version,status,currency_code,effective_from,effective_to,created_by)
            SELECT ?,COALESCE(MAX(version),0)+1,'draft','IRT',?,?,? FROM advertising_tariff_sets`).bind(setId,effectiveFrom,effectiveTo,user.id),
          ...normalized.map(row => env.DB.prepare(`INSERT INTO advertising_tariffs
            (id,tariff_set_id,section_code,business_segment,placement_code,billing_unit,duration_count,price_toman)
            VALUES (?,?,?,?,?,?,?,?)`).bind(row.id,setId,row.section,row.segment,row.placement,row.unit,row.duration,row.price))
        ];
        await env.DB.batch(statements);
        const created = await env.DB.prepare('SELECT id,version,status,currency_code,effective_from,effective_to,created_at FROM advertising_tariff_sets WHERE id=?').bind(setId).first();
        return respond({ ok: true, tariff_set: created, tariff_count: normalized.length }, 201);
      } catch { return respond({ ok: false, error: 'tariff_set_conflict' }, 409); }
    }

    const publishTariffSet = url.pathname.match(/^\/api\/admin\/advertising\/tariff-sets\/([0-9a-f-]{36})\/publish$/i);
    if (publishTariffSet && request.method === 'OPTIONS') return corsPreflight(request, env, 'POST, OPTIONS', 'Content-Type, Authorization', requestId);
    if (publishTariffSet && request.method === 'POST') {
      const limited = rateLimit(request, 'adminAdvertisingTariffWrite', RATE_LIMITS.adminAdvertisingTariffWrite, requestId);
      if (limited) return limited;
      if (!env.DB || typeof env.DB.prepare !== 'function') return respond({ ok: false, error: 'database_not_configured' }, 503);
      const user = await getSessionUser(request, env);
      if (!user) return respond({ ok: false, error: 'unauthorized' }, 401);
      if (user.role !== 'admin') return respond({ ok: false, error: 'forbidden' }, 403);
      const setId = publishTariffSet[1];
      try {
        const current = await env.DB.prepare('SELECT id,status FROM advertising_tariff_sets WHERE id=?').bind(setId).first();
        if (!current) return respond({ ok: false, error: 'tariff_set_not_found' }, 404);
        if (current.status !== 'draft') return respond({ ok: false, error: 'tariff_set_not_draft' }, 409);
        const result = await env.DB.prepare(`UPDATE advertising_tariff_sets SET status='published',published_at=CURRENT_TIMESTAMP
          WHERE id=? AND status='draft'`).bind(setId).run();
        if (Number(result?.meta?.changes || 0) !== 1) return respond({ ok: false, error: 'tariff_set_not_draft' }, 409);
        return respond({ ok: true, id: setId, status: 'published' });
      } catch { return respond({ ok: false, error: 'tariff_publication_conflict' }, 409); }
    }

    if (url.pathname === '/api/db/stats' && request.method === 'OPTIONS') {
      return corsPreflight(request, env, 'GET, OPTIONS', 'Content-Type, Authorization', requestId);
    }

    if (url.pathname === '/api/db/stats' && request.method === 'GET') {
      const limited = rateLimit(request, 'adminDbStatsRead', RATE_LIMITS.adminDbStatsRead, requestId);
      if (limited) return limited;
      if (!env.DB || typeof env.DB.prepare !== 'function') {
        return respond({ ok: false, error: 'database_not_configured' }, 503);
      }
      try {
        const user = await getSessionUser(request, env);
        if (!user || user.role !== 'admin') return respond({ ok: false, error: 'forbidden' }, 403);
        const tables = ['users', 'seller_applications', 'products', 'orders', 'order_items', 'payments'];
        const counts = {};
        for (const table of tables) {
          const row = await env.DB.prepare(`SELECT COUNT(*) AS count FROM ${table}`).first();
          counts[table] = Number(row?.count || 0);
        }
        return respond({ ok: true, counts });
      } catch (error) {
        return respond({ ok: false, error: 'database_query_failed' }, 503);
      }
    }

    // Public, unauthenticated, never cached: the only thing a client can use to
    // discover the release the server is actually running. It answers even when
    // configuration is incomplete so a broken deploy is still measurable.
    if (url.pathname === '/api/version' && request.method === 'OPTIONS') {
      return corsPreflight(request, env, 'GET, HEAD, OPTIONS', 'Content-Type', requestId);
    }

    if (url.pathname === '/api/version' && request.method === 'HEAD') {
      return new Response(null, { status: 200, headers: corsHeaders(request, env, { 'X-Request-ID': requestId }) });
    }

    if (url.pathname === '/api/version' && request.method === 'GET') {
      const production = String(env?.ENVIRONMENT || '').trim().toLowerCase() === 'production';
      return respond({
        ok: true,
        service: 'nejat-bede-api',
        version: RELEASE_VERSION,
        sw_version: SW_RELEASE,
        released_at: RELEASE_DATE,
        page_signature: await pageSignature(env, request),
        environment: production ? 'production' : 'non-production',
        update: { check_path: '/api/version', sw_path: '/sw.js', app_path: '/' }
      });
    }

    if (url.pathname === '/api/health' && request.method === 'OPTIONS') {
      return corsPreflight(request, env, 'GET, HEAD, OPTIONS', 'Content-Type', requestId);
    }

    if (url.pathname === '/api/health' && request.method === 'HEAD') {
      return new Response(null, { status: configError ? 503 : 200, headers: corsHeaders(request, env, { 'X-Request-ID': requestId }) });
    }

    if (url.pathname === '/api/health' && request.method === 'GET') {
      return respond({
        ok: !configError,
        service: 'nejat-bede-api',
        version: RELEASE_VERSION,
        timestamp: new Date().toISOString(),
        errors: await healthErrorSummary(env),
        ...(configError ? { error: 'configuration_not_ready' } : {})
      }, configError ? 503 : 200);
    }

    if (url.pathname === '/api/health/config' && request.method === 'OPTIONS') {
      return corsPreflight(request, env, 'GET, HEAD, OPTIONS', 'Content-Type', requestId);
    }

    if (url.pathname === '/api/health/config' && request.method === 'HEAD') {
      return new Response(null, { status: configError ? 503 : 200, headers: corsHeaders(request, env, { 'X-Request-ID': requestId }) });
    }

    if (url.pathname === '/api/health/config' && request.method === 'GET') {
      const production = String(env?.ENVIRONMENT || '').trim().toLowerCase() === 'production';
      const secretConfigured = productCursorSecret(env).length >= 32;
      const originsConfigured = allowedOrigins(env).length > 0;
      return respond({ ok: !configError, environment: production ? 'production' : 'non-production', checks: { cursor_secret: secretConfigured, allowed_origins: originsConfigured } }, configError ? 503 : 200);
    }

    if (url.pathname === '/api/health/db' && (request.method === 'GET' || request.method === 'HEAD')) {
      if (!env.DB || typeof env.DB.prepare !== 'function') {
        if (request.method === 'HEAD') return new Response(null, { status: 503, headers: corsHeaders(request, env, { 'X-Request-ID': requestId }) });
        return respond({ ok: false, error: 'database_not_configured' }, 503);
      }
      try {
        await env.DB.prepare('SELECT 1 AS ok').first();
        const requiredSchema = {
          users: ['id','phone','role','password_hash','status','created_at'],
          profiles: ['id','user_id','display_name','is_private','follower_count','following_count','post_count'],
          posts: ['id','user_id','content','post_type','visibility','is_published','is_deleted','like_count','comment_count'],
          follows: ['follower_user_id','followed_user_id','created_at'],
          post_likes: ['post_id','user_id','created_at'],
          post_comments: ['id','post_id','user_id','content','is_deleted','created_at'],
          classified_ads: ['id','user_id','title','description','category','price','is_negotiable','location','image_urls','status','expires_at','created_at'],
          products: ['id','seller_user_id','name','sale_price','remaining','status','created_at'],
          sessions: ['id','user_id','token_hash','expires_at','created_at'],
          orders: ['id','customer_user_id','total_amount','status','created_at'],
          order_items: ['id','order_id','product_id','quantity','unit_price'],
          payments: ['id','order_id','amount','status','provider_ref','created_at'],
          order_status_audit: ['id','order_id','actor_user_id','from_status','to_status','created_at'],
          payment_status_audit: ['id','payment_id','order_id','actor_user_id','from_status','to_status','created_at'],
          security_audit: ['id','user_id','event','request_id','session_id','created_at'],
          auth_rate_limits: ['bucket','key_hash','window_start','request_count','expires_at']
        };
        const requiredTables = Object.keys(requiredSchema);
        const tableRows = await env.DB.prepare(
          `SELECT name FROM sqlite_master WHERE type = 'table' AND name IN (${requiredTables.map(() => '?').join(', ')})`
        ).bind(...requiredTables).all();
        const foundTables = new Set((tableRows.results || []).map((row) => row.name));
        if (requiredTables.some((name) => !foundTables.has(name))) {
          if (request.method === 'HEAD') return new Response(null, { status: 503, headers: corsHeaders(request, env, { 'X-Request-ID': requestId }) });
          return respond({ ok: false, error: 'database_schema_not_ready' }, 503);
        }
        for (const [table, columns] of Object.entries(requiredSchema)) {
          const rows = await env.DB.prepare(`SELECT name FROM pragma_table_info(?)`).bind(table).all();
          const foundColumns = new Set((rows.results || []).map((row) => row.name));
          if (columns.some((column) => !foundColumns.has(column))) {
            if (request.method === 'HEAD') return new Response(null, { status: 503, headers: corsHeaders(request, env, { 'X-Request-ID': requestId }) });
            return respond({ ok: false, error: 'database_schema_not_ready' }, 503);
          }
        }
        if (request.method === 'HEAD') return new Response(null, { status: 200, headers: corsHeaders(request, env, { 'X-Request-ID': requestId }) });
        return respond({ ok: true, database: 'reachable', schema: 'ready' });
      } catch (error) {
        if (request.method === 'HEAD') return new Response(null, { status: 503, headers: corsHeaders(request, env, { 'X-Request-ID': requestId }) });
        return respond({ ok: false, error: 'database_unreachable' }, 503);
      }
    }

    if (url.pathname === '/api/health') {
      return methodNotAllowed('GET, HEAD, OPTIONS');
    }

    if (url.pathname === '/api/health/db') return methodNotAllowed('GET, HEAD, OPTIONS');
    if (url.pathname === '/api/health/config') return methodNotAllowed('GET, HEAD, OPTIONS');
    if (url.pathname === '/api/auth/register') return methodNotAllowed('POST, OPTIONS');
    if (url.pathname === '/api/auth/login') return methodNotAllowed('POST, OPTIONS');
    if (url.pathname === '/api/auth/me') return methodNotAllowed('GET, OPTIONS');
    if (url.pathname === '/api/auth/change-password') return methodNotAllowed('POST, OPTIONS');
    if (url.pathname === '/api/auth/recovery-codes') return methodNotAllowed('POST, OPTIONS');
    if (url.pathname === '/api/auth/forgot-password') return methodNotAllowed('POST, OPTIONS');
    if (url.pathname === '/api/auth/logout') return methodNotAllowed('POST, OPTIONS');
    if (url.pathname === '/api/auth/logout-all') return methodNotAllowed('POST, OPTIONS');
    if (url.pathname === '/api/auth/logout-others') return methodNotAllowed('POST, OPTIONS');
    if (url.pathname === '/api/classifieds') return methodNotAllowed('GET, POST, OPTIONS');
    if (url.pathname === '/api/social/profile') return methodNotAllowed('PATCH, OPTIONS');
    if (url.pathname === '/api/social/profile/avatar') return methodNotAllowed('POST, DELETE, OPTIONS');
    if (/^\/api\/social\/avatars\/[^/]+$/.test(url.pathname)) return methodNotAllowed('GET, HEAD, OPTIONS');
    if (/^\/api\/social\/profiles\/[^/]+$/.test(url.pathname)) return methodNotAllowed('GET, PATCH, OPTIONS');
    if (url.pathname === '/api/social/mutes') return methodNotAllowed('GET, OPTIONS');
    if (url.pathname === '/api/social/comments/search') return methodNotAllowed('GET, OPTIONS');
    if (url.pathname === '/api/social/notification-preferences') return methodNotAllowed('GET, PUT, OPTIONS');
    if (/^\/api\/social\/posts\/[^/]+\/pin$/.test(url.pathname)) return methodNotAllowed('POST, DELETE, OPTIONS');
    if (/^\/api\/social\/users\/[^/]+\/report$/.test(url.pathname)) return methodNotAllowed('POST, OPTIONS');
    if (/^\/api\/social\/users\/[^/]+\/mute$/.test(url.pathname)) return methodNotAllowed('POST, DELETE, OPTIONS');
    if (url.pathname === '/api/admin/user-reports') return methodNotAllowed('GET, OPTIONS');
    if (/^\/api\/admin\/user-reports\/[^/]+\/resolve$/.test(url.pathname)) return methodNotAllowed('POST, OPTIONS');
    if (/^\/api\/admin\/social-posts\/[^/]+\/restore$/.test(url.pathname)) return methodNotAllowed('POST, OPTIONS');
    if (['/api/social/people', '/api/social/following', '/api/social/followers'].includes(url.pathname)) return methodNotAllowed('GET, OPTIONS');
    if (url.pathname === '/api/social/feed') return methodNotAllowed('GET, OPTIONS');
    if (url.pathname === '/api/social/posts') return methodNotAllowed('POST, OPTIONS');
    if (/^\/api\/social\/posts\/[^/]+$/.test(url.pathname)) return methodNotAllowed('GET, DELETE, PATCH, OPTIONS');
    if (/^\/api\/social\/posts\/[^/]+\/like$/.test(url.pathname)) return methodNotAllowed('POST, DELETE, OPTIONS');
    if (/^\/api\/social\/posts\/[^/]+\/comments$/.test(url.pathname)) return methodNotAllowed('GET, POST, OPTIONS');
    if (/^\/api\/social\/posts\/[^/]+\/comments\/[^/]+\/like$/.test(url.pathname)) return methodNotAllowed('POST, DELETE, OPTIONS');
    if (/^\/api\/social\/posts\/[^/]+\/comments\/[^/]+\/report$/.test(url.pathname)) return methodNotAllowed('POST, OPTIONS');
    if (/^\/api\/social\/posts\/[^/]+\/comments\/[^/]+$/.test(url.pathname)) return methodNotAllowed('DELETE, OPTIONS');
    if (url.pathname === '/api/social/search' || url.pathname === '/api/social/saved' || url.pathname === '/api/social/blocks') return methodNotAllowed('GET, OPTIONS');
    if (/^\/api\/social\/posts\/[^/]+\/report$/.test(url.pathname)) return methodNotAllowed('POST, OPTIONS');
    if (/^\/api\/social\/posts\/[^/]+\/save$/.test(url.pathname)) return methodNotAllowed('POST, DELETE, OPTIONS');
    if (/^\/api\/social\/blocks\/[^/]+$/.test(url.pathname)) return methodNotAllowed('POST, DELETE, OPTIONS');
    if (url.pathname === '/api/admin/social-reports') return methodNotAllowed('GET, OPTIONS');
    if (/^\/api\/admin\/social-reports\/[^/]+\/resolve$/.test(url.pathname)) return methodNotAllowed('POST, OPTIONS');
    if (url.pathname === '/api/admin/comment-reports') return methodNotAllowed('GET, OPTIONS');
    if (/^\/api\/admin\/comment-reports\/[^/]+\/resolve$/.test(url.pathname)) return methodNotAllowed('POST, OPTIONS');
    if (url.pathname === '/api/social/notifications') return methodNotAllowed('GET, OPTIONS');
    if (url.pathname === '/api/social/notifications/read') return methodNotAllowed('POST, OPTIONS');
    if (url.pathname === '/api/orders') return methodNotAllowed('GET, POST, OPTIONS');
    if (url.pathname === '/api/products') return methodNotAllowed('GET, HEAD, OPTIONS');
    if (url.pathname === '/api/seller/apply') return methodNotAllowed('POST, OPTIONS');
    if (url.pathname === '/api/admin/seller-applications') return methodNotAllowed('GET, OPTIONS');
    if (url.pathname === '/api/seller/products') return methodNotAllowed('GET, POST, OPTIONS');
    if (url.pathname === '/api/advertising/tariffs') return methodNotAllowed('GET, OPTIONS');
    if (url.pathname === '/api/admin/advertising/tariff-sets') return methodNotAllowed('GET, POST, OPTIONS');
    if (/^\/api\/admin\/advertising\/tariff-sets\/[^/]+\/publish$/.test(url.pathname)) return methodNotAllowed('POST, OPTIONS');
    if (url.pathname === '/api/db/stats') return methodNotAllowed('GET, OPTIONS');

    return respond({ ok: false, error: 'not_found' }, 404);
    } catch (error) {
      await recordBoundaryError(env, { error, request, requestId, route: url.pathname });
      return respond({ ok: false, error: 'internal_error' }, 500);
    }
  }
};
