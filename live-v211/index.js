var __defProp = Object.defineProperty;
var __name = (target, value) => __defProp(target, "name", { value, configurable: true });

// index.js
var __defProp2 = Object.defineProperty;
var __name2 = /* @__PURE__ */ __name((target, value) => __defProp2(target, "name", { value, configurable: true }), "__name");
var __defProp22 = Object.defineProperty;
var __name22 = /* @__PURE__ */ __name2((target, value) => __defProp22(target, "name", { value, configurable: true }), "__name");
var allowedOrigins = /* @__PURE__ */ __name22((env) => String(env?.ALLOWED_ORIGINS || "").split(",").map((x) => x.trim()).filter(Boolean), "allowedOrigins");
var apiHeaders = /* @__PURE__ */ __name22((extra = {}) => ({
  "Cache-Control": "no-store",
  "X-Content-Type-Options": "nosniff",
  "Referrer-Policy": "no-referrer",
  "Content-Security-Policy": "default-src 'none'; frame-ancestors 'none'",
  "X-Frame-Options": "DENY",
  "Permissions-Policy": "camera=(), microphone=(), geolocation=()",
  ...extra
}), "apiHeaders");
var jsonResponse = /* @__PURE__ */ __name22((body, status = 200, extra = {}) => Response.json(body, {
  status,
  headers: apiHeaders(extra)
}), "jsonResponse");
var corsHeaders = /* @__PURE__ */ __name22((request, env, extra = {}) => {
  const origin = request.headers.get("Origin");
  const configured = allowedOrigins(env);
  const allowOrigin = origin && (configured.includes("*") || configured.includes(origin)) ? configured.includes("*") ? "*" : origin : "";
  return apiHeaders({
    ...allowOrigin ? { "Access-Control-Allow-Origin": allowOrigin, "Vary": "Origin" } : {},
    ...extra
  });
}, "corsHeaders");
var corsPreflight = /* @__PURE__ */ __name22((request, env, methods, headers = "Content-Type", requestId = "") => {
  const origin = request.headers.get("Origin");
  const configured = allowedOrigins(env);
  const allowed = !origin || configured.includes("*") || configured.includes(origin);
  if (!allowed) return new Response(null, { status: 403, headers: apiHeaders({ "X-Content-Type-Options": "nosniff" }) });
  const extra = {
    "Access-Control-Allow-Methods": methods,
    "Access-Control-Allow-Headers": headers,
    "Access-Control-Max-Age": "600",
    ...requestId ? { "X-Request-ID": requestId } : {}
  };
  if (origin) {
    extra["Access-Control-Allow-Origin"] = configured.includes("*") ? "*" : origin;
    extra["Vary"] = "Origin";
  }
  return new Response(null, { status: 204, headers: corsHeaders(request, env, extra) });
}, "corsPreflight");
var bytesToHex = /* @__PURE__ */ __name22((bytes) => [...bytes].map((b) => b.toString(16).padStart(2, "0")).join(""), "bytesToHex");
var randomHex = /* @__PURE__ */ __name22((length = 32) => {
  const bytes = new Uint8Array(length);
  crypto.getRandomValues(bytes);
  return bytesToHex(bytes);
}, "randomHex");
var sha256Hex = /* @__PURE__ */ __name22(async (value) => {
  const digest = await crypto.subtle.digest("SHA-256", new TextEncoder().encode(value));
  return bytesToHex(new Uint8Array(digest));
}, "sha256Hex");
var hashToken = /* @__PURE__ */ __name22(async (token) => {
  const digest = await crypto.subtle.digest("SHA-256", new TextEncoder().encode(token));
  return bytesToHex(new Uint8Array(digest));
}, "hashToken");
var base64urlEncode = /* @__PURE__ */ __name22((value) => {
  const bytes = new TextEncoder().encode(value);
  let binary = "";
  for (const byte of bytes) binary += String.fromCharCode(byte);
  return btoa(binary).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/g, "");
}, "base64urlEncode");
var base64urlDecode = /* @__PURE__ */ __name22((value) => {
  const normalized = String(value || "").replace(/-/g, "+").replace(/_/g, "/");
  const padded = normalized + "=".repeat((4 - normalized.length % 4) % 4);
  const binary = atob(padded);
  return new Uint8Array([...binary].map((ch) => ch.charCodeAt(0)));
}, "base64urlDecode");
var hmacSha256 = /* @__PURE__ */ __name22(async (secret, value) => {
  const key = await crypto.subtle.importKey(
    "raw",
    new TextEncoder().encode(secret),
    { name: "HMAC", hash: "SHA-256" },
    false,
    ["sign", "verify"]
  );
  return { key, data: new TextEncoder().encode(value) };
}, "hmacSha256");
var hmacSha256Hex = /* @__PURE__ */ __name22(async (secret, value) => {
  const { key, data } = await hmacSha256(secret, value);
  const signature = await crypto.subtle.sign("HMAC", key, data);
  return bytesToHex(new Uint8Array(signature));
}, "hmacSha256Hex");
var PASSWORD_HASH_ALGORITHM = "pbkdf2_sha256";
var PASSWORD_HASH_ITERATIONS = 1e4;
var PASSWORD_SALT_BYTES = 16;
var PASSWORD_DERIVED_BITS = 256;
var MIN_PASSWORD_ITERATIONS = 1e3;
var MAX_PASSWORD_ITERATIONS = 1e6;
var HEX_32 = /^[0-9a-f]{32}$/i;
var HEX_64 = /^[0-9a-f]{64}$/i;
var PasswordHashUnsupportedError = class extends Error {
  static {
    __name(this, "PasswordHashUnsupportedError");
  }
  static {
    __name2(this, "PasswordHashUnsupportedError");
  }
  static {
    __name22(this, "PasswordHashUnsupportedError");
  }
  constructor(operation, cause) {
    super("password_hash_unsupported");
    this.name = "PasswordHashUnsupportedError";
    this.passwordHashError = true;
    this.passwordCryptoOperation = operation;
    this.runtimeErrorName = /^[A-Za-z][A-Za-z0-9]{0,40}$/.test(String(cause?.name || "")) ? String(cause.name) : "Error";
  }
};
var hexToBytes = /* @__PURE__ */ __name22((hex) => {
  const bytes = new Uint8Array(hex.length / 2);
  for (let i = 0; i < bytes.length; i += 1) {
    bytes[i] = Number.parseInt(hex.slice(i * 2, i * 2 + 2), 16);
  }
  return bytes;
}, "hexToBytes");
var deriveDigestHex = /* @__PURE__ */ __name22(async (password, saltHex, iterations) => {
  const salt = hexToBytes(saltHex);
  let key;
  try {
    key = await crypto.subtle.importKey(
      "raw",
      new TextEncoder().encode(String(password)),
      "PBKDF2",
      false,
      ["deriveBits"]
    );
  } catch (error) {
    throw new PasswordHashUnsupportedError("import_key", error);
  }
  try {
    const bits = await crypto.subtle.deriveBits(
      { name: "PBKDF2", salt, iterations, hash: "SHA-256" },
      key,
      PASSWORD_DERIVED_BITS
    );
    return bytesToHex(new Uint8Array(bits));
  } catch (error) {
    throw new PasswordHashUnsupportedError("derive_bits", error);
  }
}, "deriveDigestHex");
var parsePasswordHash = /* @__PURE__ */ __name22((stored) => {
  if (typeof stored !== "string") return null;
  const parts = stored.split("$");
  if (parts.length !== 4) return null;
  const [algorithm, iterationsText, saltHex, digestHex] = parts;
  if (algorithm !== PASSWORD_HASH_ALGORITHM) return null;
  if (!/^[1-9][0-9]{0,6}$/.test(iterationsText)) return null;
  const iterations = Number(iterationsText);
  if (iterations < MIN_PASSWORD_ITERATIONS || iterations > MAX_PASSWORD_ITERATIONS) return null;
  if (!HEX_32.test(saltHex) || !HEX_64.test(digestHex)) return null;
  return { algorithm, iterations, saltHex: saltHex.toLowerCase(), digestHex: digestHex.toLowerCase() };
}, "parsePasswordHash");
var needsRehash = /* @__PURE__ */ __name22((parsed) => !!parsed && (parsed.algorithm !== PASSWORD_HASH_ALGORITHM || parsed.iterations < PASSWORD_HASH_ITERATIONS), "needsRehash");
var hashPassword = /* @__PURE__ */ __name22(async (password, saltHex = randomHex(PASSWORD_SALT_BYTES)) => {
  if (typeof password !== "string") throw new TypeError("password_must_be_string");
  if (typeof saltHex !== "string" || !HEX_32.test(saltHex)) throw new TypeError("invalid_password_salt");
  const digestHex = await deriveDigestHex(password, saltHex, PASSWORD_HASH_ITERATIONS);
  return `${PASSWORD_HASH_ALGORITHM}$${PASSWORD_HASH_ITERATIONS}$${saltHex.toLowerCase()}$${digestHex}`;
}, "hashPassword");
var constantTimeHexEqual = /* @__PURE__ */ __name22((left, right) => {
  if (left.length !== right.length) return false;
  let difference = 0;
  for (let i = 0; i < left.length; i += 1) {
    difference |= left.charCodeAt(i) ^ right.charCodeAt(i);
  }
  return difference === 0;
}, "constantTimeHexEqual");
var verifyPassword = /* @__PURE__ */ __name22(async (password, stored) => {
  if (typeof password !== "string") return false;
  const parsed = parsePasswordHash(stored);
  if (!parsed) return false;
  const digestHex = await deriveDigestHex(password, parsed.saltHex, parsed.iterations);
  return constantTimeHexEqual(digestHex, parsed.digestHex);
}, "verifyPassword");
var PC1 = [
  57,
  49,
  41,
  33,
  25,
  17,
  9,
  1,
  58,
  50,
  42,
  34,
  26,
  18,
  10,
  2,
  59,
  51,
  43,
  35,
  27,
  19,
  11,
  3,
  60,
  52,
  44,
  36,
  63,
  55,
  47,
  39,
  31,
  23,
  15,
  7,
  62,
  54,
  46,
  38,
  30,
  22,
  14,
  6,
  61,
  53,
  45,
  37,
  29,
  21,
  13,
  5,
  28,
  20,
  12,
  4
];
var PC2 = [
  14,
  17,
  11,
  24,
  1,
  5,
  3,
  28,
  15,
  6,
  21,
  10,
  23,
  19,
  12,
  4,
  26,
  8,
  16,
  7,
  27,
  20,
  13,
  2,
  41,
  52,
  31,
  37,
  47,
  55,
  30,
  40,
  51,
  45,
  33,
  48,
  44,
  49,
  39,
  56,
  34,
  53,
  46,
  42,
  50,
  36,
  29,
  32
];
var SHIFTS = [1, 1, 2, 2, 2, 2, 2, 2, 1, 2, 2, 2, 2, 2, 2, 1];
var IP = [
  58,
  50,
  42,
  34,
  26,
  18,
  10,
  2,
  60,
  52,
  44,
  36,
  28,
  20,
  12,
  4,
  62,
  54,
  46,
  38,
  30,
  22,
  14,
  6,
  64,
  56,
  48,
  40,
  32,
  24,
  16,
  8,
  57,
  49,
  41,
  33,
  25,
  17,
  9,
  1,
  59,
  51,
  43,
  35,
  27,
  19,
  11,
  3,
  61,
  53,
  45,
  37,
  29,
  21,
  13,
  5,
  63,
  55,
  47,
  39,
  31,
  23,
  15,
  7
];
var FP = [
  40,
  8,
  48,
  16,
  56,
  24,
  64,
  32,
  39,
  7,
  47,
  15,
  55,
  23,
  63,
  31,
  38,
  6,
  46,
  14,
  54,
  22,
  62,
  30,
  37,
  5,
  45,
  13,
  53,
  21,
  61,
  29,
  36,
  4,
  44,
  12,
  52,
  20,
  60,
  28,
  35,
  3,
  43,
  11,
  51,
  19,
  59,
  27,
  34,
  2,
  42,
  10,
  50,
  18,
  58,
  26,
  33,
  1,
  41,
  9,
  49,
  17,
  57,
  25
];
var EXPAND = [
  32,
  1,
  2,
  3,
  4,
  5,
  4,
  5,
  6,
  7,
  8,
  9,
  8,
  9,
  10,
  11,
  12,
  13,
  12,
  13,
  14,
  15,
  16,
  17,
  16,
  17,
  18,
  19,
  20,
  21,
  20,
  21,
  22,
  23,
  24,
  25,
  24,
  25,
  26,
  27,
  28,
  29,
  28,
  29,
  30,
  31,
  32,
  1
];
var PERM = [
  16,
  7,
  20,
  21,
  29,
  12,
  28,
  17,
  1,
  15,
  23,
  26,
  5,
  18,
  31,
  10,
  2,
  8,
  24,
  14,
  32,
  27,
  3,
  9,
  19,
  13,
  30,
  6,
  22,
  11,
  4,
  25
];
var SBOX = [
  [14, 4, 13, 1, 2, 15, 11, 8, 3, 10, 6, 12, 5, 9, 0, 7, 0, 15, 7, 4, 14, 2, 13, 1, 10, 6, 12, 11, 9, 5, 3, 8, 4, 1, 14, 8, 13, 6, 2, 11, 15, 12, 9, 7, 3, 10, 5, 0, 15, 12, 8, 2, 4, 9, 1, 7, 5, 11, 3, 14, 10, 0, 6, 13],
  [15, 1, 8, 14, 6, 11, 3, 4, 9, 7, 2, 13, 12, 0, 5, 10, 3, 13, 4, 7, 15, 2, 8, 14, 12, 0, 1, 10, 6, 9, 11, 5, 0, 14, 7, 11, 10, 4, 13, 1, 5, 8, 12, 6, 9, 3, 2, 15, 13, 8, 10, 1, 3, 15, 4, 2, 11, 6, 7, 12, 0, 5, 14, 9],
  [10, 0, 9, 14, 6, 3, 15, 5, 1, 13, 12, 7, 11, 4, 2, 8, 13, 7, 0, 9, 3, 4, 6, 10, 2, 8, 5, 14, 12, 11, 15, 1, 13, 6, 4, 9, 8, 15, 3, 0, 11, 1, 2, 12, 5, 10, 14, 7, 1, 10, 13, 0, 6, 9, 8, 7, 4, 15, 14, 3, 11, 5, 2, 12],
  [7, 13, 14, 3, 0, 6, 9, 10, 1, 2, 8, 5, 11, 12, 4, 15, 13, 8, 11, 5, 6, 15, 0, 3, 4, 7, 2, 12, 1, 10, 14, 9, 10, 6, 9, 0, 12, 11, 7, 13, 15, 1, 3, 14, 5, 2, 8, 4, 3, 15, 0, 6, 10, 1, 13, 8, 9, 4, 5, 11, 12, 7, 2, 14],
  [2, 12, 4, 1, 7, 10, 11, 6, 8, 5, 3, 15, 13, 0, 14, 9, 14, 11, 2, 12, 4, 7, 13, 1, 5, 0, 15, 10, 3, 9, 8, 6, 4, 2, 1, 11, 10, 13, 7, 8, 15, 9, 12, 5, 6, 3, 0, 14, 11, 8, 12, 7, 1, 14, 2, 13, 6, 15, 0, 9, 10, 4, 5, 3],
  [12, 1, 10, 15, 9, 2, 6, 8, 0, 13, 3, 4, 14, 7, 5, 11, 10, 15, 4, 2, 7, 12, 9, 5, 6, 1, 13, 14, 0, 11, 3, 8, 9, 14, 15, 5, 2, 8, 12, 3, 7, 0, 4, 10, 1, 13, 11, 6, 4, 3, 2, 12, 9, 5, 15, 10, 11, 14, 1, 7, 6, 0, 8, 13],
  [4, 11, 2, 14, 15, 0, 8, 13, 3, 12, 9, 7, 5, 10, 6, 1, 13, 0, 11, 7, 4, 9, 1, 10, 14, 3, 5, 12, 2, 15, 8, 6, 1, 4, 11, 13, 12, 3, 7, 14, 10, 15, 6, 8, 0, 5, 9, 2, 6, 11, 13, 8, 1, 4, 10, 7, 9, 5, 0, 15, 14, 2, 3, 12],
  [13, 2, 8, 4, 6, 15, 11, 1, 10, 9, 3, 14, 5, 0, 12, 7, 1, 15, 13, 8, 10, 3, 7, 4, 12, 5, 6, 11, 0, 14, 9, 2, 7, 11, 4, 1, 9, 12, 14, 2, 0, 6, 10, 13, 15, 3, 5, 8, 2, 1, 14, 7, 4, 10, 8, 13, 15, 12, 9, 0, 3, 5, 6, 11]
];
function toBits(bytes) {
  const bits = new Uint8Array(bytes.length * 8);
  for (let i = 0; i < bytes.length; i += 1) {
    for (let j = 0; j < 8; j += 1) bits[i * 8 + j] = bytes[i] >> 7 - j & 1;
  }
  return bits;
}
__name(toBits, "toBits");
__name2(toBits, "toBits");
__name22(toBits, "toBits");
function fromBits(bits) {
  const bytes = new Uint8Array(bits.length / 8);
  for (let i = 0; i < bytes.length; i += 1) {
    let value = 0;
    for (let j = 0; j < 8; j += 1) value = value << 1 | bits[i * 8 + j];
    bytes[i] = value;
  }
  return bytes;
}
__name(fromBits, "fromBits");
__name2(fromBits, "fromBits");
__name22(fromBits, "fromBits");
function permute(bits, table) {
  const out = new Uint8Array(table.length);
  for (let i = 0; i < table.length; i += 1) out[i] = bits[table[i] - 1];
  return out;
}
__name(permute, "permute");
__name2(permute, "permute");
__name22(permute, "permute");
function rotateLeft(bits, count) {
  const out = new Uint8Array(bits.length);
  for (let i = 0; i < bits.length; i += 1) out[i] = bits[(i + count) % bits.length];
  return out;
}
__name(rotateLeft, "rotateLeft");
__name2(rotateLeft, "rotateLeft");
__name22(rotateLeft, "rotateLeft");
function subkeys(keyBytes) {
  const keyBits = toBits(keyBytes);
  const permuted = permute(keyBits, PC1);
  let left = Array.from(permuted.slice(0, 28));
  let right = Array.from(permuted.slice(28, 56));
  const keys = [];
  for (let round = 0; round < 16; round += 1) {
    left = Array.from(rotateLeft(left, SHIFTS[round]));
    right = Array.from(rotateLeft(right, SHIFTS[round]));
    keys.push(permute([...left, ...right], PC2));
  }
  return keys;
}
__name(subkeys, "subkeys");
__name2(subkeys, "subkeys");
__name22(subkeys, "subkeys");
function feistel(rightBits, subkey) {
  const expanded = permute(rightBits, EXPAND);
  const mixed = new Uint8Array(48);
  for (let i = 0; i < 48; i += 1) mixed[i] = expanded[i] ^ subkey[i];
  const sOut = new Uint8Array(32);
  for (let box = 0; box < 8; box += 1) {
    const chunk = mixed.slice(box * 6, box * 6 + 6);
    const row = chunk[0] << 1 | chunk[5];
    const column = chunk[1] << 3 | chunk[2] << 2 | chunk[3] << 1 | chunk[4];
    const value = SBOX[box][row * 16 + column];
    for (let bit = 0; bit < 4; bit += 1) sOut[box * 4 + bit] = value >> 3 - bit & 1;
  }
  return permute(sOut, PERM);
}
__name(feistel, "feistel");
__name2(feistel, "feistel");
__name22(feistel, "feistel");
function desBlock(block, keys, decrypt) {
  const bits = permute(toBits(block), IP);
  let left = Array.from(bits.slice(0, 32));
  let right = Array.from(bits.slice(32, 64));
  for (let round = 0; round < 16; round += 1) {
    const subkey = keys[decrypt ? 15 - round : round];
    const f = feistel(right, subkey);
    const next = left.map((bit, index) => bit ^ f[index]);
    left = right;
    right = next;
  }
  return fromBits(permute([...right, ...left], FP));
}
__name(desBlock, "desBlock");
__name2(desBlock, "desBlock");
__name22(desBlock, "desBlock");
function tripleDesEcb(text, keyBytes) {
  const k1 = keyBytes.slice(0, 8);
  const k2 = keyBytes.length >= 16 ? keyBytes.slice(8, 16) : k1;
  const k3 = keyBytes.length >= 24 ? keyBytes.slice(16, 24) : k1;
  const s1 = subkeys(k1), s2 = subkeys(k2), s3 = subkeys(k3);
  const out = new Uint8Array(text.length);
  for (let offset = 0; offset < text.length; offset += 8) {
    const block = text.slice(offset, offset + 8);
    out.set(desBlock(desBlock(desBlock(block, s1, false), s2, true), s3, false), offset);
  }
  return out;
}
__name(tripleDesEcb, "tripleDesEcb");
__name2(tripleDesEcb, "tripleDesEcb");
__name22(tripleDesEcb, "tripleDesEcb");
function base64ToBytes(value) {
  const binary = atob(String(value || "").trim());
  const bytes = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i += 1) bytes[i] = binary.charCodeAt(i);
  return bytes;
}
__name(base64ToBytes, "base64ToBytes");
__name2(base64ToBytes, "base64ToBytes");
__name22(base64ToBytes, "base64ToBytes");
function bytesToBase64(bytes) {
  let binary = "";
  for (const byte of bytes) binary += String.fromCharCode(byte);
  return btoa(binary);
}
__name(bytesToBase64, "bytesToBase64");
__name2(bytesToBase64, "bytesToBase64");
__name22(bytesToBase64, "bytesToBase64");
function tripleDesSign(base64Key, text) {
  const key = base64ToBytes(base64Key);
  const data = new TextEncoder().encode(String(text));
  const padLength = 8 - data.length % 8;
  const padded = new Uint8Array(data.length + padLength);
  padded.set(data);
  padded.fill(padLength, data.length);
  return bytesToBase64(tripleDesEcb(padded, key));
}
__name(tripleDesSign, "tripleDesSign");
__name2(tripleDesSign, "tripleDesSign");
__name22(tripleDesSign, "tripleDesSign");
var ZARINPAL_LIVE = {
  request: "https://payment.zarinpal.com/pg/v4/payment/request.json",
  verify: "https://payment.zarinpal.com/pg/v4/payment/verify.json",
  start: "https://payment.zarinpal.com/pg/StartPay/"
};
var MELLI = {
  request: "https://sadad.shaparak.ir/VPG/api/v0/Request/PaymentRequest",
  verify: "https://sadad.shaparak.ir/VPG/api/v0/Advice/Verify",
  start: "https://sadad.shaparak.ir/VPG/Purchase?Token="
};
var MELLI_MIN_RIAL = 1e4;
var ZARINPAL_SANDBOX = {
  request: "https://sandbox.zarinpal.com/pg/v4/payment/request.json",
  verify: "https://sandbox.zarinpal.com/pg/v4/payment/verify.json",
  start: "https://sandbox.zarinpal.com/pg/StartPay/"
};
var RIAL_PER_TOMAN = 10;
function gatewayStatus(env) {
  const provider = paymentProvider(env);
  const configured = provider === "melli" ? melliReady(env) : Boolean(String(env?.ZARINPAL_MERCHANT_ID || "").trim());
  return {
    provider: provider || "unconfigured",
    ready: Boolean(provider),
    merchant_configured: configured,
    sandbox: provider === "zarinpal" ? isSandbox(env) : provider === "mock"
  };
}
__name(gatewayStatus, "gatewayStatus");
__name2(gatewayStatus, "gatewayStatus");
__name22(gatewayStatus, "gatewayStatus");
function melliConfig(env) {
  return {
    terminalId: String(env?.MELLI_TERMINAL_ID || "").trim(),
    merchantId: String(env?.MELLI_MERCHANT_ID || "").trim(),
    terminalKey: String(env?.MELLI_TERMINAL_KEY || "").trim()
  };
}
__name(melliConfig, "melliConfig");
__name2(melliConfig, "melliConfig");
__name22(melliConfig, "melliConfig");
function melliReady(env) {
  const config = melliConfig(env);
  return Boolean(config.terminalId && config.merchantId && config.terminalKey);
}
__name(melliReady, "melliReady");
__name2(melliReady, "melliReady");
__name22(melliReady, "melliReady");
function melliLocalDateTime(now = Date.now()) {
  const parts = new Intl.DateTimeFormat("en-US", {
    timeZone: "Asia/Tehran",
    year: "numeric",
    month: "2-digit",
    day: "2-digit",
    hour: "2-digit",
    minute: "2-digit",
    second: "2-digit",
    hour12: true
  }).formatToParts(new Date(now));
  const value = /* @__PURE__ */ __name22((type) => parts.find((part) => part.type === type)?.value || "", "value");
  return `${value("month")}/${value("day")}/${value("year")} ${Number(value("hour"))}:${value("minute")}:${value("second")} ${value("dayPeriod").toUpperCase()}`;
}
__name(melliLocalDateTime, "melliLocalDateTime");
__name2(melliLocalDateTime, "melliLocalDateTime");
__name22(melliLocalDateTime, "melliLocalDateTime");
function paymentProvider(env) {
  const wanted = String(env?.PAYMENT_PROVIDER || "").trim().toLowerCase();
  if (wanted === "zarinpal") return String(env?.ZARINPAL_MERCHANT_ID || "").trim() ? "zarinpal" : null;
  if (["melli", "sadad", "bank-melli"].includes(wanted)) return melliReady(env) ? "melli" : null;
  return "mock";
}
__name(paymentProvider, "paymentProvider");
__name2(paymentProvider, "paymentProvider");
__name22(paymentProvider, "paymentProvider");
function isSandbox(env) {
  return String(env?.ZARINPAL_SANDBOX || "").trim().toLowerCase() === "true";
}
__name(isSandbox, "isSandbox");
__name2(isSandbox, "isSandbox");
__name22(isSandbox, "isSandbox");
function hosts(env) {
  return isSandbox(env) ? ZARINPAL_SANDBOX : ZARINPAL_LIVE;
}
__name(hosts, "hosts");
__name2(hosts, "hosts");
__name22(hosts, "hosts");
function randomAuthority(prefix = "mock") {
  const bytes = crypto.getRandomValues(new Uint8Array(16));
  const hex = [...bytes].map((b) => b.toString(16).padStart(2, "0")).join("");
  return `${prefix}_${hex}`;
}
__name(randomAuthority, "randomAuthority");
__name2(randomAuthority, "randomAuthority");
__name22(randomAuthority, "randomAuthority");
async function createGatewayPayment(env, { provider, amount, orderId, bankOrderId, callbackUrl, description }) {
  if (provider === "mock") {
    const authority = randomAuthority("mock");
    return { authority, redirectUrl: `/pay/${authority}` };
  }
  if (provider === "zarinpal") {
    const response = await fetch(hosts(env).request, {
      method: "POST",
      headers: { "Content-Type": "application/json", Accept: "application/json" },
      body: JSON.stringify({
        merchant_id: env.ZARINPAL_MERCHANT_ID,
        amount: amount * RIAL_PER_TOMAN,
        callback_url: callbackUrl,
        description: description || `\u0633\u0641\u0627\u0631\u0634 ${orderId}`,
        metadata: { order_id: orderId }
      })
    });
    const data = await response.json().catch(() => ({}));
    const authority = data?.data?.authority;
    if (!authority) throw new Error(`gateway_request_failed_${data?.errors?.code ?? data?.data?.code ?? "unknown"}`);
    return { authority, redirectUrl: `${hosts(env).start}${authority}` };
  }
  if (provider === "melli") {
    const config = melliConfig(env);
    const rial = Number(amount) * RIAL_PER_TOMAN;
    if (!Number.isSafeInteger(rial) || rial < MELLI_MIN_RIAL) throw new Error("gateway_amount_too_small");
    const orderRef = String(bankOrderId || "").trim();
    if (!/^[0-9]{1,18}$/.test(orderRef)) throw new Error("gateway_order_id_invalid");
    const response = await fetch(MELLI.request, {
      method: "POST",
      headers: { "Content-Type": "application/json", Accept: "application/json" },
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
    const code = String(data?.ResCode ?? "");
    const token = String(data?.Token || "").trim();
    if (code !== "0" || !token) throw new Error(`gateway_request_failed_${code || "unknown"}`);
    return { authority: token, redirectUrl: `${MELLI.start}${encodeURIComponent(token)}`, bankOrderId: orderRef };
  }
  throw new Error("gateway_not_configured");
}
__name(createGatewayPayment, "createGatewayPayment");
__name2(createGatewayPayment, "createGatewayPayment");
__name22(createGatewayPayment, "createGatewayPayment");
async function verifyGatewayPayment(env, { provider, authority, amount }) {
  if (provider === "mock") {
    if (!String(authority || "").startsWith("mock_")) return { paid: false, reason: "invalid_authority" };
    return { paid: true, refId: `MOCK-${authority.slice(-8).toUpperCase()}`, raw: { sandbox: true } };
  }
  if (provider === "zarinpal") {
    const response = await fetch(hosts(env).verify, {
      method: "POST",
      headers: { "Content-Type": "application/json", Accept: "application/json" },
      body: JSON.stringify({ merchant_id: env.ZARINPAL_MERCHANT_ID, amount: amount * RIAL_PER_TOMAN, authority })
    });
    const data = await response.json().catch(() => ({}));
    const code = data?.data?.code;
    if (code === 100 || code === 101) return { paid: true, refId: String(data?.data?.ref_id || ""), raw: data?.data || {} };
    return { paid: false, reason: `verify_code_${code ?? "unknown"}`, raw: data };
  }
  if (provider === "melli") {
    const config = melliConfig(env);
    const response = await fetch(MELLI.verify, {
      method: "POST",
      headers: { "Content-Type": "application/json", Accept: "application/json" },
      body: JSON.stringify({ Token: authority, SignData: tripleDesSign(config.terminalKey, authority) })
    });
    const data = await response.json().catch(() => ({}));
    const code = String(data?.ResCode ?? "");
    const reported = Number(data?.Amount);
    if (code === "0" && Number.isFinite(reported) && reported > 0 && reported !== Number(amount) * RIAL_PER_TOMAN) {
      return { paid: false, reason: "verify_amount_mismatch", raw: data };
    }
    if (code === "0") {
      return {
        paid: true,
        refId: String(data?.RetrivalRefNo || data?.SystemTraceNo || ""),
        raw: data || {}
      };
    }
    return { paid: false, reason: `verify_code_${code || "unknown"}`, raw: data };
  }
  return { paid: false, reason: "gateway_not_configured" };
}
__name(verifyGatewayPayment, "verifyGatewayPayment");
__name2(verifyGatewayPayment, "verifyGatewayPayment");
__name22(verifyGatewayPayment, "verifyGatewayPayment");
var PHASE_WINDOW_MS = 5 * 60 * 1e3;
var GUARDIAN_PHASES = [
  "alert_sweep",
  "ensure_schema",
  "alert_sweep",
  "purge_auth_rate_limits",
  "alert_sweep",
  "purge_error_events"
];
var guardianPhase = /* @__PURE__ */ __name22((scheduledTime) => Math.floor(Number(scheduledTime || Date.now()) / PHASE_WINDOW_MS) % GUARDIAN_PHASES.length, "guardianPhase");
var guardianJob = /* @__PURE__ */ __name22((scheduledTime) => GUARDIAN_PHASES[guardianPhase(scheduledTime)], "guardianJob");
var isDailyCleanupWindow = /* @__PURE__ */ __name22((scheduledTime) => {
  const at = new Date(Number(scheduledTime || Date.now()));
  return at.getUTCHours() === 3 && at.getUTCMinutes() < 5;
}, "isDailyCleanupWindow");
var SEVERITIES = ["info", "warn", "error", "critical"];
var SOURCES = ["worker", "d1", "github", "cloudflare", "client"];
var DEFAULT_RETENTION_DAYS = 90;
var MIN_RETENTION_DAYS = 30;
var MAX_RETENTION_DAYS = 365;
var DEFAULT_ALERT_WINDOW_SECONDS = 900;
var DEFAULT_ALERT_MAX_PER_WINDOW = 5;
var CONFIRM_PHRASE = "I_UNDERSTAND";
var MAX_MESSAGE = 2e3;
var MAX_STACK = 8e3;
var FETCH_TIMEOUT_MS = 5e3;
var flag = /* @__PURE__ */ __name22((value, defaultValue) => {
  const raw = String(value ?? "").trim().toLowerCase();
  if (!raw) return defaultValue;
  if (raw === "false" || raw === "0" || raw === "no" || raw === "off") return false;
  if (raw === "true" || raw === "1" || raw === "yes" || raw === "on") return true;
  return defaultValue;
}, "flag");
var boundedInt = /* @__PURE__ */ __name22((value, fallback, min, max) => {
  const raw = Number(value);
  if (!Number.isInteger(raw) || raw < min || raw > max) return fallback;
  return raw;
}, "boundedInt");
var monitoringEnabled = /* @__PURE__ */ __name22((env) => flag(env?.ERROR_MONITORING_ENABLED, true), "monitoringEnabled");
var autoHealEnabled = /* @__PURE__ */ __name22((env) => flag(env?.AUTO_HEAL_ENABLED, true), "autoHealEnabled");
var retentionDays = /* @__PURE__ */ __name22((env) => boundedInt(env?.ERROR_EVENT_RETENTION_DAYS, DEFAULT_RETENTION_DAYS, MIN_RETENTION_DAYS, MAX_RETENTION_DAYS), "retentionDays");
var autoHealDryRun = /* @__PURE__ */ __name22((env) => flag(env?.AUTO_HEAL_DRY_RUN, true), "autoHealDryRun");
var autoHealConfirmed = /* @__PURE__ */ __name22((env) => String(env?.AUTO_HEAL_CONFIRM ?? "").trim() === CONFIRM_PHRASE, "autoHealConfirmed");
var alertWindowSeconds = /* @__PURE__ */ __name22((env) => boundedInt(env?.ALERT_RATE_WINDOW_SECONDS, DEFAULT_ALERT_WINDOW_SECONDS, 60, 86400), "alertWindowSeconds");
var alertMaxPerWindow = /* @__PURE__ */ __name22((env) => boundedInt(env?.ALERT_MAX_PER_WINDOW, DEFAULT_ALERT_MAX_PER_WINDOW, 1, 100), "alertMaxPerWindow");
var environmentName = /* @__PURE__ */ __name22((env) => String(env?.ENVIRONMENT || "").trim() || "unknown", "environmentName");
var hasDb = /* @__PURE__ */ __name22((env) => !!env?.DB && typeof env.DB.prepare === "function", "hasDb");
var REDACTIONS = [
  /\bgh[pousr]_[A-Za-z0-9]{16,}\b/g,
  /\bcfut_[A-Za-z0-9]{16,}\b/g,
  /\bBearer\s+[A-Za-z0-9._-]{8,}\b/gi,
  /\b[A-Fa-f0-9]{64}\b/g
];
var redact = /* @__PURE__ */ __name22((value) => {
  let text = String(value ?? "");
  for (const pattern of REDACTIONS) text = text.replace(pattern, "[redacted]");
  return text;
}, "redact");
var clip = /* @__PURE__ */ __name22((value, max) => {
  const text = redact(value);
  return text.length > max ? `${text.slice(0, max)}\u2026` : text;
}, "clip");
var normalizeSeverity = /* @__PURE__ */ __name22((value) => SEVERITIES.includes(value) ? value : "error", "normalizeSeverity");
var normalizeSource = /* @__PURE__ */ __name22((value) => SOURCES.includes(value) ? value : "worker", "normalizeSource");
var classifyError = /* @__PURE__ */ __name22((error, context = {}) => {
  const code = error && typeof error === "object" && typeof error.code === "string" ? error.code : "";
  return {
    severity: context.severity || "critical",
    source: normalizeSource(context.source || "worker"),
    event: context.event || code || "unhandled_exception",
    message: clip(error?.message || String(error ?? "unknown_error"), MAX_MESSAGE),
    stack: clip(error?.stack || "", MAX_STACK),
    route: context.route || null,
    requestId: context.requestId || null,
    userId: context.userId || null,
    metadata: context.metadata || null
  };
}, "classifyError");
async function logErrorEvent(env, input = {}) {
  if (!monitoringEnabled(env) || !hasDb(env)) return null;
  try {
    const id = input.id || crypto.randomUUID();
    await env.DB.prepare(
      `INSERT INTO error_events
         (id, environment, source, severity, event, request_id, user_id, route, message, stack, metadata, action_taken, action_result)
       VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`
    ).bind(
      id,
      environmentName(env),
      normalizeSource(input.source),
      normalizeSeverity(input.severity),
      String(input.event || "unknown_event").slice(0, 120),
      input.requestId || null,
      input.userId || null,
      input.route || null,
      input.message == null ? null : clip(input.message, MAX_MESSAGE),
      input.stack == null ? null : clip(input.stack, MAX_STACK),
      input.metadata == null ? null : clip(JSON.stringify(input.metadata), MAX_MESSAGE),
      input.actionTaken || null,
      input.actionResult == null ? null : clip(input.actionResult, MAX_MESSAGE)
    ).run();
    return id;
  } catch {
    return null;
  }
}
__name(logErrorEvent, "logErrorEvent");
__name2(logErrorEvent, "logErrorEvent");
__name22(logErrorEvent, "logErrorEvent");
async function logAction(env, id, { action, result }) {
  if (!id || !hasDb(env)) return false;
  try {
    await env.DB.prepare(
      `UPDATE error_events SET action_taken = ?, action_result = ? WHERE id = ?`
    ).bind(action || null, result == null ? null : clip(result, MAX_MESSAGE), id).run();
    return true;
  } catch {
    return false;
  }
}
__name(logAction, "logAction");
__name2(logAction, "logAction");
__name22(logAction, "logAction");
var decodeRow = /* @__PURE__ */ __name22((row) => {
  let metadata = row.metadata ?? null;
  if (typeof metadata === "string" && metadata) {
    try {
      metadata = JSON.parse(metadata);
    } catch {
    }
  }
  return { ...row, metadata };
}, "decodeRow");
async function listErrorEvents(env, query = {}) {
  if (!hasDb(env)) throw new Error("database_not_configured");
  const where = [];
  const binds = [];
  if (query.severity) {
    where.push("severity = ?");
    binds.push(String(query.severity));
  }
  if (query.source) {
    where.push("source = ?");
    binds.push(String(query.source));
  }
  if (query.event) {
    where.push("event = ?");
    binds.push(String(query.event));
  }
  if (query.requestId) {
    where.push("request_id = ?");
    binds.push(String(query.requestId));
  }
  if (query.since) {
    where.push("created_at >= ?");
    binds.push(String(query.since));
  }
  if (query.until) {
    where.push("created_at <= ?");
    binds.push(String(query.until));
  }
  const clause = where.length ? `WHERE ${where.join(" AND ")}` : "";
  const limit = boundedInt(query.limit, 50, 1, 100);
  const offset = boundedInt(query.offset, 0, 0, 1e5);
  const total = await env.DB.prepare(`SELECT COUNT(*) AS count FROM error_events ${clause}`).bind(...binds).first();
  const rows = await env.DB.prepare(
    `SELECT id, created_at, environment, source, severity, event, request_id, user_id, route,
            message, stack, metadata, action_taken, action_result
     FROM error_events ${clause}
     ORDER BY created_at DESC, id DESC
     LIMIT ? OFFSET ?`
  ).bind(...binds, limit, offset).all();
  return { rows: (rows?.results || []).map(decodeRow), total: Number(total?.count ?? 0), limit, offset };
}
__name(listErrorEvents, "listErrorEvents");
__name2(listErrorEvents, "listErrorEvents");
__name22(listErrorEvents, "listErrorEvents");
async function healthErrorSummary(env, { minutes = 60 } = {}) {
  if (!monitoringEnabled(env) || !hasDb(env)) return { available: false };
  try {
    const window = boundedInt(minutes, 60, 1, 10080);
    const row = await env.DB.prepare(
      `SELECT COUNT(*) AS count, MAX(created_at) AS last_at
       FROM error_events
       WHERE severity = 'critical' AND created_at >= datetime('now', ?)`
    ).bind(`-${window} minutes`).first();
    return {
      available: true,
      window_minutes: window,
      critical_count: Number(row?.count ?? 0),
      last_critical_at: row?.last_at ?? null
    };
  } catch {
    return { available: false };
  }
}
__name(healthErrorSummary, "healthErrorSummary");
__name2(healthErrorSummary, "healthErrorSummary");
__name22(healthErrorSummary, "healthErrorSummary");
async function purgeErrorEvents(env, { dryRun = true } = {}) {
  if (!hasDb(env)) return { action: "purge_error_events", status: "skipped", reason: "database_not_configured" };
  const days = retentionDays(env);
  try {
    if (dryRun) {
      const row = await env.DB.prepare(
        `SELECT COUNT(*) AS count FROM error_events WHERE created_at < datetime('now', ?)`
      ).bind(`-${days} days`).first();
      return { action: "purge_error_events", status: "dry_run", retention_days: days, would_delete: Number(row?.count ?? 0) };
    }
    const result = await retryTransient(
      () => env.DB.prepare(`DELETE FROM error_events WHERE created_at < datetime('now', ?)`).bind(`-${days} days`).run(),
      { attempts: 3, baseDelayMs: 25 }
    );
    await retryTransient(
      () => env.DB.prepare(`DELETE FROM error_notification_log WHERE created_at < datetime('now', ?)`).bind(`-${days} days`).run(),
      { attempts: 3, baseDelayMs: 25 }
    );
    return { action: "purge_error_events", status: "applied", retention_days: days, deleted: Number(result?.meta?.changes ?? 0) };
  } catch (error) {
    return { action: "purge_error_events", status: "failed", error: clip(error?.message, 200) };
  }
}
__name(purgeErrorEvents, "purgeErrorEvents");
__name2(purgeErrorEvents, "purgeErrorEvents");
__name22(purgeErrorEvents, "purgeErrorEvents");
var TRANSIENT_PATTERNS = [
  /D1_ERROR/i,
  /SQLITE_BUSY/i,
  /SQLITE_LOCKED/i,
  /database is locked/i,
  /network connection lost/i,
  /fetch failed/i,
  /timed? ?out/i,
  /internal error/i,
  /storage (is )?(busy|unavailable)/i
];
var isTransientD1Error = /* @__PURE__ */ __name22((error) => {
  const text = `${error?.code || ""} ${error?.message || error || ""}`;
  return TRANSIENT_PATTERNS.some((pattern) => pattern.test(text));
}, "isTransientD1Error");
async function retryTransient(operation, { attempts = 3, baseDelayMs = 50, maxDelayMs = 1e3, sleep } = {}) {
  const wait = sleep || ((ms) => new Promise((resolve) => setTimeout(resolve, ms)));
  let lastError;
  for (let attempt = 1; attempt <= attempts; attempt += 1) {
    try {
      return await operation(attempt);
    } catch (error) {
      lastError = error;
      if (attempt === attempts || !isTransientD1Error(error)) throw error;
      const backoff = Math.min(maxDelayMs, baseDelayMs * 2 ** (attempt - 1));
      await wait(backoff + Math.floor(Math.random() * baseDelayMs));
    }
  }
  throw lastError;
}
__name(retryTransient, "retryTransient");
__name2(retryTransient, "retryTransient");
__name22(retryTransient, "retryTransient");
var MONITORING_DDL = [
  `CREATE TABLE IF NOT EXISTS error_events (
     id TEXT PRIMARY KEY,
     created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
     environment TEXT NOT NULL DEFAULT 'unknown',
     source TEXT NOT NULL CHECK (source IN ('worker', 'd1', 'github', 'cloudflare', 'client')),
     severity TEXT NOT NULL CHECK (severity IN ('info', 'warn', 'error', 'critical')),
     event TEXT NOT NULL,
     request_id TEXT,
     user_id TEXT,
     route TEXT,
     message TEXT,
     stack TEXT,
     metadata TEXT,
     action_taken TEXT,
     action_result TEXT
   )`,
  `CREATE INDEX IF NOT EXISTS idx_error_events_created ON error_events(created_at DESC, id DESC)`,
  `CREATE INDEX IF NOT EXISTS idx_error_events_severity ON error_events(severity, created_at DESC)`,
  `CREATE INDEX IF NOT EXISTS idx_error_events_source ON error_events(source, created_at DESC)`,
  `CREATE INDEX IF NOT EXISTS idx_error_events_event ON error_events(event, created_at DESC)`,
  `CREATE TABLE IF NOT EXISTS error_notification_log (
     id TEXT PRIMARY KEY,
     channel TEXT NOT NULL CHECK (channel IN ('webhook', 'telegram', 'email')),
     dedupe_key TEXT NOT NULL,
     created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
   )`,
  `CREATE INDEX IF NOT EXISTS idx_error_notification_log_window ON error_notification_log(channel, created_at DESC)`,
  `CREATE INDEX IF NOT EXISTS idx_error_notification_log_dedupe ON error_notification_log(dedupe_key, created_at DESC)`
];
var MONITORING_OBJECTS = [
  "error_events",
  "idx_error_events_created",
  "idx_error_events_severity",
  "idx_error_events_source",
  "idx_error_events_event",
  "error_notification_log",
  "idx_error_notification_log_window",
  "idx_error_notification_log_dedupe"
];
var REQUIRED_APP_TABLES = [
  "users",
  "sessions",
  "products",
  "orders",
  "order_items",
  "payments",
  "security_audit",
  "auth_rate_limits"
];
async function ensureRequiredSchema(env, { dryRun = true } = {}) {
  if (!hasDb(env)) return { action: "ensure_schema", status: "skipped", reason: "database_not_configured" };
  try {
    const existing = await env.DB.prepare(
      `SELECT name FROM sqlite_master WHERE name NOT LIKE 'sqlite_%'`
    ).all();
    const present = new Set((existing?.results || []).map((row) => row.name));
    const missingMonitoring = MONITORING_OBJECTS.filter((name) => !present.has(name));
    const missingApp = REQUIRED_APP_TABLES.filter((name) => !present.has(name));
    if (missingApp.length) {
      await logErrorEvent(env, {
        severity: "critical",
        source: "d1",
        event: "schema_drift",
        message: `missing application tables: ${missingApp.join(", ")}`,
        metadata: { missing_tables: missingApp, detected_by: "ensure_required_schema" },
        actionTaken: "report_schema_drift",
        actionResult: "reported_only"
      });
    }
    if (!missingMonitoring.length) {
      return { action: "ensure_schema", status: missingApp.length ? "drift_reported" : "no_drift", missing_app_tables: missingApp };
    }
    if (dryRun) {
      return { action: "ensure_schema", status: "dry_run", would_create: missingMonitoring, missing_app_tables: missingApp };
    }
    const created = [];
    for (const statement of MONITORING_DDL) {
      const name = statement.match(/(?:TABLE|INDEX) IF NOT EXISTS ([A-Za-z0-9_]+)/)?.[1];
      if (!name || present.has(name)) continue;
      await env.DB.prepare(statement).run();
      created.push(name);
    }
    return { action: "ensure_schema", status: "applied", created, missing_app_tables: missingApp };
  } catch (error) {
    return { action: "ensure_schema", status: "failed", error: clip(error?.message, 200) };
  }
}
__name(ensureRequiredSchema, "ensureRequiredSchema");
__name2(ensureRequiredSchema, "ensureRequiredSchema");
__name22(ensureRequiredSchema, "ensureRequiredSchema");
async function purgeExpiredAuthRateLimits(env, { dryRun = true, now = Date.now() } = {}) {
  if (!hasDb(env)) return { action: "purge_auth_rate_limits", status: "skipped", reason: "database_not_configured" };
  try {
    if (dryRun) {
      const row = await env.DB.prepare(
        `SELECT COUNT(*) AS count FROM auth_rate_limits WHERE expires_at <= ?`
      ).bind(now).first();
      return { action: "purge_auth_rate_limits", status: "dry_run", would_delete: Number(row?.count ?? 0) };
    }
    const result = await retryTransient(
      () => env.DB.prepare(`DELETE FROM auth_rate_limits WHERE expires_at <= ?`).bind(now).run(),
      { attempts: 3, baseDelayMs: 25 }
    );
    return { action: "purge_auth_rate_limits", status: "applied", deleted: Number(result?.meta?.changes ?? 0) };
  } catch (error) {
    return { action: "purge_auth_rate_limits", status: "failed", error: clip(error?.message, 200) };
  }
}
__name(purgeExpiredAuthRateLimits, "purgeExpiredAuthRateLimits");
__name2(purgeExpiredAuthRateLimits, "purgeExpiredAuthRateLimits");
__name22(purgeExpiredAuthRateLimits, "purgeExpiredAuthRateLimits");
var notificationChannels = /* @__PURE__ */ __name22((env) => {
  const channels = [];
  if (env?.ALERT_WEBHOOK_URL) channels.push("webhook");
  if (env?.ALERT_TELEGRAM_BOT_TOKEN && env?.ALERT_TELEGRAM_CHAT_ID) channels.push("telegram");
  if (env?.ALERT_EMAIL_WEBHOOK_URL) channels.push("email");
  return channels;
}, "notificationChannels");
async function shouldNotify(env, { channel, dedupeKey, windowSeconds, maxPerWindow }) {
  if (!hasDb(env)) return false;
  const window = `-${boundedInt(windowSeconds, alertWindowSeconds(env), 60, 86400)} seconds`;
  try {
    const forChannel = await env.DB.prepare(
      `SELECT COUNT(*) AS count FROM error_notification_log WHERE channel = ? AND created_at >= datetime('now', ?)`
    ).bind(channel, window).first();
    if (Number(forChannel?.count ?? 0) >= boundedInt(maxPerWindow, alertMaxPerWindow(env), 1, 100)) return false;
    const forKey = await env.DB.prepare(
      `SELECT COUNT(*) AS count FROM error_notification_log WHERE dedupe_key = ? AND created_at >= datetime('now', ?)`
    ).bind(String(dedupeKey), window).first();
    return Number(forKey?.count ?? 0) === 0;
  } catch {
    return false;
  }
}
__name(shouldNotify, "shouldNotify");
__name2(shouldNotify, "shouldNotify");
__name22(shouldNotify, "shouldNotify");
var recordNotification = /* @__PURE__ */ __name22(async (env, channel, dedupeKey) => {
  try {
    await env.DB.prepare(
      `INSERT INTO error_notification_log (id, channel, dedupe_key) VALUES (?, ?, ?)`
    ).bind(crypto.randomUUID(), channel, String(dedupeKey)).run();
    return true;
  } catch {
    return false;
  }
}, "recordNotification");
var alertText = /* @__PURE__ */ __name22((env, event) => [
  `[${event.severity}] ${event.event}`,
  `env: ${environmentName(env)}`,
  event.route ? `route: ${event.route}` : null,
  event.requestId ? `request: ${event.requestId}` : null,
  event.message ? `message: ${clip(event.message, 500)}` : null
].filter(Boolean).join("\n"), "alertText");
var postJson = /* @__PURE__ */ __name22(async (url, body) => {
  const response = await fetch(url, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(body),
    signal: typeof AbortSignal?.timeout === "function" ? AbortSignal.timeout(FETCH_TIMEOUT_MS) : void 0
  });
  return response.ok;
}, "postJson");
var senders = {
  webhook: /* @__PURE__ */ __name22((env, event) => postJson(env.ALERT_WEBHOOK_URL, {
    severity: event.severity,
    event: event.event,
    environment: environmentName(env),
    route: event.route,
    request_id: event.requestId,
    message: clip(event.message, 500),
    text: alertText(env, event)
  }), "webhook"),
  telegram: /* @__PURE__ */ __name22((env, event) => postJson(
    `https://api.telegram.org/bot${env.ALERT_TELEGRAM_BOT_TOKEN}/sendMessage`,
    { chat_id: env.ALERT_TELEGRAM_CHAT_ID, text: alertText(env, event), disable_web_page_preview: true }
  ), "telegram"),
  email: /* @__PURE__ */ __name22((env, event) => postJson(env.ALERT_EMAIL_WEBHOOK_URL, {
    to: env.ALERT_EMAIL_TO || null,
    subject: `[${environmentName(env)}] ${event.severity}: ${event.event}`,
    text: alertText(env, event)
  }), "email")
};
async function dispatchNotification(env, event) {
  const channels = notificationChannels(env);
  if (!channels.length) return { status: "skipped", reason: "no_channels_configured", channels: [] };
  const dedupeKey = `${event.event}:${event.route || "-"}`;
  const results = [];
  for (const channel of channels) {
    const allowed = await shouldNotify(env, { channel, dedupeKey });
    if (!allowed) {
      results.push({ channel, status: "suppressed" });
      continue;
    }
    try {
      const ok = await senders[channel](env, event);
      if (ok) await recordNotification(env, channel, dedupeKey);
      results.push({ channel, status: ok ? "sent" : "rejected" });
    } catch {
      results.push({ channel, status: "failed" });
    }
  }
  const sent = results.some((r) => r.status === "sent");
  const broken = results.some((r) => r.status === "failed" || r.status === "rejected");
  return { status: sent ? "sent" : broken ? "failed" : "suppressed", channels: results };
}
__name(dispatchNotification, "dispatchNotification");
__name2(dispatchNotification, "dispatchNotification");
__name22(dispatchNotification, "dispatchNotification");
var fullyHandled = /* @__PURE__ */ __name22((dispatched) => {
  const channels = dispatched?.channels || [];
  return channels.length > 0 && channels.every((c) => c.status === "sent" || c.status === "suppressed");
}, "fullyHandled");
async function notifyCritical(env, event) {
  if (!monitoringEnabled(env)) return { status: "skipped" };
  return dispatchNotification(env, event);
}
__name(notifyCritical, "notifyCritical");
__name2(notifyCritical, "notifyCritical");
__name22(notifyCritical, "notifyCritical");
var githubConfig = /* @__PURE__ */ __name22((env) => {
  const token = String(env?.GITHUB_TOKEN || "").trim();
  const repo = String(env?.GITHUB_REPO || "").trim();
  if (!token || !/^[\w.-]+\/[\w.-]+$/.test(repo)) return null;
  return { token, repo, label: String(env?.GITHUB_ERROR_LABEL || "auto-error").trim() };
}, "githubConfig");
var signatureFor = /* @__PURE__ */ __name22(async (event) => {
  const text = `${event.event}|${event.route || ""}|${clip(event.message || "", 200)}`;
  const digest = await crypto.subtle.digest("SHA-256", new TextEncoder().encode(text));
  return [...new Uint8Array(digest)].slice(0, 6).map((b) => b.toString(16).padStart(2, "0")).join("");
}, "signatureFor");
async function reportToGitHub(env, event, { dryRun = true } = {}) {
  const config = githubConfig(env);
  if (!config) return { action: "github_report", status: "skipped", reason: "github_not_configured" };
  const signature = await signatureFor(event);
  const marker = `<!-- auto-error-signature:${signature} -->`;
  const action = "github_report";
  if (dryRun) return { action, status: "dry_run", signature, repo: config.repo };
  const api = /* @__PURE__ */ __name22((path) => `https://api.github.com/repos/${config.repo}${path}`, "api");
  const headers = {
    Authorization: `Bearer ${config.token}`,
    Accept: "application/vnd.github+json",
    "User-Agent": "nejat-bede-error-monitor",
    "Content-Type": "application/json"
  };
  const timeout = typeof AbortSignal?.timeout === "function" ? AbortSignal.timeout(FETCH_TIMEOUT_MS) : void 0;
  try {
    const listResponse = await fetch(api(`/issues?state=open&labels=${encodeURIComponent(config.label)}&per_page=100`), { headers, signal: timeout });
    if (!listResponse.ok) return { action, status: "failed", stage: "list", http_status: listResponse.status };
    const issues = await listResponse.json();
    const existing = Array.isArray(issues) ? issues.find((issue) => String(issue?.body || "").includes(marker)) : null;
    const body = [
      marker,
      `**${event.severity}** \`${event.event}\` in \`${environmentName(env)}\``,
      "",
      event.route ? `Route: \`${event.route}\`` : null,
      event.requestId ? `Request: \`${event.requestId}\`` : null,
      "",
      "```",
      clip(event.message || "", 1500),
      "```",
      event.stack ? `
<details><summary>Stack</summary>

\`\`\`
${clip(event.stack, 4e3)}
\`\`\`

</details>` : null,
      "",
      "_Opened automatically by the nejat-bede error monitor. It will not be closed or merged automatically._"
    ].filter((line) => line !== null).join("\n");
    if (existing) {
      const response2 = await fetch(api(`/issues/${existing.number}/comments`), {
        method: "POST",
        headers,
        body: JSON.stringify({ body: `Recurred at ${(/* @__PURE__ */ new Date()).toISOString()}

${body}` }),
        signal: timeout
      });
      return { action, status: response2.ok ? "commented" : "failed", issue: existing.number, http_status: response2.status };
    }
    const response = await fetch(api("/issues"), {
      method: "POST",
      headers,
      body: JSON.stringify({
        title: `[auto] ${event.event}: ${clip(event.message || "error", 80)}`,
        body,
        labels: [config.label]
      }),
      signal: timeout
    });
    const created = response.ok ? await response.json() : null;
    return { action, status: response.ok ? "created" : "failed", issue: created?.number ?? null, http_status: response.status };
  } catch (error) {
    return { action, status: "failed", error: clip(error?.message, 200) };
  }
}
__name(reportToGitHub, "reportToGitHub");
__name2(reportToGitHub, "reportToGitHub");
__name22(reportToGitHub, "reportToGitHub");
var MEANINGFUL_STATUSES = /* @__PURE__ */ new Set(["applied", "failed", "drift_reported"]);
var isMeaningful = /* @__PURE__ */ __name22((result) => MEANINGFUL_STATUSES.has(result?.status) || result?.status === "dry_run" && (Number(result.would_delete) > 0 || (result.would_create?.length ?? 0) > 0), "isMeaningful");
var recordHealCycle = /* @__PURE__ */ __name22(async (env, trigger, actions) => {
  const meaningful = actions.filter(isMeaningful);
  if (!meaningful.length) return null;
  return logErrorEvent(env, {
    severity: meaningful.some((a) => a.status === "failed") ? "warn" : "info",
    source: "worker",
    event: "auto_heal_cycle",
    message: meaningful.map((a) => `${a.action}: ${a.status}`).join(", "),
    metadata: { trigger, actions },
    actionTaken: meaningful.map((a) => a.action).join(","),
    actionResult: meaningful.map((a) => a.status).join(",")
  });
}, "recordHealCycle");
async function runSelfHealStep(env, { action, trigger = "cron" } = {}) {
  const result = { action, trigger, dry_run: true, status: "skipped", outcome: null };
  if (!monitoringEnabled(env) || !autoHealEnabled(env)) return result;
  if (!hasDb(env)) {
    result.reason = "database_not_configured";
    return result;
  }
  const dryRun = autoHealDryRun(env) || !autoHealConfirmed(env);
  result.dry_run = dryRun;
  let outcome;
  if (action === "ensure_schema") outcome = await ensureRequiredSchema(env, { dryRun });
  else if (action === "purge_auth_rate_limits") outcome = await purgeExpiredAuthRateLimits(env, { dryRun });
  else if (action === "purge_error_events") outcome = await purgeErrorEvents(env, { dryRun });
  else return result;
  result.status = outcome.status;
  result.outcome = outcome;
  await recordHealCycle(env, trigger, [outcome]);
  return result;
}
__name(runSelfHealStep, "runSelfHealStep");
__name2(runSelfHealStep, "runSelfHealStep");
__name22(runSelfHealStep, "runSelfHealStep");
async function runSelfHeal(env, { trigger = "admin" } = {}) {
  const summary = { trigger, dry_run: true, actions: [] };
  if (!monitoringEnabled(env) || !autoHealEnabled(env)) {
    summary.skipped = true;
    return summary;
  }
  const dryRun = autoHealDryRun(env) || !autoHealConfirmed(env);
  summary.dry_run = dryRun;
  summary.actions.push(await ensureRequiredSchema(env, { dryRun }));
  summary.actions.push(await purgeExpiredAuthRateLimits(env, { dryRun }));
  summary.actions.push(await purgeErrorEvents(env, { dryRun }));
  await recordHealCycle(env, trigger, summary.actions);
  return summary;
}
__name(runSelfHeal, "runSelfHeal");
__name2(runSelfHeal, "runSelfHeal");
__name22(runSelfHeal, "runSelfHeal");
async function sweepCriticalAlerts(env, { limit = 5 } = {}) {
  const result = { action: "alert_sweep", status: "skipped", scanned: 0, alerted: 0, reported: 0 };
  if (!monitoringEnabled(env) || !hasDb(env)) return result;
  const rows = await env.DB.prepare(
    `SELECT id, environment, source, severity, event, request_id, user_id, route, message
     FROM error_events
     WHERE severity = 'critical' AND action_taken IS NULL AND created_at >= datetime('now', ?)
     ORDER BY created_at DESC
     LIMIT ?`
  ).bind(`-${alertWindowSeconds(env)} seconds`, boundedInt(limit, 5, 1, 20)).all();
  const pending = rows?.results || [];
  result.scanned = pending.length;
  if (!pending.length) {
    result.status = "idle";
    return result;
  }
  const githubDryRun = autoHealDryRun(env) || !autoHealConfirmed(env);
  for (const row of pending) {
    const dispatched = await dispatchNotification(env, row);
    if (dispatched.status === "sent") result.alerted += 1;
    const report = await reportToGitHub(env, row, { dryRun: githubDryRun });
    if (report.status === "created" || report.status === "commented") result.reported += 1;
    if (fullyHandled(dispatched)) {
      await logAction(env, row.id, {
        action: "alert_sweep",
        result: JSON.stringify({ notify: dispatched.status, github: report.status })
      });
    }
  }
  result.status = "swept";
  return result;
}
__name(sweepCriticalAlerts, "sweepCriticalAlerts");
__name2(sweepCriticalAlerts, "sweepCriticalAlerts");
__name22(sweepCriticalAlerts, "sweepCriticalAlerts");
async function runGuardian(env, { scheduledTime = Date.now(), cleanupSecurityAudit: cleanupSecurityAudit2 } = {}) {
  const job = isDailyCleanupWindow(scheduledTime) && typeof cleanupSecurityAudit2 === "function" ? "security_audit_cleanup" : guardianJob(scheduledTime);
  if (job === "security_audit_cleanup") {
    const cleanup = await cleanupSecurityAudit2(env);
    return { job, status: "applied", deleted: Number(cleanup?.meta?.changes ?? 0) };
  }
  if (job === "alert_sweep") {
    return { job, ...await sweepCriticalAlerts(env) };
  }
  const step = await runSelfHealStep(env, { action: job, trigger: "guardian" });
  return { job, status: step.status, dry_run: step.dry_run, outcome: step.outcome };
}
__name(runGuardian, "runGuardian");
__name2(runGuardian, "runGuardian");
__name22(runGuardian, "runGuardian");
var ERROR_FILTERS = /* @__PURE__ */ new Set(["severity", "source", "event", "requestId", "since", "until", "limit", "offset"]);
async function handleMonitoringRoutes(request, env, helpers = {}) {
  const url = new URL(request.url);
  const { respond, getSessionUser: getSessionUser2, requestId = "", rateLimit: rateLimit2, limit } = helpers;
  if (typeof respond !== "function") return null;
  const isList = url.pathname === "/api/admin/errors";
  const isHeal = url.pathname === "/api/admin/errors/self-heal";
  if (!isList && !isHeal) return null;
  if (request.method === "OPTIONS") {
    return respond({ ok: true }, 200, { Allow: isList ? "GET, OPTIONS" : "POST, OPTIONS" });
  }
  if (isList && request.method !== "GET") return respond({ ok: false, error: "method_not_allowed" }, 405, { Allow: "GET, OPTIONS" });
  if (isHeal && request.method !== "POST") return respond({ ok: false, error: "method_not_allowed" }, 405, { Allow: "POST, OPTIONS" });
  if (!hasDb(env)) return respond({ ok: false, error: "database_not_configured" }, 503);
  let user = null;
  try {
    user = typeof getSessionUser2 === "function" ? await getSessionUser2(request, env) : null;
  } catch {
    user = null;
  }
  if (!user) return respond({ ok: false, error: "unauthorized" }, 401);
  if (user.role !== "admin") return respond({ ok: false, error: "forbidden" }, 403);
  if (typeof rateLimit2 === "function") {
    const limited = rateLimit2(request, "adminErrorRead", limit ?? 30, requestId);
    if (limited) return limited;
  }
  if (isList) {
    const query = {};
    for (const [key, value] of url.searchParams) {
      if (ERROR_FILTERS.has(key)) query[key] = value;
    }
    if (query.severity && !SEVERITIES.includes(query.severity)) return respond({ ok: false, error: "invalid_severity_filter" }, 400);
    if (query.source && !SOURCES.includes(query.source)) return respond({ ok: false, error: "invalid_source_filter" }, 400);
    const limitValue = query.limit === void 0 ? void 0 : Number(query.limit);
    if (limitValue !== void 0 && (!Number.isInteger(limitValue) || limitValue < 1 || limitValue > 100)) {
      return respond({ ok: false, error: "invalid_pagination" }, 400);
    }
    const offsetValue = query.offset === void 0 ? void 0 : Number(query.offset);
    if (offsetValue !== void 0 && (!Number.isInteger(offsetValue) || offsetValue < 0)) {
      return respond({ ok: false, error: "invalid_pagination" }, 400);
    }
    try {
      const result = await listErrorEvents(env, query);
      return respond({ ok: true, ...result, summary: await healthErrorSummary(env) });
    } catch {
      return respond({ ok: false, error: "error_log_unavailable" }, 503);
    }
  }
  try {
    const summary = await runSelfHeal(env, { trigger: "admin" });
    return respond({ ok: true, ...summary });
  } catch {
    return respond({ ok: false, error: "self_heal_failed" }, 500);
  }
}
__name(handleMonitoringRoutes, "handleMonitoringRoutes");
__name2(handleMonitoringRoutes, "handleMonitoringRoutes");
__name22(handleMonitoringRoutes, "handleMonitoringRoutes");
async function recordBoundaryError(env, { error, request, requestId, route, userId } = {}) {
  const path = route || (request ? new URL(request.url).pathname : null);
  const event = classifyError(error, { requestId, route: path, userId, severity: "critical", event: "unhandled_exception" });
  const id = await logErrorEvent(env, event);
  let alertStatus = "skipped";
  try {
    alertStatus = (await notifyCritical(env, event))?.status ?? "skipped";
  } catch {
    alertStatus = "failed";
  }
  if (id && (alertStatus === "sent" || alertStatus === "suppressed")) {
    await logAction(env, id, { action: "alert_inline", result: alertStatus });
  }
  return { id, event, alertStatus };
}
__name(recordBoundaryError, "recordBoundaryError");
__name2(recordBoundaryError, "recordBoundaryError");
__name22(recordBoundaryError, "recordBoundaryError");
var RELEASE_VERSION = "v340";
var SW_RELEASE = "v340.0";
var RELEASE_DATE = "2026-12-31";
var SOCIAL_MAX_MEDIA_ITEMS = 20;
var validRequestId = /* @__PURE__ */ __name22((value) => /^[A-Za-z0-9._:-]{1,100}$/.test(String(value || "")), "validRequestId");
var makeRequestId = /* @__PURE__ */ __name22(() => crypto.randomUUID(), "makeRequestId");
var etagForJson = /* @__PURE__ */ __name22(async (body) => `"${await sha256Hex(JSON.stringify(body))}"`, "etagForJson");
var ifNoneMatchMatches = /* @__PURE__ */ __name22((request, etag) => {
  const value = request.headers.get("If-None-Match");
  if (!value) return false;
  if (value.trim() === "*") return true;
  return value.split(",").some((candidate) => candidate.trim().replace(/^W\//i, "") === etag);
}, "ifNoneMatchMatches");
var productCursorExpiry = /* @__PURE__ */ __name22(() => (Math.floor(Date.now() / 9e5) + 1) * 900, "productCursorExpiry");
var parseShopGallery = /* @__PURE__ */ __name22((value) => {
  try {
    const rows = JSON.parse(value || "[]");
    return Array.isArray(rows) ? rows.filter((row) => row && typeof row.id === "string" && /^[A-Za-z0-9-]{8,64}$/.test(row.id)) : [];
  } catch {
    return [];
  }
}, "parseShopGallery");
var shopMediaView = /* @__PURE__ */ __name22((shop) => {
  const base = `/api/shops/${encodeURIComponent(shop.id)}`;
  const version = /* @__PURE__ */ __name22((value) => value ? `?v=${encodeURIComponent(value)}` : "", "version");
  return {
    logo_url: shop.logo_updated_at ? `${base}/logo${version(shop.logo_updated_at)}` : null,
    cover_url: shop.cover_updated_at ? `${base}/cover${version(shop.cover_updated_at)}` : null,
    gallery: parseShopGallery(shop.gallery_json).map((item) => ({
      id: item.id,
      url: `${base}/gallery/${encodeURIComponent(item.id)}${version(item.uploaded_at)}`
    }))
  };
}, "shopMediaView");
var publicShopReviewView = /* @__PURE__ */ __name22((row) => {
  const shopId = row?.shop_id || "";
  const photoUrl = row?.photo_key && shopId ? `/api/shops/${encodeURIComponent(shopId)}/reviews/${encodeURIComponent(row.id)}/photo${row.photo_updated_at ? `?v=${encodeURIComponent(row.photo_updated_at)}` : ""}` : null;
  return {
    id: row?.id || "",
    rating: Number(row?.rating || 0),
    text: String(row?.text ?? row?.body ?? ""),
    created_at: row?.created_at || "",
    reply: row?.seller_reply ? String(row.seller_reply) : "",
    reply_at: row?.seller_reply_at || "",
    photo_url: photoUrl,
    has_photo: Boolean(photoUrl)
  };
}, "publicShopReviewView");
var REVIEW_PHOTO_TYPES = { "image/jpeg": "jpg", "image/png": "png", "image/webp": "webp" };
var readReviewPhoto = /* @__PURE__ */ __name22(async (file) => {
  if (!file || typeof file === "string" || typeof file.arrayBuffer !== "function" || !file.size) return null;
  if (file.size > 5 * 1024 * 1024) return { error: "review_photo_too_large" };
  const mime = String(file.type || "").toLowerCase();
  const ext = REVIEW_PHOTO_TYPES[mime];
  if (!ext) return { error: "unsupported_review_photo" };
  return { bytes: new Uint8Array(await file.arrayBuffer()), mime, ext, size: file.size };
}, "readReviewPhoto");
var publicProductView = /* @__PURE__ */ __name22((product) => ({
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
  sold_count: Number(product?.sold_count || 0),
  status: product?.status,
  created_at: product?.created_at,
  shop_id: product?.shop_id || "",
  shop_name: product?.shop_name || "",
  shop_phone: product?.shop_phone || "",
  shop_address: product?.shop_address || "",
  shop_type: product?.shop_type || "",
  shop_city: product?.shop_city || "",
  category: product?.category || "\u0633\u0627\u06CC\u0631",
  description: product?.description || "",
  pickup_from: product?.pickup_from || "",
  pickup_to: product?.pickup_to || "",
  kind: product?.kind === "service" ? "service" : "goods",
  service_type: product?.kind === "service" ? product?.service_type || "appointment" : "",
  service_mode: product?.service_mode || "",
  duration_minutes: Number(product?.duration_minutes || 0),
  commission_rate: Number(product?.commission_rate || 0),
  date_capacity_count: Number(product?.date_capacity_count || 0),
  service_details_json: product?.service_details_json || "{}"
}), "publicProductView");
var parseCookie = /* @__PURE__ */ __name22((request, name) => {
  const raw = request.headers.get("Cookie") || "";
  for (const part of raw.split(";")) {
    const [key, ...rest] = part.trim().split("=");
    if (key === name) return rest.join("=").trim();
  }
  return "";
}, "parseCookie");
var SESSION_COOKIE = "__Host-NEJAT_SESSION";
var hasValidSessionCookie = /* @__PURE__ */ __name22((request) => /^[0-9a-f]{64}$/i.test(parseCookie(request, SESSION_COOKIE)), "hasValidSessionCookie");
var isSameOriginCookieMutation = /* @__PURE__ */ __name22((request) => {
  const targetOrigin = new URL(request.url).origin;
  if (String(request.headers.get("Sec-Fetch-Site") || "").toLowerCase() === "cross-site") return false;
  const origin = request.headers.get("Origin");
  if (origin) return origin !== "null" && origin === targetOrigin;
  const referer = request.headers.get("Referer");
  if (!referer) return false;
  try {
    return new URL(referer).origin === targetOrigin;
  } catch {
    return false;
  }
}, "isSameOriginCookieMutation");
var authTokenFromRequest = /* @__PURE__ */ __name22((request) => {
  const cookieToken = parseCookie(request, SESSION_COOKIE);
  if (/^[0-9a-f]{64}$/i.test(cookieToken)) return cookieToken;
  const value = request.headers.get("Authorization") || "";
  if (!/^Bearer\s+/i.test(value)) return "";
  const token = value.replace(/^Bearer\s+/i, "").trim();
  return /^[0-9a-f]{64}$/i.test(token) ? token : "";
}, "authTokenFromRequest");
var sessionCookie = /* @__PURE__ */ __name22((token) => `${SESSION_COOKIE}=${token}; Max-Age=2592000; Path=/; Secure; HttpOnly; SameSite=Lax`, "sessionCookie");
var clearSessionCookie = /* @__PURE__ */ __name22(() => `${SESSION_COOKIE}=; Max-Age=0; Path=/; Secure; HttpOnly; SameSite=Lax`, "clearSessionCookie");
var authResponsePayload = /* @__PURE__ */ __name22((request, payload) => {
  if (!request.headers.has("Origin")) return payload;
  const { token, ...safePayload } = payload;
  return safePayload;
}, "authResponsePayload");
var cleanupExpiredSessions = /* @__PURE__ */ __name22(async (env) => {
  if (!env.DB || typeof env.DB.prepare !== "function") return;
  await env.DB.prepare("DELETE FROM sessions WHERE expires_at <= CURRENT_TIMESTAMP").run();
}, "cleanupExpiredSessions");
var whatsappTargetDigits = /* @__PURE__ */ __name22((value) => {
  const digits = String(value || "").replace(/\D/g, "");
  const normalised = digits.startsWith("0") ? "98" + digits.slice(1) : digits;
  return /^\d{10,15}$/.test(normalised) ? normalised : "";
}, "whatsappTargetDigits");
var normalisePhoneDigits = /* @__PURE__ */ __name22((value) => {
  const digits = String(value || "").replace(/\D/g, "");
  return digits.startsWith("0") ? "98" + digits.slice(1) : digits;
}, "normalisePhoneDigits");
var reservedPhones = /* @__PURE__ */ __name22((env) => String(env.RESERVED_PHONES || "").split(",").map((entry) => normalisePhoneDigits(entry)).filter((entry) => /^\d{10,15}$/.test(entry)), "reservedPhones");
var isReservedPhone = /* @__PURE__ */ __name22((env, phone) => {
  const wanted = normalisePhoneDigits(phone);
  return Boolean(wanted) && reservedPhones(env).includes(wanted);
}, "isReservedPhone");
var constantTimeEquals = /* @__PURE__ */ __name22((left, right) => {
  const a = String(left || "");
  const b = String(right || "");
  if (a.length !== b.length || !a.length) return false;
  let diff = 0;
  for (let index = 0; index < a.length; index += 1) diff |= a.charCodeAt(index) ^ b.charCodeAt(index);
  return diff === 0;
}, "constantTimeEquals");
var mayClaimReservedPhone = /* @__PURE__ */ __name22((env, claimCode) => {
  const expected = String(env.OWNER_CLAIM_CODE || "");
  if (expected.length < 16) return false;
  return constantTimeEquals(String(claimCode || "").trim(), expected);
}, "mayClaimReservedPhone");
var getSessionUser = /* @__PURE__ */ __name22(async (request, env) => {
  const token = authTokenFromRequest(request);
  if (!token || !env.DB || typeof env.DB.prepare !== "function") return null;
  const row = await env.DB.prepare(
    `SELECT u.id, u.phone, u.role, u.status, u.shop_enabled
     FROM sessions s JOIN users u ON u.id = s.user_id
     WHERE s.token_hash = ? AND s.expires_at > CURRENT_TIMESTAMP AND u.status = 'active'
     LIMIT 1`
  ).bind(await hashToken(token)).first();
  return row || null;
}, "getSessionUser");
var canManageShop = /* @__PURE__ */ __name22((user) => Boolean(user && (user.role === "seller" || user.role === "admin" && Number(user.shop_enabled || 0) === 1)), "canManageShop");
var recordSellerApplyEvent = /* @__PURE__ */ __name22(async (env, event, severity, requestId, user, metadata = null) => {
  try {
    await env.DB.prepare(
      `INSERT INTO error_events (id, environment, source, severity, event, request_id, user_id, route, metadata)
       VALUES (?, ?, 'worker', ?, ?, ?, ?, '/api/seller/apply', ?)`
    ).bind(
      crypto.randomUUID(),
      String(env.ENVIRONMENT || "unknown"),
      severity,
      event,
      requestId || null,
      user?.id || null,
      metadata ? JSON.stringify(metadata) : null
    ).run();
  } catch {
  }
}, "recordSellerApplyEvent");
var SECURITY_AUDIT_RETENTION_DAYS_DEFAULT = 90;
var normalizeSecurityAuditTime = /* @__PURE__ */ __name22((value) => {
  const raw = String(value || "").trim();
  if (!/^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z$/.test(raw)) return null;
  const parsed = Date.parse(raw);
  if (!Number.isFinite(parsed)) return null;
  const d = new Date(parsed);
  return d.toISOString().slice(0, 19).replace("T", " ");
}, "normalizeSecurityAuditTime");
var securityAuditRetentionDays = /* @__PURE__ */ __name22((env) => {
  const raw = Number(env?.SECURITY_AUDIT_RETENTION_DAYS);
  return Number.isInteger(raw) && raw >= 30 && raw <= 365 ? raw : SECURITY_AUDIT_RETENTION_DAYS_DEFAULT;
}, "securityAuditRetentionDays");
var cleanupSecurityAudit = /* @__PURE__ */ __name22(async (env) => {
  if (!env.DB || typeof env.DB.prepare !== "function") throw new Error("database_not_configured");
  const days = securityAuditRetentionDays(env);
  return env.DB.prepare(
    `DELETE FROM security_audit WHERE created_at < datetime('now', '-' || ? || ' days')`
  ).bind(days).run();
}, "cleanupSecurityAudit");
var sweepClassifieds = /* @__PURE__ */ __name22(async (env) => {
  if (!env.DB || typeof env.DB.prepare !== "function") return { expired: 0, purged: 0 };
  const expired = await env.DB.prepare(
    "UPDATE classified_ads SET status = 'expired', updated_at = CURRENT_TIMESTAMP WHERE status = 'active' AND expires_at <= CURRENT_TIMESTAMP"
  ).run();
  const purged = await env.DB.prepare(
    "DELETE FROM classified_ads WHERE status = 'removed' AND updated_at <= datetime('now', '-90 days')"
  ).run();
  return { expired: Number(expired?.meta?.changes || 0), purged: Number(purged?.meta?.changes || 0) };
}, "sweepClassifieds");
var dailyMaintenance = /* @__PURE__ */ __name22(async (env) => {
  const retention = await cleanupSecurityAudit(env);
  try {
    const swept = await sweepClassifieds(env);
    console.log(JSON.stringify({ event: "classifieds_sweep", ok: true, ...swept }));
  } catch (error) {
    console.error(JSON.stringify({ event: "classifieds_sweep", ok: false, error: String(error?.message || "failed").slice(0, 120) }));
  }
  return retention;
}, "dailyMaintenance");
var makeOrderCursor = /* @__PURE__ */ __name22(async (token, payload) => {
  const body = JSON.stringify(payload);
  const sessionBinding = await hashToken(token);
  const signature = await sha256Hex(`${sessionBinding}.${body}`);
  return `${base64urlEncode(body)}.${signature}`;
}, "makeOrderCursor");
var parseOrderCursor = /* @__PURE__ */ __name22(async (token, cursor) => {
  try {
    if (!/^[A-Za-z0-9_-]+\.[0-9a-f]{64}$/i.test(cursor) || cursor.length > 1024) return null;
    const dot = cursor.lastIndexOf(".");
    const encoded = cursor.slice(0, dot);
    const signature = cursor.slice(dot + 1).toLowerCase();
    const body = new TextDecoder().decode(base64urlDecode(encoded));
    const expected = await sha256Hex(`${await hashToken(token)}.${body}`);
    if (signature !== expected) return null;
    const payload = JSON.parse(body);
    if (!payload || payload.v !== 1 || typeof payload.user_id !== "string" || typeof payload.created_at !== "string" || typeof payload.id !== "string") return null;
    if (!Number.isInteger(payload.limit) || payload.limit < 1 || payload.limit > 50) return null;
    if (!Number.isInteger(payload.exp) || payload.exp < Math.floor(Date.now() / 1e3)) return null;
    return payload;
  } catch {
    return null;
  }
}, "parseOrderCursor");
var productCursorSecret = /* @__PURE__ */ __name22((env) => String(env?.CURSOR_SECRET || ""), "productCursorSecret");
var configurationError = /* @__PURE__ */ __name22((env) => {
  if (String(env?.ENVIRONMENT || "").trim().toLowerCase() !== "production") return null;
  const secret = productCursorSecret(env);
  if (secret.length < 32) return "cursor_secret_not_configured";
  if (allowedOrigins(env).length === 0) return "allowed_origins_not_configured";
  return null;
}, "configurationError");
var makeDeliveryCode = /* @__PURE__ */ __name22(async (env, orderId) => {
  const secret = String(env?.CURSOR_SECRET || "");
  if (secret.length < 32) throw new Error("delivery_code_secret_not_configured");
  const digest = await hmacSha256Hex(secret, `order-delivery:v1:${orderId}`);
  return String(Number.parseInt(digest.slice(0, 8), 16) % 1e8).padStart(8, "0");
}, "makeDeliveryCode");
var hashDeliveryCode = /* @__PURE__ */ __name22(async (env, code) => {
  const secret = String(env?.CURSOR_SECRET || "");
  if (secret.length < 32) throw new Error("delivery_code_secret_not_configured");
  return hmacSha256Hex(secret, `order-delivery-code:v1:${code}`);
}, "hashDeliveryCode");
var makeProductCursor = /* @__PURE__ */ __name22(async (env, payload) => {
  const secret = productCursorSecret(env);
  if (!secret) return null;
  const body = JSON.stringify(payload);
  const signature = await hmacSha256Hex(secret, body);
  return `${base64urlEncode(body)}.${signature}`;
}, "makeProductCursor");
var makeAuditCursor = /* @__PURE__ */ __name22(async (env, payload) => {
  const secret = productCursorSecret(env);
  if (!secret) return null;
  const body = JSON.stringify(payload);
  const signature = await hmacSha256Hex(secret, body);
  return `${base64urlEncode(body)}.${signature}`;
}, "makeAuditCursor");
var makeSecurityAuditCursor = /* @__PURE__ */ __name22(async (env, payload) => {
  const secret = productCursorSecret(env);
  if (!secret) return null;
  const body = JSON.stringify(payload);
  const signature = await hmacSha256Hex(secret, body);
  return `${base64urlEncode(body)}.${signature}`;
}, "makeSecurityAuditCursor");
var parseSecurityAuditCursor = /* @__PURE__ */ __name22(async (env, cursor) => {
  try {
    const secret = productCursorSecret(env);
    if (!secret || !/^[A-Za-z0-9_-]+\.[0-9a-f]{64}$/i.test(cursor) || cursor.length > 1024) return null;
    const dot = cursor.lastIndexOf(".");
    const encoded = cursor.slice(0, dot);
    const signatureHex = cursor.slice(dot + 1);
    const body = new TextDecoder().decode(base64urlDecode(encoded));
    const { key, data } = await hmacSha256(secret, body);
    const signatureBytes = new Uint8Array(signatureHex.match(/../g).map((x) => parseInt(x, 16)));
    if (!await crypto.subtle.verify("HMAC", key, signatureBytes, data)) return null;
    const payload = JSON.parse(body);
    if (!payload || payload.v !== 1 || payload.scope !== "security-audit" || typeof payload.user_id !== "string" || typeof payload.created_at !== "string" || typeof payload.id !== "string") return null;
    if (!Number.isInteger(payload.limit) || payload.limit < 1 || payload.limit > 50) return null;
    if (!Number.isInteger(payload.exp) || payload.exp < Math.floor(Date.now() / 1e3)) return null;
    return payload;
  } catch {
    return null;
  }
}, "parseSecurityAuditCursor");
var makeAdminOrdersCursor = /* @__PURE__ */ __name22(async (env, payload) => {
  const secret = productCursorSecret(env);
  if (!secret) return null;
  const body = JSON.stringify(payload);
  const signature = await hmacSha256Hex(secret, body);
  return `${base64urlEncode(body)}.${signature}`;
}, "makeAdminOrdersCursor");
var parseAdminOrdersCursor = /* @__PURE__ */ __name22(async (env, cursor) => {
  try {
    const secret = productCursorSecret(env);
    if (!secret || !/^[A-Za-z0-9_-]+\.[0-9a-f]{64}$/i.test(cursor) || cursor.length > 1024) return null;
    const dot = cursor.lastIndexOf(".");
    const encoded = cursor.slice(0, dot);
    const signatureHex = cursor.slice(dot + 1);
    const body = new TextDecoder().decode(base64urlDecode(encoded));
    const { key, data } = await hmacSha256(secret, body);
    const signatureBytes = new Uint8Array(signatureHex.match(/../g).map((x) => parseInt(x, 16)));
    const validSignature = await crypto.subtle.verify("HMAC", key, signatureBytes, data);
    if (!validSignature) return null;
    const payload = JSON.parse(body);
    if (!payload || payload.v !== 1 || payload.scope !== "admin-orders" || typeof payload.status !== "string" || typeof payload.created_at !== "string" || typeof payload.id !== "string") return null;
    if (!Number.isInteger(payload.limit) || payload.limit < 1 || payload.limit > 50) return null;
    if (!Number.isInteger(payload.exp) || payload.exp < Math.floor(Date.now() / 1e3)) return null;
    return payload;
  } catch {
    return null;
  }
}, "parseAdminOrdersCursor");
var parseAuditCursor = /* @__PURE__ */ __name22(async (env, cursor) => {
  try {
    const secret = productCursorSecret(env);
    if (!secret || !/^[A-Za-z0-9_-]+\.[0-9a-f]{64}$/i.test(cursor) || cursor.length > 1024) return null;
    const dot = cursor.lastIndexOf(".");
    const encoded = cursor.slice(0, dot);
    const signatureHex = cursor.slice(dot + 1);
    const body = new TextDecoder().decode(base64urlDecode(encoded));
    const { key, data } = await hmacSha256(secret, body);
    const signatureBytes = new Uint8Array(signatureHex.match(/../g).map((x) => parseInt(x, 16)));
    const validSignature = await crypto.subtle.verify("HMAC", key, signatureBytes, data);
    if (!validSignature) return null;
    const payload = JSON.parse(body);
    if (!payload || payload.v !== 1 || payload.scope !== "order-status-history" || typeof payload.admin_user_id !== "string" || typeof payload.order_id !== "string" || typeof payload.created_at !== "string" || !Number.isInteger(payload.id)) return null;
    if (!Number.isInteger(payload.limit) || payload.limit < 1 || payload.limit > 50) return null;
    if (!Number.isInteger(payload.exp) || payload.exp < Math.floor(Date.now() / 1e3)) return null;
    return payload;
  } catch {
    return null;
  }
}, "parseAuditCursor");
var parsePaymentAuditCursor = /* @__PURE__ */ __name22(async (env, cursor) => {
  try {
    const secret = productCursorSecret(env);
    if (!secret || !/^[A-Za-z0-9_-]+\.[0-9a-f]{64}$/i.test(cursor) || cursor.length > 1024) return null;
    const dot = cursor.lastIndexOf(".");
    const encoded = cursor.slice(0, dot);
    const signatureHex = cursor.slice(dot + 1);
    const body = new TextDecoder().decode(base64urlDecode(encoded));
    const { key, data } = await hmacSha256(secret, body);
    const signatureBytes = new Uint8Array(signatureHex.match(/../g).map((x) => parseInt(x, 16)));
    if (!await crypto.subtle.verify("HMAC", key, signatureBytes, data)) return null;
    const payload = JSON.parse(body);
    if (!payload || payload.v !== 1 || payload.scope !== "payment-status-history" || typeof payload.admin_user_id !== "string" || typeof payload.order_id !== "string" || typeof payload.payment_id !== "string" || typeof payload.created_at !== "string" || !Number.isInteger(payload.id)) return null;
    if (!Number.isInteger(payload.limit) || payload.limit < 1 || payload.limit > 50) return null;
    if (!Number.isInteger(payload.exp) || payload.exp < Math.floor(Date.now() / 1e3)) return null;
    return payload;
  } catch {
    return null;
  }
}, "parsePaymentAuditCursor");
var parseProductCursor = /* @__PURE__ */ __name22(async (env, cursor) => {
  try {
    const secret = productCursorSecret(env);
    if (!secret || !/^[A-Za-z0-9_-]+\.[0-9a-f]{64}$/i.test(cursor) || cursor.length > 1024) return null;
    const dot = cursor.lastIndexOf(".");
    const encoded = cursor.slice(0, dot);
    const signatureHex = cursor.slice(dot + 1);
    const body = new TextDecoder().decode(base64urlDecode(encoded));
    const { key, data } = await hmacSha256(secret, body);
    const signatureBytes = new Uint8Array(signatureHex.match(/../g).map((x) => parseInt(x, 16)));
    const validSignature = await crypto.subtle.verify("HMAC", key, signatureBytes, data);
    if (!validSignature) return null;
    const payload = JSON.parse(body);
    if (!payload || payload.v !== 3 || payload.scope !== "active-in-stock" || typeof payload.created_at !== "string" || typeof payload.id !== "string") return null;
    if (!Number.isInteger(payload.limit) || payload.limit < 1 || payload.limit > 100) return null;
    if (!Number.isInteger(payload.exp) || payload.exp < Math.floor(Date.now() / 1e3)) return null;
    return payload;
  } catch {
    return null;
  }
}, "parseProductCursor");
var normalizePhone = /* @__PURE__ */ __name22((value) => {
  let phone = String(value ?? "").trim().replace(/[۰-۹]/g, (digit) => String(digit.charCodeAt(0) - 1776)).replace(/[٠-٩]/g, (digit) => String(digit.charCodeAt(0) - 1632)).replace(/[\s().-]/g, "");
  if (phone.startsWith("0098")) phone = "+98" + phone.slice(4);
  if (/^\+98[0-9]{10}$/.test(phone) && phone[3] === "9") phone = "0" + phone.slice(3);
  return /^\+?[0-9]{8,15}$/.test(phone) ? phone : "";
}, "normalizePhone");
var validPhone = /* @__PURE__ */ __name22((phone) => !!normalizePhone(phone), "validPhone");
var phoneLookupCandidates = /* @__PURE__ */ __name22((phone) => {
  const normalized = normalizePhone(phone);
  if (!normalized) return [];
  const candidates = [normalized];
  if (/^09[0-9]{9}$/.test(normalized)) {
    const international = "+98" + normalized.slice(1);
    candidates.push(international, "0098" + normalized.slice(1), "98" + normalized.slice(1));
  }
  return [...new Set(candidates)];
}, "phoneLookupCandidates");
var findUsersByPhone = /* @__PURE__ */ __name22(async (db, phone, fields = "id, phone, role, password_hash, status, shop_enabled") => {
  const candidates = phoneLookupCandidates(phone);
  if (!candidates.length) return [];
  const placeholders = candidates.map(() => "?").join(", ");
  const sql = "SELECT " + fields + " FROM users WHERE phone IN (" + placeholders + ")";
  const result = await db.prepare(sql).bind(...candidates).all();
  return result?.results || [];
}, "findUsersByPhone");
var normalizeRecoveryCode = /* @__PURE__ */ __name22((value) => String(value || "").replace(/[\s-]/g, "").toLowerCase(), "normalizeRecoveryCode");
var recoveryCodeDigest = /* @__PURE__ */ __name22((secret, userId, code) => hmacSha256Hex(secret, `password-recovery-v1:${userId}:${normalizeRecoveryCode(code)}`), "recoveryCodeDigest");
var createRecoveryCodeSet = /* @__PURE__ */ __name22(async (secret, userId) => {
  const codes = [];
  for (let i = 0; i < 10; i += 1) {
    const raw = randomHex(16);
    const code = raw.match(/.{1,8}/g).join("-");
    codes.push({ code, codeHash: await recoveryCodeDigest(secret, userId, raw) });
  }
  return codes;
}, "createRecoveryCodeSet");
var rateBuckets = /* @__PURE__ */ new Map();
var RATE_WINDOW_MS = 6e4;
var AUTH_RATE_LIMIT_CLEANUP_INTERVAL_SECONDS = 300;
var AUTH_RATE_LIMIT_CLEANUP_BATCH_SIZE = 500;
var lastAuthRateLimitCleanupAt = 0;
var MAX_RATE_BUCKETS = 1e4;
var SOCIAL_NOTIFICATION_KINDS = ["follow", "follow_request", "like", "comment", "reply", "comment_like", "mention", "message_request", "group_message", "shop_new_product", "shop_review_reply", "product_question_reply", "shop_message", "shop_message_reply"];
var RATE_LIMITS = { register: 5, login: 10, changePassword: 5, recoveryCodes: 3, passwordRecovery: 5, securityRead: 60, orderWrite: 20, adminOrderWrite: 20, adminPaymentWrite: 20, adminPayoutRead: 60, adminPayoutWrite: 20, adminRefundRead: 60, adminRefundWrite: 20, sellerPayoutRead: 60, adminDbStatsRead: 30, adminOrderListRead: 60, adminOrderAuditRead: 60, adminPaymentAuditRead: 60, adminAdvertisingTariffRead: 60, adminAdvertisingTariffWrite: 10, sessionRead: 60, sessionRevoke: 20, logout: 20, logoutAll: 5, logoutOthers: 5, cartWrite: 60, couponValidate: 10, shopReview: 10, shopReviewEdit: 30, shopReviewPhoto: 10, shopReviewPhotoRead: 120, shopReviewReport: 10, adminShopReviewReportRead: 60, adminShopReviewReportWrite: 30, socialPost: 20, socialEdit: 20, socialLike: 120, socialComment: 30, socialSave: 60, socialFollow: 40, socialReport: 20, socialPreferences: 30, socialPin: 30, socialBlock: 30, socialAvatar: 20, socialMessage: 60, socialMessageRead: 120, socialMessageRequest: 30, socialMessageMedia: 15, socialMessageClear: 20, socialMessageSearch: 60, socialMessagePin: 40, socialMessageDelete: 60, socialGroupCreate: 10, socialGroupMessage: 60, socialGroupMember: 20, socialGroupRead: 120, socialMessageEdit: 30, socialMessageReport: 20, sellerCouponRead: 60, sellerCouponWrite: 10, sellerShopMedia: 20, sellerShopReviewReply: 20, shopFollow: 40, adminCouponRead: 60, adminClassifiedRead: 60, adminClassifiedWrite: 30, adminShopReviewRead: 60, adminShopReviewWrite: 30, classifiedReport: 20, shopReport: 10, adminShopReportRead: 60, adminShopReportWrite: 30, productQuestion: 10, sellerProductQuestionRead: 60, sellerProductQuestionWrite: 20, adminProductQuestionRead: 60, adminProductQuestionWrite: 30, shopChatRead: 60, shopChatWrite: 30, shopChatMedia: 15, sellerShopChatRead: 60, sellerShopChatWrite: 40, sellerShopChatMedia: 15, sellerQuickReplyRead: 60, sellerQuickReplyWrite: 30, shopChatReport: 10, adminShopChatReportRead: 60, adminShopChatReportWrite: 30, shopChatClear: 20, shopChatEdit: 30, shopChatDelete: 20, sellerShopChatClear: 20, sellerShopChatEdit: 30, sellerShopChatDelete: 20, sellerShopChatPin: 30 };
var clientKey = /* @__PURE__ */ __name22((request) => request.headers.get("CF-Connecting-IP") || request.headers.get("x-forwarded-for")?.split(",")[0]?.trim() || "unknown", "clientKey");
var buildSocialFtsQuery = /* @__PURE__ */ __name22((raw) => String(raw || "").split(/\s+/).filter(Boolean).map((term) => term.replace(/["*^:()\-]/g, "")).filter((term) => /[\p{L}\p{N}]/u.test(term)).slice(0, 6).map((term) => `"${term}"*`).join(" "), "buildSocialFtsQuery");
var parseSocialCursor = /* @__PURE__ */ __name22((value) => {
  const raw = String(value || "");
  if (!raw) return { createdAt: "", id: "" };
  let decoded = raw;
  try {
    decoded = decodeURIComponent(raw);
  } catch {
  }
  if (decoded.length > 100 || !/^[0-9A-Za-z: .\-]{1,32}\|[^|]{1,64}$/.test(decoded)) return null;
  const [createdAt, id] = decoded.split("|");
  return { createdAt, id };
}, "parseSocialCursor");
var blockEdgeExists = /* @__PURE__ */ __name22(async (db, a, b) => {
  if (!a || !b) return false;
  const row = await db.prepare("SELECT 1 AS x FROM user_blocks WHERE (blocker_user_id=? AND blocked_user_id=?) OR (blocker_user_id=? AND blocked_user_id=?) LIMIT 1").bind(a, b, b, a).first();
  return Boolean(row);
}, "blockEdgeExists");
var shopChatMessageView = /* @__PURE__ */ __name22((row, userId) => {
  const deleted = Boolean(row.deleted_at);
  return {
    id: row.id,
    body: deleted ? "" : String(row.body || ""),
    sender_user_id: row.sender_user_id,
    mine: row.sender_user_id === userId,
    has_media: !deleted && Number(row.has_media || 0) === 1,
    has_location: !deleted && Number(row.has_location || 0) === 1,
    lat: deleted || row.lat == null ? null : Number(row.lat),
    lng: deleted || row.lng == null ? null : Number(row.lng),
    auto_reply: !deleted && Number(row.is_auto_reply || 0) === 1,
    edited_at: deleted ? "" : row.edited_at || "",
    reply_to_id: deleted ? null : row.reply_to_id || null,
    reply: !deleted && row.reply_to_id && row.reply_sender_user_id ? {
      id: row.reply_to_id,
      body: String(row.reply_body || ""),
      mine: row.reply_sender_user_id === userId,
      has_media: Number(row.reply_has_media || 0) === 1,
      has_location: Number(row.reply_has_location || 0) === 1
    } : null,
    deleted,
    deleted_at: row.deleted_at || "",
    read_at: row.read_at || "",
    created_at: row.created_at || ""
  };
}, "shopChatMessageView");
var parseShopChatLocation = /* @__PURE__ */ __name22((rawLat, rawLng) => {
  if (rawLat === void 0 && rawLng === void 0) return { provided: false, lat: null, lng: null };
  if (rawLat === void 0 || rawLng === void 0) return { error: "invalid_location" };
  const lat = Number(rawLat), lng = Number(rawLng);
  if (!Number.isFinite(lat) || !Number.isFinite(lng) || lat < -90 || lat > 90 || lng < -180 || lng > 180) return { error: "invalid_location" };
  return { provided: true, lat, lng };
}, "parseShopChatLocation");
var shopIsClosedAt = /* @__PURE__ */ __name22((openTime, closeTime, now = /* @__PURE__ */ new Date()) => {
  const matchOpen = String(openTime || "").match(/^([01]\d|2[0-3]):([0-5]\d)$/);
  const matchClose = String(closeTime || "").match(/^([01]\d|2[0-3]):([0-5]\d)$/);
  if (!matchOpen || !matchClose) return false;
  const start = Number(matchOpen[1]) * 60 + Number(matchOpen[2]);
  const end = Number(matchClose[1]) * 60 + Number(matchClose[2]);
  if (start === end) return false;
  let hour = 0, minute = 0;
  try {
    const parts = new Intl.DateTimeFormat("en-GB", { timeZone: "Asia/Tehran", hour: "2-digit", minute: "2-digit", hour12: false }).formatToParts(now);
    hour = Number(parts.find((part) => part.type === "hour")?.value || 0);
    minute = Number(parts.find((part) => part.type === "minute")?.value || 0);
  } catch {
    return false;
  }
  const mins = hour * 60 + minute;
  return start < end ? mins < start || mins >= end : mins < start && mins >= end;
}, "shopIsClosedAt");
var rateLimit = /* @__PURE__ */ __name22((request, bucket, limit, requestId = "") => {
  const now = Date.now();
  for (const [key2, value] of rateBuckets) {
    if (now - value.start >= RATE_WINDOW_MS) rateBuckets.delete(key2);
  }
  const key = `${bucket}:${clientKey(request)}`;
  if (!rateBuckets.has(key) && rateBuckets.size >= MAX_RATE_BUCKETS) {
    const oldest = rateBuckets.keys().next().value;
    if (oldest !== void 0) rateBuckets.delete(oldest);
  }
  const current = rateBuckets.get(key);
  if (!current || now - current.start >= RATE_WINDOW_MS) {
    rateBuckets.set(key, { start: now, count: 1 });
    return null;
  }
  current.count += 1;
  if (current.count > limit) {
    const retryAfter = Math.max(1, Math.ceil((RATE_WINDOW_MS - (now - current.start)) / 1e3));
    return jsonResponse({ ok: false, error: "rate_limited" }, 429, { "Retry-After": String(retryAfter), ...requestId ? { "X-Request-ID": requestId } : {} });
  }
  return null;
}, "rateLimit");
var authRateLimit = /* @__PURE__ */ __name22(async (env, request, bucket, phone, ipLimit, phoneLimit, requestId = "") => {
  if (!env?.DB || typeof env.DB.prepare !== "function" || String(env.CURSOR_SECRET || "").length < 32) {
    return jsonResponse({ ok: false, error: "authentication_rate_limit_unavailable" }, 503, requestId ? { "X-Request-ID": requestId } : {});
  }
  const now = Math.floor(Date.now() / 1e3);
  const windowStart = Math.floor(now / 60) * 60;
  const expiresAt = windowStart + 180;
  const ip = request.headers.get("CF-Connecting-IP") || request.headers.get("x-forwarded-for")?.split(",")[0]?.trim() || "unknown";
  const checks = [
    { scope: "ip", value: ip, limit: ipLimit },
    { scope: "phone", value: String(phone || "").trim(), limit: phoneLimit }
  ];
  let failureStage = "expired_row_cleanup";
  try {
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
    failureStage = "counter_upsert";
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
      if (!row) return jsonResponse({ ok: false, error: "authentication_rate_limit_unavailable" }, 503, requestId ? { "X-Request-ID": requestId } : {});
      if (Number(row.request_count) > check.limit) {
        const retryAfter = Math.max(1, Number(row.window_start) + 60 - now);
        return jsonResponse({ ok: false, error: "rate_limited" }, 429, { "Retry-After": String(retryAfter), ...requestId ? { "X-Request-ID": requestId } : {} });
      }
    }
  } catch (error) {
    const errorName = /^[A-Za-z][A-Za-z0-9]{0,40}$/.test(String(error?.name || "")) ? String(error.name) : "Error";
    console.error(JSON.stringify({
      event: "auth_rate_limit_failed",
      request_id: requestId,
      stage: failureStage,
      error_name: errorName
    }));
    return jsonResponse({ ok: false, error: "authentication_rate_limit_unavailable" }, 503, requestId ? { "X-Request-ID": requestId } : {});
  }
  return null;
}, "authRateLimit");
var utf8ByteLength = /* @__PURE__ */ __name22((value) => new TextEncoder().encode(String(value ?? "")).byteLength, "utf8ByteLength");
var bookingDatePattern = /^\d{4}-\d{2}-\d{2}$/;
var bookingTimePattern = /^(?:[01]\d|2[0-3]):[0-5]\d$/;
var validBookingDate = /* @__PURE__ */ __name22((value) => {
  const text = String(value || "").trim();
  if (!bookingDatePattern.test(text)) return false;
  const date = /* @__PURE__ */ new Date(text + "T00:00:00Z");
  if (Number.isNaN(date.getTime()) || date.toISOString().slice(0, 10) !== text) return false;
  const today = /* @__PURE__ */ new Date();
  today.setUTCHours(0, 0, 0, 0);
  return date.getTime() >= today.getTime();
}, "validBookingDate");
var validBookingTime = /* @__PURE__ */ __name22((value) => bookingTimePattern.test(String(value || "").trim()), "validBookingTime");
var SERVICE_TYPES = ["appointment", "session", "stay", "package", "project"];
var validServiceType = /* @__PURE__ */ __name22((value) => SERVICE_TYPES.includes(String(value || "appointment")), "validServiceType");
var parseServiceDetails = /* @__PURE__ */ __name22((value) => {
  if (value === void 0 || value === null || value === "") return {};
  let raw = value;
  if (typeof value === "string") {
    try {
      raw = JSON.parse(value);
    } catch {
      return null;
    }
  }
  if (!raw || typeof raw !== "object" || Array.isArray(raw)) return null;
  const keys = Object.keys(raw);
  if (keys.length > 30) return null;
  const out = {};
  for (const key of keys) {
    if (!/^[a-z0-9_]{1,40}$/.test(key)) return null;
    const item = raw[key];
    if (typeof item === "string") {
      if (utf8ByteLength(item) > 500) return null;
      out[key] = item.trim();
    } else if (typeof item === "number" && Number.isFinite(item)) {
      out[key] = item;
    } else if (typeof item === "boolean") {
      out[key] = item;
    } else {
      return null;
    }
  }
  if (utf8ByteLength(JSON.stringify(out)) > 4096) return null;
  return out;
}, "parseServiceDetails");
var bookingNights = /* @__PURE__ */ __name22((start, end) => Math.round((Date.parse(String(end) + "T00:00:00Z") - Date.parse(String(start) + "T00:00:00Z")) / 864e5), "bookingNights");
var validCalendarDate = /* @__PURE__ */ __name22((value) => {
  const text = String(value || "").trim();
  if (!bookingDatePattern.test(text)) return false;
  const date = /* @__PURE__ */ new Date(text + "T00:00:00Z");
  return !Number.isNaN(date.getTime()) && date.toISOString().slice(0, 10) === text;
}, "validCalendarDate");
var eachNight = /* @__PURE__ */ __name22((start, end) => {
  const out = [];
  const cursor = /* @__PURE__ */ new Date(String(start) + "T00:00:00Z");
  const last = /* @__PURE__ */ new Date(String(end) + "T00:00:00Z");
  while (cursor < last && out.length < 366) {
    out.push(cursor.toISOString().slice(0, 10));
    cursor.setUTCDate(cursor.getUTCDate() + 1);
  }
  return out;
}, "eachNight");
var eachDateInclusive = /* @__PURE__ */ __name22((start, end) => {
  const out = [];
  const cursor = /* @__PURE__ */ new Date(String(start) + "T00:00:00Z");
  const last = /* @__PURE__ */ new Date(String(end) + "T00:00:00Z");
  while (cursor <= last && out.length < 366) {
    out.push(cursor.toISOString().slice(0, 10));
    cursor.setUTCDate(cursor.getUTCDate() + 1);
  }
  return out;
}, "eachDateInclusive");
var jsonBody = /* @__PURE__ */ __name22(async (request, maxBytes = 16 * 1024) => {
  const contentLengthHeader = request.headers.get("Content-Length");
  if (contentLengthHeader !== null && (!/^\d+$/.test(contentLengthHeader.trim()) || Number(contentLengthHeader) > maxBytes)) {
    throw Object.assign(new Error("body_too_large"), { code: "body_too_large" });
  }
  const raw = await request.text();
  if (!raw) throw Object.assign(new Error("invalid_json"), { code: "invalid_json" });
  if (utf8ByteLength(raw) > maxBytes) throw Object.assign(new Error("body_too_large"), { code: "body_too_large" });
  let parsed;
  try {
    parsed = JSON.parse(raw);
  } catch {
    throw Object.assign(new Error("invalid_json"), { code: "invalid_json" });
  }
  if (!parsed || Array.isArray(parsed) || typeof parsed !== "object") {
    throw Object.assign(new Error("invalid_json"), { code: "invalid_json" });
  }
  return parsed;
}, "jsonBody");
var PAGE_SIGNATURE_CACHE = "";
var PAGE_SIGNATURE_TRIED = false;
var pageSignature = /* @__PURE__ */ __name22(async (env, request) => {
  if (PAGE_SIGNATURE_TRIED) return PAGE_SIGNATURE_CACHE;
  PAGE_SIGNATURE_TRIED = true;
  try {
    const assetUrl = new URL(`/index.html?v=${RELEASE_VERSION}`, request.url).toString();
    const response = await env.ASSETS.fetch(new Request(assetUrl, { headers: { Accept: "text/html" } }));
    if (!response.ok) return "";
    const html = await response.text();
    const parts = [];
    const block = /<script(?![^>]*\bsrc=)[^>]*>([\s\S]*?)<\/script>/g;
    let match;
    while ((match = block.exec(html)) !== null) parts.push(match[1]);
    const digest = await crypto.subtle.digest("SHA-256", new TextEncoder().encode(parts.join("\0")));
    PAGE_SIGNATURE_CACHE = Array.from(new Uint8Array(digest)).slice(0, 6).map((b) => b.toString(16).padStart(2, "0")).join("");
  } catch {
    PAGE_SIGNATURE_CACHE = "";
  }
  return PAGE_SIGNATURE_CACHE;
}, "pageSignature");
var parseBody = /* @__PURE__ */ __name22(async (request, maxBytes) => {
  try {
    return { body: await jsonBody(request, maxBytes) };
  } catch (error) {
    return { error };
  }
}, "parseBody");
var requireJsonContentType = /* @__PURE__ */ __name22((request) => {
  const type = request.headers.get("Content-Type") || "";
  return type.toLowerCase().startsWith("application/json");
}, "requireJsonContentType");
async function notifySocial(env, { userId, actorUserId, kind, postId = null, commentId = null, shopId = null, productId = null, note = null }) {
  if (!userId || !actorUserId || userId === actorUserId) return false;
  try {
    const blocked = await env.DB.prepare("SELECT 1 AS x FROM user_blocks WHERE (blocker_user_id=? AND blocked_user_id=?) OR (blocker_user_id=? AND blocked_user_id=?) LIMIT 1").bind(userId, actorUserId, actorUserId, userId).first();
    if (blocked) return false;
    const muted = await env.DB.prepare("SELECT 1 AS x FROM notification_mutes WHERE user_id=? AND kind=?").bind(userId, kind).first();
    if (muted) return false;
    const result = await env.DB.prepare(
      "INSERT INTO notifications (id,user_id,actor_user_id,kind,post_id,comment_id,shop_id,product_id,note) SELECT ?,?,?,?,?,?,?,?,? WHERE NOT EXISTS (SELECT 1 FROM notifications WHERE user_id=? AND actor_user_id=? AND kind=? AND COALESCE(post_id,'')=COALESCE(?,'') AND COALESCE(comment_id,'')=COALESCE(?,'') AND COALESCE(shop_id,'')=COALESCE(?,'') AND COALESCE(product_id,'')=COALESCE(?,'') AND COALESCE(note,'')=COALESCE(?,'') AND is_read=0)"
    ).bind(crypto.randomUUID(), userId, actorUserId, kind, postId, commentId, shopId, productId, note, userId, actorUserId, kind, postId, commentId, shopId, productId, note).run();
    return Number(result?.meta?.changes || 0) === 1;
  } catch {
    return false;
  }
}
__name(notifySocial, "notifySocial");
__name2(notifySocial, "notifySocial");
__name22(notifySocial, "notifySocial");
async function notifyModeration(env, { userId, adminId, postId, note }) {
  return notifySocial(env, { userId, actorUserId: adminId, kind: "moderation", postId, note });
}
__name(notifyModeration, "notifyModeration");
__name2(notifyModeration, "notifyModeration");
__name22(notifyModeration, "notifyModeration");
async function notifyMentions(env, { actorUserId, postId = null, commentId = null, content }) {
  try {
    const tokens = [...String(content || "").matchAll(/@([A-Za-z0-9_.-]{3,40})/g)].map((m) => m[1]);
    const unique = [...new Set(tokens)].filter((id) => id !== actorUserId).slice(0, 5);
    let sent = 0;
    for (const id of unique) {
      const exists = await env.DB.prepare("SELECT 1 AS x FROM users WHERE id=? AND status='active'").bind(id).first();
      if (exists && await notifySocial(env, { userId: id, actorUserId, kind: "mention", postId, commentId })) sent += 1;
    }
    return sent;
  } catch {
    return 0;
  }
}
__name(notifyMentions, "notifyMentions");
__name2(notifyMentions, "notifyMentions");
__name22(notifyMentions, "notifyMentions");
var releaseOrderPayoutStatements = async function(env, orderId) {
  const rows = await env.DB.prepare(
    `SELECT DISTINCT payout_id FROM seller_payout_items
     WHERE order_id=? AND payout_id IN (SELECT id FROM seller_payouts WHERE status='pending')`
  ).bind(orderId).all();
  const payoutIds = (rows.results || []).map((row) => row.payout_id);
  const statements = [
    env.DB.prepare(
      "DELETE FROM seller_payout_items WHERE order_id=? AND payout_id IN (SELECT id FROM seller_payouts WHERE status='pending')"
    ).bind(orderId)
  ];
  for (const payoutId of payoutIds) {
    statements.push(env.DB.prepare(
      `UPDATE seller_payouts SET
         gross_amount=COALESCE((SELECT SUM(gross_amount) FROM seller_payout_items WHERE payout_id=?),0),
         commission_amount=COALESCE((SELECT SUM(commission_amount) FROM seller_payout_items WHERE payout_id=?),0),
         net_amount=COALESCE((SELECT SUM(net_amount) FROM seller_payout_items WHERE payout_id=?),0),
         item_count=(SELECT COUNT(*) FROM seller_payout_items WHERE payout_id=?)
       WHERE id=? AND status='pending'`
    ).bind(payoutId, payoutId, payoutId, payoutId, payoutId));
    statements.push(env.DB.prepare(
      "UPDATE seller_payouts SET status='canceled', canceled_at=CURRENT_TIMESTAMP WHERE id=? AND status='pending' AND item_count=0"
    ).bind(payoutId));
  }
  return statements;
};

var index_default = {
  async scheduled(event, env) {
    const startedAt = Date.now();
    const scheduledTime = Number(event?.scheduledTime) || Date.now();
    try {
      const result = await runGuardian(env, { scheduledTime, cleanupSecurityAudit: dailyMaintenance });
      console.log(JSON.stringify({
        event: "guardian",
        ok: true,
        job: result.job,
        status: result.status,
        ...result.deleted !== void 0 ? { deleted: result.deleted } : {},
        ...result.scanned !== void 0 ? { scanned: result.scanned, alerted: result.alerted } : {},
        duration_ms: Date.now() - startedAt
      }));
    } catch (error) {
      const errorCode = error && typeof error === "object" && typeof error.code === "string" && /^[a-z0-9_]{1,64}$/.test(error.code) ? error.code : "guardian_failed";
      console.error(JSON.stringify({ event: "guardian", ok: false, error: errorCode, duration_ms: Date.now() - startedAt }));
      throw error;
    }
  },
  async fetch(request, env) {
    const url = new URL(request.url);
    const configError = configurationError(env);
    const suppliedRequestId = request.headers.get("X-Request-ID") || "";
    const requestId = validRequestId(suppliedRequestId) ? suppliedRequestId : makeRequestId();
    const respond = /* @__PURE__ */ __name22((body, status = 200, extra = {}) => {
      const headers = corsHeaders(request, env, { "X-Request-ID": requestId, ...extra });
      return Response.json(body, { status, headers });
    }, "respond");
    const methodNotAllowed = /* @__PURE__ */ __name22((allow) => respond({ ok: false, error: "method_not_allowed" }, 405, { Allow: allow }), "methodNotAllowed");
    if ((url.pathname === "/" || url.pathname === "/index.html") && (request.method === "GET" || request.method === "HEAD")) {
      if (!env.ASSETS || typeof env.ASSETS.fetch !== "function") return respond({ ok: false, error: "asset_not_available" }, 503);
      const assetUrl = new URL(`/index.html?v=${RELEASE_VERSION}`, request.url).toString();
      const asset = await env.ASSETS.fetch(new Request(assetUrl, { headers: { Accept: "text/html" } }));
      if (!asset.ok) return respond({ ok: false, error: "asset_not_found" }, 404);
      const headers = new Headers(asset.headers);
      headers.set("Content-Type", "text/html; charset=utf-8");
      headers.set("Cache-Control", "no-store, no-cache, must-revalidate");
      headers.set("CDN-Cache-Control", "no-store");
      headers.set("Cloudflare-CDN-Cache-Control", "no-store");
      headers.set("X-Request-ID", requestId);
      return new Response(request.method === "HEAD" ? null : asset.body, { status: 200, headers });
    }
    if ((url.pathname === "/manifest.json" || url.pathname === "/sw.js") && (request.method === "GET" || request.method === "HEAD")) {
      if (!env.ASSETS || typeof env.ASSETS.fetch !== "function") return respond({ ok: false, error: "asset_not_available" }, 503);
      const asset = await env.ASSETS.fetch(request);
      if (!asset.ok) return respond({ ok: false, error: "asset_not_found" }, 404);
      const headers = new Headers(asset.headers);
      headers.set("Content-Type", url.pathname === "/manifest.json" ? "application/manifest+json; charset=utf-8" : "application/javascript; charset=utf-8");
      headers.set("Cache-Control", "no-cache");
      headers.set("X-Request-ID", requestId);
      return new Response(request.method === "HEAD" ? null : asset.body, { status: 200, headers });
    }
    if (url.pathname === "/social" || url.pathname === "/social/") {
      if (request.method !== "GET" && request.method !== "HEAD") return methodNotAllowed("GET, HEAD");
      return new Response(null, { status: 308, headers: apiHeaders({ Location: "/#social", "Cache-Control": "public, max-age=3600", "X-Request-ID": requestId }) });
    }
    if (configError && !((url.pathname === "/api/health" || url.pathname === "/api/version" || url.pathname === "/api/health/config" || url.pathname === "/api/db/stats") && (request.method === "GET" || request.method === "HEAD" || request.method === "OPTIONS"))) {
      return respond({ ok: false, error: "configuration_not_ready" }, 503);
    }
    try {
      const monitoringResponse = await handleMonitoringRoutes(request, env, {
        respond,
        getSessionUser,
        requestId,
        rateLimit,
        limit: 30
      });
      if (monitoringResponse) return monitoringResponse;
      if (["POST", "PUT", "PATCH", "DELETE"].includes(request.method) && hasValidSessionCookie(request) && !isSameOriginCookieMutation(request)) {
        return respond({ ok: false, error: "csrf_origin_rejected" }, 403);
      }
      if (url.pathname.startsWith("/api/auth/") && request.method === "OPTIONS") {
        return corsPreflight(request, env, "GET, POST, OPTIONS", "Content-Type, Authorization, Idempotency-Key", requestId);
      }
      if (url.pathname === "/api/auth/register" && request.method === "POST") {
        const limited = rateLimit(request, "register", RATE_LIMITS.register, requestId);
        if (limited) return limited;
        if (!requireJsonContentType(request)) return respond({ ok: false, error: "content_type_required" }, 415);
        if (!env.DB || typeof env.DB.prepare !== "function") return respond({ ok: false, error: "database_not_configured" }, 503);
        let body;
        const parsed = await parseBody(request, 8 * 1024);
        if (parsed.error) return respond({ ok: false, error: parsed.error.code || "invalid_json" }, parsed.error.code === "body_too_large" ? 413 : 400);
        body = parsed.body;
        const phone = normalizePhone(body?.phone);
        const password = String(body?.password || "");
        if (utf8ByteLength(phone) > 32 || !validPhone(phone)) return respond({ ok: false, error: "invalid_phone" }, 400);
        if (utf8ByteLength(password) > 128 || password.length < 8 || password.length > 128) return respond({ ok: false, error: "invalid_password" }, 400);
        if (isReservedPhone(env, phone) && !mayClaimReservedPhone(env, body?.claim_code)) {
          return respond({ ok: false, error: "phone_reserved", hint: "owner_claim_code_required" }, 403);
        }
        const durableLimit = await authRateLimit(env, request, "register", phone, RATE_LIMITS.register, RATE_LIMITS.register, requestId);
        if (durableLimit) return durableLimit;
        let registerFailureStage = "existing_user_lookup";
        try {
          const existing = await findUsersByPhone(env.DB, phone, "id");
          if (existing.length) return respond({ ok: false, error: "phone_already_registered" }, 409);
          const userId = crypto.randomUUID();
          registerFailureStage = "password_hash";
          const passwordHash = await hashPassword(password);
          registerFailureStage = "expired_session_cleanup";
          await cleanupExpiredSessions(env);
          const token = randomHex(32);
          registerFailureStage = "session_token_hash";
          const tokenHash = await hashToken(token);
          const sessionId = crypto.randomUUID();
          registerFailureStage = "atomic_user_session_audit_batch";
          await env.DB.batch([
            env.DB.prepare(`INSERT INTO users (id, phone, role, password_hash, status) VALUES (?, ?, 'customer', ?, 'active')`).bind(userId, phone, passwordHash),
            env.DB.prepare(`INSERT INTO sessions (id, user_id, token_hash, expires_at) VALUES (?, ?, ?, datetime('now', '+30 days'))`).bind(sessionId, userId, tokenHash),
            env.DB.prepare(`INSERT INTO security_audit (id, user_id, event, request_id, session_id) VALUES (?, ?, ?, ?, ?)`).bind(crypto.randomUUID(), userId, "login_success", requestId, sessionId)
          ]);
          registerFailureStage = "registration_response";
          return respond(authResponsePayload(request, { ok: true, token, expires_in: 2592e3, user: { id: userId, phone, role: "customer" } }), 201, { "Set-Cookie": sessionCookie(token) });
        } catch (error) {
          const errorName = /^[A-Za-z][A-Za-z0-9]{0,40}$/.test(String(error?.name || "")) ? String(error.name) : "Error";
          const cryptoOperation = ["import_key", "derive_bits"].includes(error?.passwordCryptoOperation) ? error.passwordCryptoOperation : null;
          console.error(JSON.stringify({
            event: "auth_register_failed",
            request_id: requestId,
            stage: registerFailureStage,
            error_name: errorName,
            ...cryptoOperation ? { crypto_operation: cryptoOperation } : {},
            ...error?.runtimeErrorName ? { runtime_error_name: error.runtimeErrorName } : {}
          }));
          if (error?.passwordHashError) return respond({ ok: false, error: "password_hash_unsupported" }, 500);
          return respond({ ok: false, error: "database_query_failed" }, 503);
        }
      }
      if (url.pathname === "/api/auth/login" && request.method === "POST") {
        const limited = rateLimit(request, "login", RATE_LIMITS.login, requestId);
        if (limited) return limited;
        if (!requireJsonContentType(request)) return respond({ ok: false, error: "content_type_required" }, 415);
        if (!env.DB || typeof env.DB.prepare !== "function") return respond({ ok: false, error: "database_not_configured" }, 503);
        let body;
        const parsed = await parseBody(request, 8 * 1024);
        if (parsed.error) return respond({ ok: false, error: parsed.error.code || "invalid_json" }, parsed.error.code === "body_too_large" ? 413 : 400);
        body = parsed.body;
        const phone = normalizePhone(body?.phone);
        const password = String(body?.password || "");
        if (utf8ByteLength(phone) > 32 || !validPhone(phone) || utf8ByteLength(password) > 128 || !password) return respond({ ok: false, error: "invalid_credentials" }, 401);
        const durableLimit = await authRateLimit(env, request, "login", phone, RATE_LIMITS.login, 5, requestId);
        if (durableLimit) return durableLimit;
        let loginFailureStage = "user_lookup";
        try {
          const matchingUsers = await findUsersByPhone(env.DB, phone);
          let user = null;
          loginFailureStage = "password_verification";
          for (const candidate of matchingUsers) {
            if (candidate.status === "active" && await verifyPassword(password, candidate.password_hash)) {
              user = candidate;
              break;
            }
          }
          if (!user) return respond({ ok: false, error: "invalid_credentials" }, 401);
          if (needsRehash(parsePasswordHash(user.password_hash))) {
            try {
              const upgradedHash = await hashPassword(password);
              await env.DB.prepare("UPDATE users SET password_hash = ? WHERE id = ?").bind(upgradedHash, user.id).run();
            } catch (error) {
              const errorName = /^[A-Za-z][A-Za-z0-9]{0,40}$/.test(String(error?.name || "")) ? String(error.name) : "Error";
              console.error(JSON.stringify({ event: "password_rehash_failed", request_id: requestId, error_name: errorName }));
            }
          }
          loginFailureStage = "expired_session_cleanup";
          await cleanupExpiredSessions(env);
          const token = randomHex(32);
          loginFailureStage = "session_token_hash";
          const tokenHash = await hashToken(token);
          const sessionId = crypto.randomUUID();
          loginFailureStage = "session_and_audit_batch";
          await env.DB.batch([
            env.DB.prepare(
              `INSERT INTO sessions (id, user_id, token_hash, expires_at) VALUES (?, ?, ?, datetime('now', '+30 days'))`
            ).bind(sessionId, user.id, tokenHash),
            env.DB.prepare(
              `INSERT INTO security_audit (id, user_id, event, request_id, session_id) VALUES (?, ?, ?, ?, ?)`
            ).bind(crypto.randomUUID(), user.id, "login_success", requestId, sessionId)
          ]);
          loginFailureStage = "login_response";
          return respond(authResponsePayload(request, { ok: true, token, expires_in: 2592e3, user: { id: user.id, phone: user.phone, role: user.role, shop_enabled: Number(user.shop_enabled || 0) } }), 200, { "Set-Cookie": sessionCookie(token) });
        } catch (error) {
          const errorName = /^[A-Za-z][A-Za-z0-9]{0,40}$/.test(String(error?.name || "")) ? String(error.name) : "Error";
          console.error(JSON.stringify({ event: "auth_login_failed", request_id: requestId, stage: loginFailureStage, error_name: errorName }));
          if (error?.passwordHashError) return respond({ ok: false, error: "password_hash_unsupported" }, 500);
          return respond({ ok: false, error: "database_query_failed" }, 503);
        }
      }
      if (url.pathname === "/api/auth/change-password" && request.method === "POST") {
        const limited = rateLimit(request, "changePassword", RATE_LIMITS.changePassword, requestId);
        if (limited) return limited;
        if (!requireJsonContentType(request)) return respond({ ok: false, error: "content_type_required" }, 415);
        if (!env.DB || typeof env.DB.prepare !== "function" || typeof env.DB.batch !== "function") return respond({ ok: false, error: "database_not_configured" }, 503);
        const token = authTokenFromRequest(request);
        if (!token) return respond({ ok: false, error: "unauthorized" }, 401);
        const parsed = await parseBody(request, 8 * 1024);
        if (parsed.error) return respond({ ok: false, error: parsed.error.code || "invalid_json" }, parsed.error.code === "body_too_large" ? 413 : 400);
        const currentPassword = String(parsed.body?.current_password || "");
        const newPassword = String(parsed.body?.new_password || "");
        if (utf8ByteLength(currentPassword) > 128 || utf8ByteLength(newPassword) > 128 || newPassword.length < 8 || newPassword.length > 128 || !currentPassword) {
          return respond({ ok: false, error: "invalid_password" }, 400);
        }
        try {
          const user = await getSessionUser(request, env);
          if (!user) return respond({ ok: false, error: "unauthorized" }, 401);
          const account = await env.DB.prepare("SELECT password_hash FROM users WHERE id = ? AND status = 'active' LIMIT 1").bind(user.id).first();
          if (!account || !await verifyPassword(currentPassword, account.password_hash)) return respond({ ok: false, error: "invalid_current_password" }, 401);
          if (await verifyPassword(newPassword, account.password_hash)) return respond({ ok: false, error: "password_reuse" }, 400);
          const newPasswordHash = await hashPassword(newPassword);
          await env.DB.batch([
            env.DB.prepare("UPDATE users SET password_hash = ? WHERE id = ? AND status = 'active'").bind(newPasswordHash, user.id),
            env.DB.prepare("DELETE FROM sessions WHERE user_id = ?").bind(user.id),
            env.DB.prepare("INSERT INTO security_audit (id, user_id, event, request_id) VALUES (?, ?, ?, ?)").bind(crypto.randomUUID(), user.id, "password_changed", requestId)
          ]);
          return respond({ ok: true, sessions_revoked: true, reauthenticate: true }, 200, { "Set-Cookie": clearSessionCookie() });
        } catch (error) {
          if (error?.passwordHashError) return respond({ ok: false, error: "password_hash_unsupported" }, 500);
          return respond({ ok: false, error: "database_query_failed" }, 503);
        }
      }
      if (url.pathname === "/api/auth/recovery-codes" && request.method === "POST") {
        const limited = rateLimit(request, "recoveryCodes", RATE_LIMITS.recoveryCodes, requestId);
        if (limited) return limited;
        if (!requireJsonContentType(request)) return respond({ ok: false, error: "content_type_required" }, 415);
        if (!env.DB || typeof env.DB.prepare !== "function" || typeof env.DB.batch !== "function" || String(env.CURSOR_SECRET || "").length < 32) {
          return respond({ ok: false, error: "database_not_configured" }, 503);
        }
        try {
          const user = await getSessionUser(request, env);
          if (!user) return respond({ ok: false, error: "unauthorized" }, 401);
          const durableLimit = await authRateLimit(env, request, "recovery_codes", user.phone, 3, 3, requestId);
          if (durableLimit) return durableLimit;
          const codes = await createRecoveryCodeSet(env.CURSOR_SECRET, user.id);
          const statements = [
            env.DB.prepare("DELETE FROM password_recovery_codes WHERE user_id = ?").bind(user.id),
            ...codes.map(({ codeHash }) => env.DB.prepare(
              "INSERT INTO password_recovery_codes (id, user_id, code_hash) VALUES (?, ?, ?)"
            ).bind(crypto.randomUUID(), user.id, codeHash))
          ];
          await env.DB.batch(statements);
          return respond({ ok: true, count: codes.length, recovery_codes: codes.map(({ code }) => code), shown_once: true }, 200, { "Cache-Control": "no-store" });
        } catch {
          return respond({ ok: false, error: "database_query_failed" }, 503);
        }
      }
      if (url.pathname === "/api/auth/forgot-password" && request.method === "POST") {
        const limited = rateLimit(request, "passwordRecovery", RATE_LIMITS.passwordRecovery, requestId);
        if (limited) return limited;
        if (!requireJsonContentType(request)) return respond({ ok: false, error: "content_type_required" }, 415);
        if (!env.DB || typeof env.DB.prepare !== "function" || typeof env.DB.batch !== "function" || String(env.CURSOR_SECRET || "").length < 32) {
          return respond({ ok: false, error: "database_not_configured" }, 503);
        }
        const parsed = await parseBody(request, 8 * 1024);
        if (parsed.error) return respond({ ok: false, error: parsed.error.code || "invalid_json" }, parsed.error.code === "body_too_large" ? 413 : 400);
        const phone = normalizePhone(parsed.body?.phone);
        const recoveryCode = normalizeRecoveryCode(parsed.body?.recovery_code);
        const newPassword = String(parsed.body?.new_password || "");
        if (utf8ByteLength(phone) > 32 || !validPhone(phone) || !/^[0-9a-f]{32}$/.test(recoveryCode) || utf8ByteLength(newPassword) > 128 || newPassword.length < 8 || newPassword.length > 128) {
          return respond({ ok: false, error: "invalid_recovery_details" }, 400);
        }
        const durableLimit = await authRateLimit(env, request, "password_recovery", phone, 5, 5, requestId);
        if (durableLimit) return durableLimit;
        try {
          const matchingUsers = await findUsersByPhone(env.DB, phone, "id");
          let user = null;
          let codeHash = "";
          for (const candidate of matchingUsers) {
            const candidateHash = await recoveryCodeDigest(env.CURSOR_SECRET, candidate.id, recoveryCode);
            const matchingCode = await env.DB.prepare(
              "SELECT id FROM password_recovery_codes WHERE user_id = ? AND code_hash = ? AND used_at IS NULL AND redemption_id IS NULL LIMIT 1"
            ).bind(candidate.id, candidateHash).first();
            if (matchingCode) {
              user = candidate;
              codeHash = candidateHash;
              break;
            }
          }
          const userId = user?.id || "unknown-account";
          if (!codeHash) codeHash = await recoveryCodeDigest(env.CURSOR_SECRET, userId, recoveryCode);
          const newPasswordHash = await hashPassword(newPassword);
          const replacementCodes = user ? await createRecoveryCodeSet(env.CURSOR_SECRET, user.id) : [];
          const redemptionId = crypto.randomUUID();
          const statements = [
            env.DB.prepare(
              "UPDATE password_recovery_codes SET redemption_id = ? WHERE user_id = ? AND code_hash = ? AND used_at IS NULL AND redemption_id IS NULL"
            ).bind(redemptionId, userId, codeHash),
            env.DB.prepare(
              "UPDATE users SET password_hash = ? WHERE id = ? AND status = 'active' AND EXISTS (SELECT 1 FROM password_recovery_codes WHERE user_id = ? AND code_hash = ? AND redemption_id = ?)"
            ).bind(newPasswordHash, userId, userId, codeHash, redemptionId),
            env.DB.prepare(
              "UPDATE password_recovery_codes SET used_at = CURRENT_TIMESTAMP WHERE user_id = ? AND redemption_id = ? AND used_at IS NULL"
            ).bind(userId, redemptionId),
            env.DB.prepare(
              "DELETE FROM sessions WHERE user_id = ? AND EXISTS (SELECT 1 FROM password_recovery_codes WHERE user_id = ? AND redemption_id = ? AND used_at IS NOT NULL)"
            ).bind(userId, userId, redemptionId),
            env.DB.prepare(
              "DELETE FROM password_recovery_codes WHERE user_id = ? AND redemption_id IS NULL AND EXISTS (SELECT 1 FROM password_recovery_codes WHERE user_id = ? AND redemption_id = ? AND used_at IS NOT NULL)"
            ).bind(userId, userId, redemptionId),
            ...replacementCodes.map(({ codeHash: replacementHash }) => env.DB.prepare(
              "INSERT INTO password_recovery_codes (id, user_id, code_hash) SELECT ?, ?, ? WHERE EXISTS (SELECT 1 FROM password_recovery_codes WHERE user_id = ? AND redemption_id = ? AND used_at IS NOT NULL)"
            ).bind(crypto.randomUUID(), userId, replacementHash, userId, redemptionId)),
            env.DB.prepare(
              "INSERT INTO security_audit (id, user_id, event, request_id) SELECT ?, ?, 'password_changed', ? WHERE EXISTS (SELECT 1 FROM password_recovery_codes WHERE user_id = ? AND redemption_id = ? AND used_at IS NOT NULL)"
            ).bind(crypto.randomUUID(), userId, requestId, userId, redemptionId),
            env.DB.prepare(
              "DELETE FROM password_recovery_codes WHERE user_id = ? AND redemption_id = ?"
            ).bind(userId, redemptionId)
          ];
          await env.DB.batch(statements);
          const updated = user ? await env.DB.prepare("SELECT password_hash FROM users WHERE id = ? LIMIT 1").bind(user.id).first() : null;
          if (!updated || updated.password_hash !== newPasswordHash) {
            return respond({ ok: false, error: "invalid_recovery_details" }, 401);
          }
          return respond({
            ok: true,
            password_reset: true,
            sessions_revoked: true,
            recovery_codes: replacementCodes.map(({ code }) => code),
            shown_once: true,
            reauthenticate: true
          }, 200, { "Set-Cookie": clearSessionCookie(), "Cache-Control": "no-store" });
        } catch (error) {
          if (error?.passwordHashError) return respond({ ok: false, error: "password_hash_unsupported" }, 500);
          return respond({ ok: false, error: "database_query_failed" }, 503);
        }
      }
      if (url.pathname === "/api/auth/me" && request.method === "GET") {
        if (!env.DB || typeof env.DB.prepare !== "function") return respond({ ok: false, error: "database_not_configured" }, 503);
        try {
          const user = await getSessionUser(request, env);
          if (!user) return respond({ ok: false, error: "unauthorized" }, 401);
          return respond({ ok: true, user });
        } catch {
          return respond({ ok: false, error: "database_query_failed" }, 503);
        }
      }
      if (url.pathname === "/api/auth/logout" && request.method === "POST") {
        const limited = rateLimit(request, "logout", RATE_LIMITS.logout, requestId);
        if (limited) return limited;
        if (!env.DB || typeof env.DB.prepare !== "function") return respond({ ok: false, error: "database_not_configured" }, 503);
        const token = authTokenFromRequest(request);
        if (!token) return respond({ ok: false, error: "unauthorized" }, 401);
        try {
          const user = await getSessionUser(request, env);
          if (!user) return respond({ ok: true });
          const tokenHash = await hashToken(token);
          const currentSession = await env.DB.prepare("SELECT id FROM sessions WHERE token_hash = ? AND user_id = ? LIMIT 1").bind(tokenHash, user.id).first();
          await env.DB.batch([
            env.DB.prepare("DELETE FROM sessions WHERE token_hash = ?").bind(tokenHash),
            env.DB.prepare("INSERT INTO security_audit (id, user_id, event, request_id, session_id) VALUES (?, ?, ?, ?, ?)").bind(crypto.randomUUID(), user.id, "logout", requestId, currentSession?.id || null)
          ]);
          return respond({ ok: true }, 200, { "Set-Cookie": clearSessionCookie() });
        } catch {
          return respond({ ok: false, error: "database_query_failed" }, 503);
        }
      }
      if (url.pathname === "/api/auth/logout-all" && request.method === "POST") {
        const limited = rateLimit(request, "logoutAll", RATE_LIMITS.logoutAll, requestId);
        if (limited) return limited;
        if (!env.DB || typeof env.DB.prepare !== "function") return respond({ ok: false, error: "database_not_configured" }, 503);
        const token = authTokenFromRequest(request);
        if (!token) return respond({ ok: false, error: "unauthorized" }, 401);
        try {
          const user = await getSessionUser(request, env);
          if (!user) return respond({ ok: false, error: "unauthorized" }, 401);
          const activeSessions = await env.DB.prepare("SELECT COUNT(*) AS count FROM sessions WHERE user_id = ?").bind(user.id).first();
          const revokedSessions = Number(activeSessions?.count || 0);
          await env.DB.batch([
            env.DB.prepare("DELETE FROM sessions WHERE user_id = ?").bind(user.id),
            env.DB.prepare("INSERT INTO security_audit (id, user_id, event, request_id) VALUES (?, ?, ?, ?)").bind(crypto.randomUUID(), user.id, "logout_all", requestId)
          ]);
          return respond({ ok: true, revoked_sessions: revokedSessions }, 200, { "Set-Cookie": clearSessionCookie() });
        } catch {
          return respond({ ok: false, error: "database_query_failed" }, 503);
        }
      }
      if (url.pathname === "/api/auth/logout-others" && request.method === "POST") {
        const limited = rateLimit(request, "logoutOthers", RATE_LIMITS.logoutOthers, requestId);
        if (limited) return limited;
        if (!env.DB || typeof env.DB.prepare !== "function" || typeof env.DB.batch !== "function") return respond({ ok: false, error: "database_not_configured" }, 503);
        const token = authTokenFromRequest(request);
        if (!token) return respond({ ok: false, error: "unauthorized" }, 401);
        try {
          const user = await getSessionUser(request, env);
          if (!user) return respond({ ok: false, error: "unauthorized" }, 401);
          const tokenHash = await hashToken(token);
          const currentSession = await env.DB.prepare("SELECT id FROM sessions WHERE token_hash = ? AND user_id = ? AND expires_at > CURRENT_TIMESTAMP LIMIT 1").bind(tokenHash, user.id).first();
          if (!currentSession?.id) return respond({ ok: false, error: "unauthorized" }, 401);
          const others = await env.DB.prepare("SELECT COUNT(*) AS count FROM sessions WHERE user_id = ? AND id <> ? AND expires_at > CURRENT_TIMESTAMP").bind(user.id, currentSession.id).first();
          const revokedSessions = Number(others?.count || 0);
          await env.DB.batch([
            env.DB.prepare("DELETE FROM sessions WHERE user_id = ? AND id <> ?").bind(user.id, currentSession.id),
            env.DB.prepare("INSERT INTO security_audit (id, user_id, event, request_id, session_id) VALUES (?, ?, ?, ?, ?)").bind(crypto.randomUUID(), user.id, "logout_others", requestId, currentSession.id)
          ]);
          return respond({ ok: true, revoked_sessions: revokedSessions, current_session_preserved: true });
        } catch {
          return respond({ ok: false, error: "database_query_failed" }, 503);
        }
      }
      if (url.pathname === "/api/auth/sessions" && request.method === "GET") {
        if (!env.DB || typeof env.DB.prepare !== "function") return respond({ ok: false, error: "database_not_configured" }, 503);
        const user = await getSessionUser(request, env);
        if (!user) return respond({ ok: false, error: "unauthorized" }, 401);
        const limited = rateLimit(request, "sessionRead", RATE_LIMITS.sessionRead, requestId);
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
            id: row.id,
            created_at: row.created_at,
            expires_at: row.expires_at,
            current: Number(row.current) === 1
          })) });
        } catch {
          return respond({ ok: false, error: "database_query_failed" }, 503);
        }
      }
      if (url.pathname.startsWith("/api/auth/sessions/") && request.method === "POST") {
        if (!env.DB || typeof env.DB.prepare !== "function" || typeof env.DB.batch !== "function") return respond({ ok: false, error: "database_not_configured" }, 503);
        const user = await getSessionUser(request, env);
        if (!user) return respond({ ok: false, error: "unauthorized" }, 401);
        const limited = rateLimit(request, "sessionRevoke", RATE_LIMITS.sessionRevoke, requestId);
        if (limited) return limited;
        const sessionId = decodeURIComponent(url.pathname.slice("/api/auth/sessions/".length));
        if (!/^[0-9a-f-]{36}$/i.test(sessionId)) return respond({ ok: false, error: "invalid_session_id" }, 400);
        try {
          const target = await env.DB.prepare(
            `SELECT id FROM sessions WHERE id = ? AND user_id = ? AND expires_at > CURRENT_TIMESTAMP LIMIT 1`
          ).bind(sessionId, user.id).first();
          if (!target) return respond({ ok: false, error: "session_not_found" }, 404);
          const currentTokenHash = await hashToken(authTokenFromRequest(request));
          const current = await env.DB.prepare("SELECT id FROM sessions WHERE token_hash = ? AND user_id = ? LIMIT 1").bind(currentTokenHash, user.id).first();
          if (current?.id === sessionId) return respond({ ok: false, error: "cannot_revoke_current_session" }, 400);
          await env.DB.batch([
            env.DB.prepare("DELETE FROM sessions WHERE id = ? AND user_id = ?").bind(sessionId, user.id),
            env.DB.prepare("INSERT INTO security_audit (id, user_id, event, request_id, session_id) VALUES (?, ?, ?, ?, ?)").bind(crypto.randomUUID(), user.id, "session_revoked", requestId, sessionId)
          ]);
          return respond({ ok: true, revoked_session_id: sessionId });
        } catch {
          return respond({ ok: false, error: "database_query_failed" }, 503);
        }
      }
      if (url.pathname === "/api/auth/security-events" && request.method === "GET") {
        if (!env.DB || typeof env.DB.prepare !== "function") return respond({ ok: false, error: "database_not_configured" }, 503);
        const user = await getSessionUser(request, env);
        if (!user) return respond({ ok: false, error: "unauthorized" }, 401);
        const limited = rateLimit(request, "securityRead", RATE_LIMITS.securityRead, requestId);
        if (limited) return limited;
        const rawLimit = url.searchParams.get("limit");
        const rawOffset = url.searchParams.get("offset");
        const rawCursor = url.searchParams.get("cursor");
        const rawEvent = url.searchParams.get("event");
        const rawSessionId = url.searchParams.get("session_id");
        const rawSince = url.searchParams.get("since");
        const rawUntil = url.searchParams.get("until");
        const event = rawEvent === null || rawEvent === "" ? "" : String(rawEvent).trim();
        const sessionId = rawSessionId === null || rawSessionId === "" ? "" : String(rawSessionId).trim();
        const since = rawSince === null || rawSince === "" ? "" : normalizeSecurityAuditTime(rawSince);
        const until = rawUntil === null || rawUntil === "" ? "" : normalizeSecurityAuditTime(rawUntil);
        if (rawSince !== null && rawSince !== "" && !since || rawUntil !== null && rawUntil !== "" && !until) return respond({ ok: false, error: "invalid_time_filter" }, 400);
        if (since && until && since > until) return respond({ ok: false, error: "invalid_time_filter" }, 400);
        const securityAuditEvents = ["password_changed", "logout_all", "login_success", "logout", "session_revoked", "logout_others"];
        const eventFilters = event ? [...new Set(event.split(",").map((value) => value.trim()).filter(Boolean))] : [];
        if (eventFilters.some((value) => !securityAuditEvents.includes(value))) return respond({ ok: false, error: "invalid_event_filter" }, 400);
        if (event && eventFilters.length === 0) return respond({ ok: false, error: "invalid_event_filter" }, 400);
        if (sessionId && !/^[0-9a-f-]{36}$/i.test(sessionId)) return respond({ ok: false, error: "invalid_session_filter" }, 400);
        const normalizedEvent = eventFilters.join(",");
        const limit = rawLimit === null || rawLimit === "" ? 20 : Number(rawLimit);
        if (!Number.isInteger(limit) || limit < 1 || limit > 50) return respond({ ok: false, error: "invalid_pagination" }, 400);
        if (rawCursor && rawOffset !== null) return respond({ ok: false, error: "invalid_pagination" }, 400);
        try {
          let rows;
          let nextCursor = null;
          let nextOffset = null;
          if (rawCursor) {
            const cursor = await parseSecurityAuditCursor(env, rawCursor);
            if (!cursor || cursor.user_id !== user.id || cursor.limit !== limit || (cursor.event || "") !== normalizedEvent || (cursor.session_id || "") !== sessionId || (cursor.since || "") !== since || (cursor.until || "") !== until) return respond({ ok: false, error: "invalid_cursor" }, 400);
            const eventClause = eventFilters.length ? `AND event IN (${eventFilters.map(() => "?").join(", ")})` : "";
            const sessionClause = sessionId ? "AND session_id = ?" : "";
            const sinceClause = since ? "AND created_at >= ?" : "";
            const untilClause = until ? "AND created_at <= ?" : "";
            const binds = [user.id, ...eventFilters.length ? eventFilters : [], ...sessionId ? [sessionId] : [], ...since ? [since] : [], ...until ? [until] : [], cursor.created_at, cursor.created_at, cursor.id, limit + 1];
            rows = await env.DB.prepare(
              `SELECT id, event, request_id, session_id, created_at FROM security_audit
             WHERE user_id = ? ${eventClause} ${sessionClause} ${sinceClause} ${untilClause} AND (created_at < ? OR (created_at = ? AND id < ?))
             ORDER BY created_at DESC, id DESC LIMIT ?`
            ).bind(...binds).all();
            if ((rows.results || []).length > limit) {
              const page = rows.results.slice(0, limit);
              const last = page[page.length - 1];
              nextCursor = await makeSecurityAuditCursor(env, { v: 1, scope: "security-audit", user_id: user.id, event: normalizedEvent, session_id: sessionId, since, until, created_at: last.created_at, id: last.id, limit, exp: Math.floor(Date.now() / 1e3) + 900 });
              rows.results = page;
            }
          } else {
            const offset = rawOffset === null || rawOffset === "" ? 0 : Number(rawOffset);
            if (!Number.isInteger(offset) || offset < 0 || offset > 1e4) return respond({ ok: false, error: "invalid_pagination" }, 400);
            const eventClause = eventFilters.length ? `AND event IN (${eventFilters.map(() => "?").join(", ")})` : "";
            const sessionClause = sessionId ? "AND session_id = ?" : "";
            const sinceClause = since ? "AND created_at >= ?" : "";
            const untilClause = until ? "AND created_at <= ?" : "";
            const binds = [user.id, ...eventFilters.length ? eventFilters : [], ...sessionId ? [sessionId] : [], ...since ? [since] : [], ...until ? [until] : [], limit + 1, offset];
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
          return respond({ ok: true, items, pagination: { limit, event: normalizedEvent || null, session_id: sessionId || null, since: since || null, until: until || null, has_more: Boolean(nextCursor || nextOffset !== null), cursor: rawCursor || null, next_cursor: nextCursor, offset: rawOffset === null || rawOffset === "" ? 0 : Number(rawOffset), next_offset: nextOffset } });
        } catch {
          return respond({ ok: false, error: "database_query_failed" }, 503);
        }
      }
      if (url.pathname === "/api/admin/alert-recipient" && request.method === "OPTIONS") {
        return corsPreflight(request, env, "GET, OPTIONS", "Content-Type, Authorization", requestId);
      }
      if (url.pathname === "/api/admin/alert-recipient") {
        if (request.method !== "GET") return methodNotAllowed("GET, OPTIONS");
        let user;
        try {
          user = await getSessionUser(request, env);
        } catch {
          user = null;
        }
        const noStore = { "Cache-Control": "no-store" };
        if (!user) return respond({ ok: false, error: "unauthorized" }, 401, noStore);
        if (user.role !== "admin") return respond({ ok: false, error: "forbidden" }, 403, noStore);
        const name = String(env.ALERT_OWNER_NAME || "").trim();
        const digits = whatsappTargetDigits(env.ALERT_WHATSAPP_TO);
        if (!digits) return respond({ ok: true, configured: false, name }, 200, noStore);
        return respond({ ok: true, configured: true, name, wa_number: digits }, 200, noStore);
      }
      if (url.pathname === "/api/admin/orders" && request.method === "OPTIONS") {
        return corsPreflight(request, env, "GET, OPTIONS", "Content-Type, Authorization", requestId);
      }
      if (url.pathname === "/api/admin/orders" && request.method === "GET") {
        if (!env.DB || typeof env.DB.prepare !== "function") return respond({ ok: false, error: "database_not_configured" }, 503);
        let user;
        try {
          user = await getSessionUser(request, env);
        } catch {
          user = null;
        }
        if (!user) return respond({ ok: false, error: "unauthorized" }, 401);
        if (user.role !== "admin") return respond({ ok: false, error: "forbidden" }, 403);
        const limited = rateLimit(request, "adminOrderListRead", RATE_LIMITS.adminOrderListRead, requestId);
        if (limited) return limited;
        const rawLimit = url.searchParams.get("limit");
        const rawOffset = url.searchParams.get("offset");
        const rawCursor = url.searchParams.get("cursor");
        const rawStatus = url.searchParams.get("status");
        const status = rawStatus === null || rawStatus === "" ? "" : String(rawStatus).trim();
        if (status && !["pending", "approved", "rejected", "cancelled"].includes(status)) return respond({ ok: false, error: "invalid_order_status_filter" }, 400);
        const limit = rawLimit === null || rawLimit === "" ? 20 : Number(rawLimit);
        if (!Number.isInteger(limit) || limit < 1 || limit > 50) return respond({ ok: false, error: "invalid_pagination" }, 400);
        if (rawCursor && rawOffset !== null) return respond({ ok: false, error: "invalid_pagination" }, 400);
        try {
          let rows;
          let nextCursor = null;
          if (rawCursor) {
            const cursor = await parseAdminOrdersCursor(env, rawCursor);
            if (!cursor || cursor.status !== status || cursor.limit !== limit) return respond({ ok: false, error: "invalid_cursor" }, 400);
            const statusClause = status ? "AND o.status = ?" : "";
            const binds = status ? [status, cursor.created_at, cursor.created_at, cursor.id, limit + 1] : [cursor.created_at, cursor.created_at, cursor.id, limit + 1];
            rows = await env.DB.prepare(
              `SELECT o.id, o.customer_user_id, u.phone AS customer_phone, o.total_amount, o.status, o.created_at
             FROM orders o JOIN users u ON u.id = o.customer_user_id
             WHERE 1=1 ${statusClause}
               AND (o.created_at < ? OR (o.created_at = ? AND o.id < ?))
             ORDER BY o.created_at DESC, o.id DESC LIMIT ?`
            ).bind(...binds).all();
          } else {
            const offset2 = rawOffset === null || rawOffset === "" ? 0 : Number(rawOffset);
            if (!Number.isInteger(offset2) || offset2 < 0 || offset2 > 1e4) return respond({ ok: false, error: "invalid_pagination" }, 400);
            const statusClause = status ? "WHERE o.status = ?" : "";
            const binds = status ? [status, limit + 1, offset2] : [limit + 1, offset2];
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
            nextCursor = await makeAdminOrdersCursor(env, { v: 1, scope: "admin-orders", status, created_at: last.created_at, id: last.id, limit, exp: Math.floor(Date.now() / 1e3) + 900 });
          }
          const offset = rawOffset === null || rawOffset === "" ? 0 : Number(rawOffset);
          return respond({ ok: true, orders, pagination: { limit, status: status || null, has_more: hasMore, cursor: rawCursor || null, next_cursor: nextCursor, offset: rawCursor ? null : offset, next_offset: rawCursor ? null : hasMore ? offset + limit : null } });
        } catch {
          return respond({ ok: false, error: "database_query_failed" }, 503);
        }
      }
      if (url.pathname.startsWith("/api/admin/orders/") && request.method === "OPTIONS") {
        return corsPreflight(request, env, "GET, POST, OPTIONS", "Content-Type, Authorization", requestId);
      }
      if (url.pathname.startsWith("/api/admin/orders/") && request.method === "GET" && url.pathname.endsWith("/status-history")) {
        if (!env.DB || typeof env.DB.prepare !== "function") return respond({ ok: false, error: "database_not_configured" }, 503);
        let user;
        try {
          user = await getSessionUser(request, env);
        } catch {
          user = null;
        }
        if (!user) return respond({ ok: false, error: "unauthorized" }, 401);
        if (user.role !== "admin") return respond({ ok: false, error: "forbidden" }, 403);
        const limited = rateLimit(request, "adminOrderAuditRead", RATE_LIMITS.adminOrderAuditRead, requestId);
        if (limited) return limited;
        const orderId = url.pathname.slice("/api/admin/orders/".length, -"/status-history".length);
        if (!orderId || orderId.includes("/") || orderId.includes("%")) return respond({ ok: false, error: "invalid_order_id" }, 400);
        try {
          const order = await env.DB.prepare("SELECT id FROM orders WHERE id = ? LIMIT 1").bind(orderId).first();
          if (!order) return respond({ ok: false, error: "order_not_found" }, 404);
          const rawLimit = url.searchParams.get("limit");
          const rawOffset = url.searchParams.get("offset");
          const rawCursor = url.searchParams.get("cursor");
          const limit = rawLimit === null || rawLimit === "" ? 20 : Number(rawLimit);
          if (!Number.isInteger(limit) || limit < 1 || limit > 50) return respond({ ok: false, error: "invalid_pagination" }, 400);
          if (rawCursor && rawOffset !== null) return respond({ ok: false, error: "invalid_pagination" }, 400);
          let rows;
          let nextCursor = null;
          if (rawCursor) {
            const cursor = await parseAuditCursor(env, rawCursor);
            if (!cursor || cursor.order_id !== orderId || cursor.admin_user_id !== user.id || cursor.limit !== limit) return respond({ ok: false, error: "invalid_cursor" }, 400);
            rows = await env.DB.prepare(
              `SELECT a.id, a.order_id, a.actor_user_id, u.phone AS actor_phone, a.from_status, a.to_status, a.created_at
             FROM order_status_audit a JOIN users u ON u.id = a.actor_user_id
             WHERE a.order_id = ? AND (a.created_at > ? OR (a.created_at = ? AND a.id > ?))
             ORDER BY a.created_at ASC, a.id ASC LIMIT ?`
            ).bind(orderId, cursor.created_at, cursor.created_at, cursor.id, limit + 1).all();
          } else {
            const offset2 = rawOffset === null || rawOffset === "" ? 0 : Number(rawOffset);
            if (!Number.isInteger(offset2) || offset2 < 0 || offset2 > 1e4) return respond({ ok: false, error: "invalid_pagination" }, 400);
            rows = await env.DB.prepare(
              `SELECT a.id, a.order_id, a.actor_user_id, u.phone AS actor_phone, a.from_status, a.to_status, a.created_at
             FROM order_status_audit a JOIN users u ON u.id = a.actor_user_id
             WHERE a.order_id = ? ORDER BY a.created_at ASC, a.id ASC LIMIT ? OFFSET ?`
            ).bind(orderId, limit + 1, offset2).all();
          }
          const resultRows = rows.results || [];
          const hasMore = resultRows.length > limit;
          const history = hasMore ? resultRows.slice(0, limit) : resultRows;
          if (hasMore) {
            const last = history[history.length - 1];
            nextCursor = await makeAuditCursor(env, { v: 1, scope: "order-status-history", admin_user_id: user.id, order_id: orderId, created_at: last.created_at, id: Number(last.id), limit, exp: Math.floor(Date.now() / 1e3) + 900 });
          }
          const offset = rawOffset === null || rawOffset === "" ? 0 : Number(rawOffset);
          return respond({ ok: true, history, pagination: { limit, has_more: hasMore, cursor: rawCursor || null, next_cursor: nextCursor, offset: rawCursor ? null : offset, next_offset: rawCursor ? null : hasMore ? offset + limit : null } });
        } catch {
          return respond({ ok: false, error: "database_query_failed" }, 503);
        }
      }
      if (url.pathname.startsWith("/api/admin/orders/") && request.method === "POST" && url.pathname.endsWith("/status")) {
        if (!env.DB || typeof env.DB.prepare !== "function") return respond({ ok: false, error: "database_not_configured" }, 503);
        let user;
        try {
          user = await getSessionUser(request, env);
        } catch {
          user = null;
        }
        if (!user) return respond({ ok: false, error: "unauthorized" }, 401);
        if (user.role !== "admin") return respond({ ok: false, error: "forbidden" }, 403);
        const limited = rateLimit(request, "adminOrderWrite", RATE_LIMITS.adminOrderWrite, requestId);
        if (limited) return limited;
        const orderId = url.pathname.slice("/api/admin/orders/".length, -"/status".length);
        if (!orderId || orderId.includes("/") || orderId.includes("%")) return respond({ ok: false, error: "invalid_order_id" }, 400);
        if (!requireJsonContentType(request)) return respond({ ok: false, error: "content_type_required" }, 415);
        const parsed = await parseBody(request, 8 * 1024);
        if (parsed.error) return respond({ ok: false, error: parsed.error.code || "invalid_json" }, parsed.error.code === "body_too_large" ? 413 : 400);
        const nextStatus = String(parsed.body?.status || "").trim();
        if (!["approved", "rejected"].includes(nextStatus)) return respond({ ok: false, error: "invalid_order_status" }, 400);
        try {
          const order = await env.DB.prepare("SELECT id, total_amount, status, created_at FROM orders WHERE id = ? LIMIT 1").bind(orderId).first();
          if (!order) return respond({ ok: false, error: "order_not_found" }, 404);
          if (order.status !== "pending") return respond({ ok: false, error: "order_not_reviewable", status: order.status }, 409);
          if (typeof env.DB.batch !== "function") return respond({ ok: false, error: "database_not_configured" }, 503);
          const batchResult = await env.DB.batch([
            env.DB.prepare("UPDATE orders SET status = ? WHERE id = ? AND status = 'pending'").bind(nextStatus, orderId),
            env.DB.prepare(
              "INSERT INTO order_status_audit (order_id, actor_user_id, from_status, to_status) VALUES (?, ?, ?, ?)"
            ).bind(orderId, user.id, "pending", nextStatus)
          ]);
          if (Number(batchResult?.[0]?.meta?.changes || 0) !== 1) return respond({ ok: false, error: "order_not_reviewable" }, 409);
          const updated = await env.DB.prepare("SELECT id, total_amount, status, created_at FROM orders WHERE id = ? LIMIT 1").bind(orderId).first();
          return respond({ ok: true, order: updated });
        } catch (error) {
          const message = String(error?.message || "");
          if (message.includes("invalid_order_status_transition")) return respond({ ok: false, error: "order_status_transition_invalid" }, 409);
          return respond({ ok: false, error: "database_query_failed" }, 503);
        }
      }
      const classifiedMatch = url.pathname.match(/^\/api\/classifieds\/([^/]+)$/);
      if ((url.pathname === "/api/classifieds" || classifiedMatch) && request.method === "OPTIONS") {
        return corsPreflight(request, env, "GET, POST, PATCH, DELETE, OPTIONS", "Content-Type, Authorization", requestId);
      }
      const normalizeClassifiedInput = /* @__PURE__ */ __name22((body, current = {}) => {
        const title = String(body.title ?? current.title ?? "").trim();
        const description = String(body.description ?? current.description ?? "").trim();
        const category = String(body.category ?? current.category ?? "").trim();
        const location = String(body.location ?? current.location ?? "").trim();
        const rawPrice = body.price === void 0 ? current.price : body.price;
        const price = rawPrice === null || rawPrice === "" ? null : Number(rawPrice);
        const negotiableValue = body.is_negotiable === void 0 ? current.is_negotiable : body.is_negotiable;
        const isNegotiable = negotiableValue === true || negotiableValue === 1 ? 1 : negotiableValue === false || negotiableValue === 0 ? 0 : null;
        const rawImages = body.image_urls === void 0 ? (() => {
          try {
            return JSON.parse(current.image_urls || "[]");
          } catch {
            return [];
          }
        })() : body.image_urls;
        const images = Array.isArray(rawImages) ? rawImages : null;
        const contactPhone = String(body.contact_phone ?? current.contact_phone ?? "").trim();
        const contactValue = body.contact_visible === void 0 ? current.contact_visible : body.contact_visible;
        const contactVisible = contactValue === true || contactValue === 1 ? 1 : contactValue === false || contactValue === 0 ? 0 : null;
        const validImages = images && images.length <= 5 && images.every((value) => {
          if (typeof value !== "string" || value.length > 500) return false;
          try {
            return new URL(value).protocol === "https:";
          } catch {
            return false;
          }
        });
        if (utf8ByteLength(title) < 3 || utf8ByteLength(title) > 120 || utf8ByteLength(description) < 1 || utf8ByteLength(description) > 4e3 || utf8ByteLength(category) < 2 || utf8ByteLength(category) > 80 || utf8ByteLength(location) < 2 || utf8ByteLength(location) > 160 || price !== null && (!Number.isSafeInteger(price) || price < 0) || isNegotiable === null || contactVisible === null || contactPhone && !/^\+?[0-9 ()-]{7,20}$/.test(contactPhone) || !validImages) return null;
        return {
          title,
          description,
          category,
          location,
          price,
          is_negotiable: isNegotiable,
          image_urls: JSON.stringify(images),
          contact_phone: contactPhone || null,
          contact_visible: contactVisible
        };
      }, "normalizeClassifiedInput");
      if (url.pathname === "/api/classifieds" && request.method === "GET") {
        const limit = Number(url.searchParams.get("limit") || 20), offset = Number(url.searchParams.get("offset") || 0);
        const q = String(url.searchParams.get("q") || "").trim().slice(0, 100);
        const category = String(url.searchParams.get("category") || "").trim().slice(0, 80);
        const location = String(url.searchParams.get("location") || "").trim().slice(0, 160);
        if (!Number.isInteger(limit) || limit < 1 || limit > 50 || !Number.isInteger(offset) || offset < 0 || offset > 1e4) return respond({ ok: false, error: "invalid_pagination" }, 400);
        try {
          const rows = await env.DB.prepare("SELECT a.id,a.user_id,a.title,a.description,a.category,a.price,a.is_negotiable,a.location,a.image_urls,a.contact_phone,a.contact_visible,a.created_at,a.expires_at,CASE WHEN a.contact_visible=1 THEN a.contact_phone ELSE NULL END AS public_contact_phone FROM classified_ads a JOIN users u ON u.id=a.user_id AND u.status='active' WHERE a.status='active' AND a.expires_at>CURRENT_TIMESTAMP AND (?='' OR instr(lower(a.title || ' ' || a.description),lower(?))>0) AND (?='' OR a.category=?) AND (?='' OR instr(lower(a.location),lower(?))>0) ORDER BY a.created_at DESC,a.id DESC LIMIT ? OFFSET ?").bind(q, q, category, category, location, location, limit, offset).all();
          const ads = (rows.results || []).map((row) => ({ ...row, image_urls: (() => {
            try {
              return JSON.parse(row.image_urls || "[]");
            } catch {
              return [];
            }
          })(), contact_phone: row.public_contact_phone, contact_visible: void 0, public_contact_phone: void 0 }));
          return respond({ ok: true, ads, pagination: { limit, offset } });
        } catch {
          return respond({ ok: false, error: "database_query_failed" }, 503);
        }
      }
      if (classifiedMatch && request.method === "GET") {
        let id = "";
        try {
          id = decodeURIComponent(classifiedMatch[1]);
        } catch {
          return respond({ ok: false, error: "invalid_ad_id" }, 400);
        }
        try {
          const row = await env.DB.prepare("SELECT a.id,a.user_id,a.title,a.description,a.category,a.price,a.is_negotiable,a.location,a.image_urls,a.created_at,a.expires_at,CASE WHEN a.contact_visible=1 THEN a.contact_phone ELSE NULL END AS contact_phone FROM classified_ads a JOIN users u ON u.id=a.user_id AND u.status='active' WHERE a.id=? AND a.status='active' AND a.expires_at>CURRENT_TIMESTAMP").bind(id).first();
          if (!row) return respond({ ok: false, error: "ad_not_found" }, 404);
          row.image_urls = (() => {
            try {
              return JSON.parse(row.image_urls || "[]");
            } catch {
              return [];
            }
          })();
          return respond({ ok: true, ad: row });
        } catch {
          return respond({ ok: false, error: "database_query_failed" }, 503);
        }
      }
      if (url.pathname === "/api/classifieds" && request.method === "POST") {
        const user = await getSessionUser(request, env);
        if (!user) return respond({ ok: false, error: "unauthorized" }, 401);
        if (!requireJsonContentType(request)) return respond({ ok: false, error: "content_type_required" }, 415);
        const parsed = await parseBody(request, 12288);
        if (parsed.error) return respond({ ok: false, error: parsed.error.code || "invalid_json" }, parsed.error.code === "body_too_large" ? 413 : 400);
        const input = normalizeClassifiedInput(parsed.body);
        if (!input) return respond({ ok: false, error: "invalid_classified_ad" }, 400);
        const id = crypto.randomUUID();
        try {
          const recent = await env.DB.prepare(
            "SELECT COUNT(*) AS n FROM classified_ads WHERE user_id = ? AND created_at >= datetime('now', '-1 day')"
          ).bind(user.id).first();
          if (Number(recent?.n || 0) >= 5) return respond({ ok: false, error: "classified_daily_limit" }, 429);
          const status = env.ENVIRONMENT === "production" ? "pending" : "active";
          await env.DB.prepare("INSERT INTO classified_ads (id,user_id,title,description,category,price,is_negotiable,location,image_urls,contact_phone,contact_visible,status) VALUES (?,?,?,?,?,?,?,?,?,?,?,?)").bind(id, user.id, input.title, input.description, input.category, input.price, input.is_negotiable, input.location, input.image_urls, input.contact_phone, input.contact_visible, status).run();
          return respond({ ok: true, ad: { id, user_id: user.id, ...input, image_urls: JSON.parse(input.image_urls), status } }, 201);
        } catch {
          return respond({ ok: false, error: "database_query_failed" }, 503);
        }
      }
      if (classifiedMatch && (request.method === "PATCH" || request.method === "DELETE")) {
        const user = await getSessionUser(request, env);
        if (!user) return respond({ ok: false, error: "unauthorized" }, 401);
        let id = "";
        try {
          id = decodeURIComponent(classifiedMatch[1]);
        } catch {
          return respond({ ok: false, error: "invalid_ad_id" }, 400);
        }
        try {
          const current = await env.DB.prepare("SELECT * FROM classified_ads WHERE id=? AND user_id=? AND status='active'").bind(id, user.id).first();
          if (!current) return respond({ ok: false, error: "ad_not_found" }, 404);
          if (request.method === "DELETE") {
            await env.DB.prepare("UPDATE classified_ads SET status='removed',updated_at=CURRENT_TIMESTAMP WHERE id=? AND user_id=?").bind(id, user.id).run();
            return respond({ ok: true, removed: true });
          }
          if (!requireJsonContentType(request)) return respond({ ok: false, error: "content_type_required" }, 415);
          const parsed = await parseBody(request, 12288);
          if (parsed.error) return respond({ ok: false, error: parsed.error.code || "invalid_json" }, parsed.error.code === "body_too_large" ? 413 : 400);
          const input = normalizeClassifiedInput(parsed.body, current);
          if (!input) return respond({ ok: false, error: "invalid_classified_ad" }, 400);
          await env.DB.prepare("UPDATE classified_ads SET title=?,description=?,category=?,price=?,is_negotiable=?,location=?,image_urls=?,contact_phone=?,contact_visible=?,updated_at=CURRENT_TIMESTAMP,expires_at=datetime('now','+30 days') WHERE id=? AND user_id=?").bind(input.title, input.description, input.category, input.price, input.is_negotiable, input.location, input.image_urls, input.contact_phone, input.contact_visible, id, user.id).run();
          return respond({ ok: true, ad: { id, user_id: user.id, ...input, image_urls: JSON.parse(input.image_urls), status: "active" } });
        } catch {
          return respond({ ok: false, error: "database_query_failed" }, 503);
        }
      }
      const classifiedReportMatch = url.pathname.match(/^\/api\/classifieds\/([^/]+)\/report$/);
      const classifiedModerateMatch = url.pathname.match(/^\/api\/admin\/classifieds\/([^/]+)\/moderate$/);
      if ((classifiedReportMatch || classifiedModerateMatch || url.pathname === "/api/admin/classifieds" || url.pathname === "/api/admin/classified-reports") && request.method === "OPTIONS") {
        const allow = classifiedReportMatch ? "POST, OPTIONS" : classifiedModerateMatch ? "POST, OPTIONS" : "GET, OPTIONS";
        return corsPreflight(request, env, allow, "Content-Type, Authorization", requestId);
      }
      if (classifiedReportMatch && request.method === "POST") {
        if (!env.DB || typeof env.DB.prepare !== "function") return respond({ ok: false, error: "database_not_configured" }, 503);
        let user;
        try {
          user = await getSessionUser(request, env);
        } catch {
          user = null;
        }
        if (!user) return respond({ ok: false, error: "unauthorized" }, 401);
        const reportLimited = rateLimit(request, "classifiedReport", RATE_LIMITS.classifiedReport, requestId);
        if (reportLimited) return reportLimited;
        let adId = "";
        try {
          adId = decodeURIComponent(classifiedReportMatch[1]);
        } catch {
          return respond({ ok: false, error: "invalid_ad_id" }, 400);
        }
        if (!adId || adId.includes("/")) return respond({ ok: false, error: "invalid_ad_id" }, 400);
        if (!requireJsonContentType(request)) return respond({ ok: false, error: "content_type_required" }, 415);
        const parsed = await parseBody(request, 4096);
        if (parsed.error) return respond({ ok: false, error: parsed.error.code || "invalid_json" }, parsed.error.code === "body_too_large" ? 413 : 400);
        const reason = String(parsed.body?.reason || "").trim();
        if (!["spam", "fraud", "prohibited", "wrong_category", "other"].includes(reason)) return respond({ ok: false, error: "invalid_report_reason" }, 400);
        const note = parsed.body?.note === void 0 || parsed.body?.note === null ? null : String(parsed.body.note).trim();
        if (note !== null && utf8ByteLength(note) > 500) return respond({ ok: false, error: "invalid_report_note" }, 400);
        try {
          const ad = await env.DB.prepare("SELECT id, user_id FROM classified_ads WHERE id = ? AND status = 'active' AND expires_at > CURRENT_TIMESTAMP LIMIT 1").bind(adId).first();
          if (!ad) return respond({ ok: false, error: "ad_not_found" }, 404);
          if (ad.user_id === user.id) return respond({ ok: false, error: "cannot_report_own_ad" }, 400);
          const reportId = crypto.randomUUID();
          await env.DB.prepare("INSERT INTO classified_reports (id, ad_id, reporter_user_id, reason, note) VALUES (?, ?, ?, ?, ?)").bind(reportId, adId, user.id, reason, note).run();
          return respond({ ok: true, report: { id: reportId, ad_id: adId, reason, status: "open" } }, 201);
        } catch (error) {
          if (String(error?.message || "").includes("UNIQUE constraint failed")) return respond({ ok: false, error: "already_reported" }, 409);
          return respond({ ok: false, error: "database_query_failed" }, 503);
        }
      }
      if (url.pathname === "/api/admin/classifieds" && request.method === "GET") {
        if (!env.DB || typeof env.DB.prepare !== "function") return respond({ ok: false, error: "database_not_configured" }, 503);
        let user;
        try {
          user = await getSessionUser(request, env);
        } catch {
          user = null;
        }
        if (!user) return respond({ ok: false, error: "unauthorized" }, 401);
        if (user.role !== "admin") return respond({ ok: false, error: "forbidden" }, 403);
        const queueLimited = rateLimit(request, "adminClassifiedRead", RATE_LIMITS.adminClassifiedRead, requestId);
        if (queueLimited) return queueLimited;
        const status = String(url.searchParams.get("status") || "pending");
        if (!["pending", "active", "rejected", "removed", "expired"].includes(status)) return respond({ ok: false, error: "invalid_status_filter" }, 400);
        const limit = Number(url.searchParams.get("limit") || 20);
        const offset = Number(url.searchParams.get("offset") || 0);
        if (!Number.isInteger(limit) || limit < 1 || limit > 50 || !Number.isInteger(offset) || offset < 0 || offset > 1e5) return respond({ ok: false, error: "invalid_pagination" }, 400);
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
        } catch {
          return respond({ ok: false, error: "database_query_failed" }, 503);
        }
      }
      if (classifiedModerateMatch && request.method === "POST") {
        if (!env.DB || typeof env.DB.prepare !== "function") return respond({ ok: false, error: "database_not_configured" }, 503);
        let user;
        try {
          user = await getSessionUser(request, env);
        } catch {
          user = null;
        }
        if (!user) return respond({ ok: false, error: "unauthorized" }, 401);
        if (user.role !== "admin") return respond({ ok: false, error: "forbidden" }, 403);
        const moderateLimited = rateLimit(request, "adminClassifiedWrite", RATE_LIMITS.adminClassifiedWrite, requestId);
        if (moderateLimited) return moderateLimited;
        let adId = "";
        try {
          adId = decodeURIComponent(classifiedModerateMatch[1]);
        } catch {
          return respond({ ok: false, error: "invalid_ad_id" }, 400);
        }
        if (!adId || adId.includes("/")) return respond({ ok: false, error: "invalid_ad_id" }, 400);
        if (!requireJsonContentType(request)) return respond({ ok: false, error: "content_type_required" }, 415);
        const parsed = await parseBody(request, 4096);
        if (parsed.error) return respond({ ok: false, error: parsed.error.code || "invalid_json" }, parsed.error.code === "body_too_large" ? 413 : 400);
        const decision = String(parsed.body?.decision || "").trim();
        if (!["approve", "reject"].includes(decision)) return respond({ ok: false, error: "invalid_decision" }, 400);
        const note = parsed.body?.note === void 0 || parsed.body?.note === null ? null : String(parsed.body.note).trim();
        if (note !== null && utf8ByteLength(note) > 500) return respond({ ok: false, error: "invalid_moderation_note" }, 400);
        const nextStatus = decision === "approve" ? "active" : "rejected";
        try {
          const ad = await env.DB.prepare("SELECT id, user_id, status FROM classified_ads WHERE id = ? LIMIT 1").bind(adId).first();
          if (!ad) return respond({ ok: false, error: "ad_not_found" }, 404);
          if (ad.user_id === user.id) return respond({ ok: false, error: "cannot_moderate_own_ad" }, 403);
          const moderatableFrom = decision === "approve" ? ["pending", "rejected"] : ["pending", "active", "rejected"];
          if (!moderatableFrom.includes(ad.status)) return respond({ ok: false, error: "ad_not_moderatable", status: ad.status }, 409);
          const updated = await env.DB.prepare(
            "UPDATE classified_ads SET status = ?, moderation_note = ?, reviewed_by = ?, reviewed_at = CURRENT_TIMESTAMP, updated_at = CURRENT_TIMESTAMP WHERE id = ? AND status = ?"
          ).bind(nextStatus, note, user.id, adId, ad.status).run();
          if (Number(updated?.meta?.changes || 0) !== 1) return respond({ ok: false, error: "ad_not_moderatable" }, 409);
          await env.DB.batch([
            env.DB.prepare("INSERT INTO classified_moderation_audit (ad_id, actor_user_id, from_status, to_status, note) VALUES (?, ?, ?, ?, ?)").bind(adId, user.id, ad.status, nextStatus, note),
            env.DB.prepare("UPDATE classified_reports SET status = ? WHERE ad_id = ? AND status = ?").bind(decision === "approve" ? "dismissed" : "actioned", adId, "open")
          ]);
          return respond({ ok: true, ad: { id: adId, status: nextStatus, moderation_note: note, reviewed_by: user.id } });
        } catch {
          return respond({ ok: false, error: "database_query_failed" }, 503);
        }
      }
      if (url.pathname === "/api/admin/classified-reports" && request.method === "GET") {
        if (!env.DB || typeof env.DB.prepare !== "function") return respond({ ok: false, error: "database_not_configured" }, 503);
        let user;
        try {
          user = await getSessionUser(request, env);
        } catch {
          user = null;
        }
        if (!user) return respond({ ok: false, error: "unauthorized" }, 401);
        if (user.role !== "admin") return respond({ ok: false, error: "forbidden" }, 403);
        const reportsLimited = rateLimit(request, "adminClassifiedRead", RATE_LIMITS.adminClassifiedRead, requestId);
        if (reportsLimited) return reportsLimited;
        const status = String(url.searchParams.get("status") || "open");
        if (!["open", "dismissed", "actioned"].includes(status)) return respond({ ok: false, error: "invalid_status_filter" }, 400);
        const limit = Number(url.searchParams.get("limit") || 20);
        const offset = Number(url.searchParams.get("offset") || 0);
        if (!Number.isInteger(limit) || limit < 1 || limit > 50 || !Number.isInteger(offset) || offset < 0 || offset > 1e5) return respond({ ok: false, error: "invalid_pagination" }, 400);
        try {
          const rows = await env.DB.prepare(
            `SELECT r.id, r.ad_id, r.reporter_user_id, r.reason, r.note, r.status, r.created_at,
                  a.title AS ad_title, a.status AS ad_status
           FROM classified_reports r JOIN classified_ads a ON a.id = r.ad_id
           WHERE r.status = ? ORDER BY r.created_at DESC, r.id DESC LIMIT ? OFFSET ?`
          ).bind(status, limit, offset).all();
          return respond({ ok: true, reports: rows.results || [], pagination: { status, limit, offset } });
        } catch {
          return respond({ ok: false, error: "database_query_failed" }, 503);
        }
      }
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
      const socialMessageMatch = url.pathname.match(/^\/api\/social\/messages\/([^/]+)$/);
      const socialMessageReadMatch = url.pathname.match(/^\/api\/social\/messages\/([^/]+)\/read$/);
      const socialMessageItemMatch = url.pathname.match(/^\/api\/social\/messages\/([^/]+)\/([^/]+)$/);
      const socialMessageReportMatch = url.pathname.match(/^\/api\/social\/messages\/([^/]+)\/([^/]+)\/report$/);
      const adminMessageReportMatch = url.pathname.match(/^\/api\/admin\/message-reports\/([^/]+)\/resolve$/);
      if (url.pathname === "/api/admin/message-reports" && request.method === "OPTIONS") return corsPreflight(request, env, "GET, POST, OPTIONS", "Content-Type, Authorization", requestId);
      const socialMessageDecisionMatch = url.pathname.match(/^\/api\/social\/messages\/([^/]+)\/(accept|decline)$/);
      const socialMessageMediaMatch = url.pathname.match(/^\/api\/social\/messages\/media\/([^/]+)$/);
      const socialMessagePinMatch = url.pathname.match(/^\/api\/social\/messages\/([^/]+)\/pin$/);
      const socialGroupsMatch = url.pathname.match(/^\/api\/social\/groups$/);
      const socialGroupMatch = url.pathname.match(/^\/api\/social\/groups\/([^/]+)$/);
      const socialGroupMessagesMatch = url.pathname.match(/^\/api\/social\/groups\/([^/]+)\/messages$/);
      const socialGroupMessageMediaMatch = url.pathname.match(/^\/api\/social\/groups\/([^/]+)\/messages\/media\/([^/]+)$/);
      const socialGroupMessageItemMatch = url.pathname.match(/^\/api\/social\/groups\/([^/]+)\/messages\/([^/]+)$/);
      const socialGroupReadMatch = url.pathname.match(/^\/api\/social\/groups\/([^/]+)\/read$/);
      const socialGroupMembersMatch = url.pathname.match(/^\/api\/social\/groups\/([^/]+)\/members$/);
      const socialGroupMemberMatch = url.pathname.match(/^\/api\/social\/groups\/([^/]+)\/members\/([^/]+)$/);
      if ((url.pathname.startsWith("/api/social/") || url.pathname.startsWith("/api/admin/social-reports") || url.pathname.startsWith("/api/admin/user-reports") || url.pathname.startsWith("/api/admin/social-posts")) && request.method === "OPTIONS") return corsPreflight(request, env, "GET, POST, PATCH, DELETE, OPTIONS", "Content-Type, Authorization", requestId);
      const socialMediaStore = /* @__PURE__ */ __name22((env2) => {
        if (env2.SOCIAL_MEDIA) return env2.SOCIAL_MEDIA;
        if (!env2.SOCIAL_KV) return null;
        const kv = env2.SOCIAL_KV;
        return {
          async put(key, bytes, options) {
            await kv.put(key, bytes, { metadata: { contentType: options?.httpMetadata?.contentType || "application/octet-stream" } });
          },
          async get(key) {
            const stored = await kv.getWithMetadata(key, "arrayBuffer");
            if (!stored || !stored.value) return null;
            const body = stored.value;
            return { body, size: body.byteLength ?? body.length ?? 0, httpMetadata: { contentType: stored.metadata?.contentType || "application/octet-stream" } };
          },
          async delete(key) {
            await kv.delete(key);
          }
        };
      }, "socialMediaStore");
      const shopMediaMatch = url.pathname.match(/^\/api\/shops\/([^/]+)\/(logo|cover|gallery\/([^/]+))$/);
      if (shopMediaMatch && (request.method === "GET" || request.method === "HEAD")) {
        const mediaStore = socialMediaStore(env);
        if (!mediaStore) return respond({ ok: false, error: "shop_media_storage_unavailable" }, 503);
        let shopId = "";
        let itemId = "";
        try {
          shopId = decodeURIComponent(shopMediaMatch[1]);
          itemId = shopMediaMatch[3] ? decodeURIComponent(shopMediaMatch[3]) : "";
        } catch {
          return respond({ ok: false, error: "shop_media_not_found" }, 404);
        }
        const kind = shopMediaMatch[2].startsWith("gallery/") ? "gallery" : shopMediaMatch[2];
        if (!shopId || shopId.includes("/") || kind === "gallery" && (!itemId || itemId.includes("/"))) {
          return respond({ ok: false, error: "shop_media_not_found" }, 404);
        }
        try {
          const shop = await env.DB.prepare(
            `SELECT sa.id,sa.logo_updated_at,sa.cover_updated_at,sa.gallery_json
           FROM seller_applications sa JOIN users u ON u.id=sa.user_id AND (u.role='seller' OR u.shop_enabled=1) AND u.status='active'
           WHERE sa.id=? AND sa.status='approved' LIMIT 1`
          ).bind(shopId).first();
          if (!shop) return respond({ ok: false, error: "shop_media_not_found" }, 404);
          if (kind === "logo" && !shop.logo_updated_at) return respond({ ok: false, error: "shop_media_not_found" }, 404);
          if (kind === "cover" && !shop.cover_updated_at) return respond({ ok: false, error: "shop_media_not_found" }, 404);
          if (kind === "gallery" && !parseShopGallery(shop.gallery_json).some((item) => item.id === itemId)) {
            return respond({ ok: false, error: "shop_media_not_found" }, 404);
          }
          const key = kind === "gallery" ? `shops/${shopId}/gallery/${itemId}` : `shops/${shopId}/${kind}`;
          const object = await mediaStore.get(key);
          if (!object) return respond({ ok: false, error: "shop_media_not_found" }, 404);
          const mime = ["image/jpeg", "image/png", "image/webp"].includes(object.httpMetadata?.contentType) ? object.httpMetadata.contentType : "image/jpeg";
          return new Response(request.method === "HEAD" ? null : object.body, { status: 200, headers: corsHeaders(request, env, {
            "Content-Type": mime,
            "Content-Disposition": "inline",
            "Cache-Control": "public, max-age=3600",
            "X-Content-Type-Options": "nosniff",
            "X-Request-ID": requestId
          }) });
        } catch {
          return respond({ ok: false, error: "shop_media_read_failed" }, 503);
        }
      }
      if (socialMediaMatch && request.method === "GET") {
        const mediaStore = socialMediaStore(env);
        if (!mediaStore) return respond({ ok: false, error: "social_media_storage_unavailable" }, 503);
        let mediaId = "";
        try {
          mediaId = decodeURIComponent(socialMediaMatch[1]);
        } catch {
          return respond({ ok: false, error: "media_not_found" }, 404);
        }
        let viewer = null;
        try {
          viewer = await getSessionUser(request, env);
        } catch {
        }
        try {
          const media = await env.DB.prepare(
            "SELECT m.storage_key,m.mime_type,p.user_id,p.visibility,p.is_published,p.is_deleted,COALESCE(pr.is_private,0) AS is_private FROM post_media m JOIN posts p ON p.id=m.post_id LEFT JOIN profiles pr ON pr.user_id=p.user_id WHERE m.id=?"
          ).bind(mediaId).first();
          if (!media || !Number(media.is_published) || Number(media.is_deleted)) return respond({ ok: false, error: "media_not_found" }, 404);
          if (viewer) {
            const blocked = await env.DB.prepare("SELECT 1 AS x FROM user_blocks WHERE (blocker_user_id=? AND blocked_user_id=?) OR (blocker_user_id=? AND blocked_user_id=?) LIMIT 1").bind(viewer.id, media.user_id, media.user_id, viewer.id).first();
            if (blocked) return respond({ ok: false, error: "media_not_found" }, 404);
          }
          const access = await env.DB.prepare(
            "SELECT 1 AS allowed WHERE ?=? OR (?='public' AND (?=0 OR EXISTS(SELECT 1 FROM follows WHERE follower_user_id=? AND followed_user_id=?))) OR (?='followers' AND EXISTS(SELECT 1 FROM follows WHERE follower_user_id=? AND followed_user_id=?))"
          ).bind(viewer?.id || "", media.user_id, media.visibility, Number(media.is_private), viewer?.id || "", media.user_id, media.visibility, viewer?.id || "", media.user_id).first();
          if (!access) return respond({ ok: false, error: "media_not_found" }, 404);
          const object = await mediaStore.get(media.storage_key);
          if (!object) return respond({ ok: false, error: "media_not_found" }, 404);
          const mime = ["image/jpeg", "image/png", "image/webp", "video/mp4", "video/webm"].includes(media.mime_type) ? media.mime_type : "application/octet-stream";
          return new Response(object.body, { status: 200, headers: corsHeaders(request, env, {
            "Content-Type": mime,
            "Content-Disposition": "inline",
            "Cache-Control": "private, no-store",
            "X-Content-Type-Options": "nosniff",
            "X-Request-ID": requestId
          }) });
        } catch {
          return respond({ ok: false, error: "social_media_read_failed" }, 503);
        }
      }
      if ((url.pathname === "/api/social/profile" || socialProfileMatch) && request.method === "PATCH") {
        const user = await getSessionUser(request, env);
        if (!user) return respond({ ok: false, error: "unauthorized" }, 401);
        if (socialProfileMatch) {
          let targetId = "";
          try {
            targetId = decodeURIComponent(socialProfileMatch[1]);
          } catch {
            return respond({ ok: false, error: "invalid_profile_target" }, 400);
          }
          if (targetId !== user.id) return respond({ ok: false, error: "forbidden_profile_target" }, 403);
        }
        if (!requireJsonContentType(request)) return respond({ ok: false, error: "content_type_required" }, 415);
        const parsed = await parseBody(request, 4096);
        if (parsed.error) return respond({ ok: false, error: parsed.error.code || "invalid_json" }, parsed.error.code === "body_too_large" ? 413 : 400);
        const b = parsed.body || {}, name = String(b.display_name || "").trim(), bio = String(b.bio || "").trim(), website = String(b.website || "").trim();
        const privacy = b.is_private === true || b.is_private === 1 ? 1 : b.is_private === false || b.is_private === 0 ? 0 : null;
        if (utf8ByteLength(name) < 2 || utf8ByteLength(name) > 80 || utf8ByteLength(bio) > 500 || utf8ByteLength(website) > 200 || privacy === null || website && !/^https:\/\/[^\s]{3,190}$/i.test(website)) return respond({ ok: false, error: "invalid_profile" }, 400);
        try {
          await env.DB.prepare("INSERT INTO profiles (id,user_id,display_name,bio,website,is_private) VALUES (?,?,?,?,?,?) ON CONFLICT(user_id) DO UPDATE SET display_name=excluded.display_name,bio=excluded.bio,website=excluded.website,is_private=excluded.is_private,updated_at=CURRENT_TIMESTAMP").bind(crypto.randomUUID(), user.id, name, bio || null, website || null, privacy).run();
          const profile = await env.DB.prepare("SELECT user_id,display_name,bio,avatar_url,website,is_private,follower_count,following_count,post_count,created_at,updated_at FROM profiles WHERE user_id=?").bind(user.id).first();
          return respond({ ok: true, profile });
        } catch {
          return respond({ ok: false, error: "database_query_failed" }, 503);
        }
      }
      if (socialAvatarUserMatch && (request.method === "GET" || request.method === "HEAD")) {
        const mediaStore = socialMediaStore(env);
        if (!mediaStore) return respond({ ok: false, error: "social_media_storage_unavailable" }, 503);
        let targetId = "";
        try {
          targetId = decodeURIComponent(socialAvatarUserMatch[1]);
        } catch {
          return respond({ ok: false, error: "avatar_not_found" }, 404);
        }
        let viewer = null;
        try {
          viewer = await getSessionUser(request, env);
        } catch {
        }
        try {
          const owner = await env.DB.prepare("SELECT p.user_id,p.avatar_url FROM profiles p JOIN users u ON u.id=p.user_id AND u.status='active' WHERE p.user_id=?").bind(targetId).first();
          if (!owner || !owner.avatar_url) return respond({ ok: false, error: "avatar_not_found" }, 404);
          if (viewer) {
            const blocked = await env.DB.prepare("SELECT 1 AS x FROM user_blocks WHERE (blocker_user_id=? AND blocked_user_id=?) OR (blocker_user_id=? AND blocked_user_id=?) LIMIT 1").bind(viewer.id, targetId, targetId, viewer.id).first();
            if (blocked) return respond({ ok: false, error: "avatar_not_found" }, 404);
          }
          const object = await mediaStore.get("social/avatars/" + targetId);
          if (!object) return respond({ ok: false, error: "avatar_not_found" }, 404);
          const mime = ["image/jpeg", "image/png", "image/webp"].includes(object.httpMetadata?.contentType) ? object.httpMetadata.contentType : "image/jpeg";
          return new Response(request.method === "HEAD" ? null : object.body, { status: 200, headers: corsHeaders(request, env, {
            "Content-Type": mime,
            "Content-Disposition": "inline",
            "Cache-Control": "public, max-age=3600",
            "X-Content-Type-Options": "nosniff",
            "X-Request-ID": requestId
          }) });
        } catch {
          return respond({ ok: false, error: "database_query_failed" }, 503);
        }
      }
      if (url.pathname === "/api/social/profile/avatar" && (request.method === "POST" || request.method === "DELETE")) {
        const user = await getSessionUser(request, env);
        if (!user) return respond({ ok: false, error: "unauthorized" }, 401);
        const limited = rateLimit(request, "socialAvatar", RATE_LIMITS.socialAvatar, requestId);
        if (limited) return limited;
        const mediaStore = socialMediaStore(env);
        if (!mediaStore) return respond({ ok: false, error: "social_media_storage_unavailable" }, 503);
        const avatarKey = "social/avatars/" + user.id;
        if (request.method === "DELETE") {
          try {
            await mediaStore.delete(avatarKey).catch(() => {
            });
            await env.DB.prepare("UPDATE profiles SET avatar_url=NULL,updated_at=CURRENT_TIMESTAMP WHERE user_id=?").bind(user.id).run();
            return respond({ ok: true, avatar_url: null });
          } catch {
            return respond({ ok: false, error: "database_query_failed" }, 503);
          }
        }
        const contentType = String(request.headers.get("Content-Type") || "").toLowerCase();
        if (!contentType.startsWith("multipart/form-data")) return respond({ ok: false, error: "content_type_required" }, 415);
        if (Number(request.headers.get("Content-Length") || 0) > 4 * 1024 * 1024) return respond({ ok: false, error: "body_too_large" }, 413);
        let form;
        try {
          form = await request.formData();
        } catch {
          return respond({ ok: false, error: "invalid_media_form" }, 400);
        }
        const file = form.get("avatar");
        if (!file || typeof file === "string" || typeof file.arrayBuffer !== "function" || !file.size) return respond({ ok: false, error: "invalid_avatar" }, 400);
        if (file.size > 2 * 1024 * 1024) return respond({ ok: false, error: "avatar_too_large" }, 400);
        const type = String(file.type || "").toLowerCase();
        if (!["image/jpeg", "image/png", "image/webp"].includes(type)) return respond({ ok: false, error: "unsupported_avatar" }, 400);
        const view = new Uint8Array(await file.arrayBuffer());
        const signatureOk = type === "image/jpeg" ? view[0] === 255 && view[1] === 216 && view[2] === 255 : type === "image/png" ? view[0] === 137 && view[1] === 80 && view[2] === 78 && view[3] === 71 : String.fromCharCode(...view.slice(0, 4)) === "RIFF" && String.fromCharCode(...view.slice(8, 12)) === "WEBP";
        if (!signatureOk) return respond({ ok: false, error: "invalid_media_content" }, 400);
        try {
          await mediaStore.put(avatarKey, view, { httpMetadata: { contentType: type } });
          const avatarUrl = "/api/social/avatars/" + encodeURIComponent(user.id) + "?v=" + Date.now();
          await env.DB.batch([
            env.DB.prepare("INSERT INTO profiles (id,user_id,display_name) VALUES (?,?,'\u06A9\u0627\u0631\u0628\u0631 \u0646\u062C\u0627\u062A \u0628\u062F\u0647') ON CONFLICT(user_id) DO NOTHING").bind(crypto.randomUUID(), user.id),
            env.DB.prepare("UPDATE profiles SET avatar_url=?,updated_at=CURRENT_TIMESTAMP WHERE user_id=?").bind(avatarUrl, user.id)
          ]);
          return respond({ ok: true, avatar_url: avatarUrl }, 201);
        } catch {
          return respond({ ok: false, error: "database_query_failed" }, 503);
        }
      }
      if (url.pathname === "/api/social/people" && request.method === "GET") {
        let viewer = null;
        try {
          viewer = await getSessionUser(request, env);
        } catch {
        }
        const viewerId = viewer?.id || "";
        const q = String(url.searchParams.get("q") || "").trim().slice(0, 60);
        const limit = Number(url.searchParams.get("limit") || 12), offset = Number(url.searchParams.get("offset") || 0);
        if (!Number.isInteger(limit) || limit < 1 || limit > 24) return respond({ ok: false, error: "invalid_limit" }, 400);
        if (!Number.isInteger(offset) || offset < 0 || offset > 1e4) return respond({ ok: false, error: "invalid_pagination" }, 400);
        const pattern = `%${q.replace(/[\\%_]/g, (ch) => `\\${ch}`)}%`;
        try {
          const rows = await env.DB.prepare(
            "SELECT pr.user_id,pr.display_name,pr.bio,pr.avatar_url,pr.follower_count,pr.following_count,pr.post_count,CASE WHEN EXISTS(SELECT 1 FROM follows f WHERE f.follower_user_id=? AND f.followed_user_id=pr.user_id) THEN 1 ELSE 0 END AS is_following,CASE WHEN ?=pr.user_id THEN 1 ELSE 0 END AS is_me FROM profiles pr JOIN users u ON u.id=pr.user_id AND u.status='active' WHERE pr.is_private=0 AND pr.user_id<>? AND (?='' OR pr.display_name LIKE ? ESCAPE '\\') ORDER BY pr.post_count DESC,pr.follower_count DESC,pr.display_name LIMIT ? OFFSET ?"
          ).bind(viewerId, viewerId, viewerId, q, pattern, limit + 1, offset).all();
          const page = (rows.results || []).slice(0, limit);
          return respond({ ok: true, people: page, query: q, pagination: { limit, offset, has_more: (rows.results || []).length > limit } });
        } catch {
          return respond({ ok: false, error: "database_query_failed" }, 503);
        }
      }
      if (url.pathname === "/api/social/following" && request.method === "GET") {
        const user = await getSessionUser(request, env);
        if (!user) return respond({ ok: false, error: "unauthorized" }, 401);
        const limit = Number(url.searchParams.get("limit") || 30);
        const cursor = parseSocialCursor(url.searchParams.get("cursor"));
        const qText = String(url.searchParams.get("q") || "").trim().slice(0, 80);
        const qPattern = qText ? "%" + qText.replace(/[\\%_]/g, "\\$&") + "%" : "";
        if (!Number.isInteger(limit) || limit < 1 || limit > 100 || !cursor) return respond({ ok: false, error: "invalid_pagination" }, 400);
        try {
          const rows = await env.DB.prepare(
            "SELECT pr.user_id,pr.display_name,pr.avatar_url,pr.post_count,pr.follower_count,f.created_at AS followed_at FROM follows f JOIN profiles pr ON pr.user_id=f.followed_user_id JOIN users u ON u.id=pr.user_id AND u.status='active' WHERE f.follower_user_id=? AND (?='' OR f.created_at<? OR (f.created_at=? AND f.followed_user_id<?)) AND (?='' OR pr.display_name LIKE ? ESCAPE '\\' OR pr.user_id LIKE ? ESCAPE '\\') ORDER BY f.created_at DESC, f.followed_user_id DESC LIMIT ?"
          ).bind(user.id, cursor.createdAt, cursor.createdAt, cursor.createdAt, cursor.id, qText, qPattern, qPattern, limit + 1).all();
          const page = (rows.results || []).slice(0, limit), hasMore = (rows.results || []).length > limit, last = page[page.length - 1];
          const count = qText ? await env.DB.prepare("SELECT COUNT(*) AS n FROM follows f JOIN profiles pr ON pr.user_id=f.followed_user_id JOIN users u ON u.id=pr.user_id AND u.status='active' WHERE f.follower_user_id=? AND (pr.display_name LIKE ? ESCAPE '\\' OR pr.user_id LIKE ? ESCAPE '\\')").bind(user.id, qPattern, qPattern).first() : await env.DB.prepare("SELECT following_count AS n FROM profiles WHERE user_id=?").bind(user.id).first();
          return respond({ ok: true, following: page, total: Number(count?.n || 0), query: qText, pagination: { limit, has_more: hasMore, next_cursor: hasMore && last ? `${last.followed_at}|${last.user_id}` : null } });
        } catch {
          return respond({ ok: false, error: "database_query_failed" }, 503);
        }
      }
      if (socialProfileMatch && request.method === "GET") {
        const targetId = decodeURIComponent(socialProfileMatch[1]);
        let viewer = null;
        try {
          viewer = await getSessionUser(request, env);
        } catch {
        }
        try {
          const activeUser = await env.DB.prepare("SELECT id FROM users WHERE id=? AND status='active'").bind(targetId).first();
          if (!activeUser) return respond({ ok: false, error: "profile_not_found" }, 404);
          const blockEdge = viewer ? await env.DB.prepare("SELECT 1 AS x FROM user_blocks WHERE (blocker_user_id=? AND blocked_user_id=?) OR (blocker_user_id=? AND blocked_user_id=?) LIMIT 1").bind(viewer.id, targetId, targetId, viewer.id).first() : null;
          if (blockEdge) return respond({ ok: false, error: "profile_not_found" }, 404);
          await env.DB.prepare("INSERT INTO profiles (id,user_id,display_name) VALUES (?,?,'\u06A9\u0627\u0631\u0628\u0631 \u0646\u062C\u0627\u062A \u0628\u062F\u0647') ON CONFLICT(user_id) DO NOTHING").bind(crypto.randomUUID(), targetId).run();
          const p = await env.DB.prepare("SELECT p.user_id,p.display_name,p.bio,p.avatar_url,p.website,p.is_private,p.follower_count,p.following_count,p.post_count,CASE WHEN ?=p.user_id THEN 1 ELSE 0 END AS is_me,CASE WHEN EXISTS(SELECT 1 FROM follows f WHERE f.follower_user_id=? AND f.followed_user_id=p.user_id) THEN 1 ELSE 0 END AS is_following,CASE WHEN EXISTS(SELECT 1 FROM follow_requests fr WHERE fr.follower_user_id=? AND fr.followed_user_id=p.user_id) THEN 1 ELSE 0 END AS request_pending,CASE WHEN EXISTS(SELECT 1 FROM user_mutes um WHERE um.muter_user_id=? AND um.muted_user_id=p.user_id) THEN 1 ELSE 0 END AS is_muted FROM profiles p JOIN users u ON u.id=p.user_id AND u.status='active' WHERE p.user_id=?").bind(viewer?.id || "", viewer?.id || "", viewer?.id || "", viewer?.id || "", targetId).first();
          if (!p) return respond({ ok: false, error: "profile_not_found" }, 404);
          if (Number(p.is_private) && !Number(p.is_me) && !Number(p.is_following)) return respond({ ok: true, profile: { user_id: p.user_id, display_name: p.display_name, is_private: 1, follower_count: p.follower_count, following_count: p.following_count, post_count: p.post_count, is_following: false, request_pending: Number(p.request_pending) === 1 }, posts: [] });
          const limit = Number(url.searchParams.get("limit") || 20), offset = Number(url.searchParams.get("offset") || 0);
          if (!Number.isInteger(limit) || limit < 1 || limit > 50 || !Number.isInteger(offset) || offset < 0 || offset > 1e4) return respond({ ok: false, error: "invalid_pagination" }, 400);
          const pinned = offset === 0 ? await env.DB.prepare("SELECT posts.id,posts.user_id,? AS display_name,posts.content,posts.post_type,posts.visibility,posts.like_count,posts.edited_at,posts.comment_count,posts.created_at,posts.is_pinned,(SELECT json_group_array(json_object('id',m.id,'media_type',m.media_type)) FROM post_media m WHERE m.post_id=posts.id) AS media_json,CASE WHEN EXISTS(SELECT 1 FROM post_likes l WHERE l.post_id=posts.id AND l.user_id=?) THEN 1 ELSE 0 END AS liked_by_me,CASE WHEN EXISTS(SELECT 1 FROM post_saves sv WHERE sv.post_id=posts.id AND sv.user_id=?) THEN 1 ELSE 0 END AS saved_by_me FROM posts WHERE posts.user_id=? AND posts.is_published=1 AND posts.is_deleted=0 AND posts.is_pinned=1 AND (posts.visibility='public' OR ?=1 OR (posts.visibility='followers' AND ?=1)) ORDER BY posts.created_at DESC,posts.id DESC LIMIT 1").bind(p.display_name || "\u06A9\u0627\u0631\u0628\u0631 \u0646\u062C\u0627\u062A \u0628\u062F\u0647", viewer?.id || "", viewer?.id || "", targetId, Number(p.is_me), Number(p.is_following)).first() : null;
          const posts = await env.DB.prepare("SELECT posts.id,posts.user_id,? AS display_name,posts.content,posts.post_type,posts.visibility,posts.like_count,posts.edited_at,posts.comment_count,posts.created_at,posts.is_pinned,(SELECT json_group_array(json_object('id',m.id,'media_type',m.media_type)) FROM post_media m WHERE m.post_id=posts.id) AS media_json,CASE WHEN EXISTS(SELECT 1 FROM post_likes l WHERE l.post_id=posts.id AND l.user_id=?) THEN 1 ELSE 0 END AS liked_by_me,CASE WHEN EXISTS(SELECT 1 FROM post_saves sv WHERE sv.post_id=posts.id AND sv.user_id=?) THEN 1 ELSE 0 END AS saved_by_me FROM posts WHERE posts.user_id=? AND posts.is_published=1 AND posts.is_deleted=0 AND posts.is_pinned=0 AND (posts.visibility='public' OR ?=1 OR (posts.visibility='followers' AND ?=1)) ORDER BY posts.created_at DESC,posts.id DESC LIMIT ? OFFSET ?").bind(p.display_name || "\u06A9\u0627\u0631\u0628\u0631 \u0646\u062C\u0627\u062A \u0628\u062F\u0647", viewer?.id || "", viewer?.id || "", targetId, Number(p.is_me), Number(p.is_following), limit, offset).all();
          return respond({ ok: true, profile: p, pinned: pinned ? { ...pinned, media: JSON.parse(pinned.media_json || "[]") } : null, posts: (posts.results || []).map((row) => ({ ...row, media: JSON.parse(row.media_json || "[]") })), pagination: { limit, offset } });
        } catch {
          return respond({ ok: false, error: "database_query_failed" }, 503);
        }
      }
      if (url.pathname === "/api/social/feed" && request.method === "GET") {
        let viewer = null;
        try {
          viewer = await getSessionUser(request, env);
        } catch {
        }
        const limit = Number(url.searchParams.get("limit") || 20), offset = Number(url.searchParams.get("offset") || 0);
        const cursor = parseSocialCursor(url.searchParams.get("before"));
        if (!Number.isInteger(limit) || limit < 1 || limit > 50 || !Number.isInteger(offset) || offset < 0 || offset > 1e4 || !cursor) return respond({ ok: false, error: "invalid_pagination" }, 400);
        const requested = String(url.searchParams.get("sort") || "");
        const sort = ["top", "following", "recent"].includes(requested) ? requested : viewer ? "top" : "recent";
        const viewerId = viewer?.id || "";
        const ranked = sort === "top";
        const rankScore = ranked ? "(CASE WHEN EXISTS(SELECT 1 FROM follows f0 WHERE f0.follower_user_id=? AND f0.followed_user_id=p.user_id) THEN 90 ELSE 0 END + (p.like_count*4 + p.comment_count*8) + MAX(0, 72 - CAST((julianday('now') - julianday(p.created_at)) * 24 AS INTEGER))) AS rank_score" : "0 AS rank_score";
        const binds = [viewerId, viewerId];
        if (ranked) binds.push(viewerId);
        binds.push(viewerId, viewerId, viewerId, viewerId, viewerId, viewerId);
        let where = "p.is_published=1 AND p.is_deleted=0 AND NOT EXISTS(SELECT 1 FROM user_blocks b WHERE (b.blocker_user_id=? AND b.blocked_user_id=p.user_id) OR (b.blocker_user_id=p.user_id AND b.blocked_user_id=?)) AND (p.user_id=? OR (p.visibility='public' AND (COALESCE(pr.is_private,0)=0 OR EXISTS(SELECT 1 FROM follows f WHERE f.follower_user_id=? AND f.followed_user_id=p.user_id))) OR (p.visibility='followers' AND EXISTS(SELECT 1 FROM follows f WHERE f.follower_user_id=? AND f.followed_user_id=p.user_id))) AND NOT EXISTS(SELECT 1 FROM user_mutes mu WHERE mu.muter_user_id=? AND mu.muted_user_id=p.user_id)";
        if (sort === "following") {
          where += " AND EXISTS(SELECT 1 FROM follows f1 WHERE f1.follower_user_id=? AND f1.followed_user_id=p.user_id)";
          binds.push(viewerId);
        }
        if (ranked) {
          binds.push(limit + 1, offset);
        } else {
          where += " AND (?='' OR p.created_at<? OR (p.created_at=? AND p.id<?))";
          binds.push(cursor.createdAt, cursor.createdAt, cursor.createdAt, cursor.id, limit + 1, offset);
        }
        const orderBy = ranked ? "rank_score DESC, p.created_at DESC, p.id DESC" : "p.created_at DESC, p.id DESC";
        try {
          const rows = await env.DB.prepare("SELECT p.id,p.user_id,p.content,p.post_type,p.visibility,p.like_count,p.comment_count,p.created_at,p.edited_at,pr.display_name,pr.avatar_url,(SELECT json_group_array(json_object('id',m.id,'media_type',m.media_type)) FROM post_media m WHERE m.post_id=p.id) AS media_json,CASE WHEN EXISTS(SELECT 1 FROM post_likes l WHERE l.post_id=p.id AND l.user_id=?) THEN 1 ELSE 0 END AS liked_by_me,CASE WHEN EXISTS(SELECT 1 FROM post_saves sv WHERE sv.post_id=p.id AND sv.user_id=?) THEN 1 ELSE 0 END AS saved_by_me," + rankScore + " FROM posts p JOIN users u ON u.id=p.user_id AND u.status='active' LEFT JOIN profiles pr ON pr.user_id=p.user_id WHERE " + where + " ORDER BY " + orderBy + " LIMIT ? OFFSET ?").bind(...binds).all();
          const page = (rows.results || []).slice(0, limit), hasMore = (rows.results || []).length > limit, last = page[page.length - 1];
          return respond({ ok: true, sort, posts: page.map((row) => ({ ...row, media: JSON.parse(row.media_json || "[]") })), pagination: { limit, offset, has_more: hasMore, next_cursor: !ranked && hasMore && last ? `${last.created_at}|${last.id}` : null } });
        } catch {
          return respond({ ok: false, error: "database_query_failed" }, 503);
        }
      }
      if (url.pathname === "/api/social/posts" && request.method === "POST") {
        const user = await getSessionUser(request, env);
        if (!user) return respond({ ok: false, error: "unauthorized" }, 401);
        const limited = rateLimit(request, "socialPost", RATE_LIMITS.socialPost, requestId);
        if (limited) return limited;
        const contentType = String(request.headers.get("Content-Type") || "").toLowerCase();
        if (contentType.startsWith("multipart/form-data")) {
          const mediaStore = socialMediaStore(env);
          if (!mediaStore) return respond({ ok: false, error: "social_media_storage_unavailable" }, 503);
          const length = Number(request.headers.get("Content-Length") || 0);
          if (length > 52 * 1024 * 1024) return respond({ ok: false, error: "body_too_large" }, 413);
          let form;
          try {
            form = await request.formData();
          } catch {
            return respond({ ok: false, error: "invalid_media_form" }, 400);
          }
          const content2 = String(form.get("content") || "").trim();
          const visibility2 = String(form.get("visibility") || "public");
          const files = form.getAll("media").filter((file) => file && typeof file !== "string" && typeof file.arrayBuffer === "function" && file.size > 0);
          if (!["public", "followers", "private"].includes(visibility2) || utf8ByteLength(content2) > 2e3 || !content2 && !files.length) return respond({ ok: false, error: "invalid_post" }, 400);
          if (files.length > SOCIAL_MAX_MEDIA_ITEMS) return respond({ ok: false, error: "too_many_media", limit: SOCIAL_MAX_MEDIA_ITEMS }, 400);
          const media = [];
          let totalBytes = 0;
          for (const file of files) {
            const type = String(file.type || "").toLowerCase();
            const isImage = ["image/jpeg", "image/png", "image/webp"].includes(type);
            const isVideo = ["video/mp4", "video/webm"].includes(type);
            const storageCap = env.SOCIAL_MEDIA ? 50 * 1024 * 1024 : 24 * 1024 * 1024;
            const max = isVideo ? storageCap : Math.min(10 * 1024 * 1024, storageCap);
            if (!isImage && !isVideo || file.size > max) return respond({ ok: false, error: file.size > max && (isImage || isVideo) ? "media_too_large" : "unsupported_media" }, 400);
            totalBytes += file.size;
            if (totalBytes > 50 * 1024 * 1024) return respond({ ok: false, error: "body_too_large" }, 413);
            const bytes = await file.arrayBuffer();
            const view = new Uint8Array(bytes);
            const signatureOk = type === "image/jpeg" ? view[0] === 255 && view[1] === 216 && view[2] === 255 : type === "image/png" ? view[0] === 137 && view[1] === 80 && view[2] === 78 && view[3] === 71 : type === "image/webp" ? String.fromCharCode(...view.slice(0, 4)) === "RIFF" && String.fromCharCode(...view.slice(8, 12)) === "WEBP" : type === "video/mp4" ? String.fromCharCode(...view.slice(4, 8)) === "ftyp" : type === "video/webm" ? view[0] === 26 && view[1] === 69 && view[2] === 223 && view[3] === 163 : false;
            if (!signatureOk) return respond({ ok: false, error: "invalid_media_content" }, 400);
            const ext = { "image/jpeg": "jpg", "image/png": "png", "image/webp": "webp", "video/mp4": "mp4", "video/webm": "webm" }[type];
            media.push({ id: crypto.randomUUID(), key: "social/" + user.id + "/" + crypto.randomUUID() + "." + ext, type: isVideo ? "video" : "image", mime: type, size: file.size, bytes });
          }
          const stored = [];
          try {
            for (const item of media) {
              await mediaStore.put(item.key, item.bytes, { httpMetadata: { contentType: item.mime } });
              stored.push(item.key);
            }
            const id = crypto.randomUUID();
            const kinds = new Set(media.map((item) => item.type));
            const postType = media.length ? kinds.size > 1 ? "mixed" : kinds.has("video") ? "video" : "image" : "text";
            const statements = [
              env.DB.prepare("INSERT INTO profiles (id,user_id,display_name) VALUES (?,?,'\u06A9\u0627\u0631\u0628\u0631 \u0646\u062C\u0627\u062A \u0628\u062F\u0647') ON CONFLICT(user_id) DO NOTHING").bind(crypto.randomUUID(), user.id),
              env.DB.prepare("INSERT INTO posts (id,user_id,content,post_type,visibility,is_published) VALUES (?,?,?,?,?,1)").bind(id, user.id, content2 || null, postType, visibility2),
              ...media.map((item, index) => env.DB.prepare("INSERT INTO post_media (id,post_id,media_type,storage_key,file_size,mime_type,sort_order) VALUES (?,?,?,?,?,?,?)").bind(item.id, id, item.type, item.key, item.size, item.mime, index)),
              env.DB.prepare("UPDATE profiles SET post_count=post_count+1,updated_at=CURRENT_TIMESTAMP WHERE user_id=?").bind(user.id)
            ];
            await env.DB.batch(statements);
            await notifyMentions(env, { actorUserId: user.id, postId: id, content: content2 });
            return respond({ ok: true, post: { id, user_id: user.id, content: content2, post_type: postType, visibility: visibility2, media: media.map((item) => ({ id: item.id, media_type: item.type })) } }, 201);
          } catch {
            await Promise.all(stored.map((key) => mediaStore.delete(key).catch(() => {
            })));
            return respond({ ok: false, error: "database_query_failed" }, 503);
          }
        }
        if (!requireJsonContentType(request)) return respond({ ok: false, error: "content_type_required" }, 415);
        const parsed = await parseBody(request, 8192);
        if (parsed.error) return respond({ ok: false, error: parsed.error.code || "invalid_json" }, parsed.error.code === "body_too_large" ? 413 : 400);
        const content = String(parsed.body?.content || "").trim(), visibility = String(parsed.body?.visibility || "public");
        if (!content || utf8ByteLength(content) > 2e3 || !["public", "followers", "private"].includes(visibility)) return respond({ ok: false, error: "invalid_post" }, 400);
        try {
          const id = crypto.randomUUID();
          await env.DB.batch([
            env.DB.prepare("INSERT INTO profiles (id,user_id,display_name) VALUES (?,?,'\u06A9\u0627\u0631\u0628\u0631 \u0646\u062C\u0627\u062A \u0628\u062F\u0647') ON CONFLICT(user_id) DO NOTHING").bind(crypto.randomUUID(), user.id),
            env.DB.prepare("INSERT INTO posts (id,user_id,content,post_type,visibility,is_published) VALUES (?,?,?,'text',?,1)").bind(id, user.id, content, visibility),
            env.DB.prepare("UPDATE profiles SET post_count=post_count+1,updated_at=CURRENT_TIMESTAMP WHERE user_id=?").bind(user.id)
          ]);
          await notifyMentions(env, { actorUserId: user.id, postId: id, content });
          return respond({ ok: true, post: { id, user_id: user.id, content, post_type: "text", visibility, like_count: 0, comment_count: 0 } }, 201);
        } catch {
          return respond({ ok: false, error: "database_query_failed" }, 503);
        }
      }
      if (url.pathname === "/api/social/follow-requests" && request.method === "GET") {
        const owner = await getSessionUser(request, env);
        if (!owner) return respond({ ok: false, error: "unauthorized" }, 401);
        const limit = Number(url.searchParams.get("limit") || 30);
        const cursor = parseSocialCursor(url.searchParams.get("cursor"));
        if (!Number.isInteger(limit) || limit < 1 || limit > 100 || !cursor) return respond({ ok: false, error: "invalid_pagination" }, 400);
        try {
          const rows = await env.DB.prepare("SELECT r.follower_user_id,r.created_at,p.display_name,p.avatar_url FROM follow_requests r LEFT JOIN profiles p ON p.user_id=r.follower_user_id WHERE r.followed_user_id=? AND (?='' OR r.created_at>? OR (r.created_at=? AND r.follower_user_id>?)) ORDER BY r.created_at ASC,r.follower_user_id ASC LIMIT ?").bind(owner.id, cursor.createdAt, cursor.createdAt, cursor.createdAt, cursor.id, limit + 1).all();
          const page = (rows.results || []).slice(0, limit), hasMore = (rows.results || []).length > limit, last = page[page.length - 1];
          const count = await env.DB.prepare("SELECT COUNT(*) AS n FROM follow_requests WHERE followed_user_id=?").bind(owner.id).first();
          return respond({ ok: true, requests: page, total: Number(count?.n || 0), pagination: { limit, has_more: hasMore, next_cursor: hasMore && last ? `${last.created_at}|${last.follower_user_id}` : null } });
        } catch {
          return respond({ ok: false, error: "database_query_failed" }, 503);
        }
      }
      if (socialFollowRequestActionMatch && request.method === "POST") {
        const owner = await getSessionUser(request, env);
        if (!owner) return respond({ ok: false, error: "unauthorized" }, 401);
        const followerId = decodeURIComponent(socialFollowRequestActionMatch[1]), action = socialFollowRequestActionMatch[2];
        if (!followerId || followerId === owner.id) return respond({ ok: false, error: "invalid_follow_request" }, 400);
        try {
          if (action === "reject") {
            const results2 = await env.DB.batch([
              env.DB.prepare("DELETE FROM follow_requests WHERE follower_user_id=? AND followed_user_id=?").bind(followerId, owner.id)
            ]);
            if (Number(results2?.[0]?.meta?.changes || 0) !== 1) return respond({ ok: false, error: "follow_request_not_found" }, 404);
            return respond({ ok: true, accepted: false });
          }
          const results = await env.DB.batch([
            env.DB.prepare("INSERT OR IGNORE INTO follows (follower_user_id,followed_user_id) SELECT ?,? WHERE EXISTS (SELECT 1 FROM follow_requests WHERE follower_user_id=? AND followed_user_id=?)").bind(followerId, owner.id, followerId, owner.id),
            env.DB.prepare("DELETE FROM follow_requests WHERE follower_user_id=? AND followed_user_id=?").bind(followerId, owner.id),
            env.DB.prepare("UPDATE profiles SET follower_count=(SELECT COUNT(*) FROM follows WHERE followed_user_id=?) WHERE user_id=?").bind(owner.id, owner.id),
            env.DB.prepare("UPDATE profiles SET following_count=(SELECT COUNT(*) FROM follows WHERE follower_user_id=?) WHERE user_id=?").bind(followerId, followerId)
          ]);
          if (Number(results?.[1]?.meta?.changes || 0) !== 1) return respond({ ok: false, error: "follow_request_not_found" }, 404);
          if (Number(results?.[0]?.meta?.changes || 0) === 1) await notifySocial(env, { userId: followerId, actorUserId: owner.id, kind: "follow" });
          return respond({ ok: true, accepted: true, already_following: Number(results?.[0]?.meta?.changes || 0) === 0 });
        } catch {
          return respond({ ok: false, error: "database_query_failed" }, 503);
        }
      }
      if (socialFollowMatch && (request.method === "POST" || request.method === "DELETE")) {
        const user = await getSessionUser(request, env);
        if (!user) return respond({ ok: false, error: "unauthorized" }, 401);
        const limited = rateLimit(request, "socialFollow", RATE_LIMITS.socialFollow, requestId);
        if (limited) return limited;
        const target = decodeURIComponent(socialFollowMatch[1]);
        if (!target || target === user.id) return respond({ ok: false, error: "invalid_follow_target" }, 400);
        try {
          const exists = await env.DB.prepare("SELECT p.user_id FROM profiles p JOIN users u ON u.id=p.user_id AND u.status='active' WHERE p.user_id=?").bind(target).first();
          if (!exists) return respond({ ok: false, error: "profile_not_found" }, 404);
          if (request.method === "POST") {
            const targetProfile = await env.DB.prepare("SELECT is_private FROM profiles WHERE user_id=?").bind(target).first();
            const already = await env.DB.prepare("SELECT 1 AS yes FROM follows WHERE follower_user_id=? AND followed_user_id=?").bind(user.id, target).first();
            if (already) return respond({ ok: true, following: true, already_following: true });
            if (Number(targetProfile?.is_private) === 1) {
              const asked = await env.DB.prepare("INSERT OR IGNORE INTO follow_requests (follower_user_id,followed_user_id) VALUES (?,?)").bind(user.id, target).run();
              if (Number(asked?.meta?.changes || 0) === 1) await notifySocial(env, { userId: target, actorUserId: user.id, kind: "follow_request" });
              return respond({ ok: true, following: false, request_pending: true });
            }
            const r2 = await env.DB.prepare("INSERT OR IGNORE INTO follows (follower_user_id,followed_user_id) VALUES (?,?)").bind(user.id, target).run();
            if (Number(r2?.meta?.changes || 0) === 1) await env.DB.batch([env.DB.prepare("UPDATE profiles SET follower_count=follower_count+1 WHERE user_id=?").bind(target), env.DB.prepare("UPDATE profiles SET following_count=following_count+1 WHERE user_id=?").bind(user.id)]);
            if (Number(r2?.meta?.changes || 0) === 1) await notifySocial(env, { userId: target, actorUserId: user.id, kind: "follow" });
            return respond({ ok: true, following: true, already_following: Number(r2?.meta?.changes || 0) === 0 });
          }
          const r = await env.DB.prepare("DELETE FROM follows WHERE follower_user_id=? AND followed_user_id=?").bind(user.id, target).run();
          await env.DB.prepare("DELETE FROM follow_requests WHERE follower_user_id=? AND followed_user_id=?").bind(user.id, target).run();
          if (Number(r?.meta?.changes || 0) === 1) await env.DB.batch([env.DB.prepare("UPDATE profiles SET follower_count=MAX(0,follower_count-1) WHERE user_id=?").bind(target), env.DB.prepare("UPDATE profiles SET following_count=MAX(0,following_count-1) WHERE user_id=?").bind(user.id)]);
          return respond({ ok: true, following: false, request_cancelled: true });
        } catch {
          return respond({ ok: false, error: "database_query_failed" }, 503);
        }
      }
      if (socialPostMatch && !socialPostMatch[2] && request.method === "GET") {
        let viewer = null;
        try {
          viewer = await getSessionUser(request, env);
        } catch {
        }
        const viewerId = viewer?.id || "";
        let postId = "";
        try {
          postId = decodeURIComponent(socialPostMatch[1]);
        } catch {
          return respond({ ok: false, error: "post_not_found" }, 404);
        }
        try {
          const row = await env.DB.prepare(
            "SELECT p.id,p.user_id,p.content,p.post_type,p.visibility,p.like_count,p.comment_count,p.created_at,p.edited_at,pr.display_name,pr.avatar_url,(SELECT json_group_array(json_object('id',m.id,'media_type',m.media_type)) FROM post_media m WHERE m.post_id=p.id) AS media_json,CASE WHEN EXISTS(SELECT 1 FROM post_likes l WHERE l.post_id=p.id AND l.user_id=?) THEN 1 ELSE 0 END AS liked_by_me,CASE WHEN EXISTS(SELECT 1 FROM post_saves sv WHERE sv.post_id=p.id AND sv.user_id=?) THEN 1 ELSE 0 END AS saved_by_me FROM posts p JOIN users u ON u.id=p.user_id AND u.status='active' LEFT JOIN profiles pr ON pr.user_id=p.user_id WHERE p.id=? AND p.is_published=1 AND p.is_deleted=0 AND NOT EXISTS(SELECT 1 FROM user_blocks b WHERE (b.blocker_user_id=? AND b.blocked_user_id=p.user_id) OR (b.blocker_user_id=p.user_id AND b.blocked_user_id=?)) AND (p.user_id=? OR (p.visibility='public' AND (COALESCE(pr.is_private,0)=0 OR EXISTS(SELECT 1 FROM follows f WHERE f.follower_user_id=? AND f.followed_user_id=p.user_id))) OR (p.visibility='followers' AND EXISTS(SELECT 1 FROM follows f WHERE f.follower_user_id=? AND f.followed_user_id=p.user_id))) LIMIT 1"
          ).bind(viewerId, viewerId, postId, viewerId, viewerId, viewerId, viewerId, viewerId).first();
          if (!row) return respond({ ok: false, error: "post_not_found" }, 404);
          return respond({ ok: true, post: { ...row, media: JSON.parse(row.media_json || "[]") } });
        } catch {
          return respond({ ok: false, error: "database_query_failed" }, 503);
        }
      }
      if (socialPostMatch && !socialPostMatch[2] && request.method === "DELETE") {
        const user = await getSessionUser(request, env);
        if (!user) return respond({ ok: false, error: "unauthorized" }, 401);
        const limited = rateLimit(request, "socialEdit", RATE_LIMITS.socialEdit, requestId);
        if (limited) return limited;
        const postId = decodeURIComponent(socialPostMatch[1]);
        try {
          const post = await env.DB.prepare("SELECT id,user_id FROM posts WHERE id=? AND is_deleted=0").bind(postId).first();
          if (!post) return respond({ ok: false, error: "post_not_found" }, 404);
          if (post.user_id !== user.id) return respond({ ok: false, error: "forbidden_post_target" }, 403);
          const media = await env.DB.prepare("SELECT storage_key FROM post_media WHERE post_id=?").bind(postId).all();
          await env.DB.batch([
            env.DB.prepare("UPDATE posts SET is_published=0,is_deleted=1 WHERE id=?").bind(postId),
            env.DB.prepare("UPDATE profiles SET post_count=MAX(0,post_count-1),updated_at=CURRENT_TIMESTAMP WHERE user_id=?").bind(user.id)
          ]);
          const keys = (media?.results || []).map((row) => row.storage_key).filter(Boolean);
          const mediaStore = socialMediaStore(env);
          if (mediaStore && keys.length) await Promise.all(keys.map((key) => mediaStore.delete(key).catch(() => {
          })));
          return respond({ ok: true, deleted: true, id: postId, removed_media: keys.length });
        } catch {
          return respond({ ok: false, error: "database_query_failed" }, 503);
        }
      }
      if (socialPostMatch && socialPostMatch[2] === "like" && (request.method === "POST" || request.method === "DELETE")) {
        const user = await getSessionUser(request, env);
        if (!user) return respond({ ok: false, error: "unauthorized" }, 401);
        const limited = rateLimit(request, "socialLike", RATE_LIMITS.socialLike, requestId);
        if (limited) return limited;
        const postId = decodeURIComponent(socialPostMatch[1]);
        try {
          const post = await env.DB.prepare("SELECT id,user_id,visibility FROM posts WHERE id=? AND is_published=1 AND is_deleted=0").bind(postId).first();
          if (!post) return respond({ ok: false, error: "post_not_found" }, 404);
          const access = await env.DB.prepare("SELECT 1 AS allowed FROM posts p LEFT JOIN profiles pr ON pr.user_id=p.user_id WHERE p.id=? AND NOT EXISTS(SELECT 1 FROM user_blocks b WHERE (b.blocker_user_id=? AND b.blocked_user_id=p.user_id) OR (b.blocker_user_id=p.user_id AND b.blocked_user_id=?)) AND (p.user_id=? OR (p.visibility='public' AND (COALESCE(pr.is_private,0)=0 OR EXISTS(SELECT 1 FROM follows WHERE follower_user_id=? AND followed_user_id=p.user_id))) OR (p.visibility='followers' AND EXISTS(SELECT 1 FROM follows WHERE follower_user_id=? AND followed_user_id=p.user_id)))").bind(postId, user.id, user.id, user.id, user.id, user.id).first();
          if (!access) return respond({ ok: false, error: "post_not_found" }, 404);
          if (request.method === "POST") {
            const r2 = await env.DB.prepare("INSERT OR IGNORE INTO post_likes (post_id,user_id) VALUES (?,?)").bind(postId, user.id).run();
            if (Number(r2?.meta?.changes || 0) === 1) {
              await env.DB.prepare("UPDATE posts SET like_count=like_count+1 WHERE id=?").bind(postId).run();
              await notifySocial(env, { userId: post.user_id, actorUserId: user.id, kind: "like", postId });
            }
            return respond({ ok: true, liked: true, already_liked: Number(r2?.meta?.changes || 0) === 0 });
          }
          const r = await env.DB.prepare("DELETE FROM post_likes WHERE post_id=? AND user_id=?").bind(postId, user.id).run();
          if (Number(r?.meta?.changes || 0) === 1) await env.DB.prepare("UPDATE posts SET like_count=MAX(0,like_count-1) WHERE id=?").bind(postId).run();
          return respond({ ok: true, liked: false });
        } catch {
          return respond({ ok: false, error: "database_query_failed" }, 503);
        }
      }
      if (socialPostMatch && socialPostMatch[2] === "comments" && (request.method === "GET" || request.method === "POST")) {
        let user = null;
        try {
          user = await getSessionUser(request, env);
        } catch {
        }
        const postId = decodeURIComponent(socialPostMatch[1]);
        if (request.method === "POST" && !user) return respond({ ok: false, error: "unauthorized" }, 401);
        if (request.method === "POST") {
          const limited = rateLimit(request, "socialComment", RATE_LIMITS.socialComment, requestId);
          if (limited) return limited;
        }
        if (request.method === "POST" && !requireJsonContentType(request)) return respond({ ok: false, error: "content_type_required" }, 415);
        let content = "", parentId = null;
        if (request.method === "POST") {
          const parsed = await parseBody(request, 4096);
          if (parsed.error) return respond({ ok: false, error: parsed.error.code || "invalid_json" }, parsed.error.code === "body_too_large" ? 413 : 400);
          content = String(parsed.body?.content || "").trim();
          if (!content || utf8ByteLength(content) > 1e3) return respond({ ok: false, error: "invalid_comment" }, 400);
          if (parsed.body?.parent_id !== void 0 && parsed.body?.parent_id !== null) {
            parentId = String(parsed.body.parent_id).trim();
            if (!parentId) return respond({ ok: false, error: "invalid_parent_comment" }, 400);
          }
        }
        try {
          const post = await env.DB.prepare("SELECT id,user_id,visibility FROM posts WHERE id=? AND is_published=1 AND is_deleted=0").bind(postId).first();
          if (!post) return respond({ ok: false, error: "post_not_found" }, 404);
          const access = await env.DB.prepare("SELECT 1 AS allowed FROM posts p LEFT JOIN profiles pr ON pr.user_id=p.user_id WHERE p.id=? AND NOT EXISTS(SELECT 1 FROM user_blocks b WHERE (b.blocker_user_id=? AND b.blocked_user_id=p.user_id) OR (b.blocker_user_id=p.user_id AND b.blocked_user_id=?)) AND (p.user_id=? OR (p.visibility='public' AND (COALESCE(pr.is_private,0)=0 OR EXISTS(SELECT 1 FROM follows WHERE follower_user_id=? AND followed_user_id=p.user_id))) OR (p.visibility='followers' AND EXISTS(SELECT 1 FROM follows WHERE follower_user_id=? AND followed_user_id=p.user_id)))").bind(postId, user?.id || "", user?.id || "", user?.id || "", user?.id || "", user?.id || "").first();
          if (!access) return respond({ ok: false, error: "post_not_found" }, 404);
          let parentAuthorId = null;
          if (parentId) {
            const parent = await env.DB.prepare("SELECT id,user_id,parent_comment_id FROM post_comments WHERE id=? AND post_id=? AND is_deleted=0").bind(parentId, postId).first();
            if (!parent || parent.parent_comment_id) return respond({ ok: false, error: "invalid_parent_comment" }, 400);
            parentAuthorId = parent.user_id;
          }
          if (request.method === "GET") {
            const limit = Number(url.searchParams.get("limit") || 30), offset = Number(url.searchParams.get("offset") || 0);
            if (!Number.isInteger(limit) || limit < 1 || limit > 50 || !Number.isInteger(offset) || offset < 0 || offset > 1e4) return respond({ ok: false, error: "invalid_pagination" }, 400);
            const viewerId = user?.id || "";
            const roots = await env.DB.prepare("SELECT c.id,c.post_id,c.user_id,c.content,c.parent_comment_id,c.created_at,c.like_count,pr.display_name,CASE WHEN EXISTS(SELECT 1 FROM comment_likes cl WHERE cl.comment_id=c.id AND cl.user_id=?) THEN 1 ELSE 0 END AS liked_by_me FROM post_comments c LEFT JOIN profiles pr ON pr.user_id=c.user_id WHERE c.post_id=? AND c.is_deleted=0 AND c.parent_comment_id IS NULL AND NOT EXISTS(SELECT 1 FROM user_mutes mu WHERE mu.muter_user_id=? AND mu.muted_user_id=c.user_id) ORDER BY c.created_at ASC,c.id ASC LIMIT ? OFFSET ?").bind(viewerId, postId, viewerId, limit + 1, offset).all();
            const page = (roots.results || []).slice(0, limit), hasMore = (roots.results || []).length > limit;
            let comments = page;
            if (page.length) {
              const replies = await env.DB.prepare("SELECT c.id,c.post_id,c.user_id,c.content,c.parent_comment_id,c.created_at,c.like_count,pr.display_name,CASE WHEN EXISTS(SELECT 1 FROM comment_likes cl WHERE cl.comment_id=c.id AND cl.user_id=?) THEN 1 ELSE 0 END AS liked_by_me FROM post_comments c LEFT JOIN profiles pr ON pr.user_id=c.user_id WHERE c.parent_comment_id IN (" + page.map(() => "?").join(",") + ") AND c.is_deleted=0 AND NOT EXISTS(SELECT 1 FROM user_mutes mu WHERE mu.muter_user_id=? AND mu.muted_user_id=c.user_id) ORDER BY c.created_at ASC,c.id ASC").bind(viewerId, ...page.map((root) => root.id), viewerId).all();
              const byParent = /* @__PURE__ */ new Map();
              for (const reply of replies.results || []) {
                const list = byParent.get(reply.parent_comment_id) || [];
                list.push(reply);
                byParent.set(reply.parent_comment_id, list);
              }
              comments = page.flatMap((root) => [root, ...byParent.get(root.id) || []]);
            }
            return respond({ ok: true, comments, pagination: { limit, offset, has_more: hasMore } });
          }
          const id = crypto.randomUUID();
          await env.DB.batch([
            env.DB.prepare("INSERT INTO profiles (id,user_id,display_name) VALUES (?,?,'\u06A9\u0627\u0631\u0628\u0631 \u0646\u062C\u0627\u062A \u0628\u062F\u0647') ON CONFLICT(user_id) DO NOTHING").bind(crypto.randomUUID(), user.id),
            env.DB.prepare("INSERT INTO post_comments (id,post_id,user_id,content,parent_comment_id) VALUES (?,?,?,?,?)").bind(id, postId, user.id, content, parentId),
            env.DB.prepare("UPDATE posts SET comment_count=comment_count+1 WHERE id=?").bind(postId)
          ]);
          if (parentAuthorId) {
            await notifySocial(env, { userId: parentAuthorId, actorUserId: user.id, kind: "reply", postId, commentId: id });
            if (post.user_id !== parentAuthorId) await notifySocial(env, { userId: post.user_id, actorUserId: user.id, kind: "comment", postId, commentId: id });
          } else {
            await notifySocial(env, { userId: post.user_id, actorUserId: user.id, kind: "comment", postId, commentId: id });
          }
          await notifyMentions(env, { actorUserId: user.id, postId, commentId: id, content });
          return respond({ ok: true, comment: { id, post_id: postId, user_id: user.id, content, parent_id: parentId } }, 201);
        } catch {
          return respond({ ok: false, error: "database_query_failed" }, 503);
        }
      }
      if (socialUserMatch) {
        const user = await getSessionUser(request, env);
        if (!user) return respond({ ok: false, error: "unauthorized" }, 401);
        let targetId = "";
        try {
          targetId = decodeURIComponent(socialUserMatch[1]);
        } catch {
          return respond({ ok: false, error: "user_not_found" }, 404);
        }
        const action = socialUserMatch[2];
        if (!targetId || targetId === user.id) return respond({ ok: false, error: "invalid_target" }, 400);
        const allowed = action === "report" ? request.method === "POST" : request.method === "POST" || request.method === "DELETE";
        if (!allowed) return respond({ ok: false, error: "method_not_allowed" }, 405);
        try {
          const target = await env.DB.prepare("SELECT id FROM users WHERE id=? AND status='active'").bind(targetId).first();
          if (!target) return respond({ ok: false, error: "user_not_found" }, 404);
          if (action === "report") {
            const limited = rateLimit(request, "socialReport", RATE_LIMITS.socialReport, requestId);
            if (limited) return limited;
            let body = {};
            try {
              body = await request.json();
            } catch {
              return respond({ ok: false, error: "invalid_body" }, 400);
            }
            const reason = String(body?.reason || "").trim();
            if (!["spam", "abuse", "impersonation", "harassment", "other"].includes(reason)) return respond({ ok: false, error: "invalid_reason" }, 400);
            const note = body?.note ? String(body.note).trim().slice(0, 500) : null;
            const inserted = await env.DB.prepare("INSERT OR IGNORE INTO user_reports (id,reporter_user_id,reported_user_id,reason,note) VALUES (?,?,?,?,?)").bind(crypto.randomUUID(), user.id, targetId, reason, note).run();
            const changed = Number(inserted?.meta?.changes || 0) === 1;
            return respond({ ok: true, reported: true, already_reported: !changed }, changed ? 201 : 200);
          }
          if (request.method === "POST") {
            const inserted = await env.DB.prepare("INSERT OR IGNORE INTO user_mutes (muter_user_id,muted_user_id) VALUES (?,?)").bind(user.id, targetId).run();
            return respond({ ok: true, muted: true, changed: Number(inserted?.meta?.changes || 0) === 1 });
          }
          const removed = await env.DB.prepare("DELETE FROM user_mutes WHERE muter_user_id=? AND muted_user_id=?").bind(user.id, targetId).run();
          return respond({ ok: true, muted: false, changed: Number(removed?.meta?.changes || 0) === 1 });
        } catch {
          return respond({ ok: false, error: "database_query_failed" }, 503);
        }
      }
      if (url.pathname === "/api/social/mutes" && request.method === "GET") {
        const user = await getSessionUser(request, env);
        if (!user) return respond({ ok: false, error: "unauthorized" }, 401);
        const limit = Number(url.searchParams.get("limit") || 50);
        const cursor = parseSocialCursor(url.searchParams.get("cursor"));
        if (!Number.isInteger(limit) || limit < 1 || limit > 100 || !cursor) return respond({ ok: false, error: "invalid_pagination" }, 400);
        try {
          const rows = await env.DB.prepare(
            "SELECT m.muted_user_id,pr.display_name,m.created_at FROM user_mutes m LEFT JOIN profiles pr ON pr.user_id=m.muted_user_id WHERE m.muter_user_id=? AND (?='' OR m.created_at<? OR (m.created_at=? AND m.muted_user_id<?)) ORDER BY m.created_at DESC, m.muted_user_id DESC LIMIT ?"
          ).bind(user.id, cursor.createdAt, cursor.createdAt, cursor.createdAt, cursor.id, limit + 1).all();
          const page = (rows.results || []).slice(0, limit), hasMore = (rows.results || []).length > limit, last = page[page.length - 1];
          const count = await env.DB.prepare("SELECT COUNT(*) AS n FROM user_mutes WHERE muter_user_id=?").bind(user.id).first();
          return respond({ ok: true, mutes: page, total: Number(count?.n || 0), pagination: { limit, has_more: hasMore, next_cursor: hasMore && last ? `${last.created_at}|${last.muted_user_id}` : null } });
        } catch {
          return respond({ ok: false, error: "database_query_failed" }, 503);
        }
      }
      if (url.pathname === "/api/admin/user-reports" && request.method === "GET") {
        const user = await getSessionUser(request, env);
        if (!user) return respond({ ok: false, error: "unauthorized" }, 401);
        if (user.role !== "admin") return respond({ ok: false, error: "forbidden" }, 403);
        const status = String(url.searchParams.get("status") || "open");
        if (!["open", "resolved", "dismissed", "all"].includes(status)) return respond({ ok: false, error: "invalid_status_filter" }, 400);
        const limit = Number(url.searchParams.get("limit") || 20), offset = Number(url.searchParams.get("offset") || 0);
        if (!Number.isInteger(limit) || limit < 1 || limit > 50 || !Number.isInteger(offset) || offset < 0 || offset > 1e4) return respond({ ok: false, error: "invalid_pagination" }, 400);
        try {
          const rows = await env.DB.prepare(
            "SELECT r.id,r.reporter_user_id,r.reported_user_id,r.reason,r.note,r.status,r.created_at,pr.display_name AS reported_name,pr.avatar_url AS reported_avatar,er.display_name AS reporter_name FROM user_reports r LEFT JOIN profiles pr ON pr.user_id=r.reported_user_id LEFT JOIN profiles er ON er.user_id=r.reporter_user_id WHERE (?='all' OR r.status=?) ORDER BY r.created_at DESC, r.id DESC LIMIT ? OFFSET ?"
          ).bind(status, status, limit, offset).all();
          const open = await env.DB.prepare("SELECT COUNT(*) AS n FROM user_reports WHERE status='open'").first();
          return respond({ ok: true, reports: rows.results || [], open: Number(open?.n || 0), status, pagination: { limit, offset } });
        } catch {
          return respond({ ok: false, error: "database_query_failed" }, 503);
        }
      }
      if (adminUserReportMatch && request.method === "POST") {
        const user = await getSessionUser(request, env);
        if (!user) return respond({ ok: false, error: "unauthorized" }, 401);
        if (user.role !== "admin") return respond({ ok: false, error: "forbidden" }, 403);
        let body = {};
        try {
          body = await request.json();
        } catch {
          return respond({ ok: false, error: "invalid_body" }, 400);
        }
        const decision = String(body?.status || "resolved");
        if (!["resolved", "dismissed"].includes(decision)) return respond({ ok: false, error: "invalid_status" }, 400);
        const reportId = decodeURIComponent(adminUserReportMatch[1]);
        try {
          const updated = await env.DB.prepare("UPDATE user_reports SET status=?,reviewed_by=?,reviewed_at=CURRENT_TIMESTAMP WHERE id=? AND status='open'").bind(decision, user.id, reportId).run();
          if (Number(updated?.meta?.changes || 0) !== 1) return respond({ ok: false, error: "report_not_found" }, 404);
          return respond({ ok: true, report: { id: reportId, status: decision } });
        } catch {
          return respond({ ok: false, error: "database_query_failed" }, 503);
        }
      }
      if (url.pathname === "/api/social/notifications" && request.method === "GET") {
        const user = await getSessionUser(request, env);
        if (!user) return respond({ ok: false, error: "unauthorized" }, 401);
        const limit = Number(url.searchParams.get("limit") || 30), offset = Number(url.searchParams.get("offset") || 0);
        if (!Number.isInteger(limit) || limit < 1 || limit > 50 || !Number.isInteger(offset) || offset < 0 || offset > 1e4) return respond({ ok: false, error: "invalid_pagination" }, 400);
        try {
          const rows = await env.DB.prepare(
            "SELECT n.id,n.kind,n.post_id,n.comment_id,n.shop_id,n.product_id,n.note,n.is_read,n.created_at,n.actor_user_id,pr.display_name AS actor_name,pr.avatar_url AS actor_avatar,sa.shop_name AS shop_name,p.name AS product_name,(SELECT substr(COALESCE(p.content,''),1,80) FROM posts p WHERE p.id=n.post_id) AS post_snippet FROM notifications n LEFT JOIN profiles pr ON pr.user_id=n.actor_user_id LEFT JOIN seller_applications sa ON sa.id=n.shop_id LEFT JOIN products p ON p.id=n.product_id WHERE n.user_id=? AND (n.kind='moderation' OR (NOT EXISTS(SELECT 1 FROM user_blocks b WHERE (b.blocker_user_id=n.user_id AND b.blocked_user_id=n.actor_user_id) OR (b.blocker_user_id=n.actor_user_id AND b.blocked_user_id=n.user_id)) AND NOT EXISTS(SELECT 1 FROM user_mutes mu WHERE mu.muter_user_id=n.user_id AND mu.muted_user_id=n.actor_user_id))) ORDER BY n.created_at DESC, n.id DESC LIMIT ? OFFSET ?"
          ).bind(user.id, limit + 1, offset).all();
          const notifications = (rows.results || []).slice(0, limit);
          const unread = await env.DB.prepare("SELECT COUNT(*) AS n FROM notifications WHERE user_id=? AND is_read=0 AND (kind='moderation' OR (NOT EXISTS(SELECT 1 FROM user_blocks b WHERE (b.blocker_user_id=notifications.user_id AND b.blocked_user_id=notifications.actor_user_id) OR (b.blocker_user_id=notifications.actor_user_id AND b.blocked_user_id=notifications.user_id)) AND NOT EXISTS(SELECT 1 FROM user_mutes mu WHERE mu.muter_user_id=notifications.user_id AND mu.muted_user_id=notifications.actor_user_id)))").bind(user.id).first();
          return respond({ ok: true, notifications, unread: Number(unread?.n || 0), pagination: { limit, offset, has_more: (rows.results || []).length > limit } });
        } catch {
          return respond({ ok: false, error: "database_query_failed" }, 503);
        }
      }
      if (url.pathname === "/api/social/notifications/read" && request.method === "POST") {
        const user = await getSessionUser(request, env);
        if (!user) return respond({ ok: false, error: "unauthorized" }, 401);
        try {
          const result = await env.DB.prepare("UPDATE notifications SET is_read=1 WHERE user_id=? AND is_read=0").bind(user.id).run();
          return respond({ ok: true, marked: Number(result?.meta?.changes || 0) });
        } catch {
          return respond({ ok: false, error: "database_query_failed" }, 503);
        }
      }
      if (url.pathname === "/api/social/messages" && request.method === "GET") {
        const user = await getSessionUser(request, env);
        if (!user) return respond({ ok: false, error: "unauthorized" }, 401);
        const limit = Number(url.searchParams.get("limit") || 30);
        const cursor = parseSocialCursor(url.searchParams.get("cursor"));
        if (!Number.isInteger(limit) || limit < 1 || limit > 50 || !cursor) return respond({ ok: false, error: "invalid_pagination" }, 400);
        const rawFilter = url.searchParams.get("filter");
        const filter = rawFilter === null || rawFilter === "" || rawFilter === "all" ? "all" : rawFilter === "unread" ? "unread" : null;
        if (!filter) return respond({ ok: false, error: "invalid_filter" }, 400);
        try {
          const rows = await env.DB.prepare(
            "WITH pair AS (SELECT CASE WHEN m.sender_user_id=? THEN m.recipient_user_id ELSE m.sender_user_id END AS peer_id,m.id,m.body,m.media_key,m.lat,m.lng,m.created_at,m.sender_user_id,m.read_at,SUM(CASE WHEN m.recipient_user_id=? AND m.is_request=0 AND m.read_at IS NULL THEN 1 ELSE 0 END) OVER (PARTITION BY CASE WHEN m.sender_user_id=? THEN m.recipient_user_id ELSE m.sender_user_id END) AS peer_unread,ROW_NUMBER() OVER (PARTITION BY CASE WHEN m.sender_user_id=? THEN m.recipient_user_id ELSE m.sender_user_id END ORDER BY m.created_at DESC,m.rowid DESC) AS rn FROM direct_messages m WHERE (m.sender_user_id=? OR m.recipient_user_id=?) AND m.is_deleted=0 AND (m.is_request=0 OR m.sender_user_id=?) AND m.rowid > COALESCE((SELECT c.cleared_seq FROM direct_message_clears c WHERE c.user_id=? AND c.peer_id=CASE WHEN m.sender_user_id=? THEN m.recipient_user_id ELSE m.sender_user_id END),0) AND NOT EXISTS(SELECT 1 FROM direct_message_hides h WHERE h.user_id=? AND h.message_id=m.id)) SELECT p.peer_id,p.id AS last_message_id,p.body AS last_message,p.created_at AS last_at,p.sender_user_id AS last_sender_id,(p.media_key IS NOT NULL) AS last_has_media,(p.lat IS NOT NULL) AS last_has_location,pr.display_name,pr.avatar_url,p.peer_unread AS unread,CASE WHEN EXISTS(SELECT 1 FROM direct_message_requests dr WHERE dr.owner_user_id=p.peer_id AND dr.requester_user_id=? AND dr.status='pending') THEN 1 ELSE 0 END AS request_pending,CASE WHEN EXISTS(SELECT 1 FROM direct_message_pins pin WHERE pin.user_id=? AND pin.peer_id=p.peer_id) THEN 1 ELSE 0 END AS pinned FROM pair p JOIN users pu ON pu.id=p.peer_id AND pu.status='active' LEFT JOIN profiles pr ON pr.user_id=p.peer_id WHERE p.rn=1 AND NOT EXISTS(SELECT 1 FROM user_blocks b WHERE (b.blocker_user_id=? AND b.blocked_user_id=p.peer_id) OR (b.blocker_user_id=p.peer_id AND b.blocked_user_id=?)) AND (?='all' OR p.peer_unread>0) AND (?='' OR p.created_at<? OR (p.created_at=? AND p.peer_id<?)) ORDER BY p.created_at DESC,p.peer_id DESC LIMIT ?"
          ).bind(user.id, user.id, user.id, user.id, user.id, user.id, user.id, user.id, user.id, user.id, user.id, user.id, user.id, user.id, filter, cursor.createdAt, cursor.createdAt, cursor.createdAt, cursor.id, limit + 1).all();
          const page = (rows.results || []).slice(0, limit), hasMore = (rows.results || []).length > limit, last = page[page.length - 1];
          const unread = await env.DB.prepare(
            "SELECT COUNT(*) AS n FROM direct_messages m JOIN users su ON su.id=m.sender_user_id AND su.status='active' WHERE m.recipient_user_id=? AND m.is_deleted=0 AND m.is_request=0 AND m.read_at IS NULL AND m.rowid > COALESCE((SELECT c.cleared_seq FROM direct_message_clears c WHERE c.user_id=? AND c.peer_id=m.sender_user_id),0) AND NOT EXISTS(SELECT 1 FROM direct_message_hides h WHERE h.user_id=? AND h.message_id=m.id) AND NOT EXISTS(SELECT 1 FROM user_blocks b WHERE (b.blocker_user_id=? AND b.blocked_user_id=m.sender_user_id) OR (b.blocker_user_id=m.sender_user_id AND b.blocked_user_id=?))"
          ).bind(user.id, user.id, user.id, user.id, user.id).first();
          const requests = await env.DB.prepare(
            "SELECT COUNT(*) AS n FROM direct_message_requests r WHERE r.owner_user_id=? AND r.status='pending' AND EXISTS(SELECT 1 FROM direct_messages m WHERE m.sender_user_id=r.requester_user_id AND m.recipient_user_id=r.owner_user_id AND m.is_request=1 AND m.is_deleted=0)"
          ).bind(user.id).first();
          return respond({ ok: true, filter, conversations: page, total_unread: Number(unread?.n || 0), total_requests: Number(requests?.n || 0), pagination: { limit, has_more: hasMore, next_cursor: hasMore && last ? `${last.last_at}|${last.peer_id}` : null } });
        } catch {
          return respond({ ok: false, error: "database_query_failed" }, 503);
        }
      }
      if (socialMessageMediaMatch && request.method === "GET") {
        const user = await getSessionUser(request, env);
        if (!user) return respond({ ok: false, error: "unauthorized" }, 401);
        const mediaStore = socialMediaStore(env);
        if (!mediaStore) return respond({ ok: false, error: "social_media_storage_unavailable" }, 503);
        let messageId = "";
        try {
          messageId = decodeURIComponent(socialMessageMediaMatch[1]);
        } catch {
          return respond({ ok: false, error: "media_not_found" }, 404);
        }
        try {
          const row = await env.DB.prepare("SELECT id,sender_user_id,recipient_user_id,is_request,is_deleted,media_key,media_mime FROM direct_messages WHERE id=?").bind(messageId).first();
          if (!row || !row.media_key || Number(row.is_deleted)) return respond({ ok: false, error: "media_not_found" }, 404);
          const mine = row.sender_user_id === user.id || row.recipient_user_id === user.id;
          if (!mine) return respond({ ok: false, error: "media_not_found" }, 404);
          if (Number(row.is_request) && row.recipient_user_id === user.id) return respond({ ok: false, error: "media_not_found" }, 404);
          const hiddenFromMe = await env.DB.prepare("SELECT 1 AS x FROM direct_message_hides WHERE user_id=? AND message_id=? LIMIT 1").bind(user.id, row.id).first();
          if (hiddenFromMe) return respond({ ok: false, error: "media_not_found" }, 404);
          const peerId = row.sender_user_id === user.id ? row.recipient_user_id : row.sender_user_id;
          if (await blockEdgeExists(env.DB, user.id, peerId)) return respond({ ok: false, error: "media_not_found" }, 404);
          const object = await mediaStore.get(row.media_key);
          if (!object) return respond({ ok: false, error: "media_not_found" }, 404);
          const mime = ["image/jpeg", "image/png", "image/webp"].includes(row.media_mime) ? row.media_mime : "application/octet-stream";
          return new Response(object.body, { status: 200, headers: corsHeaders(request, env, {
            "Content-Type": mime,
            "Content-Disposition": "inline",
            "Cache-Control": "private, no-store",
            "X-Content-Type-Options": "nosniff",
            "X-Request-ID": requestId
          }) });
        } catch {
          return respond({ ok: false, error: "media_read_failed" }, 503);
        }
      }
      if (url.pathname === "/api/social/messages/search" && request.method === "GET") {
        const user = await getSessionUser(request, env);
        if (!user) return respond({ ok: false, error: "unauthorized" }, 401);
        const limited = rateLimit(request, "socialMessageSearch", RATE_LIMITS.socialMessageSearch, requestId);
        if (limited) return limited;
        const q = String(url.searchParams.get("q") || "").trim();
        if (!q || utf8ByteLength(q) > 80) return respond({ ok: false, error: "invalid_search_query" }, 400);
        const limit = Number(url.searchParams.get("limit") || 20);
        const cursor = parseSocialCursor(url.searchParams.get("cursor"));
        if (!Number.isInteger(limit) || limit < 1 || limit > 50 || !cursor) return respond({ ok: false, error: "invalid_pagination" }, 400);
        const pattern = "%" + q.replace(/[\\%_]/g, (ch) => "\\" + ch) + "%";
        try {
          const rows = await env.DB.prepare(
            "SELECT m.id,m.body,m.created_at,m.sender_user_id,m.recipient_user_id,m.rowid AS seq,CASE WHEN m.sender_user_id=? THEN m.recipient_user_id ELSE m.sender_user_id END AS peer_id,pr.display_name,pr.avatar_url,(m.media_key IS NOT NULL) AS has_media FROM direct_messages m LEFT JOIN profiles pr ON pr.user_id=CASE WHEN m.sender_user_id=? THEN m.recipient_user_id ELSE m.sender_user_id END WHERE (m.sender_user_id=? OR m.recipient_user_id=?) AND m.is_deleted=0 AND (m.is_request=0 OR m.sender_user_id=?) AND m.rowid > COALESCE((SELECT c.cleared_seq FROM direct_message_clears c WHERE c.user_id=? AND c.peer_id=CASE WHEN m.sender_user_id=? THEN m.recipient_user_id ELSE m.sender_user_id END),0) AND NOT EXISTS(SELECT 1 FROM direct_message_hides h WHERE h.user_id=? AND h.message_id=m.id) AND NOT EXISTS(SELECT 1 FROM user_blocks b WHERE (b.blocker_user_id=? AND b.blocked_user_id=CASE WHEN m.sender_user_id=? THEN m.recipient_user_id ELSE m.sender_user_id END) OR (b.blocker_user_id=CASE WHEN m.sender_user_id=? THEN m.recipient_user_id ELSE m.sender_user_id END AND b.blocked_user_id=?)) AND m.body LIKE ? ESCAPE '\\' AND (?='' OR m.created_at<? OR (m.created_at=? AND m.rowid<?)) ORDER BY m.created_at DESC,m.rowid DESC LIMIT ?"
          ).bind(user.id, user.id, user.id, user.id, user.id, user.id, user.id, user.id, user.id, user.id, user.id, user.id, pattern, cursor.createdAt, cursor.createdAt, cursor.createdAt, cursor.id, limit + 1).all();
          const page = (rows.results || []).slice(0, limit), hasMore = (rows.results || []).length > limit, last = page[page.length - 1];
          const needle = q.toLowerCase();
          const results = page.map((row) => {
            const body = String(row.body || "");
            const idx = body.toLowerCase().indexOf(needle);
            const start = idx > 40 ? idx - 40 : 0;
            return {
              id: row.id,
              peer_id: row.peer_id,
              display_name: row.display_name || "\u06A9\u0627\u0631\u0628\u0631 \u0646\u062C\u0627\u062A \u0628\u062F\u0647",
              avatar_url: row.avatar_url || null,
              mine: row.sender_user_id === user.id,
              snippet: (start > 0 ? "\u2026" : "") + body.slice(start, start + 120) + (body.length > start + 120 ? "\u2026" : ""),
              created_at: row.created_at,
              has_media: Boolean(row.has_media)
            };
          });
          return respond({ ok: true, query: q, results, pagination: { limit, has_more: hasMore, next_cursor: hasMore && last ? `${last.created_at}|${last.seq}` : null } });
        } catch {
          return respond({ ok: false, error: "database_query_failed" }, 503);
        }
      }
      if (url.pathname === "/api/social/messages/requests" && request.method === "GET") {
        const user = await getSessionUser(request, env);
        if (!user) return respond({ ok: false, error: "unauthorized" }, 401);
        const limit = Number(url.searchParams.get("limit") || 30);
        const cursor = parseSocialCursor(url.searchParams.get("cursor"));
        if (!Number.isInteger(limit) || limit < 1 || limit > 50 || !cursor) return respond({ ok: false, error: "invalid_pagination" }, 400);
        try {
          const rows = await env.DB.prepare(
            "SELECT r.requester_user_id AS peer_id,r.created_at AS requested_at,pr.display_name,pr.avatar_url,(SELECT CASE WHEN m.media_key IS NOT NULL THEN 1 ELSE 0 END FROM direct_messages m WHERE m.sender_user_id=r.requester_user_id AND m.recipient_user_id=r.owner_user_id AND m.is_request=1 AND m.is_deleted=0 ORDER BY m.created_at DESC,m.rowid DESC LIMIT 1) AS last_has_media,(SELECT COUNT(*) FROM direct_messages m WHERE m.sender_user_id=r.requester_user_id AND m.recipient_user_id=r.owner_user_id AND m.is_request=1 AND m.is_deleted=0) AS message_count,(SELECT m.body FROM direct_messages m WHERE m.sender_user_id=r.requester_user_id AND m.recipient_user_id=r.owner_user_id AND m.is_request=1 AND m.is_deleted=0 ORDER BY m.created_at DESC,m.rowid DESC LIMIT 1) AS last_message FROM direct_message_requests r JOIN users u ON u.id=r.requester_user_id AND u.status='active' LEFT JOIN profiles pr ON pr.user_id=r.requester_user_id WHERE r.owner_user_id=? AND r.status='pending' AND EXISTS(SELECT 1 FROM direct_messages m WHERE m.sender_user_id=r.requester_user_id AND m.recipient_user_id=r.owner_user_id AND m.is_request=1 AND m.is_deleted=0) AND NOT EXISTS(SELECT 1 FROM user_blocks b WHERE (b.blocker_user_id=? AND b.blocked_user_id=r.requester_user_id) OR (b.blocker_user_id=r.requester_user_id AND b.blocked_user_id=?)) AND (?='' OR r.created_at<? OR (r.created_at=? AND r.requester_user_id<?)) ORDER BY r.created_at DESC,r.requester_user_id DESC LIMIT ?"
          ).bind(user.id, user.id, user.id, cursor.createdAt, cursor.createdAt, cursor.createdAt, cursor.id, limit + 1).all();
          const page = (rows.results || []).slice(0, limit), hasMore = (rows.results || []).length > limit, last = page[page.length - 1];
          return respond({ ok: true, requests: page, pagination: { limit, has_more: hasMore, next_cursor: hasMore && last ? `${last.requested_at}|${last.peer_id}` : null } });
        } catch {
          return respond({ ok: false, error: "database_query_failed" }, 503);
        }
      }
      if (socialMessageMatch && request.method === "GET") {
        const user = await getSessionUser(request, env);
        if (!user) return respond({ ok: false, error: "unauthorized" }, 401);
        let peerId = "";
        try {
          peerId = decodeURIComponent(socialMessageMatch[1]);
        } catch {
          return respond({ ok: false, error: "conversation_not_found" }, 404);
        }
        if (peerId === user.id) return respond({ ok: false, error: "invalid_message_target" }, 400);
        const limit = Number(url.searchParams.get("limit") || 30);
        const cursor = parseSocialCursor(url.searchParams.get("before"));
        if (!Number.isInteger(limit) || limit < 1 || limit > 50 || !cursor) return respond({ ok: false, error: "invalid_pagination" }, 400);
        try {
          const peer = await env.DB.prepare("SELECT u.id,p.display_name,p.avatar_url FROM users u LEFT JOIN profiles p ON p.user_id=u.id WHERE u.id=? AND u.status='active'").bind(peerId).first();
          if (!peer) return respond({ ok: false, error: "conversation_not_found" }, 404);
          if (await blockEdgeExists(env.DB, user.id, peerId)) return respond({ ok: false, error: "conversation_not_found" }, 404);
          const asOwner = await env.DB.prepare("SELECT status FROM direct_message_requests WHERE owner_user_id=? AND requester_user_id=?").bind(user.id, peerId).first();
          if (asOwner && asOwner.status !== "accepted") return respond({ ok: false, error: "conversation_not_found" }, 404);
          const asRequester = await env.DB.prepare("SELECT status FROM direct_message_requests WHERE owner_user_id=? AND requester_user_id=?").bind(peerId, user.id).first();
          if (asRequester && asRequester.status === "declined") return respond({ ok: false, error: "conversation_not_found" }, 404);
          const rows = await env.DB.prepare(
            "SELECT m.id,m.sender_user_id,m.recipient_user_id,m.body,m.is_request,(m.media_key IS NOT NULL) AS has_media,(m.lat IS NOT NULL) AS has_location,m.lat,m.lng,m.edited_at,m.read_at,m.created_at,m.rowid AS seq FROM direct_messages m WHERE m.is_deleted=0 AND (m.is_request=0 OR m.sender_user_id=?) AND ((m.sender_user_id=? AND m.recipient_user_id=?) OR (m.sender_user_id=? AND m.recipient_user_id=?)) AND m.rowid > COALESCE((SELECT c.cleared_seq FROM direct_message_clears c WHERE c.user_id=? AND c.peer_id=?),0) AND NOT EXISTS(SELECT 1 FROM direct_message_hides h WHERE h.user_id=? AND h.message_id=m.id) AND (?='' OR m.created_at<? OR (m.created_at=? AND m.rowid<?)) ORDER BY m.created_at DESC,m.rowid DESC LIMIT ?"
          ).bind(user.id, user.id, peerId, peerId, user.id, user.id, peerId, user.id, cursor.createdAt, cursor.createdAt, cursor.createdAt, cursor.id, limit + 1).all();
          const page = (rows.results || []).slice(0, limit), hasMore = (rows.results || []).length > limit, oldest = page[page.length - 1];
          const unread = await env.DB.prepare("SELECT COUNT(*) AS n FROM direct_messages WHERE sender_user_id=? AND recipient_user_id=? AND is_deleted=0 AND is_request=0 AND read_at IS NULL AND rowid > COALESCE((SELECT cleared_seq FROM direct_message_clears WHERE user_id=? AND peer_id=?),0) AND NOT EXISTS(SELECT 1 FROM direct_message_hides h WHERE h.user_id=? AND h.message_id=direct_messages.id)").bind(peerId, user.id, user.id, peerId, user.id).first();
          return respond({ ok: true, peer: { user_id: peer.id, display_name: peer.display_name || "\u06A9\u0627\u0631\u0628\u0631 \u0646\u062C\u0627\u062A \u0628\u062F\u0647", avatar_url: peer.avatar_url || null }, request_pending: Boolean(asRequester && asRequester.status === "pending"), messages: page.slice().reverse().map(({ seq, ...message }) => message), unread: Number(unread?.n || 0), pagination: { limit, has_more: hasMore, next_cursor: hasMore && oldest ? `${oldest.created_at}|${oldest.seq}` : null } });
        } catch {
          return respond({ ok: false, error: "database_query_failed" }, 503);
        }
      }
      if (socialMessageMatch && request.method === "POST") {
        const user = await getSessionUser(request, env);
        if (!user) return respond({ ok: false, error: "unauthorized" }, 401);
        const limited = rateLimit(request, "socialMessage", RATE_LIMITS.socialMessage, requestId);
        if (limited) return limited;
        const contentType = String(request.headers.get("Content-Type") || "").toLowerCase();
        let body = "", mediaBytes = null, mediaMime = null, mediaSize = 0, lat = null, lng = null, locationSet = false;
        if (contentType.startsWith("multipart/form-data")) {
          const limitedMedia = rateLimit(request, "socialMessageMedia", RATE_LIMITS.socialMessageMedia, requestId);
          if (limitedMedia) return limitedMedia;
          if (Number(request.headers.get("Content-Length") || 0) > 6 * 1024 * 1024) return respond({ ok: false, error: "body_too_large" }, 413);
          let form;
          try {
            form = await request.formData();
          } catch {
            return respond({ ok: false, error: "invalid_media_form" }, 400);
          }
          body = String(form.get("body") || "").trim();
          const file = form.get("media");
          if (file && typeof file !== "string" && typeof file.arrayBuffer === "function" && file.size > 0) {
            if (file.size > 5 * 1024 * 1024) return respond({ ok: false, error: "message_media_too_large" }, 400);
            mediaMime = String(file.type || "").toLowerCase();
            if (!["image/jpeg", "image/png", "image/webp"].includes(mediaMime)) return respond({ ok: false, error: "unsupported_message_media" }, 400);
            mediaBytes = new Uint8Array(await file.arrayBuffer());
            const signatureOk = mediaMime === "image/jpeg" ? mediaBytes[0] === 255 && mediaBytes[1] === 216 && mediaBytes[2] === 255 : mediaMime === "image/png" ? mediaBytes[0] === 137 && mediaBytes[1] === 80 && mediaBytes[2] === 78 && mediaBytes[3] === 71 : String.fromCharCode(...mediaBytes.slice(0, 4)) === "RIFF" && String.fromCharCode(...mediaBytes.slice(8, 12)) === "WEBP";
            if (!signatureOk) return respond({ ok: false, error: "invalid_media_content" }, 400);
            mediaSize = file.size;
          }
          if (!body && !mediaBytes) return respond({ ok: false, error: "invalid_message" }, 400);
        } else {
          if (!requireJsonContentType(request)) return respond({ ok: false, error: "content_type_required" }, 415);
          const parsed = await parseBody(request, 4096);
          if (parsed.error) return respond({ ok: false, error: parsed.error.code || "invalid_json" }, parsed.error.code === "body_too_large" ? 413 : 400);
          body = String(parsed.body?.body || "").trim();
          const rawLat = parsed.body?.lat, rawLng = parsed.body?.lng;
          if (rawLat !== void 0 || rawLng !== void 0) {
            if (rawLat === void 0 || rawLng === void 0) return respond({ ok: false, error: "invalid_location" }, 400);
            const latNum = Number(rawLat), lngNum = Number(rawLng);
            if (!Number.isFinite(latNum) || !Number.isFinite(lngNum) || latNum < -90 || latNum > 90 || lngNum < -180 || lngNum > 180) return respond({ ok: false, error: "invalid_location" }, 400);
            lat = latNum;
            lng = lngNum;
            locationSet = true;
          }
          if (!body && !locationSet) return respond({ ok: false, error: "invalid_message" }, 400);
        }
        if (utf8ByteLength(body) > 2e3) return respond({ ok: false, error: "invalid_message" }, 400);
        let peerId = "";
        try {
          peerId = decodeURIComponent(socialMessageMatch[1]);
        } catch {
          return respond({ ok: false, error: "conversation_not_found" }, 404);
        }
        if (peerId === user.id) return respond({ ok: false, error: "invalid_message_target" }, 400);
        let mediaKey = null;
        try {
          const peer = await env.DB.prepare("SELECT u.id,COALESCE(p.is_private,0) AS is_private FROM users u LEFT JOIN profiles p ON p.user_id=u.id WHERE u.id=? AND u.status='active'").bind(peerId).first();
          if (!peer) return respond({ ok: false, error: "conversation_not_found" }, 404);
          if (await blockEdgeExists(env.DB, user.id, peerId)) return respond({ ok: false, error: "conversation_not_found" }, 404);
          const decision = await env.DB.prepare("SELECT status FROM direct_message_requests WHERE owner_user_id=? AND requester_user_id=?").bind(peerId, user.id).first();
          if (decision && decision.status === "declined") return respond({ ok: false, error: "message_request_declined" }, 403);
          let isRequest = 0;
          if (Number(peer.is_private) && (!decision || decision.status !== "accepted")) {
            const known = await env.DB.prepare("SELECT 1 AS x FROM follows WHERE follower_user_id=? AND followed_user_id=?").bind(peerId, user.id).first();
            if (!known) {
              isRequest = 1;
              const opened = await env.DB.prepare("INSERT INTO direct_message_requests (owner_user_id,requester_user_id) VALUES (?,?) ON CONFLICT(owner_user_id,requester_user_id) DO NOTHING").bind(peerId, user.id).run();
              if (Number(opened?.meta?.changes) === 1) await notifySocial(env, { userId: peerId, actorUserId: user.id, kind: "message_request" });
            }
          }
          await env.DB.prepare("INSERT INTO profiles (id,user_id,display_name) VALUES (?,?,'\u06A9\u0627\u0631\u0628\u0631 \u0646\u062C\u0627\u062A \u0628\u062F\u0647') ON CONFLICT(user_id) DO NOTHING").bind(crypto.randomUUID(), user.id).run();
          if (mediaBytes) {
            const mediaStore = socialMediaStore(env);
            if (!mediaStore) return respond({ ok: false, error: "social_media_storage_unavailable" }, 503);
            mediaKey = "social/dm/" + user.id + "/" + crypto.randomUUID();
            await mediaStore.put(mediaKey, mediaBytes, { httpMetadata: { contentType: mediaMime } });
          }
          const id = crypto.randomUUID();
          await env.DB.prepare("INSERT INTO direct_messages (id,sender_user_id,recipient_user_id,body,is_request,media_key,media_mime,media_size,lat,lng) VALUES (?,?,?,?,?,?,?,?,?,?)").bind(id, user.id, peerId, body, isRequest, mediaKey, mediaMime, mediaSize || null, lat, lng).run();
          const saved = await env.DB.prepare("SELECT id,sender_user_id,recipient_user_id,body,is_request,(media_key IS NOT NULL) AS has_media,(lat IS NOT NULL) AS has_location,lat,lng,edited_at,read_at,created_at FROM direct_messages WHERE id=?").bind(id).first();
          return respond({ ok: true, message: saved }, 201);
        } catch {
          if (mediaKey) {
            const store = socialMediaStore(env);
            if (store) await store.delete(mediaKey).catch(() => {
            });
          }
          return respond({ ok: false, error: "database_query_failed" }, 503);
        }
      }
      if (socialMessageDecisionMatch && request.method === "POST") {
        const user = await getSessionUser(request, env);
        if (!user) return respond({ ok: false, error: "unauthorized" }, 401);
        const limited = rateLimit(request, "socialMessageRequest", RATE_LIMITS.socialMessageRequest, requestId);
        if (limited) return limited;
        const action = socialMessageDecisionMatch[2];
        let peerId = "";
        try {
          peerId = decodeURIComponent(socialMessageDecisionMatch[1]);
        } catch {
          return respond({ ok: false, error: "request_not_found" }, 404);
        }
        if (peerId === user.id) return respond({ ok: false, error: "invalid_message_target" }, 400);
        try {
          const peer = await env.DB.prepare("SELECT id FROM users WHERE id=? AND status='active'").bind(peerId).first();
          if (!peer) return respond({ ok: false, error: "request_not_found" }, 404);
          if (await blockEdgeExists(env.DB, user.id, peerId)) return respond({ ok: false, error: "conversation_not_found" }, 404);
          const request2 = await env.DB.prepare("SELECT status FROM direct_message_requests WHERE owner_user_id=? AND requester_user_id=?").bind(user.id, peerId).first();
          if (!request2 || request2.status !== "pending") return respond({ ok: false, error: "request_not_found" }, 404);
          if (action === "accept") {
            const release = await env.DB.batch([
              env.DB.prepare("UPDATE direct_message_requests SET status='accepted',decided_at=CURRENT_TIMESTAMP WHERE owner_user_id=? AND requester_user_id=? AND status='pending'").bind(user.id, peerId),
              env.DB.prepare("UPDATE direct_messages SET is_request=0 WHERE sender_user_id=? AND recipient_user_id=? AND is_request=1").bind(peerId, user.id),
              env.DB.prepare("UPDATE notifications SET is_read=1 WHERE user_id=? AND actor_user_id=? AND kind='message_request' AND is_read=0").bind(user.id, peerId)
            ]);
            return respond({ ok: true, accepted: true, released: Number(release?.[1]?.meta?.changes || 0) });
          }
          const held = await env.DB.prepare("SELECT media_key FROM direct_messages WHERE sender_user_id=? AND recipient_user_id=? AND is_request=1 AND is_deleted=0 AND media_key IS NOT NULL").bind(peerId, user.id).all();
          const remove = await env.DB.batch([
            env.DB.prepare("UPDATE direct_message_requests SET status='declined',decided_at=CURRENT_TIMESTAMP WHERE owner_user_id=? AND requester_user_id=? AND status='pending'").bind(user.id, peerId),
            env.DB.prepare("UPDATE direct_messages SET is_deleted=1 WHERE sender_user_id=? AND recipient_user_id=? AND is_request=1 AND is_deleted=0").bind(peerId, user.id),
            env.DB.prepare("UPDATE notifications SET is_read=1 WHERE user_id=? AND actor_user_id=? AND kind='message_request' AND is_read=0").bind(user.id, peerId)
          ]);
          const store = socialMediaStore(env);
          if (store) for (const line of held.results || []) await store.delete(line.media_key).catch(() => {
          });
          return respond({ ok: true, declined: true, removed: Number(remove?.[1]?.meta?.changes || 0) });
        } catch {
          return respond({ ok: false, error: "database_query_failed" }, 503);
        }
      }
      if (socialMessageReadMatch && request.method === "POST") {
        const user = await getSessionUser(request, env);
        if (!user) return respond({ ok: false, error: "unauthorized" }, 401);
        const limited = rateLimit(request, "socialMessageRead", RATE_LIMITS.socialMessageRead, requestId);
        if (limited) return limited;
        let peerId = "";
        try {
          peerId = decodeURIComponent(socialMessageReadMatch[1]);
        } catch {
          return respond({ ok: false, error: "conversation_not_found" }, 404);
        }
        if (peerId === user.id) return respond({ ok: false, error: "invalid_message_target" }, 400);
        try {
          const peer = await env.DB.prepare("SELECT id FROM users WHERE id=? AND status='active'").bind(peerId).first();
          if (!peer) return respond({ ok: false, error: "conversation_not_found" }, 404);
          if (await blockEdgeExists(env.DB, user.id, peerId)) return respond({ ok: false, error: "conversation_not_found" }, 404);
          const asOwner = await env.DB.prepare("SELECT status FROM direct_message_requests WHERE owner_user_id=? AND requester_user_id=?").bind(user.id, peerId).first();
          if (asOwner && asOwner.status !== "accepted") return respond({ ok: false, error: "conversation_not_found" }, 404);
          const result = await env.DB.prepare("UPDATE direct_messages SET read_at=CURRENT_TIMESTAMP WHERE sender_user_id=? AND recipient_user_id=? AND is_deleted=0 AND is_request=0 AND read_at IS NULL").bind(peerId, user.id).run();
          return respond({ ok: true, marked: Number(result?.meta?.changes || 0) });
        } catch {
          return respond({ ok: false, error: "database_query_failed" }, 503);
        }
      }
      if (socialMessagePinMatch && (request.method === "POST" || request.method === "DELETE")) {
        const user = await getSessionUser(request, env);
        if (!user) return respond({ ok: false, error: "unauthorized" }, 401);
        const limited = rateLimit(request, "socialMessagePin", RATE_LIMITS.socialMessagePin, requestId);
        if (limited) return limited;
        let peerId = "";
        try {
          peerId = decodeURIComponent(socialMessagePinMatch[1]);
        } catch {
          return respond({ ok: false, error: "conversation_not_found" }, 404);
        }
        if (peerId === user.id) return respond({ ok: false, error: "invalid_message_target" }, 400);
        try {
          const peer = await env.DB.prepare("SELECT id FROM users WHERE id=? AND status='active'").bind(peerId).first();
          if (!peer) return respond({ ok: false, error: "conversation_not_found" }, 404);
          if (await blockEdgeExists(env.DB, user.id, peerId)) return respond({ ok: false, error: "conversation_not_found" }, 404);
          const asOwner = await env.DB.prepare("SELECT status FROM direct_message_requests WHERE owner_user_id=? AND requester_user_id=?").bind(user.id, peerId).first();
          if (asOwner && asOwner.status !== "accepted") return respond({ ok: false, error: "conversation_not_found" }, 404);
          if (request.method === "POST") {
            await env.DB.prepare("INSERT INTO direct_message_pins (user_id,peer_id) VALUES (?,?) ON CONFLICT(user_id,peer_id) DO NOTHING").bind(user.id, peerId).run();
            return respond({ ok: true, pinned: true });
          }
          await env.DB.prepare("DELETE FROM direct_message_pins WHERE user_id=? AND peer_id=?").bind(user.id, peerId).run();
          return respond({ ok: true, pinned: false });
        } catch {
          return respond({ ok: false, error: "database_query_failed" }, 503);
        }
      }
      if (socialGroupsMatch && (request.method === "GET" || request.method === "POST")) {
        const user = await getSessionUser(request, env);
        if (!user) return respond({ ok: false, error: "unauthorized" }, 401);
        if (request.method === "GET") {
          try {
            const rows = await env.DB.prepare(
              "SELECT g.id,g.title,g.owner_user_id,g.created_at,(SELECT COUNT(*) FROM message_group_members mm WHERE mm.group_id=g.id) AS member_count,(SELECT gm.body FROM group_messages gm WHERE gm.group_id=g.id AND gm.is_deleted=0 ORDER BY gm.rowid DESC LIMIT 1) AS last_message,(SELECT gm.sender_user_id FROM group_messages gm WHERE gm.group_id=g.id AND gm.is_deleted=0 ORDER BY gm.rowid DESC LIMIT 1) AS last_sender_id,(SELECT gm.created_at FROM group_messages gm WHERE gm.group_id=g.id AND gm.is_deleted=0 ORDER BY gm.rowid DESC LIMIT 1) AS last_at,(SELECT (gm.media_key IS NOT NULL) FROM group_messages gm WHERE gm.group_id=g.id AND gm.is_deleted=0 ORDER BY gm.rowid DESC LIMIT 1) AS last_has_media,(SELECT (gm.lat IS NOT NULL) FROM group_messages gm WHERE gm.group_id=g.id AND gm.is_deleted=0 ORDER BY gm.rowid DESC LIMIT 1) AS last_has_location,(SELECT COUNT(*) FROM group_messages gm WHERE gm.group_id=g.id AND gm.is_deleted=0 AND gm.sender_user_id<>? AND gm.rowid>COALESCE((SELECT r.last_rowid FROM group_read_marks r WHERE r.group_id=g.id AND r.user_id=?),0)) AS unread FROM message_groups g JOIN message_group_members me ON me.group_id=g.id AND me.user_id=? ORDER BY COALESCE(last_at,g.created_at) DESC,g.id DESC LIMIT 50"
            ).bind(user.id, user.id, user.id).all();
            const groups = (rows.results || []).map(({ last_at, ...row }) => ({ ...row, last_at: last_at || row.created_at }));
            return respond({ ok: true, groups, total: groups.length });
          } catch {
            return respond({ ok: false, error: "database_query_failed" }, 503);
          }
        }
        const limited = rateLimit(request, "socialGroupCreate", RATE_LIMITS.socialGroupCreate, requestId);
        if (limited) return limited;
        if (!requireJsonContentType(request)) return respond({ ok: false, error: "content_type_required" }, 415);
        const parsed = await parseBody(request, 4096);
        if (parsed.error) return respond({ ok: false, error: parsed.error.code || "invalid_json" }, parsed.error.code === "body_too_large" ? 413 : 400);
        const title = String(parsed.body?.title || "").trim();
        if (!title || title.length > 80) return respond({ ok: false, error: "invalid_group_title" }, 400);
        const rawMembers = Array.isArray(parsed.body?.member_ids) ? parsed.body.member_ids : [];
        const memberIds = [...new Set(rawMembers.map((id) => String(id || "")).filter((id) => id && id !== user.id))];
        if (memberIds.length < 1 || memberIds.length > 19) return respond({ ok: false, error: "invalid_group_members" }, 400);
        try {
          const groupId = crypto.randomUUID();
          const placeholders = memberIds.map(() => "?").join(",");
          const active = await env.DB.prepare(`SELECT id FROM users WHERE status='active' AND id IN (${placeholders})`).bind(...memberIds).all();
          const found = new Set((active.results || []).map((row) => row.id));
          if (found.size !== memberIds.length) return respond({ ok: false, error: "invalid_group_members" }, 400);
          for (const memberId of memberIds) {
            if (await blockEdgeExists(env.DB, user.id, memberId)) return respond({ ok: false, error: "blocked_group_member" }, 400);
          }
          const statements = [
            env.DB.prepare("INSERT INTO message_groups (id,owner_user_id,title) VALUES (?,?,?)").bind(groupId, user.id, title),
            env.DB.prepare("INSERT INTO message_group_members (group_id,user_id,role) VALUES (?,?,'owner')").bind(groupId, user.id),
            ...memberIds.map((memberId) => env.DB.prepare("INSERT INTO message_group_members (group_id,user_id,role) VALUES (?,?,'member')").bind(groupId, memberId))
          ];
          await env.DB.batch(statements);
          const members = await env.DB.prepare("SELECT mm.user_id,mm.role,mm.joined_at,pr.display_name,pr.avatar_url FROM message_group_members mm LEFT JOIN profiles pr ON pr.user_id=mm.user_id WHERE mm.group_id=? ORDER BY CASE mm.role WHEN 'owner' THEN 0 ELSE 1 END,mm.joined_at").bind(groupId).all();
          return respond({ ok: true, group: { id: groupId, title, owner_user_id: user.id }, members: members.results || [] }, 201);
        } catch {
          return respond({ ok: false, error: "database_query_failed" }, 503);
        }
      }
      if (socialGroupMessageMediaMatch && request.method === "GET") {
        const user = await getSessionUser(request, env);
        if (!user) return respond({ ok: false, error: "unauthorized" }, 401);
        const mediaStore = socialMediaStore(env);
        if (!mediaStore) return respond({ ok: false, error: "social_media_storage_unavailable" }, 503);
        let groupId = "", messageId = "";
        try {
          groupId = decodeURIComponent(socialGroupMessageMediaMatch[1]);
          messageId = decodeURIComponent(socialGroupMessageMediaMatch[2]);
        } catch {
          return respond({ ok: false, error: "media_not_found" }, 404);
        }
        try {
          const member = await env.DB.prepare("SELECT 1 AS x FROM message_group_members WHERE group_id=? AND user_id=?").bind(groupId, user.id).first();
          if (!member) return respond({ ok: false, error: "media_not_found" }, 404);
          const row = await env.DB.prepare("SELECT id,media_key,media_mime,is_deleted FROM group_messages WHERE id=? AND group_id=?").bind(messageId, groupId).first();
          if (!row || !row.media_key || Number(row.is_deleted)) return respond({ ok: false, error: "media_not_found" }, 404);
          const object = await mediaStore.get(row.media_key);
          if (!object) return respond({ ok: false, error: "media_not_found" }, 404);
          const mime = ["image/jpeg", "image/png", "image/webp"].includes(row.media_mime) ? row.media_mime : "application/octet-stream";
          return new Response(object.body, { status: 200, headers: corsHeaders(request, env, {
            "Content-Type": mime,
            "Content-Disposition": "inline",
            "Cache-Control": "private, no-store",
            "X-Content-Type-Options": "nosniff",
            "X-Request-ID": requestId
          }) });
        } catch {
          return respond({ ok: false, error: "media_read_failed" }, 503);
        }
      }
      if (socialGroupMessagesMatch && (request.method === "GET" || request.method === "POST")) {
        const user = await getSessionUser(request, env);
        if (!user) return respond({ ok: false, error: "unauthorized" }, 401);
        let groupId = "";
        try {
          groupId = decodeURIComponent(socialGroupMessagesMatch[1]);
        } catch {
          return respond({ ok: false, error: "group_not_found" }, 404);
        }
        try {
          const member = await env.DB.prepare("SELECT role FROM message_group_members WHERE group_id=? AND user_id=?").bind(groupId, user.id).first();
          if (!member) return respond({ ok: false, error: "group_not_found" }, 404);
          if (request.method === "GET") {
            const limit = Number(url.searchParams.get("limit") || 30);
            const rawBefore = url.searchParams.get("before");
            const before = rawBefore === null || rawBefore === "" ? null : Number(rawBefore);
            if (!Number.isInteger(limit) || limit < 1 || limit > 50 || before !== null && (!Number.isInteger(before) || before < 1)) return respond({ ok: false, error: "invalid_pagination" }, 400);
            const rows = await env.DB.prepare(
              "SELECT gm.id,gm.sender_user_id,gm.body,(gm.media_key IS NOT NULL) AS has_media,(gm.lat IS NOT NULL) AS has_location,gm.lat,gm.lng,gm.edited_at,gm.created_at,gm.rowid AS seq,COALESCE(pr.display_name,'\u06A9\u0627\u0631\u0628\u0631 \u0646\u062C\u0627\u062A \u0628\u062F\u0647') AS sender_name FROM group_messages gm LEFT JOIN profiles pr ON pr.user_id=gm.sender_user_id WHERE gm.group_id=? AND gm.is_deleted=0 AND (? IS NULL OR gm.rowid<?) ORDER BY gm.rowid DESC LIMIT ?"
            ).bind(groupId, before, before, limit + 1).all();
            const page = (rows.results || []).slice(0, limit), hasMore = (rows.results || []).length > limit, oldest = page[page.length - 1];
            return respond({ ok: true, messages: page.slice().reverse().map(({ seq, ...message }) => message), member_role: member.role, pagination: { limit, has_more: hasMore, next_cursor: hasMore && oldest ? String(oldest.seq) : null } });
          }
          const limited = rateLimit(request, "socialGroupMessage", RATE_LIMITS.socialGroupMessage, requestId);
          if (limited) return limited;
          const contentType = String(request.headers.get("Content-Type") || "").toLowerCase();
          let body = "", mediaBytes = null, mediaMime = null, mediaSize = 0, lat = null, lng = null, locationSet = false;
          if (contentType.startsWith("multipart/form-data")) {
            const limitedMedia = rateLimit(request, "socialMessageMedia", RATE_LIMITS.socialMessageMedia, requestId);
            if (limitedMedia) return limitedMedia;
            if (Number(request.headers.get("Content-Length") || 0) > 6 * 1024 * 1024) return respond({ ok: false, error: "body_too_large" }, 413);
            let form;
            try {
              form = await request.formData();
            } catch {
              return respond({ ok: false, error: "invalid_media_form" }, 400);
            }
            body = String(form.get("body") || "").trim();
            const file = form.get("media");
            if (file && typeof file !== "string" && typeof file.arrayBuffer === "function" && file.size > 0) {
              if (file.size > 5 * 1024 * 1024) return respond({ ok: false, error: "message_media_too_large" }, 400);
              mediaMime = String(file.type || "").toLowerCase();
              if (!["image/jpeg", "image/png", "image/webp"].includes(mediaMime)) return respond({ ok: false, error: "unsupported_message_media" }, 400);
              mediaBytes = new Uint8Array(await file.arrayBuffer());
              const signatureOk = mediaMime === "image/jpeg" ? mediaBytes[0] === 255 && mediaBytes[1] === 216 && mediaBytes[2] === 255 : mediaMime === "image/png" ? mediaBytes[0] === 137 && mediaBytes[1] === 80 && mediaBytes[2] === 78 && mediaBytes[3] === 71 : String.fromCharCode(...mediaBytes.slice(0, 4)) === "RIFF" && String.fromCharCode(...mediaBytes.slice(8, 12)) === "WEBP";
              if (!signatureOk) return respond({ ok: false, error: "invalid_media_content" }, 400);
              mediaSize = file.size;
            }
            if (!body && !mediaBytes) return respond({ ok: false, error: "invalid_message" }, 400);
          } else {
            if (!requireJsonContentType(request)) return respond({ ok: false, error: "content_type_required" }, 415);
            const parsed = await parseBody(request, 4096);
            if (parsed.error) return respond({ ok: false, error: parsed.error.code || "invalid_json" }, parsed.error.code === "body_too_large" ? 413 : 400);
            body = String(parsed.body?.body || "").trim();
            const rawLat = parsed.body?.lat, rawLng = parsed.body?.lng;
            if (rawLat !== void 0 || rawLng !== void 0) {
              if (rawLat === void 0 || rawLng === void 0) return respond({ ok: false, error: "invalid_location" }, 400);
              const latNum = Number(rawLat), lngNum = Number(rawLng);
              if (!Number.isFinite(latNum) || !Number.isFinite(lngNum) || latNum < -90 || latNum > 90 || lngNum < -180 || lngNum > 180) return respond({ ok: false, error: "invalid_location" }, 400);
              lat = latNum;
              lng = lngNum;
              locationSet = true;
            }
            if (!body && !locationSet) return respond({ ok: false, error: "invalid_message" }, 400);
          }
          if (utf8ByteLength(body) > 2e3) return respond({ ok: false, error: "invalid_message" }, 400);
          let mediaKey = null;
          if (mediaBytes) {
            const mediaStore = socialMediaStore(env);
            if (!mediaStore) return respond({ ok: false, error: "social_media_storage_unavailable" }, 503);
            mediaKey = "social/group/" + groupId + "/" + crypto.randomUUID();
            await mediaStore.put(mediaKey, mediaBytes, { httpMetadata: { contentType: mediaMime } });
          }
          const id = crypto.randomUUID();
          try {
            await env.DB.prepare("INSERT INTO group_messages (id,group_id,sender_user_id,body,media_key,media_mime,media_size,lat,lng) VALUES (?,?,?,?,?,?,?,?,?)").bind(id, groupId, user.id, body, mediaKey, mediaMime, mediaSize || null, lat, lng).run();
          } catch (insertError) {
            if (mediaKey) {
              const store = socialMediaStore(env);
              if (store) await store.delete(mediaKey).catch(() => {
              });
            }
            throw insertError;
          }
          await env.DB.prepare("INSERT INTO group_read_marks (group_id,user_id,last_rowid) VALUES (?,?,(SELECT rowid FROM group_messages WHERE id=?)) ON CONFLICT(group_id,user_id) DO UPDATE SET last_rowid=MAX(last_rowid,excluded.last_rowid)").bind(groupId, user.id, id).run();
          const groupRow = await env.DB.prepare("SELECT title FROM message_groups WHERE id=?").bind(groupId).first();
          const others = await env.DB.prepare("SELECT user_id FROM message_group_members WHERE group_id=? AND user_id<>?").bind(groupId, user.id).all();
          for (const member2 of others.results || []) {
            await notifySocial(env, { userId: member2.user_id, actorUserId: user.id, kind: "group_message", note: groupRow ? groupRow.title : null });
          }
          const saved = await env.DB.prepare("SELECT id,sender_user_id,body,(media_key IS NOT NULL) AS has_media,(lat IS NOT NULL) AS has_location,lat,lng,edited_at,created_at FROM group_messages WHERE id=?").bind(id).first();
          return respond({ ok: true, message: saved }, 201);
        } catch {
          return respond({ ok: false, error: "database_query_failed" }, 503);
        }
      }
      if (socialGroupReadMatch && request.method === "POST") {
        const user = await getSessionUser(request, env);
        if (!user) return respond({ ok: false, error: "unauthorized" }, 401);
        const limited = rateLimit(request, "socialGroupRead", RATE_LIMITS.socialGroupRead, requestId);
        if (limited) return limited;
        let groupId = "";
        try {
          groupId = decodeURIComponent(socialGroupReadMatch[1]);
        } catch {
          return respond({ ok: false, error: "group_not_found" }, 404);
        }
        try {
          const member = await env.DB.prepare("SELECT role FROM message_group_members WHERE group_id=? AND user_id=?").bind(groupId, user.id).first();
          if (!member) return respond({ ok: false, error: "group_not_found" }, 404);
          await env.DB.prepare("INSERT INTO group_read_marks (group_id,user_id,last_rowid) VALUES (?,?,(SELECT COALESCE(MAX(rowid),0) FROM group_messages WHERE group_id=?)) ON CONFLICT(group_id,user_id) DO UPDATE SET last_rowid=MAX(last_rowid,excluded.last_rowid)").bind(groupId, user.id, groupId).run();
          const groupRow = await env.DB.prepare("SELECT title FROM message_groups WHERE id=?").bind(groupId).first();
          if (groupRow) await env.DB.prepare("UPDATE notifications SET is_read=1 WHERE user_id=? AND kind='group_message' AND note=? AND is_read=0").bind(user.id, groupRow.title).run();
          return respond({ ok: true, read: true });
        } catch {
          return respond({ ok: false, error: "database_query_failed" }, 503);
        }
      }
      if (socialGroupMessageItemMatch && request.method === "PATCH") {
        const user = await getSessionUser(request, env);
        if (!user) return respond({ ok: false, error: "unauthorized" }, 401);
        const limited = rateLimit(request, "socialGroupMessage", RATE_LIMITS.socialGroupMessage, requestId);
        if (limited) return limited;
        let groupId = "", messageId = "";
        try {
          groupId = decodeURIComponent(socialGroupMessageItemMatch[1]);
          messageId = decodeURIComponent(socialGroupMessageItemMatch[2]);
        } catch {
          return respond({ ok: false, error: "message_not_found" }, 404);
        }
        if (!requireJsonContentType(request)) return respond({ ok: false, error: "content_type_required" }, 415);
        const parsed = await parseBody(request, 4096);
        if (parsed.error) return respond({ ok: false, error: parsed.error.code || "invalid_json" }, parsed.error.code === "body_too_large" ? 413 : 400);
        const body = String(parsed.body?.body || "").trim();
        if (utf8ByteLength(body) > 2e3) return respond({ ok: false, error: "invalid_message" }, 400);
        let lat = null, lng = null, locationSet = false;
        const rawLat = parsed.body?.lat, rawLng = parsed.body?.lng;
        if (rawLat !== void 0 || rawLng !== void 0) {
          if (rawLat === void 0 || rawLng === void 0) return respond({ ok: false, error: "invalid_location" }, 400);
          const latNum = Number(rawLat), lngNum = Number(rawLng);
          if (!Number.isFinite(latNum) || !Number.isFinite(lngNum) || latNum < -90 || latNum > 90 || lngNum < -180 || lngNum > 180) return respond({ ok: false, error: "invalid_location" }, 400);
          lat = latNum;
          lng = lngNum;
          locationSet = true;
        }
        if (!body && !locationSet) return respond({ ok: false, error: "invalid_message" }, 400);
        try {
          const member = await env.DB.prepare("SELECT role FROM message_group_members WHERE group_id=? AND user_id=?").bind(groupId, user.id).first();
          if (!member) return respond({ ok: false, error: "group_not_found" }, 404);
          const row = await env.DB.prepare("SELECT id,sender_user_id,is_deleted FROM group_messages WHERE id=? AND group_id=?").bind(messageId, groupId).first();
          if (!row || Number(row.is_deleted)) return respond({ ok: false, error: "message_not_found" }, 404);
          if (row.sender_user_id !== user.id) return respond({ ok: false, error: "forbidden_message_target" }, 403);
          await env.DB.prepare("UPDATE group_messages SET body=?,lat=?,lng=?,edited_at=CURRENT_TIMESTAMP WHERE id=? AND is_deleted=0").bind(body, lat, lng, messageId).run();
          const saved = await env.DB.prepare("SELECT id,sender_user_id,body,(media_key IS NOT NULL) AS has_media,(lat IS NOT NULL) AS has_location,lat,lng,edited_at,created_at FROM group_messages WHERE id=?").bind(messageId).first();
          return respond({ ok: true, message: saved });
        } catch {
          return respond({ ok: false, error: "database_query_failed" }, 503);
        }
      }
      if (socialGroupMessageItemMatch && request.method === "DELETE") {
        const user = await getSessionUser(request, env);
        if (!user) return respond({ ok: false, error: "unauthorized" }, 401);
        const limited = rateLimit(request, "socialGroupMessage", RATE_LIMITS.socialGroupMessage, requestId);
        if (limited) return limited;
        let groupId = "", messageId = "";
        try {
          groupId = decodeURIComponent(socialGroupMessageItemMatch[1]);
          messageId = decodeURIComponent(socialGroupMessageItemMatch[2]);
        } catch {
          return respond({ ok: false, error: "message_not_found" }, 404);
        }
        try {
          const member = await env.DB.prepare("SELECT role FROM message_group_members WHERE group_id=? AND user_id=?").bind(groupId, user.id).first();
          if (!member) return respond({ ok: false, error: "group_not_found" }, 404);
          const row = await env.DB.prepare("SELECT id,sender_user_id,is_deleted,media_key FROM group_messages WHERE id=? AND group_id=?").bind(messageId, groupId).first();
          if (!row || Number(row.is_deleted)) return respond({ ok: false, error: "message_not_found" }, 404);
          if (row.sender_user_id !== user.id && member.role !== "owner") return respond({ ok: false, error: "forbidden_message_target" }, 403);
          await env.DB.prepare("UPDATE group_messages SET is_deleted=1 WHERE id=? AND is_deleted=0").bind(messageId).run();
          if (row.media_key) {
            const store = socialMediaStore(env);
            if (store) await store.delete(row.media_key).catch(() => {
            });
          }
          return respond({ ok: true, deleted: true, id: messageId });
        } catch {
          return respond({ ok: false, error: "database_query_failed" }, 503);
        }
      }
      if (socialGroupMembersMatch && request.method === "POST") {
        const user = await getSessionUser(request, env);
        if (!user) return respond({ ok: false, error: "unauthorized" }, 401);
        const limited = rateLimit(request, "socialGroupMember", RATE_LIMITS.socialGroupMember, requestId);
        if (limited) return limited;
        let groupId = "";
        try {
          groupId = decodeURIComponent(socialGroupMembersMatch[1]);
        } catch {
          return respond({ ok: false, error: "group_not_found" }, 404);
        }
        if (!requireJsonContentType(request)) return respond({ ok: false, error: "content_type_required" }, 415);
        const parsed = await parseBody(request, 2048);
        if (parsed.error) return respond({ ok: false, error: parsed.error.code || "invalid_json" }, parsed.error.code === "body_too_large" ? 413 : 400);
        const targetId = String(parsed.body?.user_id || "").trim();
        if (!targetId) return respond({ ok: false, error: "invalid_group_member" }, 400);
        try {
          const member = await env.DB.prepare("SELECT role FROM message_group_members WHERE group_id=? AND user_id=?").bind(groupId, user.id).first();
          if (!member) return respond({ ok: false, error: "group_not_found" }, 404);
          if (member.role !== "owner") return respond({ ok: false, error: "forbidden_group_owner" }, 403);
          if (targetId === user.id) return respond({ ok: false, error: "invalid_group_member" }, 400);
          const target = await env.DB.prepare("SELECT id FROM users WHERE id=? AND status='active'").bind(targetId).first();
          if (!target) return respond({ ok: false, error: "invalid_group_member" }, 400);
          const already = await env.DB.prepare("SELECT 1 AS x FROM message_group_members WHERE group_id=? AND user_id=?").bind(groupId, targetId).first();
          if (already) return respond({ ok: false, error: "already_group_member" }, 409);
          const count = await env.DB.prepare("SELECT COUNT(*) AS n FROM message_group_members WHERE group_id=?").bind(groupId).first();
          if (Number(count?.n || 0) >= 20) return respond({ ok: false, error: "group_full" }, 400);
          if (await blockEdgeExists(env.DB, user.id, targetId)) return respond({ ok: false, error: "blocked_group_member" }, 400);
          await env.DB.prepare("INSERT INTO message_group_members (group_id,user_id,role) VALUES (?,?,'member')").bind(groupId, targetId).run();
          return respond({ ok: true, added: true, user_id: targetId }, 201);
        } catch {
          return respond({ ok: false, error: "database_query_failed" }, 503);
        }
      }
      if (socialGroupMemberMatch && request.method === "DELETE") {
        const user = await getSessionUser(request, env);
        if (!user) return respond({ ok: false, error: "unauthorized" }, 401);
        let groupId = "", targetId = "";
        try {
          groupId = decodeURIComponent(socialGroupMemberMatch[1]);
          targetId = decodeURIComponent(socialGroupMemberMatch[2]);
        } catch {
          return respond({ ok: false, error: "group_not_found" }, 404);
        }
        try {
          const member = await env.DB.prepare("SELECT role FROM message_group_members WHERE group_id=? AND user_id=?").bind(groupId, user.id).first();
          if (!member) return respond({ ok: false, error: "group_not_found" }, 404);
          const target = await env.DB.prepare("SELECT role FROM message_group_members WHERE group_id=? AND user_id=?").bind(groupId, targetId).first();
          if (!target) return respond({ ok: false, error: "group_member_not_found" }, 404);
          const leaving = targetId === user.id;
          if (!leaving && member.role !== "owner") return respond({ ok: false, error: "forbidden_group_owner" }, 403);
          if (target.role === "owner") return respond({ ok: false, error: "owner_must_delete" }, 400);
          await env.DB.prepare("DELETE FROM message_group_members WHERE group_id=? AND user_id=?").bind(groupId, targetId).run();
          return respond({ ok: true, removed: true, left: leaving });
        } catch {
          return respond({ ok: false, error: "database_query_failed" }, 503);
        }
      }
      if (socialGroupMatch && request.method === "GET") {
        const user = await getSessionUser(request, env);
        if (!user) return respond({ ok: false, error: "unauthorized" }, 401);
        let groupId = "";
        try {
          groupId = decodeURIComponent(socialGroupMatch[1]);
        } catch {
          return respond({ ok: false, error: "group_not_found" }, 404);
        }
        try {
          const member = await env.DB.prepare("SELECT role FROM message_group_members WHERE group_id=? AND user_id=?").bind(groupId, user.id).first();
          if (!member) return respond({ ok: false, error: "group_not_found" }, 404);
          const group = await env.DB.prepare("SELECT id,title,owner_user_id,created_at FROM message_groups WHERE id=?").bind(groupId).first();
          if (!group) return respond({ ok: false, error: "group_not_found" }, 404);
          const members = await env.DB.prepare("SELECT mm.user_id,mm.role,mm.joined_at,pr.display_name,pr.avatar_url FROM message_group_members mm LEFT JOIN profiles pr ON pr.user_id=mm.user_id WHERE mm.group_id=? ORDER BY CASE mm.role WHEN 'owner' THEN 0 ELSE 1 END,mm.joined_at").bind(groupId).all();
          return respond({ ok: true, group, members: members.results || [], member_role: member.role });
        } catch {
          return respond({ ok: false, error: "database_query_failed" }, 503);
        }
      }
      if (socialGroupMatch && request.method === "DELETE") {
        const user = await getSessionUser(request, env);
        if (!user) return respond({ ok: false, error: "unauthorized" }, 401);
        let groupId = "";
        try {
          groupId = decodeURIComponent(socialGroupMatch[1]);
        } catch {
          return respond({ ok: false, error: "group_not_found" }, 404);
        }
        try {
          const group = await env.DB.prepare("SELECT owner_user_id FROM message_groups WHERE id=?").bind(groupId).first();
          if (!group) return respond({ ok: false, error: "group_not_found" }, 404);
          if (group.owner_user_id !== user.id) return respond({ ok: false, error: "forbidden_group_owner" }, 403);
          await env.DB.prepare("DELETE FROM message_groups WHERE id=?").bind(groupId).run();
          return respond({ ok: true, deleted: true, id: groupId });
        } catch {
          return respond({ ok: false, error: "database_query_failed" }, 503);
        }
      }
      if (socialMessageMatch && request.method === "DELETE") {
        const user = await getSessionUser(request, env);
        if (!user) return respond({ ok: false, error: "unauthorized" }, 401);
        const limited = rateLimit(request, "socialMessageClear", RATE_LIMITS.socialMessageClear, requestId);
        if (limited) return limited;
        let peerId = "";
        try {
          peerId = decodeURIComponent(socialMessageMatch[1]);
        } catch {
          return respond({ ok: false, error: "conversation_not_found" }, 404);
        }
        if (peerId === user.id) return respond({ ok: false, error: "invalid_message_target" }, 400);
        try {
          const peer = await env.DB.prepare("SELECT id FROM users WHERE id=? AND status='active'").bind(peerId).first();
          if (!peer) return respond({ ok: false, error: "conversation_not_found" }, 404);
          if (await blockEdgeExists(env.DB, user.id, peerId)) return respond({ ok: false, error: "conversation_not_found" }, 404);
          const asOwner = await env.DB.prepare("SELECT status FROM direct_message_requests WHERE owner_user_id=? AND requester_user_id=?").bind(user.id, peerId).first();
          if (asOwner && asOwner.status !== "accepted") return respond({ ok: false, error: "conversation_not_found" }, 404);
          const last = await env.DB.prepare("SELECT COALESCE(MAX(rowid),0) AS seq FROM direct_messages WHERE (sender_user_id=? AND recipient_user_id=?) OR (sender_user_id=? AND recipient_user_id=?)").bind(user.id, peerId, peerId, user.id).first();
          const seq = Number(last?.seq || 0);
          await env.DB.prepare("INSERT INTO direct_message_clears (user_id,peer_id,cleared_seq,cleared_at) VALUES (?,?,?,CURRENT_TIMESTAMP) ON CONFLICT(user_id,peer_id) DO UPDATE SET cleared_seq=excluded.cleared_seq,cleared_at=CURRENT_TIMESTAMP").bind(user.id, peerId, seq).run();
          return respond({ ok: true, cleared: true, cleared_seq: seq });
        } catch {
          return respond({ ok: false, error: "database_query_failed" }, 503);
        }
      }
      if (socialMessageReportMatch && request.method === "POST") {
        const user = await getSessionUser(request, env);
        if (!user) return respond({ ok: false, error: "unauthorized" }, 401);
        const limited = rateLimit(request, "socialMessageReport", RATE_LIMITS.socialMessageReport, requestId);
        if (limited) return limited;
        if (!requireJsonContentType(request)) return respond({ ok: false, error: "content_type_required" }, 415);
        const parsed = await parseBody(request, 4096);
        if (parsed.error) return respond({ ok: false, error: parsed.error.code || "invalid_json" }, parsed.error.code === "body_too_large" ? 413 : 400);
        const reason = String(parsed.body?.reason || "").trim();
        if (!["spam", "abuse", "fraud", "other"].includes(reason)) return respond({ ok: false, error: "invalid_report_reason" }, 400);
        const note = parsed.body?.note === void 0 || parsed.body?.note === null ? null : String(parsed.body.note).trim();
        if (note !== null && utf8ByteLength(note) > 500) return respond({ ok: false, error: "invalid_report_note" }, 400);
        let peerId = "", messageId = "";
        try {
          peerId = decodeURIComponent(socialMessageReportMatch[1]);
          messageId = decodeURIComponent(socialMessageReportMatch[2]);
        } catch {
          return respond({ ok: false, error: "message_not_found" }, 404);
        }
        try {
          const row = await env.DB.prepare("SELECT id,sender_user_id,recipient_user_id,body,is_request,is_deleted,lat FROM direct_messages WHERE id=?").bind(messageId).first();
          const belongs = row && (row.sender_user_id === user.id && row.recipient_user_id === peerId || row.recipient_user_id === user.id && row.sender_user_id === peerId);
          if (!belongs || Number(row.is_deleted)) return respond({ ok: false, error: "message_not_found" }, 404);
          if (row.sender_user_id === user.id) return respond({ ok: false, error: "cannot_report_own_message" }, 400);
          if (Number(row.is_request) && row.recipient_user_id === user.id) return respond({ ok: false, error: "message_not_found" }, 404);
          if (await blockEdgeExists(env.DB, user.id, peerId)) return respond({ ok: false, error: "message_not_found" }, 404);
          const reportId = crypto.randomUUID();
          await env.DB.prepare("INSERT INTO message_reports (id,message_id,reporter_user_id,reported_user_id,body_snapshot,reason,note) VALUES (?,?,?,?,?,?,?)").bind(reportId, messageId, user.id, row.sender_user_id, String(row.body || (row.lat != null ? "\u{1F4CD} \u0645\u0648\u0642\u0639\u06CC\u062A" : "")).slice(0, 2e3), reason, note).run();
          return respond({ ok: true, report: { id: reportId, message_id: messageId, reason, status: "open" } }, 201);
        } catch (error) {
          if (String(error?.message || "").includes("UNIQUE constraint failed")) return respond({ ok: false, error: "already_reported" }, 409);
          return respond({ ok: false, error: "database_query_failed" }, 503);
        }
      }
      if (socialMessageItemMatch && request.method === "PATCH") {
        const user = await getSessionUser(request, env);
        if (!user) return respond({ ok: false, error: "unauthorized" }, 401);
        const limited = rateLimit(request, "socialMessageEdit", RATE_LIMITS.socialMessageEdit, requestId);
        if (limited) return limited;
        let peerId = "", messageId = "";
        try {
          peerId = decodeURIComponent(socialMessageItemMatch[1]);
          messageId = decodeURIComponent(socialMessageItemMatch[2]);
        } catch {
          return respond({ ok: false, error: "message_not_found" }, 404);
        }
        if (!requireJsonContentType(request)) return respond({ ok: false, error: "content_type_required" }, 415);
        const parsed = await parseBody(request, 4096);
        if (parsed.error) return respond({ ok: false, error: parsed.error.code || "invalid_json" }, parsed.error.code === "body_too_large" ? 413 : 400);
        const body = String(parsed.body?.body || "").trim();
        if (utf8ByteLength(body) > 2e3) return respond({ ok: false, error: "invalid_message" }, 400);
        let lat = null, lng = null, locationSet = false;
        const rawLat = parsed.body?.lat, rawLng = parsed.body?.lng;
        if (rawLat !== void 0 || rawLng !== void 0) {
          if (rawLat === void 0 || rawLng === void 0) return respond({ ok: false, error: "invalid_location" }, 400);
          const latNum = Number(rawLat), lngNum = Number(rawLng);
          if (!Number.isFinite(latNum) || !Number.isFinite(lngNum) || latNum < -90 || latNum > 90 || lngNum < -180 || lngNum > 180) return respond({ ok: false, error: "invalid_location" }, 400);
          lat = latNum;
          lng = lngNum;
          locationSet = true;
        }
        if (!body && !locationSet) return respond({ ok: false, error: "invalid_message" }, 400);
        try {
          const row = await env.DB.prepare("SELECT id,sender_user_id,recipient_user_id,is_deleted FROM direct_messages WHERE id=?").bind(messageId).first();
          const belongs = row && (row.sender_user_id === user.id && row.recipient_user_id === peerId || row.recipient_user_id === user.id && row.sender_user_id === peerId);
          if (!belongs || Number(row.is_deleted)) return respond({ ok: false, error: "message_not_found" }, 404);
          if (await blockEdgeExists(env.DB, user.id, peerId)) return respond({ ok: false, error: "conversation_not_found" }, 404);
          if (row.sender_user_id !== user.id) return respond({ ok: false, error: "forbidden_message_target" }, 403);
          await env.DB.prepare("UPDATE direct_messages SET body=?,lat=?,lng=?,edited_at=CURRENT_TIMESTAMP WHERE id=? AND is_deleted=0").bind(body, lat, lng, messageId).run();
          const saved = await env.DB.prepare("SELECT id,sender_user_id,recipient_user_id,body,is_request,(media_key IS NOT NULL) AS has_media,(lat IS NOT NULL) AS has_location,lat,lng,edited_at,read_at,created_at FROM direct_messages WHERE id=?").bind(messageId).first();
          return respond({ ok: true, message: saved });
        } catch {
          return respond({ ok: false, error: "database_query_failed" }, 503);
        }
      }
      if (socialMessageItemMatch && request.method === "DELETE") {
        const user = await getSessionUser(request, env);
        if (!user) return respond({ ok: false, error: "unauthorized" }, 401);
        const rawScope = url.searchParams.get("scope");
        const scope = rawScope === null || rawScope === "" || rawScope === "all" ? "all" : rawScope === "me" ? "me" : null;
        if (!scope) return respond({ ok: false, error: "invalid_scope" }, 400);
        const limited = rateLimit(request, "socialMessageDelete", RATE_LIMITS.socialMessageDelete, requestId);
        if (limited) return limited;
        let peerId = "", messageId = "";
        try {
          peerId = decodeURIComponent(socialMessageItemMatch[1]);
          messageId = decodeURIComponent(socialMessageItemMatch[2]);
        } catch {
          return respond({ ok: false, error: "message_not_found" }, 404);
        }
        try {
          const row = await env.DB.prepare("SELECT id,sender_user_id,recipient_user_id,is_deleted,media_key FROM direct_messages WHERE id=?").bind(messageId).first();
          const belongs = row && (row.sender_user_id === user.id && row.recipient_user_id === peerId || row.recipient_user_id === user.id && row.sender_user_id === peerId);
          if (!belongs || Number(row.is_deleted)) return respond({ ok: false, error: "message_not_found" }, 404);
          if (await blockEdgeExists(env.DB, user.id, peerId)) return respond({ ok: false, error: "conversation_not_found" }, 404);
          if (scope === "me") {
            await env.DB.prepare("INSERT INTO direct_message_hides (user_id,message_id) VALUES (?,?) ON CONFLICT(user_id,message_id) DO NOTHING").bind(user.id, messageId).run();
            return respond({ ok: true, hidden: true, id: messageId });
          }
          if (row.sender_user_id !== user.id) return respond({ ok: false, error: "forbidden_message_target" }, 403);
          await env.DB.prepare("UPDATE direct_messages SET is_deleted=1 WHERE id=? AND is_deleted=0").bind(messageId).run();
          if (row.media_key) {
            const store = socialMediaStore(env);
            if (store) await store.delete(row.media_key).catch(() => {
            });
          }
          return respond({ ok: true, deleted: true, id: messageId });
        } catch {
          return respond({ ok: false, error: "database_query_failed" }, 503);
        }
      }
      if (socialReportMatch && request.method === "POST") {
        const user = await getSessionUser(request, env);
        if (!user) return respond({ ok: false, error: "unauthorized" }, 401);
        const limited = rateLimit(request, "socialReport", RATE_LIMITS.socialReport, requestId);
        if (limited) return limited;
        if (!requireJsonContentType(request)) return respond({ ok: false, error: "content_type_required" }, 415);
        const parsed = await parseBody(request, 4096);
        if (parsed.error) return respond({ ok: false, error: parsed.error.code || "invalid_json" }, parsed.error.code === "body_too_large" ? 413 : 400);
        const reason = String(parsed.body?.reason || "").trim();
        if (!["spam", "abuse", "fraud", "other"].includes(reason)) return respond({ ok: false, error: "invalid_report_reason" }, 400);
        const note = parsed.body?.note === void 0 || parsed.body?.note === null ? null : String(parsed.body.note).trim();
        if (note !== null && utf8ByteLength(note) > 500) return respond({ ok: false, error: "invalid_report_note" }, 400);
        let postId = "";
        try {
          postId = decodeURIComponent(socialReportMatch[1]);
        } catch {
          return respond({ ok: false, error: "invalid_post_target" }, 400);
        }
        try {
          const post = await env.DB.prepare("SELECT p.id,p.user_id FROM posts p WHERE p.id=? AND p.is_published=1 AND p.is_deleted=0 AND NOT EXISTS(SELECT 1 FROM user_blocks b WHERE (b.blocker_user_id=? AND b.blocked_user_id=p.user_id) OR (b.blocker_user_id=p.user_id AND b.blocked_user_id=?)) LIMIT 1").bind(postId, user.id, user.id).first();
          if (!post) return respond({ ok: false, error: "post_not_found" }, 404);
          if (post.user_id === user.id) return respond({ ok: false, error: "cannot_report_own_post" }, 400);
          const reportId = crypto.randomUUID();
          await env.DB.prepare("INSERT INTO post_reports (id,post_id,reporter_user_id,reason,note) VALUES (?,?,?,?,?)").bind(reportId, postId, user.id, reason, note).run();
          return respond({ ok: true, report: { id: reportId, post_id: postId, reason, status: "open" } }, 201);
        } catch (error) {
          if (String(error?.message || "").includes("UNIQUE constraint failed")) return respond({ ok: false, error: "already_reported" }, 409);
          return respond({ ok: false, error: "database_query_failed" }, 503);
        }
      }
      if (socialPinMatch && (request.method === "POST" || request.method === "DELETE")) {
        const user = await getSessionUser(request, env);
        if (!user) return respond({ ok: false, error: "unauthorized" }, 401);
        const limited = rateLimit(request, "socialPin", RATE_LIMITS.socialPin, requestId);
        if (limited) return limited;
        let postId = "";
        try {
          postId = decodeURIComponent(socialPinMatch[1]);
        } catch {
          return respond({ ok: false, error: "post_not_found" }, 404);
        }
        try {
          const post = await env.DB.prepare("SELECT id,user_id FROM posts WHERE id=? AND is_published=1 AND is_deleted=0").bind(postId).first();
          if (!post) return respond({ ok: false, error: "post_not_found" }, 404);
          if (post.user_id !== user.id) return respond({ ok: false, error: "not_your_post" }, 403);
          if (request.method === "DELETE") {
            const result = await env.DB.prepare("UPDATE posts SET is_pinned=0,updated_at=CURRENT_TIMESTAMP WHERE id=? AND is_pinned=1").bind(postId).run();
            return respond({ ok: true, pinned: false, changed: Number(result?.meta?.changes || 0) === 1 });
          }
          await env.DB.batch([
            env.DB.prepare("UPDATE posts SET is_pinned=0,updated_at=CURRENT_TIMESTAMP WHERE user_id=? AND is_pinned=1 AND id<>?").bind(user.id, postId),
            env.DB.prepare("UPDATE posts SET is_pinned=1,updated_at=CURRENT_TIMESTAMP WHERE id=?").bind(postId)
          ]);
          return respond({ ok: true, pinned: true, post_id: postId });
        } catch {
          return respond({ ok: false, error: "database_query_failed" }, 503);
        }
      }
      if (url.pathname === "/api/social/notification-preferences" && (request.method === "GET" || request.method === "PUT")) {
        const user = await getSessionUser(request, env);
        if (!user) return respond({ ok: false, error: "unauthorized" }, 401);
        if (request.method === "GET") {
          try {
            const rows = await env.DB.prepare("SELECT kind FROM notification_mutes WHERE user_id=? ORDER BY kind").bind(user.id).all();
            return respond({ ok: true, muted: (rows.results || []).map((row) => row.kind), kinds: SOCIAL_NOTIFICATION_KINDS });
          } catch {
            return respond({ ok: false, error: "database_query_failed" }, 503);
          }
        }
        const limited = rateLimit(request, "socialPreferences", RATE_LIMITS.socialPreferences, requestId);
        if (limited) return limited;
        if (!requireJsonContentType(request)) return respond({ ok: false, error: "content_type_required" }, 415);
        const parsed = await parseBody(request, 4096);
        if (parsed.error) return respond({ ok: false, error: parsed.error.code || "invalid_json" }, parsed.error.code === "body_too_large" ? 413 : 400);
        const raw = parsed.body?.muted;
        if (!Array.isArray(raw)) return respond({ ok: false, error: "invalid_muted_list" }, 400);
        if (raw.some((kind) => !SOCIAL_NOTIFICATION_KINDS.includes(kind))) return respond({ ok: false, error: "invalid_notification_kind" }, 400);
        const muted = [...new Set(raw)];
        try {
          const statements = [env.DB.prepare("DELETE FROM notification_mutes WHERE user_id=?").bind(user.id)];
          for (const kind of muted) statements.push(env.DB.prepare("INSERT INTO notification_mutes (user_id,kind) VALUES (?,?)").bind(user.id, kind));
          await env.DB.batch(statements);
          return respond({ ok: true, muted, kinds: SOCIAL_NOTIFICATION_KINDS });
        } catch {
          return respond({ ok: false, error: "database_query_failed" }, 503);
        }
      }
      if (socialCommentReportMatch && request.method === "POST") {
        const user = await getSessionUser(request, env);
        if (!user) return respond({ ok: false, error: "unauthorized" }, 401);
        const limited = rateLimit(request, "socialReport", RATE_LIMITS.socialReport, requestId);
        if (limited) return limited;
        if (!requireJsonContentType(request)) return respond({ ok: false, error: "content_type_required" }, 415);
        const parsed = await parseBody(request, 4096);
        if (parsed.error) return respond({ ok: false, error: parsed.error.code || "invalid_json" }, parsed.error.code === "body_too_large" ? 413 : 400);
        const reason = String(parsed.body?.reason || "").trim();
        if (!["spam", "abuse", "fraud", "other"].includes(reason)) return respond({ ok: false, error: "invalid_report_reason" }, 400);
        const note = parsed.body?.note === void 0 || parsed.body?.note === null ? null : String(parsed.body.note).trim();
        if (note !== null && utf8ByteLength(note) > 500) return respond({ ok: false, error: "invalid_report_note" }, 400);
        let postId = "", commentId = "";
        try {
          postId = decodeURIComponent(socialCommentReportMatch[1]);
          commentId = decodeURIComponent(socialCommentReportMatch[2]);
        } catch {
          return respond({ ok: false, error: "comment_not_found" }, 404);
        }
        try {
          const row = await env.DB.prepare(
            "SELECT c.id,c.user_id FROM post_comments c JOIN posts p ON p.id=c.post_id JOIN users u ON u.id=p.user_id AND u.status='active' LEFT JOIN profiles pr ON pr.user_id=p.user_id WHERE c.id=? AND c.post_id=? AND c.is_deleted=0 AND p.is_published=1 AND p.is_deleted=0 AND NOT EXISTS(SELECT 1 FROM user_blocks b WHERE (b.blocker_user_id=? AND b.blocked_user_id=p.user_id) OR (b.blocker_user_id=p.user_id AND b.blocked_user_id=?)) AND (p.user_id=? OR (p.visibility='public' AND (COALESCE(pr.is_private,0)=0 OR EXISTS(SELECT 1 FROM follows f WHERE f.follower_user_id=? AND f.followed_user_id=p.user_id))) OR (p.visibility='followers' AND EXISTS(SELECT 1 FROM follows f WHERE f.follower_user_id=? AND f.followed_user_id=p.user_id))) AND NOT EXISTS(SELECT 1 FROM user_mutes mu WHERE mu.muter_user_id=? AND mu.muted_user_id=c.user_id)"
          ).bind(commentId, postId, user.id, user.id, user.id, user.id, user.id, user.id).first();
          if (!row) return respond({ ok: false, error: "comment_not_found" }, 404);
          if (row.user_id === user.id) return respond({ ok: false, error: "cannot_report_own_comment" }, 400);
          const reportId = crypto.randomUUID();
          await env.DB.prepare("INSERT INTO comment_reports (id,comment_id,post_id,reporter_user_id,reason,note) VALUES (?,?,?,?,?,?)").bind(reportId, commentId, postId, user.id, reason, note).run();
          return respond({ ok: true, report: { id: reportId, comment_id: commentId, post_id: postId, reason, status: "open" } }, 201);
        } catch (error) {
          if (String(error?.message || "").includes("UNIQUE constraint failed")) return respond({ ok: false, error: "already_reported" }, 409);
          return respond({ ok: false, error: "database_query_failed" }, 503);
        }
      }
      if (url.pathname === "/api/admin/comment-reports" && request.method === "GET") {
        const user = await getSessionUser(request, env);
        if (!user) return respond({ ok: false, error: "unauthorized" }, 401);
        if (user.role !== "admin") return respond({ ok: false, error: "forbidden" }, 403);
        const status = String(url.searchParams.get("status") || "open");
        if (!["open", "hidden", "dismissed", "all"].includes(status)) return respond({ ok: false, error: "invalid_status_filter" }, 400);
        const limit = Number(url.searchParams.get("limit") || 20), offset = Number(url.searchParams.get("offset") || 0);
        if (!Number.isInteger(limit) || limit < 1 || limit > 50 || !Number.isInteger(offset) || offset < 0 || offset > 1e4) return respond({ ok: false, error: "invalid_pagination" }, 400);
        try {
          const rows = await env.DB.prepare(
            "SELECT r.id,r.comment_id,r.post_id,r.reporter_user_id,r.reason,r.note,r.status,r.created_at,r.reviewed_by,r.reviewed_at,c.content AS comment_content,c.is_deleted,p.content AS post_content,pr.display_name AS author_name FROM comment_reports r JOIN post_comments c ON c.id=r.comment_id JOIN posts p ON p.id=r.post_id LEFT JOIN profiles pr ON pr.user_id=c.user_id WHERE (?='all' OR r.status=?) ORDER BY r.created_at DESC, r.id DESC LIMIT ? OFFSET ?"
          ).bind(status, status, limit, offset).all();
          const open = await env.DB.prepare("SELECT COUNT(*) AS n FROM comment_reports WHERE status='open'").first();
          return respond({ ok: true, reports: rows.results || [], open: Number(open?.n || 0), status, pagination: { limit, offset } });
        } catch {
          return respond({ ok: false, error: "database_query_failed" }, 503);
        }
      }
      if (adminCommentReportMatch && request.method === "POST") {
        const user = await getSessionUser(request, env);
        if (!user) return respond({ ok: false, error: "unauthorized" }, 401);
        if (user.role !== "admin") return respond({ ok: false, error: "forbidden" }, 403);
        const limited = rateLimit(request, "adminOrderWrite", RATE_LIMITS.adminOrderWrite, requestId);
        if (limited) return limited;
        if (!requireJsonContentType(request)) return respond({ ok: false, error: "content_type_required" }, 415);
        const parsed = await parseBody(request, 2048);
        if (parsed.error) return respond({ ok: false, error: parsed.error.code || "invalid_json" }, parsed.error.code === "body_too_large" ? 413 : 400);
        const action = String(parsed.body?.action || "").trim();
        if (!["hide", "dismiss"].includes(action)) return respond({ ok: false, error: "invalid_moderation_action" }, 400);
        let reportId = "";
        try {
          reportId = decodeURIComponent(adminCommentReportMatch[1]);
        } catch {
          return respond({ ok: false, error: "report_not_found" }, 404);
        }
        try {
          const report = await env.DB.prepare("SELECT id,comment_id,post_id,status FROM comment_reports WHERE id=?").bind(reportId).first();
          if (!report) return respond({ ok: false, error: "report_not_found" }, 404);
          if (report.status !== "open") return respond({ ok: false, error: "already_reviewed", status: report.status }, 409);
          if (action === "dismiss") {
            await env.DB.prepare("UPDATE comment_reports SET status='dismissed',reviewed_by=?,reviewed_at=CURRENT_TIMESTAMP WHERE id=?").bind(user.id, reportId).run();
            return respond({ ok: true, action: "dismiss", hidden: false, comment_id: report.comment_id });
          }
          const comment = await env.DB.prepare("SELECT id,post_id,is_deleted FROM post_comments WHERE id=?").bind(report.comment_id).first();
          const statements = [
            env.DB.prepare("UPDATE post_comments SET is_deleted=1,updated_at=CURRENT_TIMESTAMP WHERE id=?").bind(report.comment_id),
            env.DB.prepare("UPDATE comment_reports SET status='hidden',reviewed_by=?,reviewed_at=CURRENT_TIMESTAMP WHERE comment_id=? AND status='open'").bind(user.id, report.comment_id)
          ];
          if (comment && Number(comment.is_deleted) === 0) {
            statements.push(env.DB.prepare("UPDATE posts SET comment_count=MAX(0,comment_count-1),updated_at=CURRENT_TIMESTAMP WHERE id=?").bind(comment.post_id));
          }
          await env.DB.batch(statements);
          return respond({ ok: true, action: "hide", hidden: true, comment_id: report.comment_id });
        } catch {
          return respond({ ok: false, error: "database_query_failed" }, 503);
        }
      }
      if (url.pathname === "/api/admin/social-reports" && request.method === "GET") {
        const user = await getSessionUser(request, env);
        if (!user) return respond({ ok: false, error: "unauthorized" }, 401);
        if (user.role !== "admin") return respond({ ok: false, error: "forbidden" }, 403);
        const status = String(url.searchParams.get("status") || "open");
        if (!["open", "hidden", "dismissed", "all"].includes(status)) return respond({ ok: false, error: "invalid_status_filter" }, 400);
        const limit = Number(url.searchParams.get("limit") || 20), offset = Number(url.searchParams.get("offset") || 0);
        if (!Number.isInteger(limit) || limit < 1 || limit > 50 || !Number.isInteger(offset) || offset < 0 || offset > 1e4) return respond({ ok: false, error: "invalid_pagination" }, 400);
        try {
          const rows = await env.DB.prepare(
            "SELECT r.id,r.post_id,r.reporter_user_id,r.reason,r.note,r.status,r.created_at,r.reviewed_by,r.reviewed_at,p.content AS post_content,p.is_published,p.is_deleted,p.user_id AS author_user_id,pr.display_name AS author_name FROM post_reports r JOIN posts p ON p.id=r.post_id LEFT JOIN profiles pr ON pr.user_id=p.user_id WHERE (?='all' OR r.status=?) ORDER BY r.created_at DESC, r.id DESC LIMIT ? OFFSET ?"
          ).bind(status, status, limit, offset).all();
          const open = await env.DB.prepare("SELECT COUNT(*) AS n FROM post_reports WHERE status='open'").first();
          return respond({ ok: true, reports: rows.results || [], open: Number(open?.n || 0), status, pagination: { limit, offset } });
        } catch {
          return respond({ ok: false, error: "database_query_failed" }, 503);
        }
      }
      if (url.pathname === "/api/admin/message-reports" && request.method === "GET") {
        const user = await getSessionUser(request, env);
        if (!user) return respond({ ok: false, error: "unauthorized" }, 401);
        if (user.role !== "admin") return respond({ ok: false, error: "forbidden" }, 403);
        const status = String(url.searchParams.get("status") || "open");
        if (!["open", "hidden", "dismissed", "all"].includes(status)) return respond({ ok: false, error: "invalid_status_filter" }, 400);
        const limit = Number(url.searchParams.get("limit") || 20), offset = Number(url.searchParams.get("offset") || 0);
        if (!Number.isInteger(limit) || limit < 1 || limit > 50 || !Number.isInteger(offset) || offset < 0 || offset > 1e4) return respond({ ok: false, error: "invalid_pagination" }, 400);
        try {
          const rows = await env.DB.prepare(
            "SELECT r.id,r.message_id,r.reporter_user_id,r.reported_user_id,r.body_snapshot,r.reason,r.note,r.status,r.created_at,r.reviewed_by,r.reviewed_at,rp.display_name AS reporter_name,dp.display_name AS reported_name,m.is_deleted AS message_deleted FROM message_reports r LEFT JOIN profiles rp ON rp.user_id=r.reporter_user_id LEFT JOIN profiles dp ON dp.user_id=r.reported_user_id LEFT JOIN direct_messages m ON m.id=r.message_id WHERE (?='all' OR r.status=?) ORDER BY r.created_at DESC, r.id DESC LIMIT ? OFFSET ?"
          ).bind(status, status, limit, offset).all();
          const open = await env.DB.prepare("SELECT COUNT(*) AS n FROM message_reports WHERE status='open'").first();
          return respond({ ok: true, reports: rows.results || [], open: Number(open?.n || 0), status, pagination: { limit, offset } });
        } catch {
          return respond({ ok: false, error: "database_query_failed" }, 503);
        }
      }
      if (adminMessageReportMatch && request.method === "POST") {
        const user = await getSessionUser(request, env);
        if (!user) return respond({ ok: false, error: "unauthorized" }, 401);
        if (user.role !== "admin") return respond({ ok: false, error: "forbidden" }, 403);
        const limited = rateLimit(request, "adminOrderWrite", RATE_LIMITS.adminOrderWrite, requestId);
        if (limited) return limited;
        if (!requireJsonContentType(request)) return respond({ ok: false, error: "content_type_required" }, 415);
        const parsed = await parseBody(request, 2048);
        if (parsed.error) return respond({ ok: false, error: parsed.error.code || "invalid_json" }, parsed.error.code === "body_too_large" ? 413 : 400);
        const action = String(parsed.body?.action || "").trim();
        if (!["hide", "dismiss"].includes(action)) return respond({ ok: false, error: "invalid_moderation_action" }, 400);
        let reportId = "";
        try {
          reportId = decodeURIComponent(adminMessageReportMatch[1]);
        } catch {
          return respond({ ok: false, error: "report_not_found" }, 404);
        }
        try {
          const report = await env.DB.prepare("SELECT id,message_id,status FROM message_reports WHERE id=?").bind(reportId).first();
          if (!report) return respond({ ok: false, error: "report_not_found" }, 404);
          if (report.status !== "open") return respond({ ok: false, error: "already_reviewed", status: report.status }, 409);
          if (action === "dismiss") {
            await env.DB.prepare("UPDATE message_reports SET status='dismissed',reviewed_by=?,reviewed_at=CURRENT_TIMESTAMP WHERE id=?").bind(user.id, reportId).run();
            return respond({ ok: true, action: "dismiss", hidden: false, message_id: report.message_id });
          }
          const message = await env.DB.prepare("SELECT id,media_key FROM direct_messages WHERE id=?").bind(report.message_id).first();
          await env.DB.batch([
            env.DB.prepare("UPDATE direct_messages SET is_deleted=1 WHERE id=? AND is_deleted=0").bind(report.message_id),
            env.DB.prepare("UPDATE message_reports SET status='hidden',reviewed_by=?,reviewed_at=CURRENT_TIMESTAMP WHERE message_id=? AND status='open'").bind(user.id, report.message_id)
          ]);
          if (message && message.media_key) {
            const store = socialMediaStore(env);
            if (store) await store.delete(message.media_key).catch(() => {
            });
          }
          return respond({ ok: true, action: "hide", hidden: true, message_id: report.message_id });
        } catch {
          return respond({ ok: false, error: "database_query_failed" }, 503);
        }
      }
      if (adminSocialReportMatch && request.method === "POST") {
        const user = await getSessionUser(request, env);
        if (!user) return respond({ ok: false, error: "unauthorized" }, 401);
        if (user.role !== "admin") return respond({ ok: false, error: "forbidden" }, 403);
        const limited = rateLimit(request, "adminOrderWrite", RATE_LIMITS.adminOrderWrite, requestId);
        if (limited) return limited;
        if (!requireJsonContentType(request)) return respond({ ok: false, error: "content_type_required" }, 415);
        const parsed = await parseBody(request, 2048);
        if (parsed.error) return respond({ ok: false, error: parsed.error.code || "invalid_json" }, parsed.error.code === "body_too_large" ? 413 : 400);
        const action = String(parsed.body?.action || "").trim();
        if (!["hide", "dismiss"].includes(action)) return respond({ ok: false, error: "invalid_moderation_action" }, 400);
        let reportId = "";
        try {
          reportId = decodeURIComponent(adminSocialReportMatch[1]);
        } catch {
          return respond({ ok: false, error: "report_not_found" }, 404);
        }
        try {
          const report = await env.DB.prepare("SELECT id,post_id,status,reason FROM post_reports WHERE id=?").bind(reportId).first();
          if (!report) return respond({ ok: false, error: "report_not_found" }, 404);
          if (report.status !== "open") return respond({ ok: false, error: "already_reviewed", status: report.status }, 409);
          if (action === "dismiss") {
            await env.DB.prepare("UPDATE post_reports SET status='dismissed',reviewed_by=?,reviewed_at=CURRENT_TIMESTAMP WHERE id=?").bind(user.id, reportId).run();
            return respond({ ok: true, action: "dismiss", hidden: false, post_id: report.post_id });
          }
          const post = await env.DB.prepare("SELECT id,user_id,is_published,is_deleted FROM posts WHERE id=?").bind(report.post_id).first();
          const statements = [
            env.DB.prepare("UPDATE posts SET is_published=0,updated_at=CURRENT_TIMESTAMP WHERE id=?").bind(report.post_id),
            env.DB.prepare("UPDATE post_reports SET status='hidden',reviewed_by=?,reviewed_at=CURRENT_TIMESTAMP WHERE post_id=? AND status='open'").bind(user.id, report.post_id)
          ];
          if (post && Number(post.is_published) === 1 && Number(post.is_deleted) === 0) {
            statements.push(env.DB.prepare("UPDATE profiles SET post_count=MAX(0,post_count-1),updated_at=CURRENT_TIMESTAMP WHERE user_id=?").bind(post.user_id));
          }
          await env.DB.batch(statements);
          if (post) await notifyModeration(env, { userId: post.user_id, adminId: user.id, postId: report.post_id, note: report.reason });
          return respond({ ok: true, action: "hide", hidden: true, post_id: report.post_id });
        } catch {
          return respond({ ok: false, error: "database_query_failed" }, 503);
        }
      }
      if (adminSocialPostRestoreMatch && request.method === "POST") {
        const user = await getSessionUser(request, env);
        if (!user) return respond({ ok: false, error: "unauthorized" }, 401);
        if (user.role !== "admin") return respond({ ok: false, error: "forbidden" }, 403);
        const limited = rateLimit(request, "adminOrderWrite", RATE_LIMITS.adminOrderWrite, requestId);
        if (limited) return limited;
        let postId = "";
        try {
          postId = decodeURIComponent(adminSocialPostRestoreMatch[1]);
        } catch {
          return respond({ ok: false, error: "post_not_found" }, 404);
        }
        try {
          const post = await env.DB.prepare("SELECT id,user_id,is_published,is_deleted FROM posts WHERE id=?").bind(postId).first();
          if (!post) return respond({ ok: false, error: "post_not_found" }, 404);
          if (Number(post.is_deleted) === 1) return respond({ ok: false, error: "post_deleted" }, 409);
          if (Number(post.is_published) === 1) return respond({ ok: true, published: true, changed: false, post_id: postId });
          await env.DB.batch([
            env.DB.prepare("UPDATE posts SET is_published=1,updated_at=CURRENT_TIMESTAMP WHERE id=?").bind(postId),
            env.DB.prepare("UPDATE profiles SET post_count=post_count+1,updated_at=CURRENT_TIMESTAMP WHERE user_id=?").bind(post.user_id)
          ]);
          await notifyModeration(env, { userId: post.user_id, adminId: user.id, postId, note: "restored" });
          return respond({ ok: true, published: true, changed: true, post_id: postId });
        } catch {
          return respond({ ok: false, error: "database_query_failed" }, 503);
        }
      }
      if (socialBlockMatch && (request.method === "POST" || request.method === "DELETE")) {
        const user = await getSessionUser(request, env);
        if (!user) return respond({ ok: false, error: "unauthorized" }, 401);
        const limited = rateLimit(request, "socialBlock", RATE_LIMITS.socialBlock, requestId);
        if (limited) return limited;
        let target = "";
        try {
          target = decodeURIComponent(socialBlockMatch[1]);
        } catch {
          return respond({ ok: false, error: "invalid_block_target" }, 400);
        }
        if (!target || target === user.id) return respond({ ok: false, error: "invalid_block_target" }, 400);
        try {
          const exists = await env.DB.prepare("SELECT id FROM users WHERE id=? AND status='active'").bind(target).first();
          if (!exists) return respond({ ok: false, error: "profile_not_found" }, 404);
          if (request.method === "DELETE") {
            const result = await env.DB.prepare("DELETE FROM user_blocks WHERE blocker_user_id=? AND blocked_user_id=?").bind(user.id, target).run();
            return respond({ ok: true, blocked: false, removed: Number(result?.meta?.changes || 0) === 1 });
          }
          await env.DB.batch([
            env.DB.prepare("INSERT OR IGNORE INTO user_blocks (blocker_user_id,blocked_user_id) VALUES (?,?)").bind(user.id, target),
            env.DB.prepare("DELETE FROM follows WHERE (follower_user_id=? AND followed_user_id=?) OR (follower_user_id=? AND followed_user_id=?)").bind(user.id, target, target, user.id),
            env.DB.prepare("DELETE FROM follow_requests WHERE (follower_user_id=? AND followed_user_id=?) OR (follower_user_id=? AND followed_user_id=?)").bind(user.id, target, target, user.id),
            env.DB.prepare(
              "UPDATE profiles SET follower_count=(SELECT COUNT(*) FROM follows WHERE followed_user_id=user_id),following_count=(SELECT COUNT(*) FROM follows WHERE follower_user_id=user_id) WHERE user_id IN (?,?)"
            ).bind(user.id, target)
          ]);
          return respond({ ok: true, blocked: true, already_blocked: false });
        } catch {
          return respond({ ok: false, error: "database_query_failed" }, 503);
        }
      }
      if (url.pathname === "/api/social/blocks" && request.method === "GET") {
        const user = await getSessionUser(request, env);
        if (!user) return respond({ ok: false, error: "unauthorized" }, 401);
        const limit = Number(url.searchParams.get("limit") || 50);
        const cursor = parseSocialCursor(url.searchParams.get("cursor"));
        if (!Number.isInteger(limit) || limit < 1 || limit > 100 || !cursor) return respond({ ok: false, error: "invalid_pagination" }, 400);
        try {
          const rows = await env.DB.prepare(
            "SELECT b.blocked_user_id,pr.display_name,b.created_at FROM user_blocks b LEFT JOIN profiles pr ON pr.user_id=b.blocked_user_id WHERE b.blocker_user_id=? AND (?='' OR b.created_at<? OR (b.created_at=? AND b.blocked_user_id<?)) ORDER BY b.created_at DESC, b.blocked_user_id DESC LIMIT ?"
          ).bind(user.id, cursor.createdAt, cursor.createdAt, cursor.createdAt, cursor.id, limit + 1).all();
          const page = (rows.results || []).slice(0, limit), hasMore = (rows.results || []).length > limit, last = page[page.length - 1];
          const count = await env.DB.prepare("SELECT COUNT(*) AS n FROM user_blocks WHERE blocker_user_id=?").bind(user.id).first();
          return respond({ ok: true, blocks: page, total: Number(count?.n || 0), pagination: { limit, has_more: hasMore, next_cursor: hasMore && last ? `${last.created_at}|${last.blocked_user_id}` : null } });
        } catch {
          return respond({ ok: false, error: "database_query_failed" }, 503);
        }
      }
      if (socialSaveMatch && (request.method === "POST" || request.method === "DELETE")) {
        const user = await getSessionUser(request, env);
        if (!user) return respond({ ok: false, error: "unauthorized" }, 401);
        const limited = rateLimit(request, "socialSave", RATE_LIMITS.socialSave, requestId);
        if (limited) return limited;
        let postId = "";
        try {
          postId = decodeURIComponent(socialSaveMatch[1]);
        } catch {
          return respond({ ok: false, error: "invalid_post_target" }, 400);
        }
        try {
          const post = await env.DB.prepare(
            "SELECT p.id FROM posts p LEFT JOIN profiles pr ON pr.user_id=p.user_id WHERE p.id=? AND p.is_published=1 AND p.is_deleted=0 AND NOT EXISTS(SELECT 1 FROM user_blocks b WHERE (b.blocker_user_id=? AND b.blocked_user_id=p.user_id) OR (b.blocker_user_id=p.user_id AND b.blocked_user_id=?)) AND (p.user_id=? OR (p.visibility='public' AND (COALESCE(pr.is_private,0)=0 OR EXISTS(SELECT 1 FROM follows f WHERE f.follower_user_id=? AND f.followed_user_id=p.user_id))) OR (p.visibility='followers' AND EXISTS(SELECT 1 FROM follows f WHERE f.follower_user_id=? AND f.followed_user_id=p.user_id))) LIMIT 1"
          ).bind(postId, user.id, user.id, user.id, user.id, user.id).first();
          if (!post) return respond({ ok: false, error: "post_not_found" }, 404);
          if (request.method === "POST") {
            const result2 = await env.DB.prepare("INSERT OR IGNORE INTO post_saves (post_id,user_id) VALUES (?,?)").bind(postId, user.id).run();
            return respond({ ok: true, saved: true, already_saved: Number(result2?.meta?.changes || 0) === 0 });
          }
          const result = await env.DB.prepare("DELETE FROM post_saves WHERE post_id=? AND user_id=?").bind(postId, user.id).run();
          return respond({ ok: true, saved: false, removed: Number(result?.meta?.changes || 0) === 1 });
        } catch {
          return respond({ ok: false, error: "database_query_failed" }, 503);
        }
      }
      if (url.pathname === "/api/social/saved" && request.method === "GET") {
        const user = await getSessionUser(request, env);
        if (!user) return respond({ ok: false, error: "unauthorized" }, 401);
        const limit = Number(url.searchParams.get("limit") || 20), offset = Number(url.searchParams.get("offset") || 0);
        if (!Number.isInteger(limit) || limit < 1 || limit > 50 || !Number.isInteger(offset) || offset < 0 || offset > 1e4) return respond({ ok: false, error: "invalid_pagination" }, 400);
        try {
          const rows = await env.DB.prepare(
            "SELECT p.id,p.user_id,p.content,p.post_type,p.visibility,p.like_count,p.comment_count,p.created_at,p.edited_at,pr.display_name,pr.avatar_url,(SELECT json_group_array(json_object('id',m.id,'media_type',m.media_type)) FROM post_media m WHERE m.post_id=p.id) AS media_json,1 AS saved_by_me FROM post_saves sv JOIN posts p ON p.id=sv.post_id JOIN users u ON u.id=p.user_id AND u.status='active' LEFT JOIN profiles pr ON pr.user_id=p.user_id WHERE sv.user_id=? AND p.is_published=1 AND p.is_deleted=0 AND NOT EXISTS(SELECT 1 FROM user_blocks b WHERE (b.blocker_user_id=? AND b.blocked_user_id=p.user_id) OR (b.blocker_user_id=p.user_id AND b.blocked_user_id=?)) ORDER BY sv.created_at DESC, p.id DESC LIMIT ? OFFSET ?"
          ).bind(user.id, user.id, user.id, limit + 1, offset).all();
          const page = (rows.results || []).slice(0, limit);
          return respond({ ok: true, posts: page.map((row) => ({ ...row, media: JSON.parse(row.media_json || "[]") })), pagination: { limit, offset, has_more: (rows.results || []).length > limit } });
        } catch {
          return respond({ ok: false, error: "database_query_failed" }, 503);
        }
      }
      if (url.pathname === "/api/social/search" && request.method === "GET") {
        let viewer = null;
        try {
          viewer = await getSessionUser(request, env);
        } catch {
        }
        const raw = String(url.searchParams.get("q") || "").trim().slice(0, 60);
        if (!raw) return respond({ ok: false, error: "invalid_query" }, 400);
        const limit = Number(url.searchParams.get("limit") || 20), offset = Number(url.searchParams.get("offset") || 0);
        if (!Number.isInteger(limit) || limit < 1 || limit > 50 || !Number.isInteger(offset) || offset < 0 || offset > 1e4) return respond({ ok: false, error: "invalid_pagination" }, 400);
        const isTag = raw.startsWith("#");
        const needle = isTag ? raw.replace(/^#+/, "") : raw;
        if (!needle) return respond({ ok: false, error: "invalid_query" }, 400);
        const escaped = needle.replace(/[\\%_]/g, (ch) => `\\${ch}`);
        const pattern = `%${isTag ? "#" : ""}${escaped}%`;
        const matchExpr = isTag ? "" : buildSocialFtsQuery(needle);
        if (!isTag && !matchExpr) return respond({ ok: true, query: raw, kind: "text", posts: [], pagination: { limit, offset, has_more: false } });
        const viewerId = viewer?.id || "";
        try {
          const rows = await env.DB.prepare(
            "SELECT p.id,p.user_id,p.content,p.post_type,p.visibility,p.like_count,p.comment_count,p.created_at,p.edited_at,pr.display_name,pr.avatar_url,(SELECT json_group_array(json_object('id',m.id,'media_type',m.media_type)) FROM post_media m WHERE m.post_id=p.id) AS media_json,CASE WHEN EXISTS(SELECT 1 FROM post_likes l WHERE l.post_id=p.id AND l.user_id=?) THEN 1 ELSE 0 END AS liked_by_me,CASE WHEN EXISTS(SELECT 1 FROM post_saves sv WHERE sv.post_id=p.id AND sv.user_id=?) THEN 1 ELSE 0 END AS saved_by_me FROM posts p JOIN users u ON u.id=p.user_id AND u.status='active' LEFT JOIN profiles pr ON pr.user_id=p.user_id WHERE p.is_published=1 AND p.is_deleted=0 AND p.visibility='public' AND COALESCE(pr.is_private,0)=0 AND " + (isTag ? "p.content LIKE ? ESCAPE '\\' " : "p.rowid IN (SELECT rowid FROM post_search WHERE post_search MATCH ?) ") + "AND NOT EXISTS(SELECT 1 FROM user_blocks b WHERE (b.blocker_user_id=? AND b.blocked_user_id=p.user_id) OR (b.blocker_user_id=p.user_id AND b.blocked_user_id=?)) AND NOT EXISTS(SELECT 1 FROM user_mutes mu WHERE mu.muter_user_id=? AND mu.muted_user_id=p.user_id) ORDER BY p.created_at DESC, p.id DESC LIMIT ? OFFSET ?"
          ).bind(viewerId, viewerId, isTag ? pattern : matchExpr, viewerId, viewerId, viewerId, limit + 1, offset).all();
          const page = (rows.results || []).slice(0, limit);
          return respond({ ok: true, query: raw, kind: isTag ? "tag" : "text", posts: page.map((row) => ({ ...row, media: JSON.parse(row.media_json || "[]") })), pagination: { limit, offset, has_more: (rows.results || []).length > limit } });
        } catch {
          return respond({ ok: false, error: "database_query_failed" }, 503);
        }
      }
      if (url.pathname === "/api/social/comments/search" && request.method === "GET") {
        let viewer = null;
        try {
          viewer = await getSessionUser(request, env);
        } catch {
        }
        const raw = String(url.searchParams.get("q") || "").trim().slice(0, 60);
        if (!raw) return respond({ ok: false, error: "invalid_query" }, 400);
        const limit = Number(url.searchParams.get("limit") || 20);
        const cursor = parseSocialCursor(url.searchParams.get("before"));
        if (!Number.isInteger(limit) || limit < 1 || limit > 50 || !cursor) return respond({ ok: false, error: "invalid_pagination" }, 400);
        const matchExpr = buildSocialFtsQuery(raw);
        if (!matchExpr) return respond({ ok: true, query: raw, comments: [], pagination: { limit, has_more: false, next_cursor: null } });
        const viewerId = viewer?.id || "";
        try {
          const rows = await env.DB.prepare(
            "SELECT c.id,c.post_id,c.user_id,c.content,c.created_at,pr.display_name,pr.avatar_url,p.content AS post_snippet FROM post_comments c JOIN posts p ON p.id=c.post_id JOIN users u ON u.id=p.user_id AND u.status='active' JOIN users cu ON cu.id=c.user_id AND cu.status='active' LEFT JOIN profiles pr ON pr.user_id=c.user_id LEFT JOIN profiles pp ON pp.user_id=p.user_id WHERE c.is_deleted=0 AND p.is_published=1 AND p.is_deleted=0 AND (p.user_id=? OR (p.visibility='public' AND (COALESCE(pp.is_private,0)=0 OR EXISTS(SELECT 1 FROM follows f WHERE f.follower_user_id=? AND f.followed_user_id=p.user_id))) OR (p.visibility='followers' AND EXISTS(SELECT 1 FROM follows f WHERE f.follower_user_id=? AND f.followed_user_id=p.user_id))) AND NOT EXISTS(SELECT 1 FROM user_blocks b WHERE (b.blocker_user_id=? AND b.blocked_user_id=c.user_id) OR (b.blocker_user_id=c.user_id AND b.blocked_user_id=?)) AND NOT EXISTS(SELECT 1 FROM user_blocks b WHERE (b.blocker_user_id=? AND b.blocked_user_id=p.user_id) OR (b.blocker_user_id=p.user_id AND b.blocked_user_id=?)) AND NOT EXISTS(SELECT 1 FROM user_mutes mu WHERE mu.muter_user_id=? AND mu.muted_user_id=c.user_id) AND c.rowid IN (SELECT rowid FROM comment_search WHERE comment_search MATCH ?) AND (?='' OR c.created_at<? OR (c.created_at=? AND c.id<?)) ORDER BY c.created_at DESC,c.id DESC LIMIT ?"
          ).bind(viewerId, viewerId, viewerId, viewerId, viewerId, viewerId, viewerId, viewerId, matchExpr, cursor.createdAt, cursor.createdAt, cursor.createdAt, cursor.id, limit + 1).all();
          const page = (rows.results || []).slice(0, limit), hasMore = (rows.results || []).length > limit, last = page[page.length - 1];
          return respond({ ok: true, query: raw, comments: page, pagination: { limit, has_more: hasMore, next_cursor: hasMore && last ? `${last.created_at}|${last.id}` : null } });
        } catch {
          return respond({ ok: false, error: "database_query_failed" }, 503);
        }
      }
      if (socialCommentLikeMatch && (request.method === "POST" || request.method === "DELETE")) {
        const user = await getSessionUser(request, env);
        if (!user) return respond({ ok: false, error: "unauthorized" }, 401);
        const limited = rateLimit(request, "socialLike", RATE_LIMITS.socialLike, requestId);
        if (limited) return limited;
        let postId = "", commentId = "";
        try {
          postId = decodeURIComponent(socialCommentLikeMatch[1]);
          commentId = decodeURIComponent(socialCommentLikeMatch[2]);
        } catch {
          return respond({ ok: false, error: "comment_not_found" }, 404);
        }
        try {
          const row = await env.DB.prepare(
            "SELECT c.id,c.user_id FROM post_comments c JOIN posts p ON p.id=c.post_id JOIN users u ON u.id=p.user_id AND u.status='active' LEFT JOIN profiles pr ON pr.user_id=p.user_id WHERE c.id=? AND c.post_id=? AND c.is_deleted=0 AND p.is_published=1 AND p.is_deleted=0 AND NOT EXISTS(SELECT 1 FROM user_blocks b WHERE (b.blocker_user_id=? AND b.blocked_user_id=p.user_id) OR (b.blocker_user_id=p.user_id AND b.blocked_user_id=?)) AND (p.user_id=? OR (p.visibility='public' AND (COALESCE(pr.is_private,0)=0 OR EXISTS(SELECT 1 FROM follows f WHERE f.follower_user_id=? AND f.followed_user_id=p.user_id))) OR (p.visibility='followers' AND EXISTS(SELECT 1 FROM follows f WHERE f.follower_user_id=? AND f.followed_user_id=p.user_id))) LIMIT 1"
          ).bind(commentId, postId, user.id, user.id, user.id, user.id, user.id).first();
          if (!row) return respond({ ok: false, error: "comment_not_found" }, 404);
          let liked = true, changed = false;
          if (request.method === "POST") {
            const inserted = await env.DB.prepare("INSERT OR IGNORE INTO comment_likes (comment_id,user_id) VALUES (?,?)").bind(commentId, user.id).run();
            changed = Number(inserted?.meta?.changes || 0) === 1;
            if (changed) {
              await env.DB.prepare("UPDATE post_comments SET like_count=like_count+1 WHERE id=?").bind(commentId).run();
              await notifySocial(env, { userId: row.user_id, actorUserId: user.id, kind: "comment_like", postId, commentId });
            }
          } else {
            liked = false;
            const removed = await env.DB.prepare("DELETE FROM comment_likes WHERE comment_id=? AND user_id=?").bind(commentId, user.id).run();
            changed = Number(removed?.meta?.changes || 0) === 1;
            if (changed) await env.DB.prepare("UPDATE post_comments SET like_count=MAX(0,like_count-1) WHERE id=?").bind(commentId).run();
          }
          const after = await env.DB.prepare("SELECT like_count FROM post_comments WHERE id=?").bind(commentId).first();
          return respond({ ok: true, liked, changed, like_count: Number(after?.like_count || 0) });
        } catch {
          return respond({ ok: false, error: "database_query_failed" }, 503);
        }
      }
      if (socialCommentMatch && request.method === "DELETE") {
        const user = await getSessionUser(request, env);
        if (!user) return respond({ ok: false, error: "unauthorized" }, 401);
        const postId = decodeURIComponent(socialCommentMatch[1]);
        const commentId = decodeURIComponent(socialCommentMatch[2]);
        try {
          const comment = await env.DB.prepare(
            "SELECT c.id,c.user_id,c.is_deleted,p.user_id AS post_user_id FROM post_comments c JOIN posts p ON p.id=c.post_id WHERE c.id=? AND c.post_id=? LIMIT 1"
          ).bind(commentId, postId).first();
          if (!comment) return respond({ ok: false, error: "comment_not_found" }, 404);
          if (comment.user_id !== user.id && comment.post_user_id !== user.id) return respond({ ok: false, error: "forbidden_comment_target" }, 403);
          if (Number(comment.is_deleted)) return respond({ ok: true, deleted: true, already_deleted: true });
          const result = await env.DB.prepare("UPDATE post_comments SET is_deleted=1, updated_at=CURRENT_TIMESTAMP WHERE (id=? OR parent_comment_id=?) AND is_deleted=0").bind(commentId, commentId).run();
          const removedComments = Number(result?.meta?.changes || 0);
          if (removedComments > 0) await env.DB.prepare("UPDATE posts SET comment_count=MAX(0,comment_count-?) WHERE id=?").bind(removedComments, postId).run();
          return respond({ ok: true, deleted: removedComments > 0, already_deleted: removedComments === 0, removed: removedComments, id: commentId });
        } catch {
          return respond({ ok: false, error: "database_query_failed" }, 503);
        }
      }
      if (url.pathname === "/api/social/followers" && request.method === "GET") {
        const user = await getSessionUser(request, env);
        if (!user) return respond({ ok: false, error: "unauthorized" }, 401);
        const limit = Number(url.searchParams.get("limit") || 30);
        const cursor = parseSocialCursor(url.searchParams.get("cursor"));
        const qText = String(url.searchParams.get("q") || "").trim().slice(0, 80);
        const qPattern = qText ? "%" + qText.replace(/[\\%_]/g, "\\$&") + "%" : "";
        if (!Number.isInteger(limit) || limit < 1 || limit > 100 || !cursor) return respond({ ok: false, error: "invalid_pagination" }, 400);
        try {
          const rows = await env.DB.prepare(
            "SELECT pr.user_id,pr.display_name,pr.avatar_url,pr.post_count,pr.follower_count,f.created_at AS followed_at,CASE WHEN EXISTS(SELECT 1 FROM follows f2 WHERE f2.follower_user_id=? AND f2.followed_user_id=f.follower_user_id) THEN 1 ELSE 0 END AS is_following FROM follows f JOIN profiles pr ON pr.user_id=f.follower_user_id JOIN users u ON u.id=pr.user_id AND u.status='active' WHERE f.followed_user_id=? AND (?='' OR f.created_at<? OR (f.created_at=? AND f.follower_user_id<?)) AND (?='' OR pr.display_name LIKE ? ESCAPE '\\' OR pr.user_id LIKE ? ESCAPE '\\') ORDER BY f.created_at DESC, f.follower_user_id DESC LIMIT ?"
          ).bind(user.id, user.id, cursor.createdAt, cursor.createdAt, cursor.createdAt, cursor.id, qText, qPattern, qPattern, limit + 1).all();
          const page = (rows.results || []).slice(0, limit), hasMore = (rows.results || []).length > limit, last = page[page.length - 1];
          const count = qText ? await env.DB.prepare("SELECT COUNT(*) AS n FROM follows f JOIN profiles pr ON pr.user_id=f.follower_user_id JOIN users u ON u.id=pr.user_id AND u.status='active' WHERE f.followed_user_id=? AND (pr.display_name LIKE ? ESCAPE '\\' OR pr.user_id LIKE ? ESCAPE '\\')").bind(user.id, qPattern, qPattern).first() : await env.DB.prepare("SELECT follower_count AS n FROM profiles WHERE user_id=?").bind(user.id).first();
          return respond({ ok: true, followers: page, total: Number(count?.n || 0), query: qText, pagination: { limit, has_more: hasMore, next_cursor: hasMore && last ? `${last.followed_at}|${last.user_id}` : null } });
        } catch {
          return respond({ ok: false, error: "database_query_failed" }, 503);
        }
      }
      if (socialPostMatch && !socialPostMatch[2] && request.method === "PATCH") {
        const user = await getSessionUser(request, env);
        if (!user) return respond({ ok: false, error: "unauthorized" }, 401);
        const limited = rateLimit(request, "socialEdit", RATE_LIMITS.socialEdit, requestId);
        if (limited) return limited;
        if (!requireJsonContentType(request)) return respond({ ok: false, error: "content_type_required" }, 415);
        const parsed = await parseBody(request, 8192);
        if (parsed.error) return respond({ ok: false, error: parsed.error.code || "invalid_json" }, parsed.error.code === "body_too_large" ? 413 : 400);
        const postId = decodeURIComponent(socialPostMatch[1]);
        const body = parsed.body || {};
        const content = String(body.content ?? "").trim();
        const wantedVisibility = String(body.visibility ?? "").trim();
        if (!content || utf8ByteLength(content) > 2e3) return respond({ ok: false, error: "invalid_post" }, 400);
        if (wantedVisibility && !["public", "followers", "private"].includes(wantedVisibility)) return respond({ ok: false, error: "invalid_post" }, 400);
        try {
          const post = await env.DB.prepare("SELECT id,user_id,post_type,content,visibility FROM posts WHERE id=? AND is_published=1 AND is_deleted=0").bind(postId).first();
          if (!post) return respond({ ok: false, error: "post_not_found" }, 404);
          if (post.user_id !== user.id) return respond({ ok: false, error: "forbidden_post_target" }, 403);
          const visibility = wantedVisibility || post.visibility;
          if (content === String(post.content || "") && visibility === post.visibility) {
            return respond({ ok: true, edited: false, post: { id: postId, content, visibility, post_type: post.post_type } });
          }
          await env.DB.prepare("UPDATE posts SET content=?, visibility=?, edited_at=CURRENT_TIMESTAMP, updated_at=CURRENT_TIMESTAMP WHERE id=?").bind(content, visibility, postId).run();
          return respond({ ok: true, edited: true, post: { id: postId, content, visibility, post_type: post.post_type } });
        } catch {
          return respond({ ok: false, error: "database_query_failed" }, 503);
        }
      }
      const sellerCampaignMatch = url.pathname.match(/^\/api\/seller\/discount-campaigns\/([^/]+)$/);
      if (url.pathname === "/api/discount-campaigns" && request.method === "OPTIONS") {
        return corsPreflight(request, env, "GET, OPTIONS", "Content-Type", requestId);
      }
      if ((url.pathname === "/api/seller/discount-campaigns" || sellerCampaignMatch) && request.method === "OPTIONS") {
        return corsPreflight(request, env, "GET, POST, PATCH, DELETE, OPTIONS", "Content-Type, Authorization", requestId);
      }
      if (url.pathname === "/api/discount-campaigns" && request.method === "GET") {
        try {
          const rows = await env.DB.prepare(
            `SELECT c.id,c.title,c.description,c.discount_type,c.discount_value,c.starts_at,c.ends_at,
                  p.id AS product_id,p.name AS product_name,p.sale_price AS base_sale_price,
                  CASE WHEN c.discount_type='percentage' THEN MAX(0,p.sale_price-CAST((p.sale_price*c.discount_value)/100 AS INTEGER)) ELSE MAX(0,p.sale_price-c.discount_value) END AS sale_price,
                  p.original_price,p.remaining,p.category,p.kind,p.service_type,p.service_mode,p.duration_minutes,p.service_details_json,sa.shop_name,sa.city AS shop_city
           FROM discount_campaigns c
           JOIN products p ON p.discount_campaign_id=c.id AND p.status='active' AND p.remaining>0
           JOIN seller_applications sa ON sa.user_id=c.seller_user_id AND sa.status='approved'
           JOIN users u ON u.id=c.seller_user_id AND (u.role='seller' OR u.shop_enabled=1) AND u.status='active'
           WHERE c.status='active' AND c.starts_at<=CURRENT_TIMESTAMP AND c.ends_at>CURRENT_TIMESTAMP
           ORDER BY c.ends_at ASC,c.created_at DESC,p.created_at DESC`
          ).all();
          const campaigns = /* @__PURE__ */ new Map();
          for (const row of rows.results || []) {
            if (!campaigns.has(row.id)) campaigns.set(row.id, {
              id: row.id,
              title: row.title,
              description: row.description,
              discount_type: row.discount_type,
              discount_value: row.discount_value,
              starts_at: row.starts_at,
              ends_at: row.ends_at,
              shop_name: row.shop_name,
              shop_city: row.shop_city,
              products: []
            });
            campaigns.get(row.id).products.push({
              id: row.product_id,
              name: row.product_name,
              base_sale_price: Number(row.base_sale_price),
              sale_price: Number(row.sale_price),
              original_price: Number(row.original_price),
              remaining: Number(row.remaining),
              category: row.category
            });
          }
          return respond({ ok: true, campaigns: [...campaigns.values()] });
        } catch {
          return respond({ ok: false, error: "database_query_failed" }, 503);
        }
      }
      if (url.pathname === "/api/seller/discount-campaigns" && request.method === "GET") {
        const user = await getSessionUser(request, env);
        if (!user) return respond({ ok: false, error: "unauthorized" }, 401);
        if (!canManageShop(user)) return respond({ ok: false, error: "seller_only" }, 403);
        try {
          const rows = await env.DB.prepare(
            `SELECT c.id,c.title,c.description,c.discount_type,c.discount_value,c.starts_at,c.ends_at,c.status,c.created_at,
                  p.id AS product_id,p.name AS product_name,p.sale_price,p.remaining
           FROM discount_campaigns c LEFT JOIN products p ON p.discount_campaign_id=c.id
           WHERE c.seller_user_id=? ORDER BY c.created_at DESC,c.id DESC,p.name ASC`
          ).bind(user.id).all();
          const campaigns = /* @__PURE__ */ new Map();
          for (const row of rows.results || []) {
            if (!campaigns.has(row.id)) campaigns.set(row.id, {
              id: row.id,
              title: row.title,
              description: row.description,
              discount_type: row.discount_type,
              discount_value: Number(row.discount_value),
              starts_at: row.starts_at,
              ends_at: row.ends_at,
              status: row.status,
              created_at: row.created_at,
              products: []
            });
            if (row.product_id) campaigns.get(row.id).products.push({
              id: row.product_id,
              name: row.product_name,
              sale_price: Number(row.sale_price),
              remaining: Number(row.remaining)
            });
          }
          return respond({ ok: true, campaigns: [...campaigns.values()] });
        } catch {
          return respond({ ok: false, error: "database_query_failed" }, 503);
        }
      }
      if (url.pathname === "/api/seller/discount-campaigns" && request.method === "POST") {
        const user = await getSessionUser(request, env);
        if (!user) return respond({ ok: false, error: "unauthorized" }, 401);
        if (!canManageShop(user)) return respond({ ok: false, error: "seller_only" }, 403);
        if (!requireJsonContentType(request)) return respond({ ok: false, error: "content_type_required" }, 415);
        const parsed = await parseBody(request, 12 * 1024);
        if (parsed.error) return respond({ ok: false, error: parsed.error.code || "invalid_json" }, parsed.error.code === "body_too_large" ? 413 : 400);
        const body = parsed.body || {};
        const title = String(body.title || "").trim();
        const description = String(body.description || "").trim();
        const discountType = String(body.discount_type || "").trim();
        const discountValue = Number(body.discount_value);
        const productIds = Array.isArray(body.product_ids) ? [...new Set(body.product_ids.map((x) => String(x).trim()).filter(Boolean))] : [];
        const startsAtDate = new Date(body.starts_at);
        const endsAtDate = new Date(body.ends_at);
        const validDate = /* @__PURE__ */ __name22((d) => Number.isFinite(d.getTime()), "validDate");
        if (utf8ByteLength(title) < 3 || utf8ByteLength(title) > 100 || utf8ByteLength(description) > 500 || !["percentage", "fixed_amount"].includes(discountType) || !Number.isSafeInteger(discountValue) || discountValue < 1 || discountType === "percentage" && discountValue > 90 || productIds.length < 1 || productIds.length > 30 || productIds.some((id) => utf8ByteLength(id) > 128 || id.includes("/")) || !validDate(startsAtDate) || !validDate(endsAtDate) || startsAtDate >= endsAtDate || endsAtDate <= /* @__PURE__ */ new Date()) {
          return respond({ ok: false, error: "invalid_discount_campaign" }, 400);
        }
        const startsAt = startsAtDate.toISOString().slice(0, 19).replace("T", " ");
        const endsAt = endsAtDate.toISOString().slice(0, 19).replace("T", " ");
        try {
          const placeholders = productIds.map(() => "?").join(",");
          const result = await env.DB.prepare(
            `SELECT id,sale_price,discount_campaign_id FROM products
           WHERE seller_user_id=? AND status='active' AND id IN (${placeholders})`
          ).bind(user.id, ...productIds).all();
          const products = result.results || [];
          if (products.length !== productIds.length) return respond({ ok: false, error: "campaign_products_not_owned" }, 403);
          if (products.some((p) => p.discount_campaign_id)) return respond({ ok: false, error: "product_already_in_campaign" }, 409);
          if (discountType === "fixed_amount" && products.some((p) => Number(p.sale_price) <= discountValue)) return respond({ ok: false, error: "invalid_discount_value" }, 400);
          const id = crypto.randomUUID();
          const statements = [env.DB.prepare(
            `INSERT INTO discount_campaigns (id,seller_user_id,title,description,discount_type,discount_value,starts_at,ends_at,status)
           VALUES (?,?,?,?,?,?,?,?,'active')`
          ).bind(id, user.id, title, description, discountType, discountValue, startsAt, endsAt)];
          for (const productId of productIds) {
            statements.push(env.DB.prepare(
              `UPDATE products SET discount_campaign_id=? WHERE id=? AND seller_user_id=? AND discount_campaign_id IS NULL`
            ).bind(id, productId, user.id));
          }
          await env.DB.batch(statements);
          return respond({ ok: true, campaign: { id, title, description, discount_type: discountType, discount_value: discountValue, starts_at: startsAt, ends_at: endsAt, status: "active", product_ids: productIds } }, 201);
        } catch (error) {
          const message = String(error?.message || "");
          if (message.includes("product_already_in_campaign")) return respond({ ok: false, error: "product_already_in_campaign" }, 409);
          return respond({ ok: false, error: "database_query_failed" }, 503);
        }
      }
      if (sellerCampaignMatch && (request.method === "PATCH" || request.method === "DELETE")) {
        const user = await getSessionUser(request, env);
        if (!user) return respond({ ok: false, error: "unauthorized" }, 401);
        if (!canManageShop(user)) return respond({ ok: false, error: "seller_only" }, 403);
        let campaignId = "";
        try {
          campaignId = decodeURIComponent(sellerCampaignMatch[1]);
        } catch {
          return respond({ ok: false, error: "invalid_campaign_id" }, 400);
        }
        try {
          const campaign = await env.DB.prepare("SELECT id,status,ends_at FROM discount_campaigns WHERE id=? AND seller_user_id=?").bind(campaignId, user.id).first();
          if (!campaign) return respond({ ok: false, error: "campaign_not_found" }, 404);
          if (request.method === "DELETE") {
            await env.DB.batch([
              env.DB.prepare(`UPDATE discount_campaigns SET status='paused',updated_at=CURRENT_TIMESTAMP WHERE id=? AND seller_user_id=?`).bind(campaignId, user.id),
              env.DB.prepare("UPDATE products SET discount_campaign_id=NULL WHERE discount_campaign_id=? AND seller_user_id=?").bind(campaignId, user.id)
            ]);
            return respond({ ok: true, paused: true, detached_products: true });
          }
          if (!requireJsonContentType(request)) return respond({ ok: false, error: "content_type_required" }, 415);
          const parsed = await parseBody(request, 2048);
          if (parsed.error) return respond({ ok: false, error: parsed.error.code || "invalid_json" }, 400);
          const status = String(parsed.body?.status || "").trim();
          if (!["active", "paused"].includes(status)) return respond({ ok: false, error: "invalid_campaign_status" }, 400);
          if (status === "active" && /* @__PURE__ */ new Date(campaign.ends_at.replace(" ", "T") + "Z") <= /* @__PURE__ */ new Date()) return respond({ ok: false, error: "campaign_expired" }, 409);
          await env.DB.prepare("UPDATE discount_campaigns SET status=?,updated_at=CURRENT_TIMESTAMP WHERE id=? AND seller_user_id=?").bind(status, campaignId, user.id).run();
          return respond({ ok: true, campaign: { id: campaignId, status } });
        } catch {
          return respond({ ok: false, error: "database_query_failed" }, 503);
        }
      }
      const attachOrderItems = /* @__PURE__ */ __name22(async (orders) => {
        if (!orders.length) return orders;
        const orderIds = orders.map((order) => order.id);
        const placeholders = orderIds.map(() => "?").join(",");
        const itemResult = await env.DB.prepare(
          `SELECT oi.order_id, oi.product_id, p.name, oi.quantity, oi.unit_price,
            p.kind, p.service_type, p.service_mode, p.duration_minutes, p.service_details_json, oi.platform_fee,
            oi.booking_date, oi.booking_time, oi.booking_end_date, oi.booking_guests, oi.booking_rooms,
            oi.service_type AS order_service_type, oi.service_details_json AS order_service_details_json,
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
          return { ...view, payment_status: order.payment_status || "unpaid", delivery_code: order.status === "approved" && order.payment_status === "paid" && delivery_code_hash ? await makeDeliveryCode(env, order.id) : null, items: itemsByOrder.get(order.id) || [] };
        }));
      }, "attachOrderItems");
      const priceItems = /* @__PURE__ */ __name22(async (env2, normalized) => {
        const placeholders = normalized.map(() => "?").join(",");
        const productResult = await env2.DB.prepare(
          `SELECT p.id,p.seller_user_id,p.name,p.sale_price AS base_sale_price,CASE WHEN dc.id IS NOT NULL AND dc.status='active' AND dc.starts_at<=CURRENT_TIMESTAMP AND dc.ends_at>CURRENT_TIMESTAMP THEN CASE WHEN dc.discount_type='percentage' THEN MAX(0,p.sale_price-CAST((p.sale_price*dc.discount_value)/100 AS INTEGER)) ELSE MAX(0,p.sale_price-dc.discount_value) END ELSE p.sale_price END AS sale_price,p.remaining,p.status,p.discount_campaign_id,p.kind,p.service_type,p.service_details_json,p.commission_rate,p.pickup_from,p.pickup_to,CASE WHEN dc.id IS NOT NULL AND dc.status='active' AND dc.starts_at<=CURRENT_TIMESTAMP AND dc.ends_at>CURRENT_TIMESTAMP THEN dc.id ELSE NULL END AS campaign_id FROM products p LEFT JOIN discount_campaigns dc ON dc.id=p.discount_campaign_id WHERE p.id IN (${placeholders})`
        ).bind(...normalized.map((x) => x.productId)).all();
        const products = new Map((productResult.results || []).map((p) => [p.id, p]));
        const capacityResult = await env2.DB.prepare(
          `SELECT product_id,service_date,capacity,booked FROM service_date_capacity WHERE product_id IN (${placeholders})`
        ).bind(...normalized.map((x) => x.productId)).all();
        const capacityByProduct = /* @__PURE__ */ new Map();
        for (const row of capacityResult.results || []) {
          if (!capacityByProduct.has(row.product_id)) capacityByProduct.set(row.product_id, []);
          capacityByProduct.get(row.product_id).push(row);
        }
        const pricedItems = [];
        for (const item of normalized) {
          const product = products.get(item.productId);
          if (!product || product.status !== "active") return { error: "product_not_found", status: 404, extra: { product_id: item.productId } };
          if (!Number.isSafeInteger(Number(product.remaining)) || Number(product.remaining) < 0) return { error: "product_data_invalid", status: 503 };
          const baseUnitPrice = Number(product.base_sale_price);
          const saleUnitPrice = Number(product.sale_price);
          const capacityRows = capacityByProduct.get(product.id) || [];
          const hasDateCapacity = capacityRows.length > 0;
          const capacityByDate = new Map(capacityRows.map((row) => [row.service_date, row]));
          let stockUnits = item.quantity;
          let unitPrice = saleUnitPrice;
          let originalUnitPrice = baseUnitPrice;
          let serviceType = "";
          if (product.kind === "service") {
            serviceType = validServiceType(product.service_type) ? product.service_type : "appointment";
            let nights = 0;
            if (serviceType === "stay" || serviceType === "package") {
              if (!item.bookingDate || !item.bookingEndDate) return { error: "booking_range_required", status: 400, extra: { product_id: item.productId } };
              if (!validBookingDate(item.bookingDate) || !validBookingDate(item.bookingEndDate)) return { error: "invalid_booking", status: 400, extra: { product_id: item.productId } };
              nights = bookingNights(item.bookingDate, item.bookingEndDate);
              if (!Number.isInteger(nights) || nights < 1 || serviceType === "stay" && nights > 30 || serviceType === "package" && nights > 60) {
                return { error: "invalid_booking", status: 400, extra: { product_id: item.productId } };
              }
              if (!Number.isInteger(item.bookingGuests) || item.bookingGuests < 1 || item.bookingGuests > 20) return { error: "invalid_booking", status: 400, extra: { product_id: item.productId } };
              if (serviceType === "stay" && (!Number.isInteger(item.bookingRooms) || item.bookingRooms < 1 || item.bookingRooms > 10)) return { error: "invalid_booking", status: 400, extra: { product_id: item.productId } };
              if (serviceType === "stay") {
                stockUnits = item.quantity * item.bookingRooms;
                unitPrice = saleUnitPrice * nights;
                originalUnitPrice = baseUnitPrice * nights;
              }
            } else {
              if (!item.bookingDate || !item.bookingTime) return { error: "booking_required", status: 400, extra: { product_id: item.productId } };
              if (item.bookingEndDate) return { error: "invalid_booking", status: 400, extra: { product_id: item.productId } };
              const from = String(product.pickup_from || "").trim();
              const to = String(product.pickup_to || "").trim();
              if (validBookingTime(from) && item.bookingTime < from) return { error: "booking_outside_window", status: 400, extra: { product_id: item.productId } };
              if (validBookingTime(to) && item.bookingTime > to) return { error: "booking_outside_window", status: 400, extra: { product_id: item.productId } };
            }
            if (hasDateCapacity && ["appointment", "session", "stay", "package"].includes(serviceType)) {
              const dates = serviceType === "stay" ? eachNight(item.bookingDate, item.bookingEndDate) : [item.bookingDate];
              const unavailableDates = dates.filter((date) => {
                const row = capacityByDate.get(date);
                return !row || Number(row.booked) + stockUnits > Number(row.capacity);
              });
              if (unavailableDates.length) return { error: "date_unavailable", status: 409, extra: { product_id: item.productId, unavailable_dates: unavailableDates } };
            }
          } else if (item.bookingDate || item.bookingTime || item.bookingEndDate) {
            return { error: "booking_not_supported", status: 400, extra: { product_id: item.productId } };
          }
          if (!hasDateCapacity && Number(product.remaining) < stockUnits) return { error: "insufficient_stock", status: 409, extra: { product_id: item.productId } };
          if (!Number.isSafeInteger(unitPrice) || unitPrice < 0 || unitPrice > Math.floor(Number.MAX_SAFE_INTEGER / stockUnits)) return { error: "product_price_invalid", status: 503 };
          if (!Number.isSafeInteger(originalUnitPrice) || originalUnitPrice < 0) return { error: "product_price_invalid", status: 503 };
          pricedItems.push({ item, product, stockUnits, unitPrice, originalUnitPrice, serviceType });
        }
        const lines = pricedItems.map(({ item, product, stockUnits, unitPrice, originalUnitPrice, serviceType }) => ({
          productId: item.productId,
          quantity: stockUnits,
          unitPrice,
          baseUnitPrice: originalUnitPrice,
          campaignId: product.campaign_id || null,
          sellerUserId: product.seller_user_id,
          kind: product.kind === "service" ? "service" : "goods",
          serviceType: product.kind === "service" ? serviceType : "",
          serviceDetails: product.kind === "service" ? parseServiceDetails(product.service_details_json || "{}") || {} : {},
          commissionRate: Number(product.commission_rate || 0),
          bookingDate: item.bookingDate || "",
          bookingTime: item.bookingTime || "",
          bookingEndDate: item.bookingEndDate || "",
          bookingGuests: Number(item.bookingGuests || 1),
          bookingRooms: Number(item.bookingRooms || 1)
        }));
        const subtotal = lines.reduce((sum, line) => sum + line.unitPrice * line.quantity, 0);
        if (!Number.isSafeInteger(subtotal) || subtotal < 0) return { error: "invalid_total", status: 400 };
        return { lines, subtotal };
      }, "priceItems");
      const resolveCoupon = /* @__PURE__ */ __name22(async (env2, user, code, lines, subtotal) => {
        const normalizedCode = String(code || "").trim().toUpperCase();
        if (!normalizedCode) return { ok: false, reason: "invalid_code" };
        const coupon = await env2.DB.prepare(
          `SELECT c.*,
            (c.starts_at <= CURRENT_TIMESTAMP) AS started,
            (c.ends_at > CURRENT_TIMESTAMP) AS not_ended,
            (SELECT COUNT(*) FROM coupon_redemptions r WHERE r.coupon_id = c.id) AS redemptions,
            (SELECT COUNT(*) FROM coupon_redemptions r WHERE r.coupon_id = c.id AND r.user_id = ?) AS user_redemptions
     FROM coupons c WHERE c.code = ? LIMIT 1`
        ).bind(user.id, normalizedCode).first();
        if (!coupon) return { ok: false, reason: "invalid_code" };
        if (coupon.status !== "active") return { ok: false, reason: coupon.status === "expired" ? "coupon_expired" : "coupon_paused" };
        if (!Number(coupon.started)) return { ok: false, reason: "coupon_not_started" };
        if (!Number(coupon.not_ended)) return { ok: false, reason: "coupon_expired" };
        if (subtotal < Number(coupon.min_subtotal)) return { ok: false, reason: "coupon_min_subtotal", min_subtotal: Number(coupon.min_subtotal) };
        if (coupon.seller_user_id && lines.some((line) => line.sellerUserId !== coupon.seller_user_id)) {
          return { ok: false, reason: "coupon_seller_scope" };
        }
        if (Number(coupon.user_redemptions) >= Number(coupon.per_user_limit)) return { ok: false, reason: "coupon_user_limit_reached" };
        if (coupon.total_redemption_limit !== null && Number(coupon.redemptions) >= Number(coupon.total_redemption_limit)) {
          return { ok: false, reason: "coupon_exhausted" };
        }
        let discount = coupon.discount_type === "percentage" ? Math.floor(subtotal * Number(coupon.discount_value) / 100) : Number(coupon.discount_value);
        if (coupon.discount_type === "percentage" && coupon.max_discount_amount !== null) {
          discount = Math.min(discount, Number(coupon.max_discount_amount));
        }
        discount = Math.max(0, Math.min(discount, subtotal));
        return { ok: true, coupon, discount };
      }, "resolveCoupon");
      const COUPON_CODE_PATTERN = /^[A-Z0-9_-]{3,32}$/;
      const normalizeCouponCode = /* @__PURE__ */ __name22((value) => String(value || "").trim().toUpperCase(), "normalizeCouponCode");
      const isCouponTimestamp = /* @__PURE__ */ __name22((value) => {
        const raw = String(value || "").trim();
        if (!/^\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2}$/.test(raw)) return false;
        return !Number.isNaN(Date.parse(raw.replace(" ", "T") + "Z"));
      }, "isCouponTimestamp");
      const normalizeCouponInput = /* @__PURE__ */ __name22((body, { requireAll = false } = {}) => {
        const out = {};
        const has = /* @__PURE__ */ __name22((key) => Boolean(body) && Object.prototype.hasOwnProperty.call(body, key), "has");
        if (requireAll || has("code")) {
          const code = normalizeCouponCode(body?.code);
          if (!COUPON_CODE_PATTERN.test(code)) return { error: "invalid_coupon_code" };
          out.code = code;
        }
        if (requireAll || has("discount_type")) {
          const type = String(body?.discount_type || "");
          if (!["percentage", "fixed"].includes(type)) return { error: "invalid_discount_type" };
          out.discountType = type;
        }
        if (requireAll || has("discount_value")) {
          const value = Number(body?.discount_value);
          if (!Number.isInteger(value) || value < 1 || value > 1e8) return { error: "invalid_discount_value" };
          if (out.discountType === "percentage" && value > 100) return { error: "invalid_discount_value" };
          out.discountValue = value;
        }
        if (requireAll || has("max_discount_amount")) {
          const raw = body?.max_discount_amount;
          if (raw === void 0 || raw === null) {
            out.maxDiscountAmount = null;
          } else {
            const max = Number(raw);
            if (!Number.isInteger(max) || max < 1) return { error: "invalid_max_discount_amount" };
            out.maxDiscountAmount = max;
          }
          if (out.maxDiscountAmount !== null && out.discountType && out.discountType !== "percentage") {
            return { error: "invalid_max_discount_amount" };
          }
        }
        if (requireAll || has("min_subtotal")) {
          const min = body?.min_subtotal === void 0 || body?.min_subtotal === null ? 0 : Number(body.min_subtotal);
          if (!Number.isInteger(min) || min < 0) return { error: "invalid_min_subtotal" };
          out.minSubtotal = min;
        }
        if (requireAll || has("starts_at")) {
          if (!isCouponTimestamp(body?.starts_at)) return { error: "invalid_coupon_window" };
          out.startsAt = String(body.starts_at).trim();
        }
        if (requireAll || has("ends_at")) {
          if (!isCouponTimestamp(body?.ends_at)) return { error: "invalid_coupon_window" };
          out.endsAt = String(body.ends_at).trim();
        }
        if (out.startsAt && out.endsAt && Date.parse(out.startsAt.replace(" ", "T") + "Z") >= Date.parse(out.endsAt.replace(" ", "T") + "Z")) {
          return { error: "invalid_coupon_window" };
        }
        if (requireAll || has("total_redemption_limit")) {
          const raw = body?.total_redemption_limit;
          if (raw === void 0 || raw === null) {
            out.totalRedemptionLimit = null;
          } else {
            const limit = Number(raw);
            if (!Number.isInteger(limit) || limit < 1) return { error: "invalid_total_redemption_limit" };
            out.totalRedemptionLimit = limit;
          }
        }
        if (requireAll || has("per_user_limit")) {
          const raw = body?.per_user_limit === void 0 || body?.per_user_limit === null ? 1 : Number(body.per_user_limit);
          if (!Number.isInteger(raw) || raw < 1 || raw > 1e3) return { error: "invalid_per_user_limit" };
          out.perUserLimit = raw;
        }
        if (requireAll || has("status")) {
          const status = String(body?.status || "active");
          if (!["active", "paused"].includes(status)) return { error: "invalid_coupon_status" };
          out.status = status;
        }
        return out;
      }, "normalizeCouponInput");
      const placeOrder = /* @__PURE__ */ __name22(async (respond2, env2, user, normalized, { idempotencyKey = "", couponCode = "", extraStatements = [] } = {}) => {
        const normalizedCouponCode = String(couponCode || "").trim().toUpperCase();
        const requestFingerprint = idempotencyKey ? await sha256Hex(normalizedCouponCode ? JSON.stringify({ items: normalized, coupon_code: normalizedCouponCode }) : JSON.stringify(normalized)) : null;
        try {
          if (idempotencyKey) {
            const existing = await env2.DB.prepare(
              `SELECT id, total_amount, status, created_at, idempotency_request_hash FROM orders WHERE customer_user_id = ? AND idempotency_key = ? LIMIT 1`
            ).bind(user.id, idempotencyKey).first();
            if (existing) {
              if (existing.idempotency_request_hash !== requestFingerprint) {
                return respond2({ ok: false, error: "idempotency_key_reused" }, 409);
              }
              const { id, total_amount, status, created_at } = existing;
              return respond2({ ok: true, replay: true, order: { id, total_amount, status, created_at } }, 200);
            }
          }
          const priced = await priceItems(env2, normalized);
          if (priced.error) return respond2({ ok: false, error: priced.error, ...priced.extra || {} }, priced.status);
          let coupon = null;
          let discount = 0;
          if (normalizedCouponCode) {
            const resolved = await resolveCoupon(env2, user, normalizedCouponCode, priced.lines, priced.subtotal);
            if (!resolved.ok) {
              return respond2({ ok: false, error: resolved.reason, ...resolved.min_subtotal !== void 0 ? { min_subtotal: resolved.min_subtotal } : {} }, 409);
            }
            coupon = resolved.coupon;
            discount = resolved.discount;
          }
          const total = priced.subtotal - discount;
          if (!Number.isSafeInteger(total) || total < 0) return respond2({ ok: false, error: "invalid_total" }, 400);
          const orderId = crypto.randomUUID();
          const deliveryCode = await makeDeliveryCode(env2, orderId);
          const deliveryCodeHash = await hashDeliveryCode(env2, deliveryCode);
          const statements = [env2.DB.prepare(
            `INSERT INTO orders (id, customer_user_id, total_amount, status, idempotency_key, idempotency_request_hash, delivery_code_hash, coupon_id, coupon_code, discount_total) VALUES (?, ?, ?, 'pending', ?, ?, ?, ?, ?, ?)`
          ).bind(orderId, user.id, total, idempotencyKey || null, requestFingerprint, deliveryCodeHash, coupon ? coupon.id : null, coupon ? coupon.code : null, discount)];
          for (const line of priced.lines) {
            statements.push(env2.DB.prepare(
              `INSERT INTO order_items (order_id, product_id, quantity, unit_price, original_unit_price, discount_amount, discount_campaign_id, platform_fee, booking_date, booking_time, booking_end_date, booking_guests, booking_rooms, service_type, service_details_json) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`
            ).bind(orderId, line.productId, line.quantity, line.unitPrice, line.baseUnitPrice, Math.max(0, line.baseUnitPrice - line.unitPrice), line.campaignId, Math.floor(line.unitPrice * line.quantity * (Number(line.commissionRate) || 0) / 100), line.bookingDate || "", line.bookingTime || "", line.bookingEndDate || "", Number(line.bookingGuests || 1), Number(line.bookingRooms || 1), line.serviceType || "", JSON.stringify(line.serviceDetails || {})));
          }
          if (coupon) {
            statements.push(env2.DB.prepare("UPDATE coupons SET redemption_count = redemption_count + 1, updated_at = CURRENT_TIMESTAMP WHERE id = ?").bind(coupon.id));
            statements.push(env2.DB.prepare("INSERT INTO coupon_redemptions (id, coupon_id, user_id, order_id, amount) VALUES (?, ?, ?, ?, ?)").bind(crypto.randomUUID(), coupon.id, user.id, orderId, discount));
            statements.push(env2.DB.prepare(
              `INSERT INTO coupon_user_usage (coupon_id, user_id, used, limit_snapshot) VALUES (?, ?, 1, (SELECT per_user_limit FROM coupons WHERE id = ?))
         ON CONFLICT(coupon_id, user_id) DO UPDATE SET used = used + 1, limit_snapshot = (SELECT per_user_limit FROM coupons WHERE id = ?), updated_at = CURRENT_TIMESTAMP`
            ).bind(coupon.id, user.id, coupon.id, coupon.id));
          }
          await env2.DB.batch([...statements, ...extraStatements]);
          return respond2({ ok: true, order: { id: orderId, total_amount: total, discount_total: discount, coupon_code: coupon ? coupon.code : null, status: "pending" } }, 201);
        } catch (error) {
          const message = String(error?.message || "");
          if (idempotencyKey && (message.includes("UNIQUE constraint failed") || message.includes("orders.customer_user_id, orders.idempotency_key"))) {
            const existing = await env2.DB.prepare(
              `SELECT id, total_amount, status, created_at, idempotency_request_hash FROM orders WHERE customer_user_id = ? AND idempotency_key = ? LIMIT 1`
            ).bind(user.id, idempotencyKey).first();
            if (existing) {
              if (existing.idempotency_request_hash !== requestFingerprint) return respond2({ ok: false, error: "idempotency_key_reused" }, 409);
              const { id, total_amount, status, created_at } = existing;
              return respond2({ ok: true, replay: true, order: { id, total_amount, status, created_at } }, 200);
            }
          }
          if (message.includes("CHECK constraint failed")) {
            if (message.includes("coupon_user_limit")) return respond2({ ok: false, error: "coupon_user_limit_reached" }, 409);
            if (message.includes("coupon")) return respond2({ ok: false, error: "coupon_exhausted" }, 409);
          }
          if (message.includes("UNIQUE constraint failed") && message.includes("coupon_redemptions")) return respond2({ ok: false, error: "coupon_already_applied" }, 409);
          if (message.includes("insufficient_stock")) return respond2({ ok: false, error: "insufficient_stock" }, 409);
          if (message.includes("date_capacity_full")) return respond2({ ok: false, error: "date_unavailable" }, 409);
          if (message.includes("date_capacity_required")) return respond2({ ok: false, error: "booking_required" }, 400);
          if (message.includes("product_not_found") || message.includes("product_not_active")) return respond2({ ok: false, error: "product_not_found" }, 404);
          if (message.includes("product_data_invalid") || message.includes("product_price_invalid")) return respond2({ ok: false, error: "product_data_invalid" }, 503);
          return respond2({ ok: false, error: "database_query_failed" }, 503);
        }
      }, "placeOrder");
      const MAX_CART_LINES = 20;
      const readCartRows = /* @__PURE__ */ __name22(async (env2, userId) => {
        const cart = await env2.DB.prepare("SELECT id FROM carts WHERE user_id = ? LIMIT 1").bind(userId).first();
        if (!cart) return { cartId: null, items: [] };
        const result = await env2.DB.prepare(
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
      }, "readCartRows");
      const cartView = /* @__PURE__ */ __name22(async (env2, userId) => {
        const { cartId, items } = await readCartRows(env2, userId);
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
      }, "cartView");
      if (url.pathname === "/api/orders" && request.method === "OPTIONS") {
        return corsPreflight(request, env, "GET, POST, OPTIONS", "Content-Type, Authorization, Idempotency-Key", requestId);
      }
      if (url.pathname === "/api/orders" && (request.method === "POST" || request.method === "GET")) {
        if (!env.DB || typeof env.DB.prepare !== "function") return respond({ ok: false, error: "database_not_configured" }, 503);
        let user;
        try {
          user = await getSessionUser(request, env);
        } catch {
          user = null;
        }
        if (!user) return respond({ ok: false, error: "unauthorized" }, 401);
        if (request.method === "GET") {
          const rawLimit = url.searchParams.get("limit");
          const rawOffset = url.searchParams.get("offset");
          const rawCursor = url.searchParams.get("cursor");
          const limit = rawLimit === null || rawLimit === "" ? 20 : Number(rawLimit);
          if (!Number.isInteger(limit) || limit < 1 || limit > 50) return respond({ ok: false, error: "invalid_pagination" }, 400);
          if (rawCursor && rawOffset) return respond({ ok: false, error: "invalid_pagination" }, 400);
          const token = authTokenFromRequest(request);
          if (!token) return respond({ ok: false, error: "unauthorized" }, 401);
          try {
            if (rawCursor) {
              const cursor = await parseOrderCursor(token, rawCursor);
              if (!cursor || cursor.user_id !== user.id || cursor.limit !== limit) return respond({ ok: false, error: "invalid_cursor" }, 400);
              const result2 = await env.DB.prepare(
                `SELECT id, total_amount, status, created_at, delivery_code_hash, coupon_code, discount_total,
                     COALESCE((SELECT p.status FROM payments p WHERE p.order_id = orders.id LIMIT 1), 'unpaid') AS payment_status
               FROM orders WHERE customer_user_id = ?
                 AND (created_at < ? OR (created_at = ? AND id < ?))
               ORDER BY created_at DESC, id DESC LIMIT ?`
              ).bind(user.id, cursor.created_at, cursor.created_at, cursor.id, limit + 1).all();
              const rows2 = result2.results || [];
              const hasMore2 = rows2.length > limit;
              const orders2 = hasMore2 ? rows2.slice(0, limit) : rows2;
              const last2 = orders2[orders2.length - 1];
              const nextCursor2 = hasMore2 && last2 ? await makeOrderCursor(token, { v: 1, user_id: user.id, created_at: last2.created_at, id: last2.id, limit, exp: Math.floor(Date.now() / 1e3) + 900 }) : null;
              const ordersWithItems2 = await attachOrderItems(orders2);
              return respond({ ok: true, orders: ordersWithItems2, pagination: { limit, has_more: hasMore2, cursor: rawCursor, next_cursor: nextCursor2, offset: null, next_offset: null } });
            }
            const offset = rawOffset === null || rawOffset === "" ? 0 : Number(rawOffset);
            if (!Number.isInteger(offset) || offset < 0 || offset > 1e6) return respond({ ok: false, error: "invalid_pagination" }, 400);
            const result = await env.DB.prepare(
              `SELECT id, total_amount, status, created_at, delivery_code_hash, coupon_code, discount_total,
                     COALESCE((SELECT p.status FROM payments p WHERE p.order_id = orders.id LIMIT 1), 'unpaid') AS payment_status
             FROM orders WHERE customer_user_id = ? ORDER BY created_at DESC, id DESC LIMIT ? OFFSET ?`
            ).bind(user.id, limit + 1, offset).all();
            const rows = result.results || [];
            const hasMore = rows.length > limit;
            const orders = hasMore ? rows.slice(0, limit) : rows;
            const last = orders[orders.length - 1];
            const nextCursor = hasMore && last ? await makeOrderCursor(token, { v: 1, user_id: user.id, created_at: last.created_at, id: last.id, limit, exp: Math.floor(Date.now() / 1e3) + 900 }) : null;
            const ordersWithItems = await attachOrderItems(orders);
            return respond({ ok: true, orders: ordersWithItems, pagination: { limit, offset, has_more: hasMore, next_offset: hasMore ? offset + limit : null, next_cursor: nextCursor } });
          } catch {
            return respond({ ok: false, error: "database_query_failed" }, 503);
          }
        }
        const limited = rateLimit(request, "orderWrite", RATE_LIMITS.orderWrite, requestId);
        if (limited) return limited;
        if (!requireJsonContentType(request)) return respond({ ok: false, error: "content_type_required" }, 415);
        const idempotencyKey = request.headers.get("Idempotency-Key")?.trim() || "";
        if (idempotencyKey && !/^[A-Za-z0-9._:-]{1,128}$/.test(idempotencyKey)) {
          return respond({ ok: false, error: "invalid_idempotency_key" }, 400);
        }
        let body;
        const parsed = await parseBody(request, 24 * 1024);
        if (parsed.error) return respond({ ok: false, error: parsed.error.code || "invalid_json" }, parsed.error.code === "body_too_large" ? 413 : 400);
        body = parsed.body;
        const items = Array.isArray(body?.items) ? body.items : null;
        if (!items || items.length < 1 || items.length > 20) return respond({ ok: false, error: "invalid_items" }, 400);
        const normalized = [];
        const seen = /* @__PURE__ */ new Set();
        for (const item of items) {
          const productId = String(item?.product_id || "").trim();
          const quantity = Number(item?.quantity);
          if (!productId || utf8ByteLength(productId) > 128 || productId.includes("/") || !Number.isInteger(quantity) || quantity < 1 || quantity > 1e3) {
            return respond({ ok: false, error: "invalid_item" }, 400);
          }
          if (seen.has(productId)) return respond({ ok: false, error: "duplicate_product" }, 400);
          seen.add(productId);
          const bookingDate = String(item?.booking_date || "").trim();
          const bookingTime = String(item?.booking_time || "").trim();
          const bookingEndDate = String(item?.booking_end_date || "").trim();
          const bookingGuests = Number(item?.booking_guests ?? 1);
          const bookingRooms = Number(item?.booking_rooms ?? 1);
          if (bookingDate || bookingTime || bookingEndDate) {
            if (!validBookingDate(bookingDate)) return respond({ ok: false, error: "invalid_booking" }, 400);
            if (bookingTime && !validBookingTime(bookingTime)) return respond({ ok: false, error: "invalid_booking" }, 400);
            if (bookingEndDate && !validBookingDate(bookingEndDate)) return respond({ ok: false, error: "invalid_booking" }, 400);
            if (!bookingEndDate && !bookingTime) return respond({ ok: false, error: "invalid_booking" }, 400);
            if (!Number.isInteger(bookingGuests) || bookingGuests < 1 || bookingGuests > 20) return respond({ ok: false, error: "invalid_booking" }, 400);
            if (!Number.isInteger(bookingRooms) || bookingRooms < 1 || bookingRooms > 10) return respond({ ok: false, error: "invalid_booking" }, 400);
          }
          normalized.push({ productId, quantity, bookingDate, bookingTime, bookingEndDate, bookingGuests, bookingRooms });
        }
        const couponCode = typeof body?.coupon_code === "string" ? body.coupon_code.trim() : "";
        if (couponCode && !/^[A-Za-z0-9_-]{1,32}$/.test(couponCode)) return respond({ ok: false, error: "invalid_coupon_code" }, 400);
        return placeOrder(respond, env, user, normalized, { idempotencyKey, couponCode });
      }
      if ((url.pathname === "/api/cart" || url.pathname === "/api/cart/checkout") && request.method === "OPTIONS") {
        return corsPreflight(request, env, url.pathname === "/api/cart" ? "GET, POST, PATCH, DELETE, OPTIONS" : "POST, OPTIONS", "Content-Type, Authorization, Idempotency-Key", requestId);
      }
      if (url.pathname === "/api/cart" || url.pathname === "/api/cart/checkout") {
        if (!env.DB || typeof env.DB.prepare !== "function") return respond({ ok: false, error: "database_not_configured" }, 503);
        let user;
        try {
          user = await getSessionUser(request, env);
        } catch {
          user = null;
        }
        if (!user) return respond({ ok: false, error: "unauthorized" }, 401);
        if (url.pathname === "/api/cart" && request.method === "GET") {
          try {
            return respond({ ok: true, cart: await cartView(env, user.id) });
          } catch {
            return respond({ ok: false, error: "database_query_failed" }, 503);
          }
        }
        if (url.pathname === "/api/cart/checkout") {
          if (request.method !== "POST") return methodNotAllowed("POST, OPTIONS");
          const checkoutLimited = rateLimit(request, "orderWrite", RATE_LIMITS.orderWrite, requestId);
          if (checkoutLimited) return checkoutLimited;
          if (!requireJsonContentType(request)) return respond({ ok: false, error: "content_type_required" }, 415);
          const idempotencyKey = request.headers.get("Idempotency-Key")?.trim() || "";
          if (idempotencyKey && !/^[A-Za-z0-9._:-]{1,128}$/.test(idempotencyKey)) return respond({ ok: false, error: "invalid_idempotency_key" }, 400);
          const checkoutBody = await parseBody(request, 8 * 1024);
          if (checkoutBody.error) return respond({ ok: false, error: checkoutBody.error.code || "invalid_json" }, checkoutBody.error.code === "body_too_large" ? 413 : 400);
          const couponCode = typeof checkoutBody.body?.coupon_code === "string" ? checkoutBody.body.coupon_code.trim() : "";
          if (couponCode && !/^[A-Za-z0-9_-]{1,32}$/.test(couponCode)) return respond({ ok: false, error: "invalid_coupon_code" }, 400);
          try {
            const cart = await readCartRows(env, user.id);
            if (!cart.cartId || !cart.items.length) return respond({ ok: false, error: "cart_empty" }, 409);
            if (cart.items.length > MAX_CART_LINES) return respond({ ok: false, error: "invalid_items" }, 400);
            const normalized = cart.items.map((item) => ({ productId: item.product_id, quantity: Number(item.quantity) }));
            return await placeOrder(respond, env, user, normalized, {
              idempotencyKey,
              couponCode,
              extraStatements: [env.DB.prepare("DELETE FROM cart_items WHERE cart_id = ?").bind(cart.cartId)]
            });
          } catch {
            return respond({ ok: false, error: "database_query_failed" }, 503);
          }
        }
        if (!["POST", "PATCH", "DELETE"].includes(request.method)) return methodNotAllowed("GET, POST, PATCH, DELETE, OPTIONS");
        const cartLimited = rateLimit(request, "cartWrite", RATE_LIMITS.cartWrite, requestId);
        if (cartLimited) return cartLimited;
        if (request.method === "DELETE") {
          const removeId = String(url.searchParams.get("product_id") || "").trim();
          if (removeId && (utf8ByteLength(removeId) > 128 || removeId.includes("/"))) return respond({ ok: false, error: "invalid_product_id" }, 400);
          try {
            const cart = await readCartRows(env, user.id);
            if (!cart.cartId) return respond({ ok: true, cart: { id: null, items: [], line_count: 0, item_count: 0, subtotal: 0 } });
            if (removeId) {
              await env.DB.prepare("DELETE FROM cart_items WHERE cart_id = ? AND product_id = ?").bind(cart.cartId, removeId).run();
            } else {
              await env.DB.prepare("DELETE FROM cart_items WHERE cart_id = ?").bind(cart.cartId).run();
            }
            return respond({ ok: true, cart: await cartView(env, user.id) });
          } catch {
            return respond({ ok: false, error: "database_query_failed" }, 503);
          }
        }
        if (!requireJsonContentType(request)) return respond({ ok: false, error: "content_type_required" }, 415);
        const parsed = await parseBody(request, 8 * 1024);
        if (parsed.error) return respond({ ok: false, error: parsed.error.code || "invalid_json" }, parsed.error.code === "body_too_large" ? 413 : 400);
        const productId = String(parsed.body?.product_id || "").trim();
        if (!productId || utf8ByteLength(productId) > 128 || productId.includes("/")) return respond({ ok: false, error: "invalid_product_id" }, 400);
        const requestedQuantity = request.method === "POST" && parsed.body?.quantity === void 0 ? 1 : Number(parsed.body?.quantity);
        if (!Number.isInteger(requestedQuantity) || requestedQuantity < 1 || requestedQuantity > 1e3) return respond({ ok: false, error: "invalid_quantity" }, 400);
        try {
          const product = await env.DB.prepare("SELECT id, status, remaining FROM products WHERE id = ? LIMIT 1").bind(productId).first();
          if (!product || product.status !== "active") return respond({ ok: false, error: "product_not_found", product_id: productId }, 404);
          const available = Number(product.remaining);
          if (!Number.isSafeInteger(available) || available < 0) return respond({ ok: false, error: "product_data_invalid" }, 503);
          const cart = await readCartRows(env, user.id);
          const existing = cart.items.find((item) => item.product_id === productId);
          if (request.method === "PATCH" && !existing) return respond({ ok: false, error: "cart_item_not_found", product_id: productId }, 404);
          if (!existing && cart.items.length >= MAX_CART_LINES) return respond({ ok: false, error: "cart_full" }, 409);
          const quantity = request.method === "PATCH" ? requestedQuantity : Number(existing?.quantity || 0) + requestedQuantity;
          if (quantity > available) return respond({ ok: false, error: "insufficient_stock", product_id: productId, available }, 409);
          const cartId = cart.cartId || crypto.randomUUID();
          const statements = [];
          if (!cart.cartId) {
            statements.push(env.DB.prepare("INSERT INTO carts (id, user_id) VALUES (?, ?) ON CONFLICT(user_id) DO NOTHING").bind(cartId, user.id));
          }
          statements.push(env.DB.prepare(
            `INSERT INTO cart_items (id, cart_id, product_id, quantity) VALUES (?, ?, ?, ?)
           ON CONFLICT(cart_id, product_id) DO UPDATE SET quantity = excluded.quantity, updated_at = CURRENT_TIMESTAMP`
          ).bind(crypto.randomUUID(), cartId, productId, quantity));
          await env.DB.batch(statements);
          return respond({ ok: true, cart: await cartView(env, user.id) });
        } catch {
          return respond({ ok: false, error: "database_query_failed" }, 503);
        }
      }
      if (url.pathname === "/api/coupons/validate" && request.method === "OPTIONS") {
        return corsPreflight(request, env, "POST, OPTIONS", "Content-Type, Authorization", requestId);
      }
      if (url.pathname === "/api/coupons/validate" && request.method === "POST") {
        if (!env.DB || typeof env.DB.prepare !== "function") return respond({ ok: false, error: "database_not_configured" }, 503);
        let user;
        try {
          user = await getSessionUser(request, env);
        } catch {
          user = null;
        }
        if (!user) return respond({ ok: false, error: "unauthorized" }, 401);
        const validateLimited = rateLimit(request, "couponValidate", RATE_LIMITS.couponValidate, requestId);
        if (validateLimited) return validateLimited;
        if (!requireJsonContentType(request)) return respond({ ok: false, error: "content_type_required" }, 415);
        const parsed = await parseBody(request, 24 * 1024);
        if (parsed.error) return respond({ ok: false, error: parsed.error.code || "invalid_json" }, parsed.error.code === "body_too_large" ? 413 : 400);
        const items = Array.isArray(parsed.body?.items) ? parsed.body.items : null;
        if (!items || items.length < 1 || items.length > 20) return respond({ ok: false, error: "invalid_items" }, 400);
        const normalized = [];
        const seen = /* @__PURE__ */ new Set();
        for (const item of items) {
          const productId = String(item?.product_id || "").trim();
          const quantity = Number(item?.quantity);
          if (!productId || utf8ByteLength(productId) > 128 || productId.includes("/") || !Number.isInteger(quantity) || quantity < 1 || quantity > 1e3) {
            return respond({ ok: false, error: "invalid_item" }, 400);
          }
          if (seen.has(productId)) return respond({ ok: false, error: "duplicate_product" }, 400);
          seen.add(productId);
          const bookingDate = String(item?.booking_date || "").trim();
          const bookingTime = String(item?.booking_time || "").trim();
          const bookingEndDate = String(item?.booking_end_date || "").trim();
          const bookingGuests = Number(item?.booking_guests ?? 1);
          const bookingRooms = Number(item?.booking_rooms ?? 1);
          if (bookingDate || bookingTime || bookingEndDate) {
            if (!validBookingDate(bookingDate)) return respond({ ok: false, error: "invalid_booking" }, 400);
            if (bookingTime && !validBookingTime(bookingTime)) return respond({ ok: false, error: "invalid_booking" }, 400);
            if (bookingEndDate && !validBookingDate(bookingEndDate)) return respond({ ok: false, error: "invalid_booking" }, 400);
            if (!bookingEndDate && !bookingTime) return respond({ ok: false, error: "invalid_booking" }, 400);
            if (!Number.isInteger(bookingGuests) || bookingGuests < 1 || bookingGuests > 20) return respond({ ok: false, error: "invalid_booking" }, 400);
            if (!Number.isInteger(bookingRooms) || bookingRooms < 1 || bookingRooms > 10) return respond({ ok: false, error: "invalid_booking" }, 400);
          }
          normalized.push({ productId, quantity, bookingDate, bookingTime, bookingEndDate, bookingGuests, bookingRooms });
        }
        const submittedCode = typeof parsed.body?.code === "string" ? parsed.body.code.trim() : "";
        if (utf8ByteLength(submittedCode) > 32) return respond({ ok: false, error: "invalid_coupon_code" }, 400);
        try {
          const priced = await priceItems(env, normalized);
          if (priced.error) return respond({ ok: false, error: priced.error, ...priced.extra || {} }, priced.status);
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
              ...resolved.min_subtotal !== void 0 ? { min_subtotal: resolved.min_subtotal } : {}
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
        } catch {
          return respond({ ok: false, error: "database_query_failed" }, 503);
        }
      }
      const sellerShopMediaMatch = url.pathname.match(/^\/api\/seller\/shop-media(?:\/(logo|cover|gallery\/([^/]+)))?$/);
      if (sellerShopMediaMatch && request.method === "OPTIONS") {
        return corsPreflight(request, env, "POST, DELETE, OPTIONS", "Content-Type, Authorization", requestId);
      }
      if (url.pathname === "/api/seller/shop-media" && request.method === "POST") {
        const user = await getSessionUser(request, env);
        if (!user) return respond({ ok: false, error: "unauthorized" }, 401);
        if (!canManageShop(user)) return respond({ ok: false, error: "seller_only" }, 403);
        const limited = rateLimit(request, "sellerShopMedia", RATE_LIMITS.sellerShopMedia, requestId);
        if (limited) return limited;
        const mediaStore = socialMediaStore(env);
        if (!mediaStore) return respond({ ok: false, error: "shop_media_storage_unavailable" }, 503);
        if (!String(request.headers.get("Content-Type") || "").toLowerCase().startsWith("multipart/form-data")) {
          return respond({ ok: false, error: "content_type_required" }, 415);
        }
        if (Number(request.headers.get("Content-Length") || 0) > 6 * 1024 * 1024) return respond({ ok: false, error: "body_too_large" }, 413);
        let form;
        try {
          form = await request.formData();
        } catch {
          return respond({ ok: false, error: "invalid_media_form" }, 400);
        }
        const kind = String(form.get("kind") || "").trim();
        const file = form.get("image") || form.get("media");
        if (!["logo", "cover", "gallery"].includes(kind)) return respond({ ok: false, error: "invalid_media_kind" }, 400);
        if (!file || typeof file === "string" || typeof file.arrayBuffer !== "function" || !file.size) return respond({ ok: false, error: "invalid_media" }, 400);
        const maxBytes = kind === "cover" ? 5 * 1024 * 1024 : 2 * 1024 * 1024;
        if (file.size > maxBytes) return respond({ ok: false, error: "media_too_large" }, 413);
        const type = String(file.type || "").toLowerCase();
        if (!["image/jpeg", "image/png", "image/webp"].includes(type)) return respond({ ok: false, error: "unsupported_media" }, 400);
        const bytes = new Uint8Array(await file.arrayBuffer());
        const signatureOk = type === "image/jpeg" ? bytes[0] === 255 && bytes[1] === 216 && bytes[2] === 255 : type === "image/png" ? bytes[0] === 137 && bytes[1] === 80 && bytes[2] === 78 && bytes[3] === 71 : String.fromCharCode(...bytes.slice(0, 4)) === "RIFF" && String.fromCharCode(...bytes.slice(8, 12)) === "WEBP";
        if (!signatureOk) return respond({ ok: false, error: "invalid_media_content" }, 400);
        try {
          const shop = await env.DB.prepare(
            "SELECT id,logo_updated_at,cover_updated_at,gallery_json FROM seller_applications WHERE user_id=? AND status='approved' LIMIT 1"
          ).bind(user.id).first();
          if (!shop) return respond({ ok: false, error: "shop_not_found" }, 404);
          const gallery = parseShopGallery(shop.gallery_json);
          if (kind === "gallery" && gallery.length >= 6) return respond({ ok: false, error: "gallery_full", limit: 6 }, 409);
          const itemId = crypto.randomUUID();
          const version = (/* @__PURE__ */ new Date()).toISOString();
          const key = kind === "gallery" ? `shops/${shop.id}/gallery/${itemId}` : `shops/${shop.id}/${kind}`;
          await mediaStore.put(key, bytes, { httpMetadata: { contentType: type } });
          try {
            const next = { ...shop };
            if (kind === "logo" || kind === "cover") {
              const column = kind === "logo" ? "logo_updated_at" : "cover_updated_at";
              await env.DB.prepare(`UPDATE seller_applications SET ${column}=? WHERE id=?`).bind(version, shop.id).run();
              next[column] = version;
            } else {
              const nextGallery = [...gallery, { id: itemId, uploaded_at: version }];
              await env.DB.prepare("UPDATE seller_applications SET gallery_json=? WHERE id=?").bind(JSON.stringify(nextGallery), shop.id).run();
              next.gallery_json = JSON.stringify(nextGallery);
            }
            return respond({ ok: true, kind, ...shopMediaView(next) }, 201);
          } catch (error) {
            await mediaStore.delete(key).catch(() => {
            });
            return respond({ ok: false, error: "database_query_failed" }, 503);
          }
        } catch {
          return respond({ ok: false, error: "database_query_failed" }, 503);
        }
      }
      if (sellerShopMediaMatch && request.method === "DELETE") {
        const user = await getSessionUser(request, env);
        if (!user) return respond({ ok: false, error: "unauthorized" }, 401);
        if (!canManageShop(user)) return respond({ ok: false, error: "seller_only" }, 403);
        const limited = rateLimit(request, "sellerShopMedia", RATE_LIMITS.sellerShopMedia, requestId);
        if (limited) return limited;
        const mediaStore = socialMediaStore(env);
        if (!mediaStore) return respond({ ok: false, error: "shop_media_storage_unavailable" }, 503);
        let target = "";
        let itemId = "";
        try {
          target = decodeURIComponent(sellerShopMediaMatch[1] || "");
          itemId = sellerShopMediaMatch[2] ? decodeURIComponent(sellerShopMediaMatch[2]) : "";
        } catch {
          return respond({ ok: false, error: "invalid_media_target" }, 400);
        }
        const kind = target.startsWith("gallery/") ? "gallery" : target;
        if (!["logo", "cover", "gallery"].includes(kind) || kind === "gallery" && !itemId) {
          return respond({ ok: false, error: "invalid_media_target" }, 400);
        }
        try {
          const shop = await env.DB.prepare(
            "SELECT id,logo_updated_at,cover_updated_at,gallery_json FROM seller_applications WHERE user_id=? AND status='approved' LIMIT 1"
          ).bind(user.id).first();
          if (!shop) return respond({ ok: false, error: "shop_not_found" }, 404);
          const next = { ...shop };
          if (kind === "logo" || kind === "cover") {
            if (!next[kind === "logo" ? "logo_updated_at" : "cover_updated_at"]) return respond({ ok: false, error: "shop_media_not_found" }, 404);
            await mediaStore.delete(`shops/${shop.id}/${kind}`);
            next[kind === "logo" ? "logo_updated_at" : "cover_updated_at"] = null;
            await env.DB.prepare(`UPDATE seller_applications SET ${kind === "logo" ? "logo_updated_at" : "cover_updated_at"}=NULL WHERE id=?`).bind(shop.id).run();
          } else {
            const gallery = parseShopGallery(shop.gallery_json);
            if (!gallery.some((item) => item.id === itemId)) return respond({ ok: false, error: "shop_media_not_found" }, 404);
            await mediaStore.delete(`shops/${shop.id}/gallery/${itemId}`);
            const nextGallery = gallery.filter((item) => item.id !== itemId);
            next.gallery_json = JSON.stringify(nextGallery);
            await env.DB.prepare("UPDATE seller_applications SET gallery_json=? WHERE id=?").bind(next.gallery_json, shop.id).run();
          }
          return respond({ ok: true, kind, ...shopMediaView(next) });
        } catch {
          return respond({ ok: false, error: "database_query_failed" }, 503);
        }
      }
      const sellerCouponMatch = url.pathname.match(/^\/api\/seller\/coupons\/([^/]+)$/);
      if ((url.pathname === "/api/seller/coupons" || sellerCouponMatch) && request.method === "OPTIONS") {
        return corsPreflight(request, env, sellerCouponMatch ? "PATCH, DELETE, OPTIONS" : "GET, POST, OPTIONS", "Content-Type, Authorization", requestId);
      }
      if (url.pathname === "/api/seller/coupons" || sellerCouponMatch) {
        if (!env.DB || typeof env.DB.prepare !== "function") return respond({ ok: false, error: "database_not_configured" }, 503);
        let user;
        try {
          user = await getSessionUser(request, env);
        } catch {
          user = null;
        }
        if (!user) return respond({ ok: false, error: "unauthorized" }, 401);
        if (!canManageShop(user)) return respond({ ok: false, error: "seller_only" }, 403);
        const couponId = sellerCouponMatch ? sellerCouponMatch[1] : null;
        if (couponId && (utf8ByteLength(couponId) > 64 || couponId.includes("/"))) return respond({ ok: false, error: "invalid_coupon_id" }, 400);
        if (!couponId && request.method === "GET") {
          const listLimited = rateLimit(request, "sellerCouponRead", RATE_LIMITS.sellerCouponRead, requestId);
          if (listLimited) return listLimited;
          try {
            const rows = await env.DB.prepare(
              `SELECT c.*, (SELECT COUNT(*) FROM coupon_redemptions r WHERE r.coupon_id = c.id) AS redemptions
             FROM coupons c WHERE c.seller_user_id = ? ORDER BY c.created_at DESC, c.id DESC LIMIT 100`
            ).bind(user.id).all();
            return respond({ ok: true, coupons: rows.results || [] });
          } catch {
            return respond({ ok: false, error: "database_query_failed" }, 503);
          }
        }
        if (!couponId && request.method === "POST") {
          const writeLimited = rateLimit(request, "sellerCouponWrite", RATE_LIMITS.sellerCouponWrite, requestId);
          if (writeLimited) return writeLimited;
          if (!requireJsonContentType(request)) return respond({ ok: false, error: "content_type_required" }, 415);
          const parsed = await parseBody(request, 8 * 1024);
          if (parsed.error) return respond({ ok: false, error: parsed.error.code || "invalid_json" }, parsed.error.code === "body_too_large" ? 413 : 400);
          const fields = normalizeCouponInput(parsed.body, { requireAll: true });
          if (fields.error) return respond({ ok: false, error: fields.error }, 400);
          try {
            const id = crypto.randomUUID();
            await env.DB.prepare(
              `INSERT INTO coupons (id, code, seller_user_id, discount_type, discount_value, max_discount_amount, min_subtotal, starts_at, ends_at, total_redemption_limit, per_user_limit, status)
             VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`
            ).bind(id, fields.code, user.id, fields.discountType, fields.discountValue, fields.maxDiscountAmount, fields.minSubtotal, fields.startsAt, fields.endsAt, fields.totalRedemptionLimit, fields.perUserLimit, fields.status).run();
            return respond({ ok: true, coupon: {
              id,
              code: fields.code,
              seller_user_id: user.id,
              discount_type: fields.discountType,
              discount_value: fields.discountValue,
              max_discount_amount: fields.maxDiscountAmount,
              min_subtotal: fields.minSubtotal,
              starts_at: fields.startsAt,
              ends_at: fields.endsAt,
              total_redemption_limit: fields.totalRedemptionLimit,
              per_user_limit: fields.perUserLimit,
              status: fields.status,
              redemption_count: 0,
              ...fields
            } }, 201);
          } catch (error) {
            if (String(error?.message || "").includes("UNIQUE constraint failed")) return respond({ ok: false, error: "coupon_code_taken" }, 409);
            return respond({ ok: false, error: "database_query_failed" }, 503);
          }
        }
        if (couponId && request.method === "PATCH") {
          const writeLimited = rateLimit(request, "sellerCouponWrite", RATE_LIMITS.sellerCouponWrite, requestId);
          if (writeLimited) return writeLimited;
          if (!requireJsonContentType(request)) return respond({ ok: false, error: "content_type_required" }, 415);
          const parsed = await parseBody(request, 8 * 1024);
          if (parsed.error) return respond({ ok: false, error: parsed.error.code || "invalid_json" }, parsed.error.code === "body_too_large" ? 413 : 400);
          try {
            const existing = await env.DB.prepare("SELECT * FROM coupons WHERE id = ? AND seller_user_id = ? LIMIT 1").bind(couponId, user.id).first();
            if (!existing) return respond({ ok: false, error: "coupon_not_found" }, 404);
            if (parsed.body?.code !== void 0 && normalizeCouponCode(parsed.body.code) !== existing.code) {
              return respond({ ok: false, error: "coupon_code_immutable" }, 400);
            }
            const merged = {
              code: existing.code,
              discount_type: parsed.body?.discount_type === void 0 ? existing.discount_type : parsed.body.discount_type,
              discount_value: parsed.body?.discount_value === void 0 ? existing.discount_value : parsed.body.discount_value,
              max_discount_amount: parsed.body?.max_discount_amount === void 0 ? existing.max_discount_amount : parsed.body.max_discount_amount,
              min_subtotal: parsed.body?.min_subtotal === void 0 ? existing.min_subtotal : parsed.body.min_subtotal,
              starts_at: parsed.body?.starts_at === void 0 ? existing.starts_at : parsed.body.starts_at,
              ends_at: parsed.body?.ends_at === void 0 ? existing.ends_at : parsed.body.ends_at,
              total_redemption_limit: parsed.body?.total_redemption_limit === void 0 ? existing.total_redemption_limit : parsed.body.total_redemption_limit,
              per_user_limit: parsed.body?.per_user_limit === void 0 ? existing.per_user_limit : parsed.body.per_user_limit,
              status: parsed.body?.status === void 0 ? existing.status : parsed.body.status
            };
            const fields = normalizeCouponInput(merged, { requireAll: true });
            if (fields.error) return respond({ ok: false, error: fields.error }, 400);
            if (fields.totalRedemptionLimit !== null && fields.totalRedemptionLimit < Number(existing.redemption_count)) {
              return respond({ ok: false, error: "coupon_limit_below_redemptions", redemptions: Number(existing.redemption_count) }, 409);
            }
            await env.DB.prepare(
              `UPDATE coupons SET discount_type = ?, discount_value = ?, max_discount_amount = ?, min_subtotal = ?, starts_at = ?, ends_at = ?, total_redemption_limit = ?, per_user_limit = ?, status = ?, updated_at = CURRENT_TIMESTAMP WHERE id = ? AND seller_user_id = ?`
            ).bind(fields.discountType, fields.discountValue, fields.maxDiscountAmount, fields.minSubtotal, fields.startsAt, fields.endsAt, fields.totalRedemptionLimit, fields.perUserLimit, fields.status, couponId, user.id).run();
            return respond({ ok: true, coupon: {
              id: couponId,
              code: fields.code,
              seller_user_id: user.id,
              discount_type: fields.discountType,
              discount_value: fields.discountValue,
              max_discount_amount: fields.maxDiscountAmount,
              min_subtotal: fields.minSubtotal,
              starts_at: fields.startsAt,
              ends_at: fields.endsAt,
              total_redemption_limit: fields.totalRedemptionLimit,
              per_user_limit: fields.perUserLimit,
              status: fields.status,
              redemption_count: Number(existing.redemption_count || 0),
              ...fields
            } });
          } catch {
            return respond({ ok: false, error: "database_query_failed" }, 503);
          }
        }
        if (couponId && request.method === "DELETE") {
          const writeLimited = rateLimit(request, "sellerCouponWrite", RATE_LIMITS.sellerCouponWrite, requestId);
          if (writeLimited) return writeLimited;
          try {
            const existing = await env.DB.prepare("SELECT id, redemption_count FROM coupons WHERE id = ? AND seller_user_id = ? LIMIT 1").bind(couponId, user.id).first();
            if (!existing) return respond({ ok: false, error: "coupon_not_found" }, 404);
            if (Number(existing.redemption_count) > 0) {
              return respond({ ok: false, error: "coupon_has_redemptions", redemptions: Number(existing.redemption_count) }, 409);
            }
            await env.DB.prepare("DELETE FROM coupons WHERE id = ? AND seller_user_id = ?").bind(couponId, user.id).run();
            return respond({ ok: true, deleted: couponId });
          } catch (error) {
            if (String(error?.message || "").includes("FOREIGN KEY")) return respond({ ok: false, error: "coupon_has_redemptions" }, 409);
            return respond({ ok: false, error: "database_query_failed" }, 503);
          }
        }
        return methodNotAllowed("GET, POST, OPTIONS");
      }
      if (url.pathname === "/api/admin/coupons" && request.method === "OPTIONS") {
        return corsPreflight(request, env, "GET, OPTIONS", "Content-Type, Authorization", requestId);
      }
      if (url.pathname === "/api/admin/coupons" && request.method === "GET") {
        if (!env.DB || typeof env.DB.prepare !== "function") return respond({ ok: false, error: "database_not_configured" }, 503);
        let user;
        try {
          user = await getSessionUser(request, env);
        } catch {
          user = null;
        }
        if (!user) return respond({ ok: false, error: "unauthorized" }, 401);
        if (user.role !== "admin") return respond({ ok: false, error: "forbidden" }, 403);
        const adminLimited = rateLimit(request, "adminCouponRead", RATE_LIMITS.adminCouponRead, requestId);
        if (adminLimited) return adminLimited;
        try {
          const rows = await env.DB.prepare(
            `SELECT c.*, u.phone AS seller_phone,
                  (SELECT COUNT(*) FROM coupon_redemptions r WHERE r.coupon_id = c.id) AS redemptions
           FROM coupons c LEFT JOIN users u ON u.id = c.seller_user_id
           ORDER BY c.created_at DESC, c.id DESC LIMIT 200`
          ).all();
          return respond({ ok: true, coupons: rows.results || [] });
        } catch {
          return respond({ ok: false, error: "database_query_failed" }, 503);
        }
      }
      if ((url.pathname === "/api/seller/orders" || url.pathname === "/api/orders/deliver") && request.method === "OPTIONS") {
        return corsPreflight(request, env, url.pathname === "/api/seller/orders" ? "GET, OPTIONS" : "POST, OPTIONS", "Content-Type, Authorization", requestId);
      }
      if (url.pathname === "/api/seller/orders" && request.method === "GET") {
        if (!env.DB || typeof env.DB.prepare !== "function") return respond({ ok: false, error: "database_not_configured" }, 503);
        let user;
        try {
          user = await getSessionUser(request, env);
        } catch {
          user = null;
        }
        if (!user) return respond({ ok: false, error: "unauthorized" }, 401);
        if (!canManageShop(user)) return respond({ ok: false, error: "forbidden" }, 403);
        try {
          const application = await env.DB.prepare("SELECT id FROM seller_applications WHERE user_id = ? AND status = 'approved' LIMIT 1").bind(user.id).first();
          if (!application) return respond({ ok: false, error: "seller_not_approved" }, 403);
          const result = await env.DB.prepare(
            `SELECT o.id AS order_id, o.status AS order_status, o.created_at,
                  oi.id AS order_item_id, oi.product_id, p.name, p.kind, oi.quantity, oi.unit_price,
                  oi.platform_fee, oi.booking_date, oi.booking_time, oi.booking_end_date, oi.booking_guests, oi.booking_rooms,
                  oi.service_type, oi.service_details_json,
                  CASE WHEN f.order_item_id IS NULL THEN 0 ELSE 1 END AS delivered, f.delivered_at
           FROM orders o
           JOIN payments pay ON pay.order_id=o.id AND pay.status='paid'
           JOIN order_items oi ON oi.order_id=o.id
           JOIN products p ON p.id=oi.product_id AND p.seller_user_id=?
           LEFT JOIN order_item_fulfillments f ON f.order_item_id=oi.id
           WHERE o.status='approved'
           ORDER BY o.created_at DESC,o.id DESC,oi.id ASC LIMIT 500`
          ).bind(user.id).all();
          const byOrder = /* @__PURE__ */ new Map();
          const summary = { gross: 0, commission: 0, net: 0, delivered_gross: 0, delivered_commission: 0, delivered_net: 0 };
          for (const row of result.results || []) {
            if (!byOrder.has(row.order_id)) byOrder.set(row.order_id, { id: row.order_id, status: row.order_status, created_at: row.created_at, items: [] });
            const lineGross = Number(row.unit_price || 0) * Number(row.quantity || 0);
            const lineCommission = Number(row.platform_fee || 0);
            summary.gross += lineGross;
            summary.commission += lineCommission;
            if (row.delivered) {
              summary.delivered_gross += lineGross;
              summary.delivered_commission += lineCommission;
            }
            byOrder.get(row.order_id).items.push({ order_item_id: row.order_item_id, product_id: row.product_id, name: row.name, kind: row.kind === "service" ? "service" : "goods", quantity: row.quantity, unit_price: row.unit_price, platform_fee: lineCommission, booking_date: row.booking_date || "", booking_time: row.booking_time || "", booking_end_date: row.booking_end_date || "", booking_guests: Number(row.booking_guests || 1), booking_rooms: Number(row.booking_rooms || 1), service_type: row.service_type || "", service_details: parseServiceDetails(row.service_details_json || "{}") || {}, delivered: Boolean(row.delivered), delivered_at: row.delivered_at || null });
          }
          summary.net = summary.gross - summary.commission;
          summary.delivered_net = summary.delivered_gross - summary.delivered_commission;
          return respond({ ok: true, orders: [...byOrder.values()], summary });
        } catch {
          return respond({ ok: false, error: "database_query_failed" }, 503);
        }
      }
      const sellerPayoutMatch = url.pathname.match(/^\/api\/seller\/payouts\/([^/]+)$/);
      if ((url.pathname === "/api/seller/payouts" || sellerPayoutMatch) && request.method === "OPTIONS") {
        return corsPreflight(request, env, "GET, OPTIONS", "Content-Type, Authorization", requestId);
      }
      if (url.pathname === "/api/seller/payouts" && request.method === "GET") {
        if (!env.DB || typeof env.DB.prepare !== "function") return respond({ ok: false, error: "database_not_configured" }, 503);
        let user;
        try {
          user = await getSessionUser(request, env);
        } catch {
          user = null;
        }
        if (!user) return respond({ ok: false, error: "unauthorized" }, 401);
        if (!canManageShop(user)) return respond({ ok: false, error: "forbidden" }, 403);
        const limited = rateLimit(request, "sellerPayoutRead", RATE_LIMITS.sellerPayoutRead, requestId);
        if (limited) return limited;
        try {
          const application = await env.DB.prepare("SELECT id FROM seller_applications WHERE user_id=? AND status='approved' LIMIT 1").bind(user.id).first();
          if (!application) return respond({ ok: false, error: "seller_not_approved" }, 403);
          const eligible = await env.DB.prepare(
            `SELECT COUNT(*) AS item_count,
                    COALESCE(SUM(oi.unit_price*oi.quantity),0) AS gross_amount,
                    COALESCE(SUM(CASE WHEN oi.platform_fee>oi.unit_price*oi.quantity THEN oi.unit_price*oi.quantity ELSE oi.platform_fee END),0) AS commission_amount
             FROM order_items oi
             JOIN orders o ON o.id=oi.order_id AND o.status='approved'
             JOIN payments pay ON pay.order_id=o.id AND pay.status='paid'
             JOIN products p ON p.id=oi.product_id AND p.seller_user_id=?
             JOIN order_item_fulfillments f ON f.order_item_id=oi.id AND f.seller_user_id=p.seller_user_id
             LEFT JOIN seller_payout_items spi ON spi.order_item_id=oi.id
             WHERE spi.order_item_id IS NULL`
          ).bind(user.id).first();
          const byStatus = await env.DB.prepare(
            "SELECT status, COUNT(*) AS payout_count, COALESCE(SUM(net_amount),0) AS net_amount FROM seller_payouts WHERE seller_user_id=? GROUP BY status"
          ).bind(user.id).all();
          const payouts = await env.DB.prepare(
            `SELECT id,gross_amount,commission_amount,net_amount,item_count,status,method,reference,note,created_at,paid_at,canceled_at
             FROM seller_payouts WHERE seller_user_id=? ORDER BY created_at DESC,id DESC LIMIT 50`
          ).bind(user.id).all();
          const totals = { pending: { payout_count: 0, net_amount: 0 }, paid: { payout_count: 0, net_amount: 0 }, canceled: { payout_count: 0, net_amount: 0 } };
          for (const row of byStatus.results || []) {
            if (totals[row.status]) totals[row.status] = { payout_count: Number(row.payout_count || 0), net_amount: Number(row.net_amount || 0) };
          }
          const gross = Number(eligible?.gross_amount || 0);
          const commission = Number(eligible?.commission_amount || 0);
          return respond({
            ok: true,
            eligible: { item_count: Number(eligible?.item_count || 0), gross_amount: gross, commission_amount: commission, net_amount: gross - commission },
            totals,
            payouts: payouts.results || []
          });
        } catch {
          return respond({ ok: false, error: "database_query_failed" }, 503);
        }
      }
      if (sellerPayoutMatch && request.method === "GET") {
        if (!env.DB || typeof env.DB.prepare !== "function") return respond({ ok: false, error: "database_not_configured" }, 503);
        let user;
        try {
          user = await getSessionUser(request, env);
        } catch {
          user = null;
        }
        if (!user) return respond({ ok: false, error: "unauthorized" }, 401);
        if (!canManageShop(user)) return respond({ ok: false, error: "forbidden" }, 403);
        const limited = rateLimit(request, "sellerPayoutRead", RATE_LIMITS.sellerPayoutRead, requestId);
        if (limited) return limited;
        const payoutId = decodeURIComponent(sellerPayoutMatch[1]);
        if (!payoutId || payoutId.includes("/") || payoutId.includes("%") || payoutId.length > 80) return respond({ ok: false, error: "invalid_payout_id" }, 400);
        try {
          const payout = await env.DB.prepare(
            `SELECT id,gross_amount,commission_amount,net_amount,item_count,status,method,reference,note,created_at,paid_at,canceled_at
             FROM seller_payouts WHERE id=? AND seller_user_id=? LIMIT 1`
          ).bind(payoutId, user.id).first();
          if (!payout) return respond({ ok: false, error: "payout_not_found" }, 404);
          const items = await env.DB.prepare(
            `SELECT spi.order_item_id,spi.order_id,spi.gross_amount,spi.commission_amount,spi.net_amount,
                    oi.quantity,oi.unit_price,p.name,p.kind
             FROM seller_payout_items spi
             JOIN order_items oi ON oi.id=spi.order_item_id
             JOIN products p ON p.id=oi.product_id
             WHERE spi.payout_id=? ORDER BY spi.order_item_id`
          ).bind(payoutId).all();
          return respond({ ok: true, payout, items: items.results || [] });
        } catch {
          return respond({ ok: false, error: "database_query_failed" }, 503);
        }
      }
      if (url.pathname === "/api/orders/deliver" && request.method === "POST") {
        if (!env.DB || typeof env.DB.prepare !== "function") return respond({ ok: false, error: "database_not_configured" }, 503);
        let user;
        try {
          user = await getSessionUser(request, env);
        } catch {
          user = null;
        }
        if (!user) return respond({ ok: false, error: "unauthorized" }, 401);
        if (!canManageShop(user)) return respond({ ok: false, error: "forbidden" }, 403);
        const limited = rateLimit(request, "orderWrite", RATE_LIMITS.orderWrite, requestId);
        if (limited) return limited;
        if (!requireJsonContentType(request)) return respond({ ok: false, error: "content_type_required" }, 415);
        const parsed = await parseBody(request, 2048);
        if (parsed.error) return respond({ ok: false, error: parsed.error.code || "invalid_json" }, 400);
        const code = String(parsed.body?.code || "").trim();
        if (!/^\d{8}$/.test(code)) return respond({ ok: false, error: "invalid_delivery_code" }, 400);
        try {
          const application = await env.DB.prepare("SELECT id FROM seller_applications WHERE user_id=? AND status='approved' LIMIT 1").bind(user.id).first();
          if (!application) return respond({ ok: false, error: "seller_not_approved" }, 403);
          const codeHash = await hashDeliveryCode(env, code);
          const order = await env.DB.prepare("SELECT o.id FROM orders o JOIN payments pay ON pay.order_id=o.id AND pay.status='paid' WHERE o.delivery_code_hash=? AND o.status='approved' LIMIT 1").bind(codeHash).first();
          if (!order) return respond({ ok: false, error: "delivery_code_not_found" }, 404);
          const inserted = await env.DB.prepare(
            `INSERT OR IGNORE INTO order_item_fulfillments(order_item_id,seller_user_id,delivered_by)
           SELECT oi.id,p.seller_user_id,? FROM order_items oi JOIN products p ON p.id=oi.product_id
           WHERE oi.order_id=? AND p.seller_user_id=?
             AND NOT EXISTS(SELECT 1 FROM order_item_fulfillments f WHERE f.order_item_id=oi.id)`
          ).bind(user.id, order.id, user.id).run();
          if (Number(inserted?.meta?.changes || 0) < 1) return respond({ ok: false, error: "no_pending_items_for_seller" }, 409);
          const delivered = await env.DB.prepare(
            `SELECT COUNT(*) AS delivered_count FROM order_item_fulfillments f JOIN order_items oi ON oi.id=f.order_item_id
           WHERE oi.order_id=? AND f.seller_user_id=?`
          ).bind(order.id, user.id).first();
          return respond({ ok: true, orderId: order.id, deliveredItems: Number(inserted.meta.changes || 0), sellerDeliveredTotal: Number(delivered?.delivered_count || 0) });
        } catch {
          return respond({ ok: false, error: "database_query_failed" }, 503);
        }
      }
      if (url.pathname.startsWith("/api/orders/") && request.method === "OPTIONS") {
        return corsPreflight(request, env, "GET, POST, OPTIONS", "Content-Type, Authorization, Idempotency-Key", requestId);
      }
      if (url.pathname.startsWith("/api/orders/") && request.method === "POST" && url.pathname.endsWith("/payment")) {
        if (!env.DB || typeof env.DB.prepare !== "function") return respond({ ok: false, error: "database_not_configured" }, 503);
        let user;
        try {
          user = await getSessionUser(request, env);
        } catch {
          user = null;
        }
        if (!user) return respond({ ok: false, error: "unauthorized" }, 401);
        const orderId = url.pathname.slice("/api/orders/".length, -"/payment".length);
        if (!orderId || orderId.includes("/") || orderId.includes("%")) return respond({ ok: false, error: "invalid_order_id" }, 400);
        try {
          const order = await env.DB.prepare("SELECT id, total_amount, status, created_at FROM orders WHERE id = ? AND customer_user_id = ? LIMIT 1").bind(orderId, user.id).first();
          if (!order) return respond({ ok: false, error: "order_not_found" }, 404);
          if (order.status === "cancelled" || order.status === "rejected") return respond({ ok: false, error: "order_not_payable", status: order.status }, 409);
          const existing = await env.DB.prepare("SELECT id, order_id, amount, status, created_at FROM payments WHERE order_id = ? LIMIT 1").bind(orderId).first();
          if (existing) return respond({ ok: true, payment: existing, replay: true }, 200);
          const paymentId = randomHex(16);
          await env.DB.prepare("INSERT INTO payments (id, order_id, amount, status) VALUES (?, ?, ?, 'pending')").bind(paymentId, order.id, order.total_amount).run();
          const payment = await env.DB.prepare("SELECT id, order_id, amount, status, created_at FROM payments WHERE id = ? LIMIT 1").bind(paymentId).first();
          return respond({ ok: true, payment });
        } catch (error) {
          const message = String(error?.message || "");
          if (message.includes("UNIQUE constraint failed") || message.includes("payment_order")) {
            const payment = await env.DB.prepare("SELECT id, order_id, amount, status, created_at FROM payments WHERE order_id = ? LIMIT 1").bind(orderId).first();
            if (payment) return respond({ ok: true, payment, replay: true }, 200);
          }
          return respond({ ok: false, error: "database_query_failed" }, 503);
        }
      }
      if (url.pathname.startsWith("/api/orders/") && request.method === "GET" && url.pathname.endsWith("/payment")) {
        if (!env.DB || typeof env.DB.prepare !== "function") return respond({ ok: false, error: "database_not_configured" }, 503);
        let user;
        try {
          user = await getSessionUser(request, env);
        } catch {
          user = null;
        }
        if (!user) return respond({ ok: false, error: "unauthorized" }, 401);
        const orderId = url.pathname.slice("/api/orders/".length, -"/payment".length);
        if (!orderId || orderId.includes("/") || orderId.includes("%")) return respond({ ok: false, error: "invalid_order_id" }, 400);
        try {
          const payment = await env.DB.prepare(
            `SELECT p.id, p.order_id, p.amount, p.status, p.created_at
           FROM payments p JOIN orders o ON o.id = p.order_id
           WHERE p.order_id = ? AND o.customer_user_id = ? LIMIT 1`
          ).bind(orderId, user.id).first();
          if (!payment) return respond({ ok: false, error: "payment_not_found" }, 404);
          return respond({ ok: true, payment });
        } catch {
          return respond({ ok: false, error: "database_query_failed" }, 503);
        }
      }
      if (url.pathname === "/api/payments/health" && request.method === "GET") {
        const status = gatewayStatus(env);
        return respond({
          ok: true,
          provider: status.provider,
          ready: status.ready,
          sandbox: status.sandbox,
          merchant_configured: status.merchant_configured,
          callback_path: "/api/payments/callback"
        });
      }
      if (url.pathname.startsWith("/api/orders/") && request.method === "POST" && url.pathname.endsWith("/pay")) {
        if (!env.DB || typeof env.DB.prepare !== "function") return respond({ ok: false, error: "database_not_configured" }, 503);
        const limited = rateLimit(request, "orderWrite", RATE_LIMITS.orderWrite, requestId);
        if (limited) return limited;
        let user;
        try {
          user = await getSessionUser(request, env);
        } catch {
          user = null;
        }
        if (!user) return respond({ ok: false, error: "unauthorized" }, 401);
        const orderId = url.pathname.slice("/api/orders/".length, -"/pay".length);
        if (!orderId || orderId.includes("/")) return respond({ ok: false, error: "invalid_order_id" }, 400);
        const provider = paymentProvider(env);
        if (!provider) return respond({ ok: false, error: "payment_gateway_not_configured" }, 409);
        try {
          const order = await env.DB.prepare("SELECT id, total_amount, status FROM orders WHERE id = ? AND customer_user_id = ? LIMIT 1").bind(orderId, user.id).first();
          if (!order) return respond({ ok: false, error: "order_not_found" }, 404);
          if (["cancelled", "rejected", "delivered"].includes(String(order.status))) return respond({ ok: false, error: "order_not_payable", status: order.status }, 409);
          if (String(order.status) !== "approved") return respond({ ok: false, error: "payment_order_not_approved", status: order.status }, 409);
          if (!(Number(order.total_amount) > 0)) return respond({ ok: false, error: "order_amount_invalid" }, 409);
          const existing = await env.DB.prepare("SELECT id, order_id, amount, status FROM payments WHERE order_id = ? LIMIT 1").bind(orderId).first();
          if (existing && existing.status === "paid") return respond({ ok: false, error: "already_paid" }, 409);
          if (existing && existing.status === "refunded") return respond({ ok: false, error: "payment_refunded" }, 409);
          const bankOrderId = provider === "melli" ? String(1e11 + randomHex(8).slice(0, 12).match(/./g).reduce((acc, digit) => (acc * 7 + parseInt(digit, 16)) % 9e11, 0)) : "";
          const gateway = await createGatewayPayment(env, {
            provider,
            amount: Number(order.total_amount),
            orderId: order.id,
            bankOrderId,
            callbackUrl: new URL("/api/payments/callback", url.origin).toString(),
            description: `\u0633\u0641\u0627\u0631\u0634 ${order.id}`
          });
          if (existing) {
            await env.DB.prepare("UPDATE payments SET provider = ?, authority = ?, gateway_order_id = ?, status = 'pending', callback_status = NULL WHERE id = ?").bind(provider, gateway.authority, gateway.bankOrderId || null, existing.id).run();
          } else {
            await env.DB.prepare("INSERT INTO payments (id, order_id, amount, status, provider, authority, gateway_order_id) VALUES (?, ?, ?, 'pending', ?, ?, ?)").bind(randomHex(16), order.id, Number(order.total_amount), provider, gateway.authority, gateway.bankOrderId || null).run();
          }
          return respond({ ok: true, provider, sandbox: gatewayStatus(env).sandbox, redirect_url: gateway.redirectUrl, amount: Number(order.total_amount), order_id: order.id }, 201);
        } catch (error) {
          const message = String(error?.message || "");
          if (message.startsWith("gateway")) return respond({ ok: false, error: message }, 502);
          if (message.includes("UNIQUE constraint failed")) return respond({ ok: false, error: "payment_conflict" }, 409);
          return respond({ ok: false, error: "database_query_failed" }, 503);
        }
      }
      if (url.pathname === "/api/payments/callback" && (request.method === "GET" || request.method === "POST")) {
        let fields = url.searchParams;
        if (request.method === "POST") {
          const declared = Number(request.headers.get("content-length") || 0);
          if (declared > 16 * 1024) return respond({ ok: false, error: "payload_too_large" }, 413);
          let raw = "";
          try {
            raw = await request.text();
          } catch {
            raw = "";
          }
          if (raw.length > 16 * 1024) return respond({ ok: false, error: "payload_too_large" }, 413);
          fields = new URLSearchParams(raw);
        }
        const readField = /* @__PURE__ */ __name22((names) => {
          for (const name of names) {
            const direct = fields.get(name);
            if (direct) return direct;
          }
          for (const [key, value] of fields.entries()) {
            if (value && names.some((name) => name.toLowerCase() === key.toLowerCase())) return value;
          }
          return "";
        }, "readField");
        const authority = readField(["Authority", "authority", "token", "Token"]).trim();
        const resCode = readField(["ResCode", "rescode"]).trim();
        const providerStatus = String(readField(["Status", "status"]) || "").trim().toLowerCase();
        let paymentOrderId = "";
        const land = /* @__PURE__ */ __name22((state) => {
          const target = new URL("/", url.origin);
          target.searchParams.set("payment", state);
          if (paymentOrderId) target.searchParams.set("order", paymentOrderId);
          return Response.redirect(target.toString(), 303);
        }, "land");
        if (!authority) return land("invalid");
        let payment = null;
        try {
          payment = await env.DB.prepare("SELECT id, order_id, amount, status, provider FROM payments WHERE authority = ? LIMIT 1").bind(authority).first();
        } catch {
          return land("error");
        }
        if (!payment) return land("invalid");
        paymentOrderId = payment.order_id;
        if (payment.status === "paid") return land("paid");
        if (payment.status === "refunded") return land("refunded");
        const provider = payment.provider || "mock";
        const bankRefused = String(provider || "") === "melli" && resCode !== "" && resCode !== "0";
        const cancelled = bankRefused || ["nok", "cancel", "cancelled", "fail", "failed", "false"].includes(providerStatus);
        let verified = { paid: false, reason: bankRefused ? `bank_rescode_${resCode}` : "cancelled_by_user" };
        if (!cancelled) {
          try {
            verified = await verifyGatewayPayment(env, { provider, authority, amount: Number(payment.amount) });
          } catch {
            verified = { paid: false, reason: "verify_request_failed" };
          }
        }
        try {
          if (verified.paid) {
            const batch = await env.DB.batch([
              env.DB.prepare("UPDATE payments SET status = 'paid', ref_id = ?, paid_at = CURRENT_TIMESTAMP, callback_status = 'ok' WHERE id = ? AND status <> 'paid'").bind(String(verified.refId || ""), payment.id),
              env.DB.prepare("INSERT INTO payment_status_audit (payment_id, order_id, actor_user_id, from_status, to_status) SELECT ?, ?, o.customer_user_id, ?, 'paid' FROM orders o WHERE o.id = ?").bind(payment.id, payment.order_id, payment.status, payment.order_id)
            ]);
            const changed = Number(batch?.[0]?.meta?.changes || 0);
            return land(changed === 1 ? "paid" : "paid");
          }
          await env.DB.prepare("UPDATE payments SET status = 'failed', callback_status = ? WHERE id = ? AND status = 'pending'").bind(String(verified.reason || "verify_failed").slice(0, 80), payment.id).run();
          return land("failed");
        } catch {
          return land("error");
        }
      }
      if (url.pathname.startsWith("/pay/") && (request.method === "GET" || request.method === "HEAD")) {
        const token = decodeURIComponent(url.pathname.slice("/pay/".length));
        const mockOn = paymentProvider(env) === "mock";
        const page = /* @__PURE__ */ __name22((title, bodyHtml, status = 200) => new Response(
          `<!doctype html><html lang="fa" dir="rtl"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>${title}</title><style>body{font-family:Tahoma,Arial,sans-serif;background:#0b3b26;color:#fff;margin:0;padding:24px;display:flex;min-height:100vh;align-items:center;justify-content:center}.card{background:#fff;color:#12231a;border-radius:22px;padding:24px;max-width:420px;width:100%;box-shadow:0 20px 50px rgba(0,0,0,.35)}h1{font-size:19px;margin:0 0 6px}.muted{color:#5b6b62;font-size:13px;line-height:1.9}.amount{font-size:30px;font-weight:700;margin:14px 0;text-align:center}a.btn{display:block;text-align:center;padding:14px;border-radius:14px;text-decoration:none;font-weight:700;margin-top:10px}.ok{background:#176b3a;color:#fff}.no{background:#f1f5f2;color:#7a2b2b}.badge{display:inline-block;background:#fff3cd;color:#7a5b00;border-radius:999px;padding:4px 12px;font-size:12px}</style></head><body><div class="card">` + bodyHtml + "</div></body></html>",
          { status, headers: { "Content-Type": "text/html; charset=UTF-8", "Cache-Control": "no-store", "X-Robots-Tag": "noindex" } }
        ), "page");
        if (!mockOn) return page("\u062F\u0631\u06AF\u0627\u0647 \u063A\u06CC\u0631\u0641\u0639\u0627\u0644", '<h1>\u062F\u0631\u06AF\u0627\u0647 \u0622\u0632\u0645\u0627\u06CC\u0634\u06CC \u062E\u0627\u0645\u0648\u0634 \u0627\u0633\u062A</h1><p class="muted">\u0627\u06CC\u0646 \u0646\u0634\u0627\u0646\u06CC \u0641\u0642\u0637 \u062F\u0631 \u062D\u0627\u0644\u062A \u0622\u0632\u0645\u0627\u06CC\u0634\u06CC \u06A9\u0627\u0631 \u0645\u06CC\u200C\u06A9\u0646\u062F.</p>', 404);
        let payment = null;
        try {
          payment = await env.DB.prepare("SELECT p.id, p.order_id, p.amount, p.status, p.authority FROM payments p WHERE p.authority = ? LIMIT 1").bind(token).first();
        } catch {
          payment = null;
        }
        if (!payment) return page("\u067E\u0631\u062F\u0627\u062E\u062A \u067E\u06CC\u062F\u0627 \u0646\u0634\u062F", '<h1>\u0627\u06CC\u0646 \u067E\u0631\u062F\u0627\u062E\u062A \u067E\u06CC\u062F\u0627 \u0646\u0634\u062F</h1><p class="muted">\u0644\u06CC\u0646\u06A9 \u0645\u0646\u0642\u0636\u06CC \u0634\u062F\u0647 \u06CC\u0627 \u067E\u0631\u062F\u0627\u062E\u062A \u062A\u0627\u0632\u0647\u200C\u0627\u06CC \u0633\u0627\u062E\u062A\u0647 \u0634\u062F\u0647 \u0627\u0633\u062A. \u0627\u0632 \u0628\u062E\u0634 \u0633\u0641\u0627\u0631\u0634\u200C\u0647\u0627 \u062F\u0648\u0628\u0627\u0631\u0647 \u067E\u0631\u062F\u0627\u062E\u062A \u0631\u0627 \u0634\u0631\u0648\u0639 \u06A9\u0646\u06CC\u062F.</p>', 404);
        if (payment.status === "paid") return page("\u067E\u0631\u062F\u0627\u062E\u062A \u0627\u0646\u062C\u0627\u0645 \u0634\u062F\u0647", '<h1>\u0627\u06CC\u0646 \u0633\u0641\u0627\u0631\u0634 \u0642\u0628\u0644\u0627\u064B \u067E\u0631\u062F\u0627\u062E\u062A \u0634\u062F\u0647 \u0627\u0633\u062A</h1><p class="muted">\u0646\u06CC\u0627\u0632\u06CC \u0628\u0647 \u067E\u0631\u062F\u0627\u062E\u062A \u062F\u0648\u0628\u0627\u0631\u0647 \u0646\u06CC\u0633\u062A.</p><a class="btn ok" href="/orders?payment=paid&order=' + encodeURIComponent(payment.order_id) + '">\u0628\u0627\u0632\u06AF\u0634\u062A \u0628\u0647 \u0633\u0641\u0627\u0631\u0634\u200C\u0647\u0627</a>');
        const amount = Number(payment.amount || 0).toLocaleString("fa-IR");
        return page(
          "\u062F\u0631\u06AF\u0627\u0647 \u0622\u0632\u0645\u0627\u06CC\u0634\u06CC \u0646\u062C\u0627\u062A \u0628\u062F\u0647",
          '<span class="badge">\u062F\u0631\u06AF\u0627\u0647 \u0622\u0632\u0645\u0627\u06CC\u0634\u06CC \xB7 \u067E\u0648\u0644 \u0648\u0627\u0642\u0639\u06CC \u062C\u0627\u0628\u0647\u200C\u062C\u0627 \u0646\u0645\u06CC\u200C\u0634\u0648\u062F</span><h1>\u067E\u0631\u062F\u0627\u062E\u062A \u0633\u0641\u0627\u0631\u0634</h1><p class="muted">\u0634\u0646\u0627\u0633\u0647\u0654 \u0633\u0641\u0627\u0631\u0634: ' + String(payment.order_id).slice(-8) + '</p><div class="amount">' + amount + ' \u062A\u0648\u0645\u0627\u0646</div><p class="muted">\u0627\u06CC\u0646 \u0635\u0641\u062D\u0647 \u0634\u0628\u06CC\u0647\u200C\u0633\u0627\u0632 \u062F\u0631\u06AF\u0627\u0647 \u0628\u0627\u0646\u06A9 \u0627\u0633\u062A \u062A\u0627 \u0645\u0633\u06CC\u0631 \u062E\u0631\u06CC\u062F \u062A\u0627 \u0622\u062E\u0631 \u062A\u0633\u062A \u0634\u0648\u062F. \u067E\u0633 \u0627\u0632 \u0627\u062A\u0635\u0627\u0644 \u062F\u0631\u06AF\u0627\u0647 \u0631\u0633\u0645\u06CC\u060C \u0647\u0645\u06CC\u0646 \u062F\u06A9\u0645\u0647 \u0634\u0645\u0627 \u0631\u0627 \u0628\u0647 \u0635\u0641\u062D\u0647\u0654 \u0628\u0627\u0646\u06A9 \u0645\u06CC\u200C\u0628\u0631\u062F.</p><a class="btn ok" href="/api/payments/callback?token=' + encodeURIComponent(payment.authority) + '&status=ok">\u067E\u0631\u062F\u0627\u062E\u062A \u0645\u0648\u0641\u0642</a><a class="btn no" href="/api/payments/callback?token=' + encodeURIComponent(payment.authority) + '&status=fail">\u0627\u0646\u0635\u0631\u0627\u0641 \u0627\u0632 \u067E\u0631\u062F\u0627\u062E\u062A</a>'
        );
      }
      const paymentStatusMatch = url.pathname.match(/^\/api\/payments\/([^/]+)$/);
      if (paymentStatusMatch && request.method === "GET") {
        if (!env.DB || typeof env.DB.prepare !== "function") return respond({ ok: false, error: "database_not_configured" }, 503);
        let user;
        try {
          user = await getSessionUser(request, env);
        } catch {
          user = null;
        }
        if (!user) return respond({ ok: false, error: "unauthorized" }, 401);
        const token = decodeURIComponent(paymentStatusMatch[1]);
        try {
          const payment = await env.DB.prepare(
            `SELECT p.id, p.order_id, p.amount, p.status, p.provider, p.ref_id, p.paid_at, o.status AS order_status
           FROM payments p JOIN orders o ON o.id = p.order_id
           WHERE p.authority = ? AND o.customer_user_id = ? LIMIT 1`
          ).bind(token, user.id).first();
          if (!payment) return respond({ ok: false, error: "payment_not_found" }, 404);
          return respond({ ok: true, payment, provider: paymentProvider(env), sandbox: paymentProvider(env) === "mock" });
        } catch {
          return respond({ ok: false, error: "database_query_failed" }, 503);
        }
      }
      if (url.pathname.startsWith("/api/admin/orders/") && request.method === "GET" && url.pathname.endsWith("/payment-history")) {
        if (!env.DB || typeof env.DB.prepare !== "function") return respond({ ok: false, error: "database_not_configured" }, 503);
        let user;
        try {
          user = await getSessionUser(request, env);
        } catch {
          user = null;
        }
        if (!user) return respond({ ok: false, error: "unauthorized" }, 401);
        if (user.role !== "admin") return respond({ ok: false, error: "forbidden" }, 403);
        const limited = rateLimit(request, "adminPaymentAuditRead", RATE_LIMITS.adminPaymentAuditRead, requestId);
        if (limited) return limited;
        const orderId = url.pathname.slice("/api/admin/orders/".length, -"/payment-history".length);
        if (!orderId || orderId.includes("/") || orderId.includes("%")) return respond({ ok: false, error: "invalid_order_id" }, 400);
        try {
          const payment = await env.DB.prepare("SELECT id FROM payments WHERE order_id = ? LIMIT 1").bind(orderId).first();
          if (!payment) return respond({ ok: false, error: "payment_not_found" }, 404);
          const rawLimit = url.searchParams.get("limit");
          const rawOffset = url.searchParams.get("offset");
          const rawCursor = url.searchParams.get("cursor");
          const limit = rawLimit === null || rawLimit === "" ? 20 : Number(rawLimit);
          if (!Number.isInteger(limit) || limit < 1 || limit > 50) return respond({ ok: false, error: "invalid_pagination" }, 400);
          if (rawCursor && rawOffset !== null) return respond({ ok: false, error: "invalid_pagination" }, 400);
          let rows;
          let nextCursor = null;
          if (rawCursor) {
            const cursor = await parsePaymentAuditCursor(env, rawCursor);
            if (!cursor || cursor.admin_user_id !== user.id || cursor.order_id !== orderId || cursor.payment_id !== payment.id || cursor.limit !== limit) return respond({ ok: false, error: "invalid_cursor" }, 400);
            rows = await env.DB.prepare(
              `SELECT a.id, a.payment_id, a.order_id, a.actor_user_id, u.phone AS actor_phone, a.from_status, a.to_status, a.created_at
             FROM payment_status_audit a JOIN users u ON u.id = a.actor_user_id
             WHERE a.payment_id = ? AND a.order_id = ? AND (a.created_at > ? OR (a.created_at = ? AND a.id > ?))
             ORDER BY a.created_at ASC, a.id ASC LIMIT ?`
            ).bind(payment.id, orderId, cursor.created_at, cursor.created_at, cursor.id, limit + 1).all();
          } else {
            const offset2 = rawOffset === null || rawOffset === "" ? 0 : Number(rawOffset);
            if (!Number.isInteger(offset2) || offset2 < 0 || offset2 > 1e4) return respond({ ok: false, error: "invalid_pagination" }, 400);
            rows = await env.DB.prepare(
              `SELECT a.id, a.payment_id, a.order_id, a.actor_user_id, u.phone AS actor_phone, a.from_status, a.to_status, a.created_at
             FROM payment_status_audit a JOIN users u ON u.id = a.actor_user_id
             WHERE a.payment_id = ? AND a.order_id = ? ORDER BY a.created_at ASC, a.id ASC LIMIT ? OFFSET ?`
            ).bind(payment.id, orderId, limit + 1, offset2).all();
          }
          const resultRows = rows.results || [];
          const hasMore = resultRows.length > limit;
          const history = hasMore ? resultRows.slice(0, limit) : resultRows;
          if (hasMore) {
            const last = history[history.length - 1];
            nextCursor = await makeAuditCursor(env, { v: 1, scope: "payment-status-history", admin_user_id: user.id, order_id: orderId, payment_id: payment.id, created_at: last.created_at, id: Number(last.id), limit, exp: Math.floor(Date.now() / 1e3) + 900 });
          }
          const offset = rawOffset === null || rawOffset === "" ? 0 : Number(rawOffset);
          return respond({ ok: true, history, pagination: { limit, has_more: hasMore, cursor: rawCursor || null, next_cursor: nextCursor, offset: rawCursor ? null : offset, next_offset: rawCursor ? null : hasMore ? offset + limit : null } });
        } catch {
          return respond({ ok: false, error: "database_query_failed" }, 503);
        }
      }
      if (url.pathname.startsWith("/api/admin/orders/") && request.method === "POST" && url.pathname.endsWith("/payment-status")) {
        if (!env.DB || typeof env.DB.prepare !== "function") return respond({ ok: false, error: "database_not_configured" }, 503);
        let user;
        try {
          user = await getSessionUser(request, env);
        } catch {
          user = null;
        }
        if (!user) return respond({ ok: false, error: "unauthorized" }, 401);
        if (user.role !== "admin") return respond({ ok: false, error: "forbidden" }, 403);
        const limited = rateLimit(request, "adminPaymentWrite", RATE_LIMITS.adminPaymentWrite, requestId);
        if (limited) return limited;
        const orderId = url.pathname.slice("/api/admin/orders/".length, -"/payment-status".length);
        if (!orderId || orderId.includes("/") || orderId.includes("%")) return respond({ ok: false, error: "invalid_order_id" }, 400);
        if (!requireJsonContentType(request)) return respond({ ok: false, error: "content_type_required" }, 415);
        const parsed = await parseBody(request, 8 * 1024);
        if (parsed.error) return respond({ ok: false, error: parsed.error.code || "invalid_json" }, parsed.error.code === "body_too_large" ? 413 : 400);
        const nextStatus = String(parsed.body?.status || "").trim();
        if (!["paid", "failed", "refunded"].includes(nextStatus)) return respond({ ok: false, error: "invalid_payment_status" }, 400);
        if (nextStatus === "paid") return respond({ ok: false, error: "payment_gateway_not_configured" }, 409);
        try {
          const payment = await env.DB.prepare(
            `SELECT p.id, p.order_id, p.amount, p.status, p.created_at, o.status AS order_status
           FROM payments p JOIN orders o ON o.id = p.order_id WHERE p.order_id = ? LIMIT 1`
          ).bind(orderId).first();
          if (!payment) return respond({ ok: false, error: "payment_not_found" }, 404);
          if (payment.status === nextStatus) return respond({ ok: true, payment: { id: payment.id, order_id: payment.order_id, amount: payment.amount, status: payment.status, created_at: payment.created_at }, replay: true });
          if (nextStatus === "paid" && payment.order_status !== "approved") return respond({ ok: false, error: "payment_order_not_approved" }, 409);
          if (payment.status === "refunded") return respond({ ok: false, error: "payment_status_transition_invalid" }, 409);
          if (nextStatus === "refunded" && payment.status !== "paid") return respond({ ok: false, error: "payment_status_transition_invalid" }, 409);
          if (nextStatus === "failed" && payment.status !== "pending") return respond({ ok: false, error: "payment_status_transition_invalid" }, 409);
          if (typeof env.DB.batch !== "function") return respond({ ok: false, error: "database_not_configured" }, 503);
          const payoutCleanup = nextStatus === "refunded" ? await releaseOrderPayoutStatements(env, payment.order_id) : [];
          const batchResult = await env.DB.batch([
            env.DB.prepare("UPDATE payments SET status = ? WHERE id = ? AND status = ?").bind(nextStatus, payment.id, payment.status),
            env.DB.prepare(
              "INSERT INTO payment_status_audit (payment_id, order_id, actor_user_id, from_status, to_status) VALUES (?, ?, ?, ?, ?)"
            ).bind(payment.id, payment.order_id, user.id, payment.status, nextStatus),
            ...payoutCleanup
          ]);
          if (Number(batchResult?.[0]?.meta?.changes || 0) !== 1) return respond({ ok: false, error: "payment_status_transition_invalid" }, 409);
          const updated = await env.DB.prepare("SELECT id, order_id, amount, status, created_at FROM payments WHERE id = ? LIMIT 1").bind(payment.id).first();
          return respond({ ok: true, payment: updated });
        } catch (error) {
          const message = String(error?.message || "");
          if (message.includes("payment_status_transition_invalid")) return respond({ ok: false, error: "payment_status_transition_invalid" }, 409);
          if (message.includes("payment_order_not_approved")) return respond({ ok: false, error: "payment_order_not_approved" }, 409);
          return respond({ ok: false, error: "database_query_failed" }, 503);
        }
      }
      const adminPayoutMatch = url.pathname.match(/^\/api\/admin\/payouts\/([^/]+)$/);
      const adminPayoutActionMatch = url.pathname.match(/^\/api\/admin\/payouts\/([^/]+)\/(pay|cancel)$/);
      const adminRefundMatch = url.pathname.match(/^\/api\/admin\/refunds\/([^/]+)$/);
      const adminRefundActionMatch = url.pathname.match(/^\/api\/admin\/refunds\/([^/]+)\/(complete|cancel)$/);
      const adminRefundCreateMatch = url.pathname.match(/^\/api\/admin\/orders\/([^/]+)\/refund$/);
      if ((url.pathname === "/api/admin/payouts" || adminPayoutMatch || adminPayoutActionMatch || url.pathname === "/api/admin/refunds" || adminRefundMatch || adminRefundActionMatch || adminRefundCreateMatch) && request.method === "OPTIONS") {
        return corsPreflight(request, env, "GET, POST, OPTIONS", "Content-Type, Authorization", requestId);
      }
      if (url.pathname === "/api/admin/payouts" && request.method === "GET") {
        if (!env.DB || typeof env.DB.prepare !== "function") return respond({ ok: false, error: "database_not_configured" }, 503);
        let user;
        try {
          user = await getSessionUser(request, env);
        } catch {
          user = null;
        }
        if (!user) return respond({ ok: false, error: "unauthorized" }, 401);
        if (user.role !== "admin") return respond({ ok: false, error: "forbidden" }, 403);
        const limited = rateLimit(request, "adminPayoutRead", RATE_LIMITS.adminPayoutRead, requestId);
        if (limited) return limited;
        const status = String(url.searchParams.get("status") || "").trim();
        if (status && !["pending", "paid", "canceled"].includes(status)) return respond({ ok: false, error: "invalid_payout_status" }, 400);
        const sellerId = String(url.searchParams.get("seller_user_id") || "").trim();
        const limit = Number(url.searchParams.get("limit") || 50);
        const offset = Number(url.searchParams.get("offset") || 0);
        if (!Number.isInteger(limit) || limit < 1 || limit > 100 || !Number.isInteger(offset) || offset < 0 || offset > 10000) return respond({ ok: false, error: "invalid_pagination" }, 400);
        try {
          const rows = await env.DB.prepare(
            `SELECT sp.id,sp.seller_user_id,sp.gross_amount,sp.commission_amount,sp.net_amount,sp.item_count,sp.status,
                    sp.method,sp.reference,sp.note,sp.created_at,sp.paid_at,sp.canceled_at,
                    u.phone AS seller_phone,sa.shop_name
             FROM seller_payouts sp
             JOIN users u ON u.id=sp.seller_user_id
             LEFT JOIN seller_applications sa ON sa.user_id=sp.seller_user_id AND sa.status='approved'
             WHERE (?='' OR sp.status=?) AND (?='' OR sp.seller_user_id=?)
             ORDER BY sp.created_at DESC,sp.id DESC LIMIT ? OFFSET ?`
          ).bind(status, status, sellerId, sellerId, limit, offset).all();
          const totals = await env.DB.prepare(
            `SELECT status,COUNT(*) AS payout_count,COALESCE(SUM(net_amount),0) AS net_amount
             FROM seller_payouts GROUP BY status`
          ).all();
          return respond({ ok: true, payouts: rows.results || [], totals: totals.results || [], pagination: { limit, offset } });
        } catch {
          return respond({ ok: false, error: "database_query_failed" }, 503);
        }
      }
      if (url.pathname === "/api/admin/payouts" && request.method === "POST") {
        if (!env.DB || typeof env.DB.prepare !== "function" || typeof env.DB.batch !== "function") return respond({ ok: false, error: "database_not_configured" }, 503);
        let user;
        try {
          user = await getSessionUser(request, env);
        } catch {
          user = null;
        }
        if (!user) return respond({ ok: false, error: "unauthorized" }, 401);
        if (user.role !== "admin") return respond({ ok: false, error: "forbidden" }, 403);
        const limited = rateLimit(request, "adminPayoutWrite", RATE_LIMITS.adminPayoutWrite, requestId);
        if (limited) return limited;
        if (!requireJsonContentType(request)) return respond({ ok: false, error: "content_type_required" }, 415);
        const parsed = await parseBody(request, 8 * 1024);
        if (parsed.error) return respond({ ok: false, error: parsed.error.code || "invalid_json" }, parsed.error.code === "body_too_large" ? 413 : 400);
        const sellerId = String(parsed.body?.seller_user_id || "").trim();
        const method = String(parsed.body?.method || "manual").trim();
        const note = String(parsed.body?.note || "").trim();
        if (!sellerId || sellerId.length > 80) return respond({ ok: false, error: "invalid_seller_user_id" }, 400);
        if (!method || method.length > 40) return respond({ ok: false, error: "invalid_payout_method" }, 400);
        if (note.length > 500) return respond({ ok: false, error: "payout_note_too_long" }, 400);
        try {
          const seller = await env.DB.prepare(
            "SELECT u.id,u.role,sa.id AS application_id FROM users u JOIN seller_applications sa ON sa.user_id=u.id AND sa.status='approved' WHERE u.id=? AND u.status='active' LIMIT 1"
          ).bind(sellerId).first();
          if (!seller) return respond({ ok: false, error: "seller_not_found" }, 404);
          const eligible = await env.DB.prepare(
            `SELECT oi.id AS order_item_id,oi.order_id,oi.unit_price*oi.quantity AS gross_amount,
                    CASE WHEN oi.platform_fee>oi.unit_price*oi.quantity THEN oi.unit_price*oi.quantity ELSE oi.platform_fee END AS commission_amount
             FROM order_items oi
             JOIN orders o ON o.id=oi.order_id AND o.status='approved'
             JOIN payments pay ON pay.order_id=o.id AND pay.status='paid'
             JOIN products p ON p.id=oi.product_id AND p.seller_user_id=?
             JOIN order_item_fulfillments f ON f.order_item_id=oi.id AND f.seller_user_id=p.seller_user_id
             LEFT JOIN seller_payout_items spi ON spi.order_item_id=oi.id
             WHERE spi.order_item_id IS NULL`
          ).bind(sellerId).all();
          const rows = eligible.results || [];
          if (!rows.length) return respond({ ok: false, error: "no_eligible_items" }, 409);
          const gross = rows.reduce((sum, row) => sum + Number(row.gross_amount || 0), 0);
          const commission = rows.reduce((sum, row) => sum + Number(row.commission_amount || 0), 0);
          const payoutId = crypto.randomUUID();
          const batchResult = await env.DB.batch([
            env.DB.prepare(
              `INSERT INTO seller_payouts (id,seller_user_id,gross_amount,commission_amount,net_amount,item_count,status,method,note,created_by)
               VALUES (?,?,?,?,?,?,'pending',?,?,?)`
            ).bind(payoutId, sellerId, gross, commission, gross - commission, rows.length, method, note || null, user.id),
            env.DB.prepare(
              `INSERT OR IGNORE INTO seller_payout_items (order_item_id,payout_id,seller_user_id,order_id,gross_amount,commission_amount,net_amount)
               SELECT oi.id,?,p.seller_user_id,oi.order_id,oi.unit_price*oi.quantity,
                      CASE WHEN oi.platform_fee>oi.unit_price*oi.quantity THEN oi.unit_price*oi.quantity ELSE oi.platform_fee END,
                      oi.unit_price*oi.quantity - CASE WHEN oi.platform_fee>oi.unit_price*oi.quantity THEN oi.unit_price*oi.quantity ELSE oi.platform_fee END
               FROM order_items oi
               JOIN orders o ON o.id=oi.order_id AND o.status='approved'
               JOIN payments pay ON pay.order_id=o.id AND pay.status='paid'
               JOIN products p ON p.id=oi.product_id AND p.seller_user_id=?
               JOIN order_item_fulfillments f ON f.order_item_id=oi.id AND f.seller_user_id=p.seller_user_id
               LEFT JOIN seller_payout_items spi ON spi.order_item_id=oi.id
               WHERE spi.order_item_id IS NULL`
            ).bind(payoutId, sellerId)
          ]);
          const inserted = Number(batchResult?.[1]?.meta?.changes || 0);
          if (inserted !== rows.length) {
            await env.DB.prepare("DELETE FROM seller_payouts WHERE id=?").bind(payoutId).run();
            return respond({ ok: false, error: "payout_conflict" }, 409);
          }
          const payout = await env.DB.prepare("SELECT * FROM seller_payouts WHERE id=?").bind(payoutId).first();
          return respond({ ok: true, payout }, 201);
        } catch {
          return respond({ ok: false, error: "database_query_failed" }, 503);
        }
      }
      if (adminPayoutMatch && request.method === "GET") {
        if (!env.DB || typeof env.DB.prepare !== "function") return respond({ ok: false, error: "database_not_configured" }, 503);
        let user;
        try {
          user = await getSessionUser(request, env);
        } catch {
          user = null;
        }
        if (!user) return respond({ ok: false, error: "unauthorized" }, 401);
        if (user.role !== "admin") return respond({ ok: false, error: "forbidden" }, 403);
        const limited = rateLimit(request, "adminPayoutRead", RATE_LIMITS.adminPayoutRead, requestId);
        if (limited) return limited;
        const payoutId = decodeURIComponent(adminPayoutMatch[1]);
        if (!payoutId || payoutId.includes("/") || payoutId.includes("%") || payoutId.length > 80) return respond({ ok: false, error: "invalid_payout_id" }, 400);
        try {
          const payout = await env.DB.prepare(
            `SELECT sp.*,u.phone AS seller_phone,sa.shop_name
             FROM seller_payouts sp JOIN users u ON u.id=sp.seller_user_id
             LEFT JOIN seller_applications sa ON sa.user_id=sp.seller_user_id AND sa.status='approved'
             WHERE sp.id=? LIMIT 1`
          ).bind(payoutId).first();
          if (!payout) return respond({ ok: false, error: "payout_not_found" }, 404);
          const items = await env.DB.prepare(
            `SELECT spi.order_item_id,spi.order_id,spi.gross_amount,spi.commission_amount,spi.net_amount,
                    oi.quantity,oi.unit_price,p.name,p.kind
             FROM seller_payout_items spi
             JOIN order_items oi ON oi.id=spi.order_item_id
             JOIN products p ON p.id=oi.product_id
             WHERE spi.payout_id=? ORDER BY spi.order_item_id`
          ).bind(payoutId).all();
          return respond({ ok: true, payout, items: items.results || [] });
        } catch {
          return respond({ ok: false, error: "database_query_failed" }, 503);
        }
      }
      if (adminPayoutActionMatch && request.method === "POST") {
        if (!env.DB || typeof env.DB.prepare !== "function" || typeof env.DB.batch !== "function") return respond({ ok: false, error: "database_not_configured" }, 503);
        let user;
        try {
          user = await getSessionUser(request, env);
        } catch {
          user = null;
        }
        if (!user) return respond({ ok: false, error: "unauthorized" }, 401);
        if (user.role !== "admin") return respond({ ok: false, error: "forbidden" }, 403);
        const limited = rateLimit(request, "adminPayoutWrite", RATE_LIMITS.adminPayoutWrite, requestId);
        if (limited) return limited;
        if (!requireJsonContentType(request)) return respond({ ok: false, error: "content_type_required" }, 415);
        const parsed = await parseBody(request, 8 * 1024);
        if (parsed.error) return respond({ ok: false, error: parsed.error.code || "invalid_json" }, parsed.error.code === "body_too_large" ? 413 : 400);
        const payoutId = decodeURIComponent(adminPayoutActionMatch[1]);
        const action = adminPayoutActionMatch[2];
        if (!payoutId || payoutId.includes("/") || payoutId.includes("%") || payoutId.length > 80) return respond({ ok: false, error: "invalid_payout_id" }, 400);
        const method = String(parsed.body?.method || "").trim();
        const reference = String(parsed.body?.reference || "").trim();
        const note = String(parsed.body?.note || "").trim();
        if (method.length > 40 || reference.length > 120 || note.length > 500) return respond({ ok: false, error: "invalid_payout_payload" }, 400);
        try {
          const payout = await env.DB.prepare("SELECT id,status FROM seller_payouts WHERE id=? LIMIT 1").bind(payoutId).first();
          if (!payout) return respond({ ok: false, error: "payout_not_found" }, 404);
          if (payout.status !== "pending") return respond({ ok: false, error: "payout_not_pending", status: payout.status }, 409);
          const statements = action === "pay"
            ? [env.DB.prepare(
                `UPDATE seller_payouts SET status='paid',paid_at=CURRENT_TIMESTAMP,
                   method=COALESCE(NULLIF(?,''),method),reference=COALESCE(NULLIF(?,''),reference),note=COALESCE(NULLIF(?,''),note)
                 WHERE id=? AND status='pending'`
              ).bind(method, reference, note, payoutId)]
            : [
                env.DB.prepare("DELETE FROM seller_payout_items WHERE payout_id=?").bind(payoutId),
                env.DB.prepare(
                  "UPDATE seller_payouts SET status='canceled',canceled_at=CURRENT_TIMESTAMP,note=COALESCE(NULLIF(?,''),note) WHERE id=? AND status='pending'"
                ).bind(note, payoutId)
              ];
          const batchResult = await env.DB.batch(statements);
          const changes = Number(batchResult?.[batchResult.length - 1]?.meta?.changes || 0);
          if (changes !== 1) return respond({ ok: false, error: "payout_not_pending" }, 409);
          const updated = await env.DB.prepare("SELECT * FROM seller_payouts WHERE id=?").bind(payoutId).first();
          return respond({ ok: true, payout: updated });
        } catch {
          return respond({ ok: false, error: "database_query_failed" }, 503);
        }
      }
      if (url.pathname === "/api/admin/refunds" && request.method === "GET") {
        if (!env.DB || typeof env.DB.prepare !== "function") return respond({ ok: false, error: "database_not_configured" }, 503);
        let user;
        try {
          user = await getSessionUser(request, env);
        } catch {
          user = null;
        }
        if (!user) return respond({ ok: false, error: "unauthorized" }, 401);
        if (user.role !== "admin") return respond({ ok: false, error: "forbidden" }, 403);
        const limited = rateLimit(request, "adminRefundRead", RATE_LIMITS.adminRefundRead, requestId);
        if (limited) return limited;
        const status = String(url.searchParams.get("status") || "").trim();
        if (status && !["pending", "completed", "canceled", "failed"].includes(status)) return respond({ ok: false, error: "invalid_refund_status" }, 400);
        const limit = Number(url.searchParams.get("limit") || 50);
        const offset = Number(url.searchParams.get("offset") || 0);
        if (!Number.isInteger(limit) || limit < 1 || limit > 100 || !Number.isInteger(offset) || offset < 0 || offset > 10000) return respond({ ok: false, error: "invalid_pagination" }, 400);
        try {
          const rows = await env.DB.prepare(
            `SELECT r.*,o.customer_user_id,u.phone AS customer_phone
             FROM payment_refunds r JOIN orders o ON o.id=r.order_id JOIN users u ON u.id=o.customer_user_id
             WHERE (?='' OR r.status=?) ORDER BY r.created_at DESC,r.id DESC LIMIT ? OFFSET ?`
          ).bind(status, status, limit, offset).all();
          return respond({ ok: true, refunds: rows.results || [], pagination: { limit, offset } });
        } catch {
          return respond({ ok: false, error: "database_query_failed" }, 503);
        }
      }
      if (adminRefundCreateMatch && request.method === "POST") {
        if (!env.DB || typeof env.DB.prepare !== "function" || typeof env.DB.batch !== "function") return respond({ ok: false, error: "database_not_configured" }, 503);
        let user;
        try {
          user = await getSessionUser(request, env);
        } catch {
          user = null;
        }
        if (!user) return respond({ ok: false, error: "unauthorized" }, 401);
        if (user.role !== "admin") return respond({ ok: false, error: "forbidden" }, 403);
        const limited = rateLimit(request, "adminRefundWrite", RATE_LIMITS.adminRefundWrite, requestId);
        if (limited) return limited;
        if (!requireJsonContentType(request)) return respond({ ok: false, error: "content_type_required" }, 415);
        const parsed = await parseBody(request, 8 * 1024);
        if (parsed.error) return respond({ ok: false, error: parsed.error.code || "invalid_json" }, parsed.error.code === "body_too_large" ? 413 : 400);
        const orderId = decodeURIComponent(adminRefundCreateMatch[1]);
        if (!orderId || orderId.includes("/") || orderId.includes("%") || orderId.length > 80) return respond({ ok: false, error: "invalid_order_id" }, 400);
        const reason = String(parsed.body?.reason || "").trim();
        if (reason.length < 3 || reason.length > 300) return respond({ ok: false, error: "invalid_refund_reason" }, 400);
        try {
          const payment = await env.DB.prepare(
            "SELECT id,order_id,amount,status,provider FROM payments WHERE order_id=? LIMIT 1"
          ).bind(orderId).first();
          if (!payment) return respond({ ok: false, error: "payment_not_found" }, 404);
          if (payment.status === "refunded") return respond({ ok: false, error: "payment_already_refunded" }, 409);
          if (payment.status !== "paid") return respond({ ok: false, error: "payment_not_paid" }, 409);
          const amount = parsed.body?.amount === void 0 ? Number(payment.amount) : Number(parsed.body.amount);
          if (!Number.isSafeInteger(amount) || amount <= 0) return respond({ ok: false, error: "invalid_refund_amount" }, 400);
          if (amount !== Number(payment.amount)) return respond({ ok: false, error: "partial_refund_not_supported" }, 400);
          const existing = await env.DB.prepare(
            "SELECT id,status FROM payment_refunds WHERE payment_id=? AND status IN ('pending','completed') LIMIT 1"
          ).bind(payment.id).first();
          if (existing) return respond({ ok: false, error: "refund_already_exists", status: existing.status }, 409);
          const refundId = crypto.randomUUID();
          const provider = String(payment.provider || "mock");
          const instant = provider === "mock";
          const release = await releaseOrderPayoutStatements(env, orderId);
          const statements = [
            env.DB.prepare(
              `INSERT INTO payment_refunds (id,payment_id,order_id,amount,status,reason,provider,provider_ref,requested_by,completed_at)
               VALUES (?,?,?,?,?,?,?,?,?,${instant ? "CURRENT_TIMESTAMP" : "NULL"})`
            ).bind(refundId, payment.id, orderId, amount, instant ? "completed" : "pending", reason, provider, instant ? `mock-${refundId}` : null, user.id)
          ];
          if (instant) {
            statements.push(env.DB.prepare("UPDATE payments SET status='refunded' WHERE id=? AND status='paid'").bind(payment.id));
            statements.push(env.DB.prepare(
              "INSERT INTO payment_status_audit (payment_id,order_id,actor_user_id,from_status,to_status) VALUES (?,?,?,'paid','refunded')"
            ).bind(payment.id, orderId, user.id));
            statements.push(...release);
          }
          const batchResult = await env.DB.batch(statements);
          if (instant && Number(batchResult?.[1]?.meta?.changes || 0) !== 1) {
            await env.DB.prepare("DELETE FROM payment_refunds WHERE id=?").bind(refundId).run();
            return respond({ ok: false, error: "refund_conflict" }, 409);
          }
          const refund = await env.DB.prepare("SELECT * FROM payment_refunds WHERE id=?").bind(refundId).first();
          if (!instant) return respond({ ok: true, manual_required: true, refund, message: "provider_refund_requires_manual_confirmation" }, 202);
          return respond({ ok: true, refund }, 201);
        } catch (error) {
          const message = String(error?.message || "");
          if (message.includes("UNIQUE")) return respond({ ok: false, error: "refund_already_exists" }, 409);
          return respond({ ok: false, error: "database_query_failed" }, 503);
        }
      }
      if (adminRefundMatch && request.method === "GET") {
        if (!env.DB || typeof env.DB.prepare !== "function") return respond({ ok: false, error: "database_not_configured" }, 503);
        let user;
        try {
          user = await getSessionUser(request, env);
        } catch {
          user = null;
        }
        if (!user) return respond({ ok: false, error: "unauthorized" }, 401);
        if (user.role !== "admin") return respond({ ok: false, error: "forbidden" }, 403);
        const limited = rateLimit(request, "adminRefundRead", RATE_LIMITS.adminRefundRead, requestId);
        if (limited) return limited;
        const refundId = decodeURIComponent(adminRefundMatch[1]);
        if (!refundId || refundId.includes("/") || refundId.includes("%") || refundId.length > 80) return respond({ ok: false, error: "invalid_refund_id" }, 400);
        try {
          const refund = await env.DB.prepare(
            `SELECT r.*,o.customer_user_id,u.phone AS customer_phone
             FROM payment_refunds r JOIN orders o ON o.id=r.order_id JOIN users u ON u.id=o.customer_user_id
             WHERE r.id=? LIMIT 1`
          ).bind(refundId).first();
          if (!refund) return respond({ ok: false, error: "refund_not_found" }, 404);
          return respond({ ok: true, refund });
        } catch {
          return respond({ ok: false, error: "database_query_failed" }, 503);
        }
      }
      if (adminRefundActionMatch && request.method === "POST") {
        if (!env.DB || typeof env.DB.prepare !== "function" || typeof env.DB.batch !== "function") return respond({ ok: false, error: "database_not_configured" }, 503);
        let user;
        try {
          user = await getSessionUser(request, env);
        } catch {
          user = null;
        }
        if (!user) return respond({ ok: false, error: "unauthorized" }, 401);
        if (user.role !== "admin") return respond({ ok: false, error: "forbidden" }, 403);
        const limited = rateLimit(request, "adminRefundWrite", RATE_LIMITS.adminRefundWrite, requestId);
        if (limited) return limited;
        if (!requireJsonContentType(request)) return respond({ ok: false, error: "content_type_required" }, 415);
        const parsed = await parseBody(request, 8 * 1024);
        if (parsed.error) return respond({ ok: false, error: parsed.error.code || "invalid_json" }, parsed.error.code === "body_too_large" ? 413 : 400);
        const refundId = decodeURIComponent(adminRefundActionMatch[1]);
        const action = adminRefundActionMatch[2];
        if (!refundId || refundId.includes("/") || refundId.includes("%") || refundId.length > 80) return respond({ ok: false, error: "invalid_refund_id" }, 400);
        const providerRef = String(parsed.body?.provider_ref || "").trim();
        if (providerRef.length > 120) return respond({ ok: false, error: "invalid_provider_ref" }, 400);
        try {
          const refund = await env.DB.prepare("SELECT * FROM payment_refunds WHERE id=? LIMIT 1").bind(refundId).first();
          if (!refund) return respond({ ok: false, error: "refund_not_found" }, 404);
          if (refund.status === "completed" && action === "complete") return respond({ ok: true, refund, replay: true });
          if (refund.status !== "pending") return respond({ ok: false, error: "refund_not_pending", status: refund.status }, 409);
          if (action === "cancel") {
            const result = await env.DB.prepare(
              "UPDATE payment_refunds SET status='canceled',canceled_at=CURRENT_TIMESTAMP WHERE id=? AND status='pending'"
            ).bind(refundId).run();
            if (Number(result?.meta?.changes || 0) !== 1) return respond({ ok: false, error: "refund_not_pending" }, 409);
            const updated = await env.DB.prepare("SELECT * FROM payment_refunds WHERE id=?").bind(refundId).first();
            return respond({ ok: true, refund: updated });
          }
          const release = await releaseOrderPayoutStatements(env, refund.order_id);
          const batchResult = await env.DB.batch([
            env.DB.prepare(
              "UPDATE payment_refunds SET status='completed',provider_ref=COALESCE(NULLIF(?,''),provider_ref),completed_at=CURRENT_TIMESTAMP WHERE id=? AND status='pending'"
            ).bind(providerRef, refundId),
            env.DB.prepare("UPDATE payments SET status='refunded' WHERE id=? AND status='paid'").bind(refund.payment_id),
            env.DB.prepare(
              "INSERT INTO payment_status_audit (payment_id,order_id,actor_user_id,from_status,to_status) VALUES (?,?,?,'paid','refunded')"
            ).bind(refund.payment_id, refund.order_id, user.id),
            ...release
          ]);
          if (Number(batchResult?.[0]?.meta?.changes || 0) !== 1) return respond({ ok: false, error: "refund_not_pending" }, 409);
          if (Number(batchResult?.[1]?.meta?.changes || 0) !== 1) return respond({ ok: false, error: "refund_payment_not_paid" }, 409);
          const updated = await env.DB.prepare("SELECT * FROM payment_refunds WHERE id=?").bind(refundId).first();
          return respond({ ok: true, refund: updated });
        } catch {
          return respond({ ok: false, error: "database_query_failed" }, 503);
        }
      }
      if (url.pathname.startsWith("/api/orders/") && request.method === "POST" && url.pathname.endsWith("/cancel")) {
        if (!env.DB || typeof env.DB.prepare !== "function") return respond({ ok: false, error: "database_not_configured" }, 503);
        let user;
        try {
          user = await getSessionUser(request, env);
        } catch {
          user = null;
        }
        if (!user) return respond({ ok: false, error: "unauthorized" }, 401);
        const orderId = url.pathname.slice("/api/orders/".length, -"/cancel".length);
        if (!orderId || orderId.includes("/") || orderId.includes("%")) return respond({ ok: false, error: "invalid_order_id" }, 400);
        try {
          const order = await env.DB.prepare(
            `SELECT id, total_amount, status, created_at FROM orders WHERE id = ? AND customer_user_id = ? LIMIT 1`
          ).bind(orderId, user.id).first();
          if (!order) return respond({ ok: false, error: "order_not_found" }, 404);
          if (order.status !== "pending") return respond({ ok: false, error: "order_not_cancellable", status: order.status }, 409);
          if (typeof env.DB.batch !== "function") return respond({ ok: false, error: "database_not_configured" }, 503);
          await env.DB.batch([
            env.DB.prepare(`UPDATE orders SET status = 'cancelled' WHERE id = ? AND customer_user_id = ? AND status = 'pending'`).bind(orderId, user.id),
            env.DB.prepare(
              "INSERT INTO order_status_audit (order_id, actor_user_id, from_status, to_status) VALUES (?, ?, ?, ?)"
            ).bind(orderId, user.id, "pending", "cancelled")
          ]);
          const updated = await env.DB.prepare(
            `SELECT id, total_amount, status, created_at FROM orders WHERE id = ? AND customer_user_id = ? LIMIT 1`
          ).bind(orderId, user.id).first();
          if (!updated || updated.status !== "cancelled") return respond({ ok: false, error: "order_not_cancellable" }, 409);
          return respond({ ok: true, order: updated });
        } catch (error) {
          const message = String(error?.message || "");
          if (message.includes("invalid_order_status_transition")) return respond({ ok: false, error: "order_status_transition_invalid" }, 409);
          return respond({ ok: false, error: "database_query_failed" }, 503);
        }
      }
      if (url.pathname.startsWith("/api/orders/") && request.method === "GET") {
        if (!env.DB || typeof env.DB.prepare !== "function") return respond({ ok: false, error: "database_not_configured" }, 503);
        let user;
        try {
          user = await getSessionUser(request, env);
        } catch {
          user = null;
        }
        if (!user) return respond({ ok: false, error: "unauthorized" }, 401);
        let orderId = "";
        try {
          orderId = decodeURIComponent(url.pathname.slice("/api/orders/".length));
        } catch {
          return respond({ ok: false, error: "invalid_order_id" }, 400);
        }
        if (!orderId || orderId.includes("/")) return respond({ ok: false, error: "invalid_order_id" }, 400);
        try {
          const order = await env.DB.prepare(
            `SELECT id, total_amount, status, created_at, delivery_code_hash, coupon_code, discount_total,
                     COALESCE((SELECT p.status FROM payments p WHERE p.order_id = orders.id LIMIT 1), 'unpaid') AS payment_status FROM orders WHERE id = ? AND customer_user_id = ? LIMIT 1`
          ).bind(orderId, user.id).first();
          if (!order) return respond({ ok: false, error: "order_not_found" }, 404);
          const result = await env.DB.prepare(
            `SELECT oi.product_id, p.name, oi.quantity, oi.unit_price,
                  CASE WHEN f.order_item_id IS NULL THEN 0 ELSE 1 END AS delivered,
                  f.delivered_at
           FROM order_items oi JOIN products p ON p.id = oi.product_id
           LEFT JOIN order_item_fulfillments f ON f.order_item_id = oi.id
           WHERE oi.order_id = ? ORDER BY oi.id`
          ).bind(orderId).all();
          return respond({ ok: true, order: { id: order.id, total_amount: order.total_amount, discount_total: order.discount_total, coupon_code: order.coupon_code, status: order.status, created_at: order.created_at, delivery_code: order.status === "approved" && order.payment_status === "paid" && order.delivery_code_hash ? await makeDeliveryCode(env, order.id) : null, items: result.results || [] } });
        } catch {
          return respond({ ok: false, error: "database_query_failed" }, 503);
        }
      }
      const productQuestionsPath = url.pathname.startsWith("/api/products/") && url.pathname.endsWith("/questions") && url.pathname.length > "/api/products/".length + "/questions".length;
      if (productQuestionsPath && request.method === "OPTIONS") {
        return corsPreflight(request, env, "GET, POST, OPTIONS", "Content-Type, Authorization", requestId);
      }
      if (productQuestionsPath && (request.method === "GET" || request.method === "HEAD")) {
        if (!env.DB || typeof env.DB.prepare !== "function") return respond({ ok: false, error: "database_not_configured" }, 503);
        let productId = "";
        try {
          productId = decodeURIComponent(url.pathname.slice("/api/products/".length, -"/questions".length));
        } catch {
          return respond({ ok: false, error: "invalid_product_id" }, 400);
        }
        if (!productId || productId.includes("/") || productId.length > 128) return respond({ ok: false, error: "invalid_product_id" }, 400);
        const rawLimit = Number(url.searchParams.get("limit") || 20);
        const offset = Number(url.searchParams.get("offset") || 0);
        if (!Number.isInteger(rawLimit) || rawLimit < 1 || rawLimit > 50 || !Number.isInteger(offset) || offset < 0 || offset > 1e6) return respond({ ok: false, error: "invalid_pagination" }, 400);
        try {
          const product = await env.DB.prepare(
            `SELECT p.id,p.name FROM products p
           JOIN seller_applications sa ON sa.user_id=p.seller_user_id AND sa.status='approved'
           JOIN users u ON u.id=p.seller_user_id AND (u.role='seller' OR u.shop_enabled=1) AND u.status='active'
           WHERE p.id=? AND p.status='active' LIMIT 1`
          ).bind(productId).first();
          if (!product) return respond({ ok: false, error: "product_not_found" }, 404);
          const result = await env.DB.prepare(
            `SELECT id,body,seller_reply,seller_reply_at,created_at FROM product_questions
           WHERE product_id=? AND status='published' ORDER BY created_at DESC,id DESC LIMIT ? OFFSET ?`
          ).bind(productId, rawLimit + 1, offset).all();
          const rows = result.results || [];
          const summary = await env.DB.prepare(
            `SELECT COUNT(*) AS count,SUM(CASE WHEN seller_reply IS NOT NULL AND seller_reply<>'' THEN 1 ELSE 0 END) AS answered
           FROM product_questions WHERE product_id=? AND status='published'`
          ).bind(productId).first();
          const responseBody = {
            ok: true,
            product_id: productId,
            product_name: product.name || "",
            questions: rows.slice(0, rawLimit).map((row) => ({
              id: row.id,
              body: String(row.body || ""),
              reply: String(row.seller_reply || ""),
              reply_at: row.seller_reply_at || "",
              created_at: row.created_at || ""
            })),
            summary: { count: Number(summary?.count || 0), answered: Number(summary?.answered || 0) },
            pagination: { limit: rawLimit, offset, has_more: rows.length > rawLimit, next_offset: rows.length > rawLimit ? offset + rawLimit : null }
          };
          const cacheHeaders = { "Cache-Control": "no-store" };
          if (request.method === "HEAD") return new Response(null, { status: 200, headers: corsHeaders(request, env, { "X-Request-ID": requestId, ...cacheHeaders }) });
          return respond(responseBody, 200, cacheHeaders);
        } catch {
          return respond({ ok: false, error: "database_query_failed" }, 503);
        }
      }
      if (productQuestionsPath && request.method === "POST") {
        if (!env.DB || typeof env.DB.prepare !== "function") return respond({ ok: false, error: "database_not_configured" }, 503);
        const limited = rateLimit(request, "productQuestion", RATE_LIMITS.productQuestion, requestId);
        if (limited) return limited;
        if (!requireJsonContentType(request)) return respond({ ok: false, error: "content_type_required" }, 415);
        let user;
        try {
          user = await getSessionUser(request, env);
        } catch {
          user = null;
        }
        if (!user) return respond({ ok: false, error: "unauthorized" }, 401);
        let productId = "";
        try {
          productId = decodeURIComponent(url.pathname.slice("/api/products/".length, -"/questions".length));
        } catch {
          return respond({ ok: false, error: "invalid_product_id" }, 400);
        }
        if (!productId || productId.includes("/") || productId.length > 128) return respond({ ok: false, error: "invalid_product_id" }, 400);
        const parsed = await parseBody(request, 2 * 1024);
        if (parsed.error) return respond({ ok: false, error: parsed.error.code || "invalid_json" }, parsed.error.code === "body_too_large" ? 413 : 400);
        const body = String(parsed.body?.body || "").trim();
        if (body.length < 5 || body.length > 500) return respond({ ok: false, error: "invalid_question_body" }, 400);
        try {
          const product = await env.DB.prepare(
            `SELECT p.id,p.seller_user_id FROM products p
           JOIN seller_applications sa ON sa.user_id=p.seller_user_id AND sa.status='approved'
           JOIN users u ON u.id=p.seller_user_id AND (u.role='seller' OR u.shop_enabled=1) AND u.status='active'
           WHERE p.id=? AND p.status='active' LIMIT 1`
          ).bind(productId).first();
          if (!product) return respond({ ok: false, error: "product_not_found" }, 404);
          if (product.seller_user_id === user.id) return respond({ ok: false, error: "cannot_ask_own_product" }, 403);
          const questionId = crypto.randomUUID();
          await env.DB.prepare("INSERT INTO product_questions (id,product_id,customer_user_id,body) VALUES (?,?,?,?)").bind(questionId, productId, user.id, body).run();
          return respond({ ok: true, question: { id: questionId, body, status: "published" } }, 201);
        } catch {
          return respond({ ok: false, error: "database_query_failed" }, 503);
        }
      }
      if (productQuestionsPath) return methodNotAllowed("GET, POST, OPTIONS");
      if ((url.pathname === "/api/products" || url.pathname.startsWith("/api/products/")) && request.method === "OPTIONS") {
        return corsPreflight(request, env, "GET, OPTIONS", "Content-Type", requestId);
      }
      const shopReviewReportMatch = url.pathname.match(/^\/api\/shops\/([^/]+)\/reviews\/([^/]+)\/reports$/);
      if (shopReviewReportMatch && request.method === "OPTIONS") {
        return corsPreflight(request, env, "POST, OPTIONS", "Content-Type, Authorization", requestId);
      }
      if (shopReviewReportMatch && request.method === "POST") {
        if (!env.DB || typeof env.DB.prepare !== "function") return respond({ ok: false, error: "database_not_configured" }, 503);
        const limited = rateLimit(request, "shopReviewReport", RATE_LIMITS.shopReviewReport, requestId);
        if (limited) return limited;
        let user;
        try {
          user = await getSessionUser(request, env);
        } catch {
          user = null;
        }
        if (!user) return respond({ ok: false, error: "unauthorized" }, 401);
        if (!["customer", "seller"].includes(user.role)) return respond({ ok: false, error: "forbidden" }, 403);
        if (!requireJsonContentType(request)) return respond({ ok: false, error: "content_type_required" }, 415);
        let shopId = "", reviewId = "";
        try {
          shopId = decodeURIComponent(shopReviewReportMatch[1]);
          reviewId = decodeURIComponent(shopReviewReportMatch[2]);
        } catch {
          return respond({ ok: false, error: "review_not_found" }, 404);
        }
        if (!shopId || shopId.includes("/") || shopId.length > 128 || !reviewId || reviewId.includes("/") || reviewId.length > 128) return respond({ ok: false, error: "review_not_found" }, 404);
        const parsed = await parseBody(request, 2 * 1024);
        if (parsed.error) return respond({ ok: false, error: parsed.error.code || "invalid_json" }, parsed.error.code === "body_too_large" ? 413 : 400);
        const reason = String(parsed.body?.reason || "").trim();
        if (!["fake", "fraud", "spam", "abuse", "other"].includes(reason)) return respond({ ok: false, error: "invalid_report_reason" }, 400);
        const note = String(parsed.body?.note || "").trim();
        if (note.length > 500 || utf8ByteLength(note) > 500) return respond({ ok: false, error: "invalid_report_note" }, 400);
        try {
          const review = await env.DB.prepare(
            "SELECT r.id,r.shop_id,r.customer_user_id FROM shop_reviews r JOIN seller_applications sa ON sa.id=r.shop_id AND sa.status='approved' JOIN users u ON u.id=sa.user_id AND (u.role='seller' OR u.shop_enabled=1) AND u.status='active' WHERE r.id=? AND r.shop_id=? AND r.status='published' LIMIT 1"
          ).bind(reviewId, shopId).first();
          if (!review) return respond({ ok: false, error: "review_not_found" }, 404);
          if (review.customer_user_id === user.id) return respond({ ok: false, error: "cannot_report_own_review" }, 400);
          const reportId = crypto.randomUUID();
          await env.DB.prepare(
            "INSERT INTO shop_review_reports (id,review_id,shop_id,reporter_user_id,reason,note) VALUES (?,?,?,?,?,?)"
          ).bind(reportId, review.id, review.shop_id, user.id, reason, note || null).run();
          return respond({ ok: true, report: { id: reportId, status: "open" } }, 201, { "Cache-Control": "private, no-store" });
        } catch (error) {
          if (/UNIQUE constraint failed/i.test(String(error))) return respond({ ok: false, error: "already_reported" }, 409);
          return respond({ ok: false, error: "database_query_failed" }, 503);
        }
      }
      if (shopReviewReportMatch) return methodNotAllowed("POST, OPTIONS");
      const shopReportsPath = url.pathname.startsWith("/api/shops/") && url.pathname.endsWith("/reports");
      if (shopReportsPath && request.method === "OPTIONS") {
        return corsPreflight(request, env, "POST, OPTIONS", "Content-Type, Authorization", requestId);
      }
      if (shopReportsPath && request.method === "POST") {
        if (!env.DB || typeof env.DB.prepare !== "function") return respond({ ok: false, error: "database_not_configured" }, 503);
        const limited = rateLimit(request, "shopReport", RATE_LIMITS.shopReport, requestId);
        if (limited) return limited;
        if (!requireJsonContentType(request)) return respond({ ok: false, error: "content_type_required" }, 415);
        let user;
        try {
          user = await getSessionUser(request, env);
        } catch {
          user = null;
        }
        if (!user) return respond({ ok: false, error: "unauthorized" }, 401);
        let shopId = "";
        try {
          shopId = decodeURIComponent(url.pathname.slice("/api/shops/".length, -"/reports".length));
        } catch {
          return respond({ ok: false, error: "invalid_shop_id" }, 400);
        }
        if (!shopId || shopId.includes("/") || shopId.length > 128) return respond({ ok: false, error: "invalid_shop_id" }, 400);
        const parsed = await parseBody(request, 2 * 1024);
        if (parsed.error) return respond({ ok: false, error: parsed.error.code || "invalid_json" }, parsed.error.code === "body_too_large" ? 413 : 400);
        const reason = String(parsed.body?.reason || "").trim();
        if (!["fake", "fraud", "spam", "abuse", "other"].includes(reason)) return respond({ ok: false, error: "invalid_report_reason" }, 400);
        const note = String(parsed.body?.note || "").trim();
        if (note.length > 500) return respond({ ok: false, error: "invalid_report_note" }, 400);
        try {
          const shop = await env.DB.prepare(
            "SELECT sa.id,sa.user_id FROM seller_applications sa JOIN users u ON u.id=sa.user_id AND (u.role='seller' OR u.shop_enabled=1) AND u.status='active' WHERE sa.id=? AND sa.status='approved' LIMIT 1"
          ).bind(shopId).first();
          if (!shop) return respond({ ok: false, error: "shop_not_found" }, 404);
          if (shop.user_id === user.id) return respond({ ok: false, error: "cannot_report_own_shop" }, 403);
          const existing = await env.DB.prepare("SELECT 1 AS x FROM shop_reports WHERE shop_id=? AND reporter_user_id=? AND status='open' LIMIT 1").bind(shopId, user.id).first();
          if (existing) return respond({ ok: false, error: "already_reported" }, 409);
          const reportId = crypto.randomUUID();
          await env.DB.prepare("INSERT INTO shop_reports (id,shop_id,reporter_user_id,reason,note) VALUES (?,?,?,?,?)").bind(reportId, shopId, user.id, reason, note || null).run();
          return respond({ ok: true, report: { id: reportId, status: "open" } }, 201);
        } catch (error) {
          if (/UNIQUE constraint failed/i.test(String(error))) return respond({ ok: false, error: "already_reported" }, 409);
          return respond({ ok: false, error: "database_query_failed" }, 503);
        }
      }
      if (shopReportsPath) return methodNotAllowed("POST, OPTIONS");
      const shopChatReportMatch = url.pathname.match(/^\/api\/shop-chat\/messages\/([^/]+)\/reports$/);
      if (shopChatReportMatch && request.method === "OPTIONS") {
        return corsPreflight(request, env, "POST, OPTIONS", "Content-Type, Authorization", requestId);
      }
      if (shopChatReportMatch && request.method === "POST") {
        const user = await getSessionUser(request, env);
        if (!user) return respond({ ok: false, error: "unauthorized" }, 401);
        if (user.role !== "customer" && !canManageShop(user)) return respond({ ok: false, error: "forbidden" }, 403);
        const limited = rateLimit(request, "shopChatReport", RATE_LIMITS.shopChatReport, requestId);
        if (limited) return limited;
        if (!requireJsonContentType(request)) return respond({ ok: false, error: "content_type_required" }, 415);
        let messageId = "";
        try {
          messageId = decodeURIComponent(shopChatReportMatch[1]);
        } catch {
          return respond({ ok: false, error: "invalid_message_id" }, 400);
        }
        if (!messageId || messageId.includes("/") || messageId.length > 128) return respond({ ok: false, error: "invalid_message_id" }, 400);
        const parsed = await parseBody(request, 2 * 1024);
        if (parsed.error) return respond({ ok: false, error: parsed.error.code || "invalid_json" }, parsed.error.code === "body_too_large" ? 413 : 400);
        const reason = String(parsed.body?.reason || "").trim();
        if (!["fake", "fraud", "spam", "abuse", "other"].includes(reason)) return respond({ ok: false, error: "invalid_report_reason" }, 400);
        const note = String(parsed.body?.note || "").trim();
        if (note.length > 500 || utf8ByteLength(note) > 500) return respond({ ok: false, error: "invalid_report_note" }, 400);
        try {
          const message = await env.DB.prepare(
            "SELECT m.id,m.shop_id,m.customer_user_id,m.sender_user_id,m.hidden_at,m.deleted_at,sa.user_id AS seller_user_id FROM shop_messages m JOIN seller_applications sa ON sa.id=m.shop_id WHERE m.id=? LIMIT 1"
          ).bind(messageId).first();
          if (!message || message.hidden_at || message.deleted_at) return respond({ ok: false, error: "message_not_found" }, 404);
          const participant = message.customer_user_id === user.id || message.seller_user_id === user.id;
          if (!participant) return respond({ ok: false, error: "message_not_found" }, 404);
          if (message.sender_user_id === user.id) return respond({ ok: false, error: "cannot_report_own_message" }, 400);
          const reportId = crypto.randomUUID();
          await env.DB.prepare(
            "INSERT INTO shop_chat_reports (id,shop_id,customer_user_id,message_id,reporter_user_id,reason,note) VALUES (?,?,?,?,?,?,?)"
          ).bind(reportId, message.shop_id, message.customer_user_id, message.id, user.id, reason, note || null).run();
          return respond({ ok: true, report: { id: reportId, status: "open" } }, 201, { "Cache-Control": "private, no-store" });
        } catch (error) {
          if (/UNIQUE constraint failed/i.test(String(error))) return respond({ ok: false, error: "already_reported" }, 409);
          return respond({ ok: false, error: "database_query_failed" }, 503);
        }
      }
      if (shopChatReportMatch) return methodNotAllowed("POST, OPTIONS");
      const shopChatMediaMatch = url.pathname.match(/^\/api\/shops\/([^/]+)\/chat\/media\/([^/]+)$/);
      if (shopChatMediaMatch && request.method === "OPTIONS") {
        return corsPreflight(request, env, "GET, OPTIONS", "Content-Type, Authorization", requestId);
      }
      if (shopChatMediaMatch && request.method === "GET") {
        const user = await getSessionUser(request, env);
        if (!user) return respond({ ok: false, error: "unauthorized" }, 401);
        if (user.role !== "customer") return respond({ ok: false, error: "customer_only" }, 403);
        const limited = rateLimit(request, "shopChatRead", RATE_LIMITS.shopChatRead, requestId);
        if (limited) return limited;
        let shopId = "", messageId = "";
        try {
          shopId = decodeURIComponent(shopChatMediaMatch[1]);
          messageId = decodeURIComponent(shopChatMediaMatch[2]);
        } catch {
          return respond({ ok: false, error: "media_not_found" }, 404);
        }
        try {
          const row = await env.DB.prepare(
            "SELECT m.id,m.media_key,m.media_mime,sa.user_id AS seller_user_id FROM shop_messages m JOIN seller_applications sa ON sa.id=m.shop_id AND sa.status='approved' WHERE m.id=? AND m.shop_id=? AND m.customer_user_id=? AND m.hidden_at IS NULL AND m.deleted_at IS NULL AND m.rowid > COALESCE((SELECT c.cleared_seq FROM shop_chat_clears c WHERE c.user_id=? AND c.shop_id=? AND c.customer_user_id=?),0) LIMIT 1"
          ).bind(messageId, shopId, user.id, user.id, shopId, user.id).first();
          if (!row || !row.media_key) return respond({ ok: false, error: "media_not_found" }, 404);
          if (await blockEdgeExists(env.DB, user.id, row.seller_user_id)) return respond({ ok: false, error: "media_not_found" }, 404);
          const mediaStore = socialMediaStore(env);
          if (!mediaStore) return respond({ ok: false, error: "social_media_storage_unavailable" }, 503);
          const object = await mediaStore.get(row.media_key);
          if (!object) return respond({ ok: false, error: "media_not_found" }, 404);
          const mime = ["image/jpeg", "image/png", "image/webp"].includes(row.media_mime) ? row.media_mime : "application/octet-stream";
          return new Response(object.body, { status: 200, headers: corsHeaders(request, env, {
            "Content-Type": mime,
            "Content-Disposition": "inline",
            "Cache-Control": "private, no-store",
            "X-Content-Type-Options": "nosniff",
            "X-Request-ID": requestId
          }) });
        } catch {
          return respond({ ok: false, error: "media_read_failed" }, 503);
        }
      }
      if (shopChatMediaMatch) return methodNotAllowed("GET, OPTIONS");
      const shopChatMessageMatch = url.pathname.match(/^\/api\/shops\/([^/]+)\/chat\/messages\/([^/]+)$/);
      if (shopChatMessageMatch && request.method === "OPTIONS") {
        return corsPreflight(request, env, "PATCH, DELETE, OPTIONS", "Content-Type, Authorization", requestId);
      }
      if (shopChatMessageMatch && request.method === "DELETE") {
        if (!env.DB || typeof env.DB.prepare !== "function") return respond({ ok: false, error: "database_not_configured" }, 503);
        const limited = rateLimit(request, "shopChatDelete", RATE_LIMITS.shopChatDelete, requestId);
        if (limited) return limited;
        const user = await getSessionUser(request, env);
        if (!user) return respond({ ok: false, error: "unauthorized" }, 401);
        if (user.role !== "customer") return respond({ ok: false, error: "customer_only" }, 403);
        let shopId = "", messageId = "";
        try {
          shopId = decodeURIComponent(shopChatMessageMatch[1]);
          messageId = decodeURIComponent(shopChatMessageMatch[2]);
        } catch {
          return respond({ ok: false, error: "message_not_found" }, 404);
        }
        if (!shopId || shopId.includes("/") || shopId.length > 128 || !messageId || messageId.includes("/") || messageId.length > 128) return respond({ ok: false, error: "message_not_found" }, 404);
        try {
          const shop = await env.DB.prepare(
            "SELECT sa.id,sa.user_id FROM seller_applications sa JOIN users u ON u.id=sa.user_id AND (u.role='seller' OR u.shop_enabled=1) AND u.status='active' WHERE sa.id=? AND sa.status='approved' LIMIT 1"
          ).bind(shopId).first();
          if (!shop) return respond({ ok: false, error: "shop_not_found" }, 404);
          if (await blockEdgeExists(env.DB, user.id, shop.user_id)) return respond({ ok: false, error: "conversation_not_found" }, 404);
          const row = await env.DB.prepare(
            "SELECT id FROM shop_messages WHERE id=? AND shop_id=? AND customer_user_id=? AND sender_user_id=? AND hidden_at IS NULL AND deleted_at IS NULL AND rowid > COALESCE((SELECT c.cleared_seq FROM shop_chat_clears c WHERE c.user_id=? AND c.shop_id=? AND c.customer_user_id=?),0) LIMIT 1"
          ).bind(messageId, shopId, user.id, user.id, user.id, shopId, user.id).first();
          if (!row) return respond({ ok: false, error: "message_not_found" }, 404);
          await env.DB.prepare("UPDATE shop_messages SET deleted_at=CURRENT_TIMESTAMP WHERE id=? AND hidden_at IS NULL AND deleted_at IS NULL").bind(messageId).run();
          const saved = await env.DB.prepare(
            "SELECT m.id,m.sender_user_id,m.body,(m.media_key IS NOT NULL) AS has_media,(m.lat IS NOT NULL) AS has_location,m.lat,m.lng,m.is_auto_reply,m.edited_at,m.deleted_at,m.read_at,m.created_at,m.reply_to_id,rp.body AS reply_body,rp.sender_user_id AS reply_sender_user_id,(rp.media_key IS NOT NULL) AS reply_has_media,(rp.lat IS NOT NULL) AS reply_has_location FROM shop_messages m LEFT JOIN shop_messages rp ON rp.id=m.reply_to_id AND rp.hidden_at IS NULL AND rp.deleted_at IS NULL WHERE m.id=? LIMIT 1"
          ).bind(messageId).first();
          return respond({ ok: true, deleted: true, message: saved ? shopChatMessageView(saved, user.id) : null }, 200, { "Cache-Control": "private, no-store" });
        } catch {
          return respond({ ok: false, error: "database_query_failed" }, 503);
        }
      }
      if (shopChatMessageMatch && request.method === "PATCH") {
        if (!env.DB || typeof env.DB.prepare !== "function") return respond({ ok: false, error: "database_not_configured" }, 503);
        const limited = rateLimit(request, "shopChatEdit", RATE_LIMITS.shopChatEdit, requestId);
        if (limited) return limited;
        const user = await getSessionUser(request, env);
        if (!user) return respond({ ok: false, error: "unauthorized" }, 401);
        if (user.role !== "customer") return respond({ ok: false, error: "customer_only" }, 403);
        let shopId = "", messageId = "";
        try {
          shopId = decodeURIComponent(shopChatMessageMatch[1]);
          messageId = decodeURIComponent(shopChatMessageMatch[2]);
        } catch {
          return respond({ ok: false, error: "message_not_found" }, 404);
        }
        if (!shopId || shopId.includes("/") || shopId.length > 128 || !messageId || messageId.includes("/") || messageId.length > 128) return respond({ ok: false, error: "message_not_found" }, 404);
        if (!requireJsonContentType(request)) return respond({ ok: false, error: "content_type_required" }, 415);
        const parsed = await parseBody(request, 8 * 1024);
        if (parsed.error) return respond({ ok: false, error: parsed.error.code || "invalid_json" }, parsed.error.code === "body_too_large" ? 413 : 400);
        const body = String(parsed.body?.body || "").trim();
        if (utf8ByteLength(body) > 2e3) return respond({ ok: false, error: "invalid_message" }, 400);
        try {
          const shop = await env.DB.prepare(
            "SELECT sa.id,sa.user_id FROM seller_applications sa JOIN users u ON u.id=sa.user_id AND (u.role='seller' OR u.shop_enabled=1) AND u.status='active' WHERE sa.id=? AND sa.status='approved' LIMIT 1"
          ).bind(shopId).first();
          if (!shop) return respond({ ok: false, error: "shop_not_found" }, 404);
          if (await blockEdgeExists(env.DB, user.id, shop.user_id)) return respond({ ok: false, error: "conversation_not_found" }, 404);
          const row = await env.DB.prepare(
            "SELECT id,media_key,lat FROM shop_messages WHERE id=? AND shop_id=? AND customer_user_id=? AND sender_user_id=? AND hidden_at IS NULL AND deleted_at IS NULL AND rowid > COALESCE((SELECT c.cleared_seq FROM shop_chat_clears c WHERE c.user_id=? AND c.shop_id=? AND c.customer_user_id=?),0) LIMIT 1"
          ).bind(messageId, shopId, user.id, user.id, user.id, shopId, user.id).first();
          if (!row) return respond({ ok: false, error: "message_not_found" }, 404);
          if (!body && !row.media_key && row.lat == null) return respond({ ok: false, error: "invalid_message" }, 400);
          await env.DB.prepare("UPDATE shop_messages SET body=?,edited_at=CURRENT_TIMESTAMP WHERE id=? AND hidden_at IS NULL AND deleted_at IS NULL").bind(body, messageId).run();
          const saved = await env.DB.prepare(
            "SELECT m.id,m.sender_user_id,m.body,(m.media_key IS NOT NULL) AS has_media,(m.lat IS NOT NULL) AS has_location,m.lat,m.lng,m.is_auto_reply,m.edited_at,m.deleted_at,m.read_at,m.created_at,m.reply_to_id,rp.body AS reply_body,rp.sender_user_id AS reply_sender_user_id,(rp.media_key IS NOT NULL) AS reply_has_media,(rp.lat IS NOT NULL) AS reply_has_location FROM shop_messages m LEFT JOIN shop_messages rp ON rp.id=m.reply_to_id AND rp.hidden_at IS NULL AND rp.deleted_at IS NULL WHERE m.id=? LIMIT 1"
          ).bind(messageId).first();
          return respond({ ok: true, message: saved ? shopChatMessageView(saved, user.id) : null }, 200, { "Cache-Control": "private, no-store" });
        } catch {
          return respond({ ok: false, error: "database_query_failed" }, 503);
        }
      }
      if (shopChatMessageMatch) return methodNotAllowed("PATCH, DELETE, OPTIONS");
      const shopChatMatch = url.pathname.match(/^\/api\/shops\/([^/]+)\/chat$/);
      if (shopChatMatch && request.method === "OPTIONS") {
        return corsPreflight(request, env, "GET, POST, DELETE, OPTIONS", "Content-Type, Authorization", requestId);
      }
      if (shopChatMatch && (request.method === "GET" || request.method === "POST" || request.method === "DELETE")) {
        if (!env.DB || typeof env.DB.prepare !== "function") return respond({ ok: false, error: "database_not_configured" }, 503);
        const limited = rateLimit(request, request.method === "GET" ? "shopChatRead" : request.method === "DELETE" ? "shopChatClear" : "shopChatWrite", request.method === "GET" ? RATE_LIMITS.shopChatRead : request.method === "DELETE" ? RATE_LIMITS.shopChatClear : RATE_LIMITS.shopChatWrite, requestId);
        if (limited) return limited;
        const user = await getSessionUser(request, env);
        if (!user) return respond({ ok: false, error: "unauthorized" }, 401);
        if (user.role !== "customer") return respond({ ok: false, error: "customer_only" }, 403);
        let shopId = "";
        try {
          shopId = decodeURIComponent(shopChatMatch[1]);
        } catch {
          return respond({ ok: false, error: "invalid_shop_id" }, 400);
        }
        if (!shopId || shopId.includes("/") || shopId.length > 128) return respond({ ok: false, error: "invalid_shop_id" }, 400);
        try {
          const shop = await env.DB.prepare(
            "SELECT sa.id,sa.shop_name,sa.user_id,sa.open_time,sa.close_time,sa.auto_reply_enabled,sa.auto_reply_text FROM seller_applications sa JOIN users u ON u.id=sa.user_id AND (u.role='seller' OR u.shop_enabled=1) AND u.status='active' WHERE sa.id=? AND sa.status='approved' LIMIT 1"
          ).bind(shopId).first();
          if (!shop) return respond({ ok: false, error: "shop_not_found" }, 404);
          if (shop.user_id === user.id) return respond({ ok: false, error: "shop_owner_cannot_chat" }, 403);
          if (await blockEdgeExists(env.DB, user.id, shop.user_id)) return respond({ ok: false, error: "conversation_not_found" }, 404);
          if (request.method === "DELETE") {
            const last = await env.DB.prepare("SELECT COALESCE(MAX(rowid),0) AS seq FROM shop_messages WHERE shop_id=? AND customer_user_id=?").bind(shopId, user.id).first();
            const seq = Number(last?.seq || 0);
            await env.DB.prepare("INSERT INTO shop_chat_clears (user_id,shop_id,customer_user_id,cleared_seq,cleared_at) VALUES (?,?,?,?,CURRENT_TIMESTAMP) ON CONFLICT(user_id,shop_id,customer_user_id) DO UPDATE SET cleared_seq=excluded.cleared_seq,cleared_at=CURRENT_TIMESTAMP").bind(user.id, shopId, user.id, seq).run();
            return respond({ ok: true, cleared: true, cleared_seq: seq }, 200, { "Cache-Control": "private, no-store" });
          }
          if (request.method === "GET") {
            const limit = Number(url.searchParams.get("limit") || 50);
            const cursor = parseSocialCursor(url.searchParams.get("before"));
            if (!Number.isInteger(limit) || limit < 1 || limit > 100 || !cursor) return respond({ ok: false, error: "invalid_pagination" }, 400);
            const q = String(url.searchParams.get("q") || "").trim();
            if (utf8ByteLength(q) > 80) return respond({ ok: false, error: "invalid_search_query" }, 400);
            const pattern = "%" + q.replace(/[\\%_]/g, (ch) => "\\" + ch) + "%";
            const rows = await env.DB.prepare(
              "SELECT m.id,m.sender_user_id,m.body,(m.media_key IS NOT NULL) AS has_media,(m.lat IS NOT NULL) AS has_location,m.lat,m.lng,m.is_auto_reply,m.edited_at,m.deleted_at,m.read_at,m.created_at,m.rowid AS seq,m.reply_to_id,rp.body AS reply_body,rp.sender_user_id AS reply_sender_user_id,(rp.media_key IS NOT NULL) AS reply_has_media,(rp.lat IS NOT NULL) AS reply_has_location FROM shop_messages m LEFT JOIN shop_messages rp ON rp.id=m.reply_to_id AND rp.hidden_at IS NULL AND rp.deleted_at IS NULL WHERE m.shop_id=? AND m.customer_user_id=? AND m.hidden_at IS NULL AND m.rowid > COALESCE((SELECT c.cleared_seq FROM shop_chat_clears c WHERE c.user_id=? AND c.shop_id=? AND c.customer_user_id=?),0) AND (?='' OR (m.deleted_at IS NULL AND m.body LIKE ? ESCAPE '\\')) AND (?='' OR m.created_at<? OR (m.created_at=? AND m.rowid<?)) ORDER BY m.created_at DESC,m.rowid DESC LIMIT ?"
            ).bind(shopId, user.id, user.id, shopId, user.id, q, pattern, cursor.createdAt, cursor.createdAt, cursor.createdAt, cursor.id, limit + 1).all();
            const page = (rows.results || []).slice(0, limit);
            const hasMore = (rows.results || []).length > limit;
            const oldest = page[page.length - 1];
            await env.DB.prepare(
              "UPDATE shop_messages SET read_at=CURRENT_TIMESTAMP WHERE shop_id=? AND customer_user_id=? AND sender_user_id<>? AND read_at IS NULL"
            ).bind(shopId, user.id, user.id).run();
            return respond({
              ok: true,
              shop: { id: shop.id, name: shop.shop_name || "\u0641\u0631\u0648\u0634\u06AF\u0627\u0647" },
              messages: page.slice().reverse().map((row) => shopChatMessageView(row, user.id)),
              query: q,
              pagination: { limit, has_more: hasMore, next_cursor: hasMore && oldest ? `${oldest.created_at}|${oldest.seq}` : null }
            }, 200, { "Cache-Control": "private, no-store" });
          }
          const contentType = String(request.headers.get("Content-Type") || "").toLowerCase();
          let body = "", mediaBytes = null, mediaMime = null, mediaSize = 0, lat = null, lng = null, locationSet = false, replyToId = null;
          if (contentType.startsWith("multipart/form-data")) {
            const limitedMedia = rateLimit(request, "shopChatMedia", RATE_LIMITS.shopChatMedia, requestId);
            if (limitedMedia) return limitedMedia;
            if (Number(request.headers.get("Content-Length") || 0) > 6 * 1024 * 1024) return respond({ ok: false, error: "body_too_large" }, 413);
            let form;
            try {
              form = await request.formData();
            } catch {
              return respond({ ok: false, error: "invalid_media_form" }, 400);
            }
            body = String(form.get("body") || "").trim();
            const file = form.get("media");
            if (file && typeof file !== "string" && typeof file.arrayBuffer === "function" && file.size > 0) {
              if (file.size > 5 * 1024 * 1024) return respond({ ok: false, error: "message_media_too_large" }, 400);
              mediaMime = String(file.type || "").toLowerCase();
              if (!["image/jpeg", "image/png", "image/webp"].includes(mediaMime)) return respond({ ok: false, error: "unsupported_message_media" }, 400);
              mediaBytes = new Uint8Array(await file.arrayBuffer());
              const signatureOk = mediaMime === "image/jpeg" ? mediaBytes[0] === 255 && mediaBytes[1] === 216 && mediaBytes[2] === 255 : mediaMime === "image/png" ? mediaBytes[0] === 137 && mediaBytes[1] === 80 && mediaBytes[2] === 78 && mediaBytes[3] === 71 : String.fromCharCode(...mediaBytes.slice(0, 4)) === "RIFF" && String.fromCharCode(...mediaBytes.slice(8, 12)) === "WEBP";
              if (!signatureOk) return respond({ ok: false, error: "invalid_media_content" }, 400);
              mediaSize = file.size;
            }
            const formLat = form.has("lat") ? form.get("lat") : void 0;
            const formLng = form.has("lng") ? form.get("lng") : void 0;
            const location = parseShopChatLocation(formLat, formLng);
            if (location.error) return respond({ ok: false, error: location.error }, 400);
            if (location.provided) {
              lat = location.lat;
              lng = location.lng;
              locationSet = true;
            }
            if (!body && !mediaBytes && !locationSet) return respond({ ok: false, error: "invalid_message" }, 400);
            const formReply = String(form.get("reply_to_id") || "").trim();
            if (formReply) replyToId = formReply;
          } else {
            if (!requireJsonContentType(request)) return respond({ ok: false, error: "content_type_required" }, 415);
            const parsed = await parseBody(request, 8 * 1024);
            if (parsed.error) return respond({ ok: false, error: parsed.error.code || "invalid_json" }, parsed.error.code === "body_too_large" ? 413 : 400);
            body = String(parsed.body?.body || "").trim();
            const location = parseShopChatLocation(parsed.body?.lat, parsed.body?.lng);
            if (location.error) return respond({ ok: false, error: location.error }, 400);
            if (location.provided) {
              lat = location.lat;
              lng = location.lng;
              locationSet = true;
            }
            if (!body && !locationSet) return respond({ ok: false, error: "invalid_message" }, 400);
            if (parsed.body?.reply_to_id) replyToId = String(parsed.body.reply_to_id).trim();
          }
          if (body.length > 2e3 || utf8ByteLength(body) > 2e3) return respond({ ok: false, error: "invalid_message" }, 400);
          if (replyToId) {
            const replyCustomerId = user.role === "customer" ? user.id : customerId;
            if (replyToId.length > 128 || replyToId.includes("/")) return respond({ ok: false, error: "invalid_reply_to" }, 400);
            const replyTarget = await env.DB.prepare(
              "SELECT 1 AS x FROM shop_messages WHERE id=? AND shop_id=? AND customer_user_id=? AND hidden_at IS NULL AND deleted_at IS NULL AND rowid > COALESCE((SELECT cc.cleared_seq FROM shop_chat_clears cc WHERE cc.user_id=? AND cc.shop_id=? AND cc.customer_user_id=?),0) LIMIT 1"
            ).bind(replyToId, shopId, replyCustomerId, user.id, shopId, replyCustomerId).first();
            if (!replyTarget) return respond({ ok: false, error: "reply_not_found" }, 404);
          }
          let mediaKey = null;
          try {
            if (mediaBytes) {
              const mediaStore = socialMediaStore(env);
              if (!mediaStore) return respond({ ok: false, error: "social_media_storage_unavailable" }, 503);
              mediaKey = "shop-chat/" + shopId + "/" + user.id + "/" + crypto.randomUUID();
              await mediaStore.put(mediaKey, mediaBytes, { httpMetadata: { contentType: mediaMime } });
            }
            const id = crypto.randomUUID();
            await env.DB.prepare(
              "INSERT INTO shop_messages (id,shop_id,customer_user_id,sender_user_id,body,media_key,media_mime,media_size,lat,lng,reply_to_id) VALUES (?,?,?,?,?,?,?,?,?,?,?)"
            ).bind(id, shopId, user.id, user.id, body, mediaKey, mediaMime, mediaSize || null, lat, lng, replyToId).run();
            const saved = await env.DB.prepare(
              "SELECT m.id,m.sender_user_id,m.body,(m.media_key IS NOT NULL) AS has_media,(m.lat IS NOT NULL) AS has_location,m.lat,m.lng,m.is_auto_reply,m.edited_at,m.deleted_at,m.read_at,m.created_at,m.reply_to_id,rp.body AS reply_body,rp.sender_user_id AS reply_sender_user_id,(rp.media_key IS NOT NULL) AS reply_has_media,(rp.lat IS NOT NULL) AS reply_has_location FROM shop_messages m LEFT JOIN shop_messages rp ON rp.id=m.reply_to_id AND rp.hidden_at IS NULL AND rp.deleted_at IS NULL WHERE m.id=? LIMIT 1"
            ).bind(id).first();
            await notifySocial(env, {
              userId: shop.user_id,
              actorUserId: user.id,
              kind: "shop_message",
              shopId: shop.id,
              commentId: id,
              note: body ? body.slice(0, 160) : locationSet ? "\u{1F4CD} \u0645\u0648\u0642\u0639\u06CC\u062A" : "\u{1F4F7} \u062A\u0635\u0648\u06CC\u0631"
            });
            let autoReply = null;
            try {
              if (Number(shop.auto_reply_enabled || 0) === 1 && shop.auto_reply_text && shopIsClosedAt(shop.open_time, shop.close_time)) {
                const recent = await env.DB.prepare(
                  "SELECT 1 AS x FROM shop_messages WHERE shop_id=? AND customer_user_id=? AND is_auto_reply=1 AND hidden_at IS NULL AND created_at>=datetime('now','-12 hours') LIMIT 1"
                ).bind(shopId, user.id).first();
                if (!recent) {
                  const autoId = crypto.randomUUID();
                  await env.DB.prepare(
                    "INSERT INTO shop_messages (id,shop_id,customer_user_id,sender_user_id,body,is_auto_reply) VALUES (?,?,?,?,?,1)"
                  ).bind(autoId, shopId, user.id, shop.user_id, String(shop.auto_reply_text).trim()).run();
                  autoReply = await env.DB.prepare(
                    "SELECT id,sender_user_id,body,0 AS has_media,is_auto_reply,read_at,created_at FROM shop_messages WHERE id=? LIMIT 1"
                  ).bind(autoId).first();
                }
              }
            } catch {
            }
            return respond({ ok: true, message: saved ? shopChatMessageView(saved, user.id) : null, auto_reply: autoReply ? shopChatMessageView(autoReply, user.id) : null }, 201, { "Cache-Control": "private, no-store" });
          } catch {
            if (mediaKey) {
              const store = socialMediaStore(env);
              if (store) await store.delete(mediaKey).catch(() => {
              });
            }
            return respond({ ok: false, error: "database_query_failed" }, 503);
          }
        } catch {
          return respond({ ok: false, error: "database_query_failed" }, 503);
        }
      }
      if (shopChatMatch) return methodNotAllowed("GET, POST, DELETE, OPTIONS");
      const shopReviewPhotosMatch = url.pathname.match(/^\/api\/shops\/([^/]+)\/review-photos$/);
      if (shopReviewPhotosMatch && request.method === "OPTIONS") {
        return corsPreflight(request, env, "GET, HEAD, OPTIONS", "Content-Type", requestId);
      }
      if (shopReviewPhotosMatch && (request.method === "GET" || request.method === "HEAD")) {
        if (!env.DB || typeof env.DB.prepare !== "function") return respond({ ok: false, error: "database_not_configured" }, 503);
        const limited = rateLimit(request, "shopReviewPhotoRead", RATE_LIMITS.shopReviewPhotoRead, requestId);
        if (limited) return limited;
        let shopId = "";
        try {
          shopId = decodeURIComponent(shopReviewPhotosMatch[1]);
        } catch {
          return respond({ ok: false, error: "shop_not_found" }, 404);
        }
        if (!shopId || shopId.includes("/") || shopId.length > 128) return respond({ ok: false, error: "shop_not_found" }, 404);
        const rawLimit = Number(url.searchParams.get("limit") || 12);
        const offset = url.searchParams.has("offset") ? Number(url.searchParams.get("offset")) : 0;
        if (!Number.isInteger(rawLimit) || rawLimit < 1 || rawLimit > 30) return respond({ ok: false, error: "invalid_pagination" }, 400);
        if (!Number.isInteger(offset) || offset < 0 || offset > 1e6) return respond({ ok: false, error: "invalid_pagination" }, 400);
        try {
          const shop = await env.DB.prepare(
            "SELECT sa.id FROM seller_applications sa JOIN users u ON u.id=sa.user_id AND (u.role='seller' OR u.shop_enabled=1) AND u.status='active' WHERE sa.id=? AND sa.status='approved' LIMIT 1"
          ).bind(shopId).first();
          if (!shop) return respond({ ok: false, error: "shop_not_found" }, 404);
          const result = await env.DB.prepare(
            "SELECT id,shop_id,rating,body,created_at,photo_updated_at FROM shop_reviews WHERE shop_id=? AND status='published' AND photo_key IS NOT NULL ORDER BY created_at DESC,id DESC LIMIT ? OFFSET ?"
          ).bind(shopId, rawLimit + 1, offset).all();
          const rows = result.results || [];
          const photos = rows.slice(0, rawLimit).map((row) => ({
            review_id: row.id,
            shop_id: row.shop_id,
            rating: Number(row.rating || 0),
            text: String(row.body || ""),
            created_at: row.created_at || "",
            photo_url: `/api/shops/${encodeURIComponent(row.shop_id)}/reviews/${encodeURIComponent(row.id)}/photo${row.photo_updated_at ? `?v=${encodeURIComponent(row.photo_updated_at)}` : ""}`
          }));
          const cacheHeaders = { "Cache-Control": "public, max-age=15", "Vary": "Origin" };
          if (request.method === "HEAD") return new Response(null, { status: 200, headers: corsHeaders(request, env, { "X-Request-ID": requestId, ...cacheHeaders }) });
          return respond({ ok: true, shop_id: shopId, photos, pagination: { limit: rawLimit, offset, has_more: rows.length > rawLimit, next_offset: rows.length > rawLimit ? offset + rawLimit : null } }, 200, cacheHeaders);
        } catch {
          return respond({ ok: false, error: "database_query_failed" }, 503);
        }
      }
      if (shopReviewPhotosMatch) return methodNotAllowed("GET, HEAD, OPTIONS");
      const shopReviewPhotoMatch = url.pathname.match(/^\/api\/shops\/([^/]+)\/reviews\/([^/]+)\/photo$/);
      if (shopReviewPhotoMatch && request.method === "OPTIONS") {
        return corsPreflight(request, env, "GET, HEAD, OPTIONS", "Content-Type", requestId);
      }
      if (shopReviewPhotoMatch && (request.method === "GET" || request.method === "HEAD")) {
        if (!env.DB || typeof env.DB.prepare !== "function") return respond({ ok: false, error: "database_not_configured" }, 503);
        const limited = rateLimit(request, "shopReviewPhotoRead", RATE_LIMITS.shopReviewPhotoRead, requestId);
        if (limited) return limited;
        let shopId = "", reviewId = "";
        try {
          shopId = decodeURIComponent(shopReviewPhotoMatch[1]);
          reviewId = decodeURIComponent(shopReviewPhotoMatch[2]);
        } catch {
          return respond({ ok: false, error: "photo_not_found" }, 404);
        }
        if (!shopId || shopId.includes("/") || shopId.length > 128 || !reviewId || reviewId.includes("/") || reviewId.length > 128) return respond({ ok: false, error: "photo_not_found" }, 404);
        try {
          const review = await env.DB.prepare(
            "SELECT r.photo_key,r.photo_mime FROM shop_reviews r JOIN seller_applications sa ON sa.id=r.shop_id AND sa.status='approved' JOIN users u ON u.id=sa.user_id AND (u.role='seller' OR u.shop_enabled=1) AND u.status='active' WHERE r.id=? AND r.shop_id=? AND r.status='published' AND r.photo_key IS NOT NULL LIMIT 1"
          ).bind(reviewId, shopId).first();
          if (!review || !review.photo_key) return respond({ ok: false, error: "photo_not_found" }, 404);
          const mediaStore = socialMediaStore(env);
          if (!mediaStore) return respond({ ok: false, error: "social_media_storage_unavailable" }, 503);
          const object = await mediaStore.get(review.photo_key);
          if (!object) return respond({ ok: false, error: "photo_not_found" }, 404);
          const mime = REVIEW_PHOTO_TYPES[String(review.photo_mime || "").toLowerCase()] ? review.photo_mime : "application/octet-stream";
          const headers = corsHeaders(request, env, {
            "Content-Type": mime,
            "Content-Disposition": "inline",
            "Cache-Control": "public, max-age=30, stale-while-revalidate=30",
            "X-Content-Type-Options": "nosniff",
            "X-Request-ID": requestId,
            "Vary": "Origin"
          });
          if (request.method === "HEAD") return new Response(null, { status: 200, headers });
          return new Response(object.body, { status: 200, headers });
        } catch {
          return respond({ ok: false, error: "photo_read_failed" }, 503);
        }
      }
      if (shopReviewPhotoMatch) return methodNotAllowed("GET, HEAD, OPTIONS");
      const shopReviewsPath = url.pathname.startsWith("/api/shops/") && url.pathname.endsWith("/reviews");
      if (shopReviewsPath && request.method === "OPTIONS") {
        return corsPreflight(request, env, "GET, POST, PATCH, DELETE, HEAD, OPTIONS", "Content-Type", requestId);
      }
      if (shopReviewsPath && request.method === "POST") {
        if (!env.DB || typeof env.DB.prepare !== "function") return respond({ ok: false, error: "database_not_configured" }, 503);
        const limited = rateLimit(request, "shopReview", RATE_LIMITS.shopReview, requestId);
        if (limited) return limited;
        let user;
        try {
          user = await getSessionUser(request, env);
        } catch {
          user = null;
        }
        if (!user) return respond({ ok: false, error: "unauthorized" }, 401);
        let shopId = "";
        try {
          shopId = decodeURIComponent(url.pathname.slice("/api/shops/".length, -"/reviews".length));
        } catch {
          return respond({ ok: false, error: "invalid_shop_id" }, 400);
        }
        if (!shopId || shopId.includes("/") || shopId.length > 128) return respond({ ok: false, error: "invalid_shop_id" }, 400);
        const reviewContentType = String(request.headers.get("Content-Type") || "").toLowerCase();
        let rating = 0, text = "", photo = null;
        if (reviewContentType.startsWith("multipart/form-data")) {
          const limitedPhoto = rateLimit(request, "shopReviewPhoto", RATE_LIMITS.shopReviewPhoto, requestId);
          if (limitedPhoto) return limitedPhoto;
          if (Number(request.headers.get("Content-Length") || 0) > 6 * 1024 * 1024) return respond({ ok: false, error: "body_too_large" }, 413);
          let form;
          try {
            form = await request.formData();
          } catch {
            return respond({ ok: false, error: "invalid_media_form" }, 400);
          }
          rating = Number(form.get("rating"));
          text = String(form.get("text") || "").trim();
          const photoResult = await readReviewPhoto(form.get("photo"));
          if (photoResult?.error) return respond({ ok: false, error: photoResult.error }, 400);
          photo = photoResult;
        } else {
          let body = {};
          try {
            body = await request.json();
          } catch {
            return respond({ ok: false, error: "invalid_body" }, 400);
          }
          rating = Number(body.rating);
          text = String(body.text || "").trim();
        }
        if (!Number.isInteger(rating) || rating < 1 || rating > 5) return respond({ ok: false, error: "invalid_rating" }, 400);
        if (!text || text.length > 300) return respond({ ok: false, error: "invalid_review_body" }, 400);
        try {
          const shop = await env.DB.prepare(
            `SELECT sa.id FROM seller_applications sa JOIN users u ON u.id=sa.user_id AND (u.role='seller' OR u.shop_enabled=1) AND u.status='active'
           WHERE sa.id=? AND sa.status='approved' LIMIT 1`
          ).bind(shopId).first();
          if (!shop) return respond({ ok: false, error: "shop_not_found" }, 404);
          const eligible = await env.DB.prepare(
            `SELECT o.id AS order_id FROM orders o
           JOIN order_items oi ON oi.order_id=o.id
           JOIN order_item_fulfillments f ON f.order_item_id=oi.id
           JOIN products p ON p.id=oi.product_id
           JOIN seller_applications sa ON sa.user_id=p.seller_user_id
           WHERE o.customer_user_id=? AND sa.id=? AND sa.status='approved'
             AND o.status NOT IN ('cancelled','rejected')
           LIMIT 1`
          ).bind(user.id, shopId).first();
          if (!eligible) return respond({ ok: false, error: "review_not_eligible" }, 403);
          const existing = await env.DB.prepare("SELECT id FROM shop_reviews WHERE shop_id=? AND customer_user_id=? LIMIT 1").bind(shopId, user.id).first();
          if (existing) return respond({ ok: false, error: "review_exists" }, 409);
          const reviewId = crypto.randomUUID();
          let photoKey = null, reviewStore = null;
          const photoUpdatedAt = photo ? (/* @__PURE__ */ new Date()).toISOString() : null;
          if (photo) {
            reviewStore = socialMediaStore(env);
            if (!reviewStore) return respond({ ok: false, error: "social_media_storage_unavailable" }, 503);
            photoKey = `shop-reviews/${reviewId}/${crypto.randomUUID()}.${photo.ext}`;
            try {
              await reviewStore.put(photoKey, photo.bytes, { httpMetadata: { contentType: photo.mime } });
            } catch {
              return respond({ ok: false, error: "media_upload_failed" }, 503);
            }
          }
          try {
            await env.DB.prepare(
              "INSERT INTO shop_reviews (id,shop_id,customer_user_id,order_id,rating,body,photo_key,photo_mime,photo_size,photo_updated_at) VALUES (?,?,?,?,?,?,?,?,?,?)"
            ).bind(reviewId, shopId, user.id, eligible.order_id, rating, text, photoKey, photo?.mime || null, photo?.size || null, photoUpdatedAt).run();
          } catch (error) {
            if (photoKey && reviewStore) await reviewStore.delete(photoKey).catch(() => {
            });
            if (/UNIQUE|constraint/i.test(String(error?.message || ""))) return respond({ ok: false, error: "review_exists" }, 409);
            throw error;
          }
          const saved = await env.DB.prepare("SELECT id,shop_id,rating,body,created_at,seller_reply,seller_reply_at,photo_key,photo_mime,photo_size,photo_updated_at FROM shop_reviews WHERE id=? LIMIT 1").bind(reviewId).first();
          const summary = await env.DB.prepare(
            `SELECT COUNT(*) AS count, ROUND(AVG(rating),1) AS average FROM shop_reviews WHERE shop_id=? AND status='published'`
          ).bind(shopId).first();
          return respond({
            ok: true,
            review: publicShopReviewView(saved || { id: reviewId, rating, text }),
            summary: { count: Number(summary?.count || 0), average: summary?.average == null ? null : Number(summary.average) }
          }, 201);
        } catch {
          return respond({ ok: false, error: "database_query_failed" }, 503);
        }
      }
      if (shopReviewsPath && request.method === "PATCH" || shopReviewsPath && request.method === "DELETE") {
        if (!env.DB || typeof env.DB.prepare !== "function") return respond({ ok: false, error: "database_not_configured" }, 503);
        const limited = rateLimit(request, "shopReviewEdit", RATE_LIMITS.shopReviewEdit, requestId);
        if (limited) return limited;
        let user;
        try {
          user = await getSessionUser(request, env);
        } catch {
          user = null;
        }
        if (!user) return respond({ ok: false, error: "unauthorized" }, 401);
        let shopId = "";
        try {
          shopId = decodeURIComponent(url.pathname.slice("/api/shops/".length, -"/reviews".length));
        } catch {
          return respond({ ok: false, error: "invalid_shop_id" }, 400);
        }
        if (!shopId || shopId.includes("/") || shopId.length > 128) return respond({ ok: false, error: "invalid_shop_id" }, 400);
        try {
          const existing = await env.DB.prepare(
            "SELECT id,photo_key FROM shop_reviews WHERE shop_id=? AND customer_user_id=? AND status='published' LIMIT 1"
          ).bind(shopId, user.id).first();
          if (!existing) return respond({ ok: false, error: "review_not_found" }, 404);
          if (request.method === "DELETE") {
            await env.DB.prepare("DELETE FROM shop_reviews WHERE id=?").bind(existing.id).run();
            if (existing.photo_key) {
              const mediaStore = socialMediaStore(env);
              if (mediaStore) await mediaStore.delete(existing.photo_key).catch(() => {
              });
            }
          } else {
            const reviewContentType = String(request.headers.get("Content-Type") || "").toLowerCase();
            let rating = 0, text = "", photo = null, removePhoto = false;
            if (reviewContentType.startsWith("multipart/form-data")) {
              const limitedPhoto = rateLimit(request, "shopReviewPhoto", RATE_LIMITS.shopReviewPhoto, requestId);
              if (limitedPhoto) return limitedPhoto;
              if (Number(request.headers.get("Content-Length") || 0) > 6 * 1024 * 1024) return respond({ ok: false, error: "body_too_large" }, 413);
              let form;
              try {
                form = await request.formData();
              } catch {
                return respond({ ok: false, error: "invalid_media_form" }, 400);
              }
              rating = Number(form.get("rating"));
              text = String(form.get("text") || "").trim();
              removePhoto = String(form.get("remove_photo") || "") === "1";
              const photoResult = await readReviewPhoto(form.get("photo"));
              if (photoResult?.error) return respond({ ok: false, error: photoResult.error }, 400);
              photo = photoResult;
            } else {
              if (!requireJsonContentType(request)) return respond({ ok: false, error: "content_type_required" }, 415);
              const parsed = await parseBody(request, 4 * 1024);
              if (parsed.error) return respond({ ok: false, error: parsed.error.code || "invalid_json" }, 400);
              const body = parsed.body || {};
              rating = Number(body.rating);
              text = String(body.text || "").trim();
            }
            if (!Number.isInteger(rating) || rating < 1 || rating > 5) return respond({ ok: false, error: "invalid_rating" }, 400);
            if (!text || text.length > 300) return respond({ ok: false, error: "invalid_review_body" }, 400);
            let newPhotoKey = null, reviewStore = null;
            const photoUpdatedAt = photo ? (/* @__PURE__ */ new Date()).toISOString() : null;
            if (photo) {
              reviewStore = socialMediaStore(env);
              if (!reviewStore) return respond({ ok: false, error: "social_media_storage_unavailable" }, 503);
              newPhotoKey = `shop-reviews/${existing.id}/${crypto.randomUUID()}.${photo.ext}`;
              try {
                await reviewStore.put(newPhotoKey, photo.bytes, { httpMetadata: { contentType: photo.mime } });
              } catch {
                return respond({ ok: false, error: "media_upload_failed" }, 503);
              }
            }
            try {
              if (photo) {
                await env.DB.prepare("UPDATE shop_reviews SET rating=?,body=?,photo_key=?,photo_mime=?,photo_size=?,photo_updated_at=? WHERE id=?").bind(rating, text, newPhotoKey, photo.mime, photo.size, photoUpdatedAt, existing.id).run();
              } else if (removePhoto) {
                await env.DB.prepare("UPDATE shop_reviews SET rating=?,body=?,photo_key=NULL,photo_mime=NULL,photo_size=NULL,photo_updated_at=NULL WHERE id=?").bind(rating, text, existing.id).run();
              } else {
                await env.DB.prepare("UPDATE shop_reviews SET rating=?,body=? WHERE id=?").bind(rating, text, existing.id).run();
              }
            } catch (error) {
              if (newPhotoKey && reviewStore) await reviewStore.delete(newPhotoKey).catch(() => {
              });
              throw error;
            }
            if ((photo || removePhoto) && existing.photo_key) {
              const mediaStore = reviewStore || socialMediaStore(env);
              if (mediaStore) await mediaStore.delete(existing.photo_key).catch(() => {
              });
            }
          }
          const summary = await env.DB.prepare(
            `SELECT COUNT(*) AS count, ROUND(AVG(rating),1) AS average FROM shop_reviews WHERE shop_id=? AND status='published'`
          ).bind(shopId).first();
          return respond({ ok: true, deleted: request.method === "DELETE", summary: { count: Number(summary?.count || 0), average: summary?.average == null ? null : Number(summary.average) } }, 200);
        } catch {
          return respond({ ok: false, error: "database_query_failed" }, 503);
        }
      }
      if (shopReviewsPath && (request.method === "GET" || request.method === "HEAD")) {
        if (!env.DB || typeof env.DB.prepare !== "function") return respond({ ok: false, error: "database_not_configured" }, 503);
        let shopId = "";
        try {
          shopId = decodeURIComponent(url.pathname.slice("/api/shops/".length, -"/reviews".length));
        } catch {
          return respond({ ok: false, error: "invalid_shop_id" }, 400);
        }
        if (!shopId || shopId.includes("/") || shopId.length > 128) return respond({ ok: false, error: "invalid_shop_id" }, 400);
        const rawLimit = Number(url.searchParams.get("limit") || 20);
        const offset = url.searchParams.has("offset") ? Number(url.searchParams.get("offset")) : 0;
        if (!Number.isInteger(rawLimit) || rawLimit < 1 || rawLimit > 50) return respond({ ok: false, error: "invalid_pagination" }, 400);
        if (!Number.isInteger(offset) || offset < 0 || offset > 1e6) return respond({ ok: false, error: "invalid_pagination" }, 400);
        const sort = String(url.searchParams.get("sort") || "newest");
        if (!["newest", "oldest", "highest", "lowest", "photos"].includes(sort)) return respond({ ok: false, error: "invalid_review_sort" }, 400);
        const q = String(url.searchParams.get("q") || "").trim();
        if (q.length > 80 || utf8ByteLength(q) > 160) return respond({ ok: false, error: "invalid_review_query" }, 400);
        try {
          const shop = await env.DB.prepare(
            `SELECT sa.id FROM seller_applications sa JOIN users u ON u.id=sa.user_id AND (u.role='seller' OR u.shop_enabled=1) AND u.status='active'
           WHERE sa.id=? AND sa.status='approved' LIMIT 1`
          ).bind(shopId).first();
          if (!shop) return respond({ ok: false, error: "shop_not_found" }, 404);
          const summary = await env.DB.prepare(
            `SELECT COUNT(*) AS count, ROUND(AVG(rating),1) AS average FROM shop_reviews WHERE shop_id=? AND status='published'`
          ).bind(shopId).first();
          const photoOnly = sort === "photos";
          const orderBy = sort === "oldest" ? "created_at ASC,id ASC" : sort === "highest" ? "rating DESC,created_at DESC,id DESC" : sort === "lowest" ? "rating ASC,created_at DESC,id DESC" : "created_at DESC,id DESC";
          const filters = `shop_id=? AND status='published'${photoOnly ? " AND photo_key IS NOT NULL" : ""}${q ? " AND instr(lower(body), lower(?)) > 0" : ""}`;
          const filterParams = q ? [shopId, q] : [shopId];
          const matched = await env.DB.prepare(`SELECT COUNT(*) AS count FROM shop_reviews WHERE ${filters}`).bind(...filterParams).first();
          const result = await env.DB.prepare(
            `SELECT id,shop_id,rating,body,created_at,seller_reply,seller_reply_at,photo_key,photo_mime,photo_size,photo_updated_at FROM shop_reviews
           WHERE ${filters} ORDER BY ${orderBy} LIMIT ? OFFSET ?`
          ).bind(...filterParams, rawLimit + 1, offset).all();
          const rows = result.results || [];
          const hasMore = rows.length > rawLimit;
          let viewer = null;
          try {
            viewer = await getSessionUser(request, env);
          } catch {
            viewer = null;
          }
          let mine = null;
          let canReview = false;
          if (viewer) {
            mine = await env.DB.prepare(
              `SELECT id,shop_id,rating,body,created_at,seller_reply,seller_reply_at,photo_key,photo_mime,photo_size,photo_updated_at FROM shop_reviews WHERE shop_id=? AND customer_user_id=? AND status='published' LIMIT 1`
            ).bind(shopId, viewer.id).first();
            if (!mine) {
              const eligible = await env.DB.prepare(
                `SELECT o.id AS order_id FROM orders o
               JOIN order_items oi ON oi.order_id=o.id
               JOIN order_item_fulfillments f ON f.order_item_id=oi.id
               JOIN products p ON p.id=oi.product_id
               JOIN seller_applications sa ON sa.user_id=p.seller_user_id
               WHERE o.customer_user_id=? AND sa.id=? AND sa.status='approved'
                 AND o.status NOT IN ('cancelled','rejected')
               LIMIT 1`
              ).bind(viewer.id, shopId).first();
              canReview = Boolean(eligible);
            }
          }
          const responseBody = {
            ok: true,
            shop_id: shopId,
            summary: { count: Number(summary?.count || 0), average: summary?.average == null ? null : Number(summary.average) },
            sort,
            q,
            matched_count: Number(matched?.count || 0),
            reviews: rows.slice(0, rawLimit).map(publicShopReviewView),
            mine: mine ? publicShopReviewView(mine) : null,
            can_review: canReview,
            pagination: { limit: rawLimit, offset, has_more: hasMore, next_offset: hasMore ? offset + rawLimit : null }
          };
          const cacheHeaders = viewer ? { "Cache-Control": "private, no-store", "Vary": "Origin, Cookie" } : { "Cache-Control": "public, max-age=15", "Vary": "Origin" };
          if (request.method === "HEAD") return new Response(null, { status: 200, headers: corsHeaders(request, env, { "X-Request-ID": requestId, ...cacheHeaders }) });
          return respond(responseBody, 200, cacheHeaders);
        } catch {
          return respond({ ok: false, error: "database_query_failed" }, 503);
        }
      }
      if (shopReviewsPath) return methodNotAllowed("GET, POST, HEAD, OPTIONS");
      const shopFollowMatch = url.pathname.match(/^\/api\/shops\/([^/]+)\/follow$/);
      if (shopFollowMatch && request.method === "OPTIONS") {
        return corsPreflight(request, env, "GET, POST, DELETE, OPTIONS", "Content-Type, Authorization", requestId);
      }
      if (shopFollowMatch && ["GET", "POST", "DELETE"].includes(request.method)) {
        if (!env.DB || typeof env.DB.prepare !== "function") return respond({ ok: false, error: "database_not_configured" }, 503);
        let followShopId = "";
        try {
          followShopId = decodeURIComponent(shopFollowMatch[1]);
        } catch {
          return respond({ ok: false, error: "invalid_shop_id" }, 400);
        }
        if (!followShopId || followShopId.includes("/") || followShopId.length > 128) return respond({ ok: false, error: "invalid_shop_id" }, 400);
        const user = await getSessionUser(request, env);
        if (request.method !== "GET" && !user) return respond({ ok: false, error: "unauthorized" }, 401);
        if (request.method !== "GET") {
          const limited = rateLimit(request, "shopFollow", RATE_LIMITS.shopFollow, requestId);
          if (limited) return limited;
        }
        try {
          const shop = await env.DB.prepare(
            "SELECT sa.id,sa.user_id,sa.shop_name FROM seller_applications sa JOIN users u ON u.id=sa.user_id AND (u.role='seller' OR u.shop_enabled=1) AND u.status='active' WHERE sa.id=? AND sa.status='approved' LIMIT 1"
          ).bind(followShopId).first();
          if (!shop) return respond({ ok: false, error: "shop_not_found" }, 404);
          if (user && String(shop.user_id) === String(user.id)) return respond({ ok: false, error: "cannot_follow_own_shop" }, 409);
          if (request.method === "POST") {
            await env.DB.prepare("INSERT OR IGNORE INTO shop_follows (shop_id,customer_user_id) VALUES (?,?)").bind(shop.id, user.id).run();
          } else if (request.method === "DELETE") {
            await env.DB.prepare("DELETE FROM shop_follows WHERE shop_id=? AND customer_user_id=?").bind(shop.id, user.id).run();
          }
          const following = user ? Boolean(await env.DB.prepare("SELECT 1 AS x FROM shop_follows WHERE shop_id=? AND customer_user_id=? LIMIT 1").bind(shop.id, user.id).first()) : false;
          const count = await env.DB.prepare("SELECT COUNT(*) AS n FROM shop_follows WHERE shop_id=?").bind(shop.id).first();
          return respond({ ok: true, following, follower_count: Number(count?.n || 0), shop: { id: shop.id, name: shop.shop_name } });
        } catch {
          return respond({ ok: false, error: "database_query_failed" }, 503);
        }
      }
      if (shopFollowMatch) return methodNotAllowed("GET, POST, DELETE, OPTIONS");
      if ((url.pathname === "/api/shops" || url.pathname.startsWith("/api/shops/")) && request.method === "OPTIONS") {
        return corsPreflight(request, env, "GET, HEAD, OPTIONS", "Content-Type", requestId);
      }
      if ((url.pathname === "/api/shops" || url.pathname.startsWith("/api/shops/")) && request.method !== "GET" && request.method !== "HEAD") {
        return methodNotAllowed("GET, HEAD, OPTIONS");
      }
      if (url.pathname === "/api/shops" && (request.method === "GET" || request.method === "HEAD")) {
        if (!env.DB || typeof env.DB.prepare !== "function") return respond({ ok: false, error: "database_not_configured" }, 503);
        const rawLimit = Number(url.searchParams.get("limit") || 50);
        const offset = url.searchParams.has("offset") ? Number(url.searchParams.get("offset")) : 0;
        if (!Number.isInteger(rawLimit) || rawLimit < 1 || rawLimit > 100) return respond({ ok: false, error: "invalid_pagination" }, 400);
        if (!Number.isInteger(offset) || offset < 0 || offset > 1e6) return respond({ ok: false, error: "invalid_pagination" }, 400);
        const qText = String(url.searchParams.get("q") || "").trim().slice(0, 80);
        const qPattern = qText ? "%" + qText.replace(/[\\%_]/g, "\\$&") + "%" : "";
        try {
          const result = await env.DB.prepare(
            `SELECT sa.id,sa.shop_name,sa.city,sa.address,sa.shop_type,sa.description,sa.open_time,sa.close_time,
                  COALESCE(u.phone,'') AS phone,
                  COUNT(p.id) AS product_count,
                  MIN(CASE WHEN dc.id IS NOT NULL AND dc.status='active' AND dc.starts_at<=CURRENT_TIMESTAMP AND dc.ends_at>CURRENT_TIMESTAMP
                           THEN CASE WHEN dc.discount_type='percentage' THEN MAX(0,p.sale_price-CAST((p.sale_price*dc.discount_value)/100 AS INTEGER)) ELSE MAX(0,p.sale_price-dc.discount_value) END
                           ELSE p.sale_price END) AS min_price,
                  MAX(p.created_at) AS updated_at,
                  (SELECT COUNT(*) FROM shop_reviews sr WHERE sr.shop_id=sa.id AND sr.status='published') AS review_count,
                  (SELECT ROUND(AVG(sr.rating),1) FROM shop_reviews sr WHERE sr.shop_id=sa.id AND sr.status='published') AS rating_average,
                  (SELECT json_group_array(json_object('name', sp.name, 'sale_price', sp.sale_price))
                     FROM (SELECT p2.name,p2.sale_price FROM products p2
                           WHERE p2.seller_user_id=sa.user_id AND p2.status='active' AND p2.remaining>0
                           ORDER BY p2.created_at DESC,p2.id DESC LIMIT 3) sp) AS sample_products
           FROM seller_applications sa
           JOIN users u ON u.id=sa.user_id AND (u.role='seller' OR u.shop_enabled=1) AND u.status='active'
           JOIN products p ON p.seller_user_id=sa.user_id AND p.status='active' AND p.remaining>0
           LEFT JOIN discount_campaigns dc ON dc.id=p.discount_campaign_id
           WHERE sa.status='approved'
             AND (?='' OR sa.shop_name LIKE ? ESCAPE '\\' OR sa.city LIKE ? ESCAPE '\\' OR sa.shop_type LIKE ? ESCAPE '\\')
           GROUP BY sa.id,sa.shop_name,sa.city,sa.address,sa.shop_type,sa.description,sa.open_time,sa.close_time,u.phone
           ORDER BY product_count DESC, sa.shop_name COLLATE NOCASE ASC, sa.id ASC
           LIMIT ? OFFSET ?`
          ).bind(qText, qPattern, qPattern, qPattern, rawLimit + 1, offset).all();
          const rows = result.results || [];
          const hasMore = rows.length > rawLimit;
          const shops = rows.slice(0, rawLimit).map((row) => {
            let sampleProducts = [];
            try {
              sampleProducts = JSON.parse(row.sample_products || "[]");
            } catch {
              sampleProducts = [];
            }
            return {
              id: row.id,
              name: row.shop_name,
              city: row.city || "",
              address: row.address || "",
              type: row.shop_type || "",
              description: row.description || "",
              open_time: row.open_time || "",
              close_time: row.close_time || "",
              phone: row.phone || "",
              product_count: Number(row.product_count || 0),
              min_price: Number(row.min_price || 0),
              review_count: Number(row.review_count || 0),
              rating_average: row.rating_average == null ? null : Number(row.rating_average),
              updated_at: row.updated_at || "",
              verified: true,
              sample_products: sampleProducts
            };
          });
          const responseBody = { ok: true, shops, pagination: { limit: rawLimit, offset, has_more: hasMore, next_offset: hasMore ? offset + rawLimit : null } };
          const etag = await etagForJson(responseBody);
          const cacheHeaders = { "Cache-Control": "public, max-age=30, stale-while-revalidate=30", "ETag": etag, "Vary": "Origin" };
          if (ifNoneMatchMatches(request, etag)) return new Response(null, { status: 304, headers: corsHeaders(request, env, { "X-Request-ID": requestId, ...cacheHeaders }) });
          if (request.method === "HEAD") return new Response(null, { status: 200, headers: corsHeaders(request, env, { "X-Request-ID": requestId, ...cacheHeaders }) });
          return respond(responseBody, 200, cacheHeaders);
        } catch {
          return respond({ ok: false, error: "database_query_failed" }, 503);
        }
      }
      if (url.pathname.startsWith("/api/shops/") && (request.method === "GET" || request.method === "HEAD")) {
        if (!env.DB || typeof env.DB.prepare !== "function") return respond({ ok: false, error: "database_not_configured" }, 503);
        let shopId = "";
        try {
          shopId = decodeURIComponent(url.pathname.slice("/api/shops/".length));
        } catch {
          return respond({ ok: false, error: "invalid_shop_id" }, 400);
        }
        if (!shopId || shopId.includes("/") || shopId.length > 128) return respond({ ok: false, error: "invalid_shop_id" }, 400);
        const productLimit = Number(url.searchParams.get("limit") || 100);
        const productOffset = Number(url.searchParams.get("offset") || 0);
        if (!Number.isInteger(productLimit) || productLimit < 1 || productLimit > 100 || !Number.isInteger(productOffset) || productOffset < 0 || productOffset > 1e6) {
          return respond({ ok: false, error: "invalid_pagination" }, 400);
        }
        const shopQuery = String(url.searchParams.get("q") || "").trim().slice(0, 80);
        const shopCategory = String(url.searchParams.get("category") || "").trim().slice(0, 120);
        const shopSort = String(url.searchParams.get("sort") || "newest");
        if (!["newest", "price_asc", "price_desc", "discount", "name"].includes(shopSort)) {
          return respond({ ok: false, error: "invalid_sort" }, 400);
        }
        const shopFilters = ["p.status='active'", "p.remaining>0"];
        const shopFilterBinds = [];
        if (shopCategory) {
          shopFilters.push("p.category=?");
          shopFilterBinds.push(shopCategory);
        }
        if (shopQuery) {
          const like = `%${shopQuery}%`;
          shopFilters.push("(p.name LIKE ? OR p.category LIKE ? OR p.description LIKE ?)");
          shopFilterBinds.push(like, like, like);
        }
        const shopWhere = shopFilters.join(" AND ");
        const shopOrder = shopSort === "price_asc" ? "sale_price ASC,p.id DESC" : shopSort === "price_desc" ? "sale_price DESC,p.id DESC" : shopSort === "discount" ? "(1.0 - (sale_price * 1.0 / p.sale_price)) DESC,p.id DESC" : shopSort === "name" ? "p.name COLLATE NOCASE ASC,p.id DESC" : "p.created_at DESC,p.id DESC";
        try {
          const shop = await env.DB.prepare(
            `SELECT sa.id,sa.user_id,sa.shop_name,sa.city,sa.address,sa.shop_type,sa.description,sa.open_time,sa.close_time,sa.created_at,
                  sa.announcement_text,sa.announcement_expires_at,sa.announcement_updated_at,
                  sa.logo_updated_at,sa.cover_updated_at,sa.gallery_json,
                  COALESCE(u.phone,'') AS phone,
                  (SELECT COUNT(*) FROM shop_reviews sr WHERE sr.shop_id=sa.id AND sr.status='published') AS review_count,
                  (SELECT ROUND(AVG(sr.rating),1) FROM shop_reviews sr WHERE sr.shop_id=sa.id AND sr.status='published') AS rating_average,
                  (SELECT COUNT(*) FROM shop_follows sf WHERE sf.shop_id=sa.id) AS follower_count
           FROM seller_applications sa
           JOIN users u ON u.id=sa.user_id AND (u.role='seller' OR u.shop_enabled=1) AND u.status='active'
           WHERE sa.id=? AND sa.status='approved' LIMIT 1`
          ).bind(shopId).first();
          if (!shop) return respond({ ok: false, error: "shop_not_found" }, 404);
          const totals = await env.DB.prepare(
            `SELECT COUNT(*) AS n,
                  MIN(CASE WHEN dc.id IS NOT NULL AND dc.status='active' AND dc.starts_at<=CURRENT_TIMESTAMP AND dc.ends_at>CURRENT_TIMESTAMP
                           THEN CASE WHEN dc.discount_type='percentage' THEN MAX(0,p.sale_price-CAST((p.sale_price*dc.discount_value)/100 AS INTEGER)) ELSE MAX(0,p.sale_price-dc.discount_value) END
                           ELSE p.sale_price END) AS min_price,
                  MAX(p.created_at) AS updated_at
           FROM products p
           LEFT JOIN discount_campaigns dc ON dc.id=p.discount_campaign_id
           WHERE p.seller_user_id=? AND p.status='active' AND p.remaining>0`
          ).bind(shop.user_id).first();
          const filteredTotals = await env.DB.prepare(
            `SELECT COUNT(*) AS n FROM products p WHERE p.seller_user_id=? AND ${shopWhere}`
          ).bind(shop.user_id, ...shopFilterBinds).first();
          const categoryRows = await env.DB.prepare(
            `SELECT p.category, COUNT(*) AS n FROM products p
           WHERE p.seller_user_id=? AND p.status='active' AND p.remaining>0
           GROUP BY p.category ORDER BY n DESC,p.category ASC`
          ).bind(shop.user_id).all();
          const similarCategories = (categoryRows.results || []).map((row) => String(row.category || "").trim()).filter(Boolean).slice(0, 20);
          let similarProducts = [];
          if (shop.city && similarCategories.length) {
            const categoryPlaceholders = similarCategories.map(() => "?").join(",");
            const similarRows = await env.DB.prepare(
              `SELECT p.id,p.name,CASE WHEN dc.id IS NOT NULL AND dc.status='active' AND dc.starts_at<=CURRENT_TIMESTAMP AND dc.ends_at>CURRENT_TIMESTAMP THEN CASE WHEN dc.discount_type='percentage' THEN MAX(0,p.sale_price-CAST((p.sale_price*dc.discount_value)/100 AS INTEGER)) ELSE MAX(0,p.sale_price-dc.discount_value) END ELSE p.sale_price END AS sale_price,p.sale_price AS base_sale_price,CASE WHEN dc.id IS NOT NULL AND dc.status='active' AND dc.starts_at<=CURRENT_TIMESTAMP AND dc.ends_at>CURRENT_TIMESTAMP THEN dc.id ELSE NULL END AS campaign_id,CASE WHEN dc.id IS NOT NULL AND dc.status='active' AND dc.starts_at<=CURRENT_TIMESTAMP AND dc.ends_at>CURRENT_TIMESTAMP THEN dc.title ELSE NULL END AS campaign_title,CASE WHEN dc.id IS NOT NULL AND dc.status='active' AND dc.starts_at<=CURRENT_TIMESTAMP AND dc.ends_at>CURRENT_TIMESTAMP THEN dc.discount_type ELSE NULL END AS campaign_discount_type,CASE WHEN dc.id IS NOT NULL AND dc.status='active' AND dc.starts_at<=CURRENT_TIMESTAMP AND dc.ends_at>CURRENT_TIMESTAMP THEN dc.discount_value ELSE NULL END AS campaign_discount_value,CASE WHEN dc.id IS NOT NULL AND dc.status='active' AND dc.starts_at<=CURRENT_TIMESTAMP AND dc.ends_at>CURRENT_TIMESTAMP THEN dc.ends_at ELSE NULL END AS campaign_ends_at,p.original_price,p.remaining,p.status,p.created_at,p.category,p.description,p.pickup_from,p.pickup_to,p.kind,p.service_type,p.service_mode,p.duration_minutes,p.commission_rate,p.service_details_json,
                    sa.id AS shop_id,sa.shop_name,sa.address AS shop_address,sa.shop_type,sa.city AS shop_city,COALESCE(u.phone,'') AS shop_phone
             FROM products p
             LEFT JOIN discount_campaigns dc ON dc.id=p.discount_campaign_id
             JOIN seller_applications sa ON sa.user_id=p.seller_user_id AND sa.status='approved'
               AND sa.id=(SELECT sa2.id FROM seller_applications sa2 WHERE sa2.user_id=p.seller_user_id AND sa2.status='approved' ORDER BY sa2.created_at DESC,sa2.id DESC LIMIT 1)
             JOIN users u ON u.id=p.seller_user_id AND (u.role='seller' OR u.shop_enabled=1) AND u.status='active'
             WHERE p.status='active' AND p.remaining>0 AND p.seller_user_id<>? AND sa.city=? AND p.category IN (${categoryPlaceholders})
             ORDER BY p.created_at DESC,p.id DESC LIMIT 6`
            ).bind(shop.user_id, shop.city, ...similarCategories).all();
            similarProducts = (similarRows.results || []).map(publicProductView);
          }
          const rescue = await env.DB.prepare(
            `SELECT COUNT(DISTINCT oi.order_id) AS delivered_orders,
                  COALESCE(SUM(oi.quantity),0) AS rescued_items
           FROM order_item_fulfillments f
           JOIN order_items oi ON oi.id=f.order_item_id
           JOIN products p ON p.id=oi.product_id
           WHERE f.seller_user_id=? AND p.seller_user_id=?`
          ).bind(shop.user_id, shop.user_id).first();
          const couponRows = await env.DB.prepare(
            `SELECT code,discount_type,discount_value,max_discount_amount,min_subtotal,starts_at,ends_at,
                  per_user_limit,total_redemption_limit,redemption_count
           FROM coupons
           WHERE seller_user_id=? AND status='active'
             AND datetime(starts_at)<=CURRENT_TIMESTAMP AND datetime(ends_at)>CURRENT_TIMESTAMP
             AND (total_redemption_limit IS NULL OR redemption_count<total_redemption_limit)
           ORDER BY created_at DESC,id DESC LIMIT 20`
          ).bind(shop.user_id).all();
          const coupons = (couponRows.results || []).map((coupon) => ({
            code: coupon.code,
            discount_type: coupon.discount_type,
            discount_value: Number(coupon.discount_value),
            max_discount_amount: coupon.max_discount_amount == null ? null : Number(coupon.max_discount_amount),
            min_subtotal: Number(coupon.min_subtotal || 0),
            starts_at: coupon.starts_at,
            ends_at: coupon.ends_at,
            per_user_limit: Number(coupon.per_user_limit || 1),
            total_redemption_limit: coupon.total_redemption_limit == null ? null : Number(coupon.total_redemption_limit),
            remaining: coupon.total_redemption_limit == null ? null : Math.max(0, Number(coupon.total_redemption_limit) - Number(coupon.redemption_count || 0))
          }));
          const productsResult = await env.DB.prepare(
            `SELECT p.id,p.name,CASE WHEN dc.id IS NOT NULL AND dc.status='active' AND dc.starts_at<=CURRENT_TIMESTAMP AND dc.ends_at>CURRENT_TIMESTAMP THEN CASE WHEN dc.discount_type='percentage' THEN MAX(0,p.sale_price-CAST((p.sale_price*dc.discount_value)/100 AS INTEGER)) ELSE MAX(0,p.sale_price-dc.discount_value) END ELSE p.sale_price END AS sale_price,p.sale_price AS base_sale_price,CASE WHEN dc.id IS NOT NULL AND dc.status='active' AND dc.starts_at<=CURRENT_TIMESTAMP AND dc.ends_at>CURRENT_TIMESTAMP THEN dc.id ELSE NULL END AS campaign_id,CASE WHEN dc.id IS NOT NULL AND dc.status='active' AND dc.starts_at<=CURRENT_TIMESTAMP AND dc.ends_at>CURRENT_TIMESTAMP THEN dc.title ELSE NULL END AS campaign_title,CASE WHEN dc.id IS NOT NULL AND dc.status='active' AND dc.starts_at<=CURRENT_TIMESTAMP AND dc.ends_at>CURRENT_TIMESTAMP THEN dc.discount_type ELSE NULL END AS campaign_discount_type,CASE WHEN dc.id IS NOT NULL AND dc.status='active' AND dc.starts_at<=CURRENT_TIMESTAMP AND dc.ends_at>CURRENT_TIMESTAMP THEN dc.discount_value ELSE NULL END AS campaign_discount_value,CASE WHEN dc.id IS NOT NULL AND dc.status='active' AND dc.starts_at<=CURRENT_TIMESTAMP AND dc.ends_at>CURRENT_TIMESTAMP THEN dc.ends_at ELSE NULL END AS campaign_ends_at,p.original_price,p.remaining,p.status,p.created_at,p.category,p.description,p.pickup_from,p.pickup_to,p.kind,p.service_type,p.service_mode,p.duration_minutes,p.commission_rate,p.service_details_json,
                  COALESCE(sa.id,'') AS shop_id,COALESCE(sa.shop_name,'') AS shop_name,COALESCE(sa.address,'') AS shop_address,
                  COALESCE(sa.shop_type,'') AS shop_type,COALESCE(sa.city,'') AS shop_city,COALESCE(u.phone,'') AS shop_phone
           FROM products p
           LEFT JOIN discount_campaigns dc ON dc.id=p.discount_campaign_id
           JOIN seller_applications sa ON sa.user_id=p.seller_user_id AND sa.id=?
           JOIN users u ON u.id=p.seller_user_id AND (u.role='seller' OR u.shop_enabled=1) AND u.status='active'
           WHERE ${shopWhere}
           ORDER BY ${shopOrder} LIMIT ? OFFSET ?`
          ).bind(shop.id, ...shopFilterBinds, productLimit + 1, productOffset).all();
          const productRows = productsResult.results || [];
          const products = productRows.slice(0, productLimit).map(publicProductView);
          const bestSellerRows = await env.DB.prepare(
            `SELECT p.id,p.name,CASE WHEN dc.id IS NOT NULL AND dc.status='active' AND dc.starts_at<=CURRENT_TIMESTAMP AND dc.ends_at>CURRENT_TIMESTAMP THEN CASE WHEN dc.discount_type='percentage' THEN MAX(0,p.sale_price-CAST((p.sale_price*dc.discount_value)/100 AS INTEGER)) ELSE MAX(0,p.sale_price-dc.discount_value) END ELSE p.sale_price END AS sale_price,p.sale_price AS base_sale_price,CASE WHEN dc.id IS NOT NULL AND dc.status='active' AND dc.starts_at<=CURRENT_TIMESTAMP AND dc.ends_at>CURRENT_TIMESTAMP THEN dc.id ELSE NULL END AS campaign_id,CASE WHEN dc.id IS NOT NULL AND dc.status='active' AND dc.starts_at<=CURRENT_TIMESTAMP AND dc.ends_at>CURRENT_TIMESTAMP THEN dc.title ELSE NULL END AS campaign_title,CASE WHEN dc.id IS NOT NULL AND dc.status='active' AND dc.starts_at<=CURRENT_TIMESTAMP AND dc.ends_at>CURRENT_TIMESTAMP THEN dc.discount_type ELSE NULL END AS campaign_discount_type,CASE WHEN dc.id IS NOT NULL AND dc.status='active' AND dc.starts_at<=CURRENT_TIMESTAMP AND dc.ends_at>CURRENT_TIMESTAMP THEN dc.discount_value ELSE NULL END AS campaign_discount_value,CASE WHEN dc.id IS NOT NULL AND dc.status='active' AND dc.starts_at<=CURRENT_TIMESTAMP AND dc.ends_at>CURRENT_TIMESTAMP THEN dc.ends_at ELSE NULL END AS campaign_ends_at,p.original_price,p.remaining,p.status,p.created_at,p.category,p.description,p.pickup_from,p.pickup_to,p.kind,p.service_type,p.service_mode,p.duration_minutes,p.commission_rate,p.service_details_json,
                  COALESCE(sa.id,'') AS shop_id,COALESCE(sa.shop_name,'') AS shop_name,COALESCE(sa.address,'') AS shop_address,
                  COALESCE(sa.shop_type,'') AS shop_type,COALESCE(sa.city,'') AS shop_city,COALESCE(u.phone,'') AS shop_phone,
                  sold.sold_count AS sold_count
           FROM products p
           JOIN (SELECT oi.product_id AS product_id,SUM(oi.quantity) AS sold_count
                 FROM order_items oi JOIN orders o ON o.id=oi.order_id
                 WHERE o.status='approved' GROUP BY oi.product_id) sold ON sold.product_id=p.id
           LEFT JOIN discount_campaigns dc ON dc.id=p.discount_campaign_id
           JOIN seller_applications sa ON sa.user_id=p.seller_user_id AND sa.id=?
           JOIN users u ON u.id=p.seller_user_id AND (u.role='seller' OR u.shop_enabled=1) AND u.status='active'
           WHERE p.seller_user_id=? AND p.status='active' AND p.remaining>0
           ORDER BY sold.sold_count DESC,p.created_at DESC,p.id DESC LIMIT 3`
          ).bind(shop.id, shop.user_id).all();
          const bestSellers = (bestSellerRows.results || []).map(publicProductView);
          const productTotal = Number(filteredTotals?.n || 0);
          const categories = (categoryRows.results || []).map((row) => ({ name: row.category || "\u0633\u0627\u06CC\u0631", count: Number(row.n || 0) }));
          const deliveredOrders = Number(rescue?.delivered_orders || 0);
          const rescuedItems = Number(rescue?.rescued_items || 0);
          const reviewCount = Number(shop.review_count || 0);
          const ratingAverage = shop.rating_average == null ? null : Number(shop.rating_average);
          const memberSinceMs = shop.created_at ? Date.parse(String(shop.created_at).replace(" ", "T") + "Z") : NaN;
          const badges = [{ id: "verified", label: "\u0641\u0631\u0648\u0634\u06AF\u0627\u0647 \u062A\u0623\u06CC\u06CC\u062F\u0634\u062F\u0647", icon: "\u2705" }];
          if (rescuedItems >= 200) badges.push({ id: "rescue_champion", label: "\u0642\u0647\u0631\u0645\u0627\u0646 \u0646\u062C\u0627\u062A \u063A\u0630\u0627", icon: "\u{1F3C6}" });
          else if (rescuedItems >= 50) badges.push({ id: "rescue_hero", label: "\u0642\u0647\u0631\u0645\u0627\u0646 \u0646\u062C\u0627\u062A \u063A\u0630\u0627", icon: "\u{1F331}" });
          if (deliveredOrders >= 10) badges.push({ id: "active_seller", label: "\u0641\u0631\u0648\u0634\u0646\u062F\u0647\u0654 \u0641\u0639\u0627\u0644", icon: "\u{1F4E6}" });
          if (reviewCount >= 3 && ratingAverage !== null && ratingAverage >= 4.5) badges.push({ id: "top_rated", label: "\u0627\u0645\u062A\u06CC\u0627\u0632 \u0639\u0627\u0644\u06CC", icon: "\u2B50" });
          if (Number.isFinite(memberSinceMs) && Date.now() - memberSinceMs >= 90 * 24 * 60 * 60 * 1e3) badges.push({ id: "established", label: "\u0641\u0631\u0648\u0634\u0646\u062F\u0647\u0654 \u0628\u0627\u0633\u0627\u0628\u0642\u0647", icon: "\u{1F3C5}" });
          const stats = {
            delivered_orders: deliveredOrders,
            rescued_items: rescuedItems,
            member_since: shop.created_at || "",
            review_count: reviewCount,
            rating_average: ratingAverage
          };
          const announcementText = String(shop.announcement_text || "").trim();
          const announcementExpiresMs = shop.announcement_expires_at ? Date.parse(shop.announcement_expires_at) : null;
          const announcement = announcementText && (!shop.announcement_expires_at || Number.isFinite(announcementExpiresMs) && announcementExpiresMs > Date.now()) ? { text: announcementText, expires_at: shop.announcement_expires_at || null, updated_at: shop.announcement_updated_at || "" } : null;
          const responseBody = {
            ok: true,
            shop: {
              id: shop.id,
              name: shop.shop_name,
              city: shop.city || "",
              address: shop.address || "",
              type: shop.shop_type || "",
              description: shop.description || "",
              open_time: shop.open_time || "",
              close_time: shop.close_time || "",
              phone: shop.phone || "",
              product_count: Number(totals?.n || 0),
              min_price: Number(totals?.min_price || 0),
              review_count: reviewCount,
              rating_average: ratingAverage,
              follower_count: Number(shop.follower_count || 0),
              updated_at: totals?.updated_at || "",
              verified: true,
              announcement,
              stats,
              badges,
              ...shopMediaView(shop)
            },
            products,
            best_sellers: bestSellers,
            similar_products: similarProducts,
            categories,
            coupons,
            filters: { q: shopQuery, category: shopCategory, sort: shopSort },
            product_pagination: {
              limit: productLimit,
              offset: productOffset,
              total: productTotal,
              has_more: productOffset + products.length < productTotal,
              next_offset: productOffset + products.length < productTotal ? productOffset + products.length : null
            }
          };
          const etag = await etagForJson(responseBody);
          const cacheHeaders = { "Cache-Control": "public, max-age=30, stale-while-revalidate=30", "ETag": etag, "Vary": "Origin" };
          if (ifNoneMatchMatches(request, etag)) return new Response(null, { status: 304, headers: corsHeaders(request, env, { "X-Request-ID": requestId, ...cacheHeaders }) });
          if (request.method === "HEAD") return new Response(null, { status: 200, headers: corsHeaders(request, env, { "X-Request-ID": requestId, ...cacheHeaders }) });
          return respond(responseBody, 200, cacheHeaders);
        } catch {
          return respond({ ok: false, error: "database_query_failed" }, 503);
        }
      }
      const publicAvailabilityMatch = url.pathname.match(/^\/api\/products\/([^/]+)\/availability$/);
      if (publicAvailabilityMatch && request.method === "OPTIONS") {
        return corsPreflight(request, env, "GET, OPTIONS", "Content-Type", requestId);
      }
      if (publicAvailabilityMatch && request.method === "GET") {
        let productId = "";
        try {
          productId = decodeURIComponent(publicAvailabilityMatch[1]);
        } catch {
          return respond({ ok: false, error: "invalid_product_id" }, 400);
        }
        const from = String(url.searchParams.get("from") || "").trim();
        const to = String(url.searchParams.get("to") || from).trim();
        if (!validCalendarDate(from) || !validCalendarDate(to) || to < from || bookingNights(from, to) > 90) {
          return respond({ ok: false, error: "invalid_date_range" }, 400);
        }
        try {
          const product = await env.DB.prepare(
            `SELECT id,kind,service_type,remaining,status FROM products WHERE id=? AND status='active' LIMIT 1`
          ).bind(productId).first();
          if (!product) return respond({ ok: false, error: "product_not_found" }, 404);
          const serviceType = product.kind === "service" ? validServiceType(product.service_type) ? product.service_type : "appointment" : "";
          if (product.kind !== "service" || serviceType === "project") {
            return respond({ ok: true, mode: "global", service_type: serviceType, remaining: Number(product.remaining || 0) }, 200, { "Cache-Control": "no-store" });
          }
          const rows = await env.DB.prepare(
            `SELECT service_date,capacity,booked FROM service_date_capacity WHERE product_id=? ORDER BY service_date`
          ).bind(productId).all();
          if (!(rows.results || []).length) {
            return respond({ ok: true, mode: "global", service_type: serviceType, remaining: Number(product.remaining || 0) }, 200, { "Cache-Control": "no-store" });
          }
          const byDate = new Map((rows.results || []).map((row) => [row.service_date, row]));
          const dates = eachDateInclusive(from, to).map((date) => {
            const row = byDate.get(date);
            const capacity = row ? Number(row.capacity) : 0;
            const booked = row ? Number(row.booked) : 0;
            return { date, capacity, booked, remaining: Math.max(0, capacity - booked) };
          });
          return respond({ ok: true, mode: "date", service_type: serviceType, from, to, dates }, 200, { "Cache-Control": "no-store" });
        } catch {
          return respond({ ok: false, error: "database_query_failed" }, 503);
        }
      }
      if (publicAvailabilityMatch) return methodNotAllowed("GET, OPTIONS");
      if (url.pathname.startsWith("/api/products/") && (request.method === "GET" || request.method === "HEAD")) {
        let productId = "";
        try {
          productId = decodeURIComponent(url.pathname.slice("/api/products/".length));
        } catch (error) {
          return respond({ ok: false, error: "invalid_product_id" }, 400);
        }
        if (!productId) {
          return respond({ ok: false, error: "product_id_required" }, 400);
        }
        if (productId.includes("/")) {
          return respond({ ok: false, error: "invalid_product_id" }, 400);
        }
        if (!env.DB || typeof env.DB.prepare !== "function") {
          return respond({ ok: false, error: "database_not_configured" }, 503);
        }
        try {
          const product = await env.DB.prepare(
            `SELECT p.id,p.name,CASE WHEN dc.id IS NOT NULL AND dc.status='active' AND dc.starts_at<=CURRENT_TIMESTAMP AND dc.ends_at>CURRENT_TIMESTAMP THEN CASE WHEN dc.discount_type='percentage' THEN MAX(0,p.sale_price-CAST((p.sale_price*dc.discount_value)/100 AS INTEGER)) ELSE MAX(0,p.sale_price-dc.discount_value) END ELSE p.sale_price END AS sale_price,p.sale_price AS base_sale_price,CASE WHEN dc.id IS NOT NULL AND dc.status='active' AND dc.starts_at<=CURRENT_TIMESTAMP AND dc.ends_at>CURRENT_TIMESTAMP THEN dc.id ELSE NULL END AS campaign_id,CASE WHEN dc.id IS NOT NULL AND dc.status='active' AND dc.starts_at<=CURRENT_TIMESTAMP AND dc.ends_at>CURRENT_TIMESTAMP THEN dc.title ELSE NULL END AS campaign_title,CASE WHEN dc.id IS NOT NULL AND dc.status='active' AND dc.starts_at<=CURRENT_TIMESTAMP AND dc.ends_at>CURRENT_TIMESTAMP THEN dc.discount_type ELSE NULL END AS campaign_discount_type,CASE WHEN dc.id IS NOT NULL AND dc.status='active' AND dc.starts_at<=CURRENT_TIMESTAMP AND dc.ends_at>CURRENT_TIMESTAMP THEN dc.discount_value ELSE NULL END AS campaign_discount_value,CASE WHEN dc.id IS NOT NULL AND dc.status='active' AND dc.starts_at<=CURRENT_TIMESTAMP AND dc.ends_at>CURRENT_TIMESTAMP THEN dc.ends_at ELSE NULL END AS campaign_ends_at,p.original_price,p.remaining,p.status,p.created_at,p.category,p.description,p.pickup_from,p.pickup_to,p.kind,p.service_type,p.service_mode,p.duration_minutes,p.commission_rate,p.service_details_json,
                 COALESCE(sa.id,'') AS shop_id,COALESCE(sa.shop_name,'') AS shop_name,COALESCE(sa.address,'') AS shop_address,
                 COALESCE(sa.shop_type,'') AS shop_type,COALESCE(sa.city,'') AS shop_city,COALESCE(u.phone,'') AS shop_phone
           FROM products p
           LEFT JOIN discount_campaigns dc ON dc.id=p.discount_campaign_id
           JOIN seller_applications sa ON sa.user_id=p.seller_user_id AND sa.status='approved'
           JOIN users u ON u.id=p.seller_user_id AND (u.role='seller' OR u.shop_enabled=1) AND u.status='active'
           WHERE p.id = ? AND p.status = 'active' AND p.remaining > 0
           LIMIT 1`
          ).bind(productId).first();
          if (!product) {
            return respond({ ok: false, error: "product_not_found" }, 404);
          }
          const responseBody = { ok: true, product: publicProductView(product) };
          const etag = await etagForJson(responseBody);
          const cacheHeaders = { "Cache-Control": "public, max-age=30, stale-while-revalidate=30", "ETag": etag, "Vary": "Origin" };
          if (ifNoneMatchMatches(request, etag)) {
            return new Response(null, { status: 304, headers: corsHeaders(request, env, { "X-Request-ID": requestId, ...cacheHeaders }) });
          }
          if (request.method === "HEAD") {
            return new Response(null, { status: 200, headers: corsHeaders(request, env, { "X-Request-ID": requestId, ...cacheHeaders }) });
          }
          return respond(responseBody, 200, cacheHeaders);
        } catch (error) {
          return respond({ ok: false, error: "database_query_failed" }, 503);
        }
      }
      if (url.pathname === "/api/seller/apply" && request.method === "OPTIONS") {
        return corsPreflight(request, env, "POST, OPTIONS", "Content-Type, Authorization", requestId);
      }
      if (url.pathname === "/api/seller/application" && request.method === "OPTIONS") {
        return corsPreflight(request, env, "GET, PATCH, OPTIONS", "Content-Type, Authorization", requestId);
      }
      if (url.pathname === "/api/seller/application" && request.method === "GET") {
        const user = await getSessionUser(request, env);
        if (!user) return respond({ ok: false, error: "unauthorized" }, 401);
        try {
          const application = await env.DB.prepare(
            `SELECT sa.id,sa.shop_name,sa.owner_name,sa.shop_type,sa.city,sa.address,sa.open_time,sa.close_time,sa.description,sa.announcement_text,sa.announcement_expires_at,sa.announcement_updated_at,sa.auto_reply_enabled,sa.auto_reply_text,sa.auto_reply_updated_at,sa.logo_updated_at,sa.cover_updated_at,sa.gallery_json,sa.status,sa.created_at,
                  (SELECT COUNT(*) FROM shop_follows sf WHERE sf.shop_id=sa.id) AS follower_count
           FROM seller_applications sa WHERE sa.user_id=? ORDER BY sa.created_at DESC,sa.id DESC LIMIT 1`
          ).bind(user.id).first();
          return respond({ ok: true, application: application ? { ...application, ...shopMediaView(application) } : null });
        } catch {
          return respond({ ok: false, error: "database_query_failed" }, 503);
        }
      }
      if (url.pathname === "/api/seller/application" && request.method === "PATCH") {
        const user = await getSessionUser(request, env);
        if (!user) return respond({ ok: false, error: "unauthorized" }, 401);
        if (!["seller", "customer", "admin"].includes(user.role)) return respond({ ok: false, error: "seller_application_not_allowed" }, 403);
        if (!requireJsonContentType(request)) return respond({ ok: false, error: "content_type_required" }, 415);
        const parsed = await parseBody(request, 8 * 1024);
        if (parsed.error) return respond({ ok: false, error: parsed.error.code || "invalid_json" }, 400);
        const body = parsed.body || {};
        const shopName = String(body.shop_name || "").trim();
        const ownerName = String(body.owner_name || "").trim();
        const shopType = String(body.shop_type || "").trim();
        const city = String(body.city || "").trim();
        const address = String(body.address || "").trim();
        const openTime = String(body.open_time || "").trim();
        const closeTime = String(body.close_time || "").trim();
        const description = String(body.description || "").trim();
        const announcement = String(body.announcement ?? body.announcement_text ?? "").trim();
        const autoReplyProvided = "auto_reply_enabled" in body || "auto_reply_text" in body;
        const autoReplyEnabledInput = body.auto_reply_enabled === true || body.auto_reply_enabled === 1 || body.auto_reply_enabled === "1";
        const autoReplyTextInput = String(body.auto_reply_text || "").trim();
        const announcementUntilRaw = String(body.announcement_expires_at || "").trim();
        let announcementExpiresAt = null;
        if (announcementUntilRaw) {
          const untilMs = Date.parse(announcementUntilRaw);
          if (!Number.isFinite(untilMs)) return respond({ ok: false, error: "invalid_announcement" }, 400);
          announcementExpiresAt = new Date(untilMs).toISOString();
        }
        if (utf8ByteLength(announcement) > 600) return respond({ ok: false, error: "invalid_announcement" }, 400);
        if (utf8ByteLength(shopName) < 2 || utf8ByteLength(shopName) > 160) return respond({ ok: false, error: "invalid_shop_name" }, 400);
        if (utf8ByteLength(ownerName) < 2 || utf8ByteLength(ownerName) > 160 || utf8ByteLength(shopType) < 2 || utf8ByteLength(shopType) > 80 || utf8ByteLength(city) < 2 || utf8ByteLength(city) > 120 || utf8ByteLength(address) < 3 || utf8ByteLength(address) > 500 || utf8ByteLength(description) > 2e3) return respond({ ok: false, error: "invalid_application_details" }, 400);
        if (openTime && !/^([01]\d|2[0-3]):[0-5]\d$/.test(openTime) || closeTime && !/^([01]\d|2[0-3]):[0-5]\d$/.test(closeTime)) return respond({ ok: false, error: "invalid_business_hours" }, 400);
        const shopLimit = await authRateLimit(env, request, "seller_shop_update", user.phone, 20, 10, requestId);
        if (shopLimit) return shopLimit;
        try {
          const application = await env.DB.prepare(
            "SELECT id,auto_reply_enabled,auto_reply_text FROM seller_applications WHERE user_id=? AND status='approved' LIMIT 1"
          ).bind(user.id).first();
          if (!application) return respond({ ok: false, error: "shop_not_found" }, 404);
          const autoReplyEnabled = autoReplyProvided ? autoReplyEnabledInput : Number(application.auto_reply_enabled || 0) === 1;
          const autoReplyText = autoReplyProvided ? autoReplyTextInput : String(application.auto_reply_text || "").trim();
          if (utf8ByteLength(autoReplyText) > 500 || autoReplyEnabled && !autoReplyText) return respond({ ok: false, error: "invalid_auto_reply" }, 400);
          const duplicate = await env.DB.prepare(
            `SELECT id FROM seller_applications
           WHERE id<>? AND status IN ('pending','approved')
             AND lower(trim(shop_name))=lower(?) AND lower(trim(city))=lower(?) LIMIT 1`
          ).bind(application.id, shopName, city).first();
          if (duplicate) return respond({ ok: false, error: "shop_duplicate" }, 409);
          await env.DB.prepare(
            `UPDATE seller_applications
           SET shop_name=?, owner_name=?, shop_type=?, city=?, address=?, open_time=?, close_time=?, description=?,
               announcement_text=?, announcement_expires_at=?, announcement_updated_at=CURRENT_TIMESTAMP,
               auto_reply_enabled=?, auto_reply_text=?, auto_reply_updated_at=CURRENT_TIMESTAMP
           WHERE id=?`
          ).bind(
            shopName,
            ownerName,
            shopType,
            city,
            address,
            openTime || null,
            closeTime || null,
            description,
            announcement || null,
            announcement ? announcementExpiresAt : null,
            autoReplyEnabled ? 1 : 0,
            autoReplyText || null,
            application.id
          ).run();
          const saved = await env.DB.prepare(
            `SELECT id,shop_name,owner_name,shop_type,city,address,open_time,close_time,description,announcement_text,announcement_expires_at,announcement_updated_at,auto_reply_enabled,auto_reply_text,auto_reply_updated_at,logo_updated_at,cover_updated_at,gallery_json,status,created_at
           FROM seller_applications WHERE id=? LIMIT 1`
          ).bind(application.id).first();
          return respond({ ok: true, application: saved ? { ...saved, ...shopMediaView(saved) } : null }, 200);
        } catch {
          return respond({ ok: false, error: "database_query_failed" }, 503);
        }
      }
      if (url.pathname === "/api/seller/shop-chats" && request.method === "OPTIONS") {
        return corsPreflight(request, env, "GET, OPTIONS", "Content-Type, Authorization", requestId);
      }
      const sellerShopChatMediaMatch = url.pathname.match(/^\/api\/seller\/shop-chats\/([^/]+)\/([^/]+)\/media\/([^/]+)$/);
      if (sellerShopChatMediaMatch && request.method === "OPTIONS") {
        return corsPreflight(request, env, "GET, OPTIONS", "Content-Type, Authorization", requestId);
      }
      if (sellerShopChatMediaMatch && request.method === "GET") {
        const user = await getSessionUser(request, env);
        if (!user) return respond({ ok: false, error: "unauthorized" }, 401);
        if (!canManageShop(user)) return respond({ ok: false, error: "seller_only" }, 403);
        const limited = rateLimit(request, "sellerShopChatRead", RATE_LIMITS.sellerShopChatRead, requestId);
        if (limited) return limited;
        let shopId = "", customerId2 = "", messageId = "";
        try {
          shopId = decodeURIComponent(sellerShopChatMediaMatch[1]);
          customerId2 = decodeURIComponent(sellerShopChatMediaMatch[2]);
          messageId = decodeURIComponent(sellerShopChatMediaMatch[3]);
        } catch {
          return respond({ ok: false, error: "media_not_found" }, 404);
        }
        try {
          const row = await env.DB.prepare(
            "SELECT m.id,m.media_key,m.media_mime FROM shop_messages m JOIN seller_applications sa ON sa.id=m.shop_id AND sa.user_id=? AND sa.status='approved' WHERE m.id=? AND m.shop_id=? AND m.customer_user_id=? AND m.hidden_at IS NULL AND m.deleted_at IS NULL AND m.rowid > COALESCE((SELECT c.cleared_seq FROM shop_chat_clears c WHERE c.user_id=? AND c.shop_id=? AND c.customer_user_id=?),0) LIMIT 1"
          ).bind(user.id, messageId, shopId, customerId2, user.id, shopId, customerId2).first();
          if (!row || !row.media_key) return respond({ ok: false, error: "media_not_found" }, 404);
          if (await blockEdgeExists(env.DB, user.id, customerId2)) return respond({ ok: false, error: "media_not_found" }, 404);
          const mediaStore = socialMediaStore(env);
          if (!mediaStore) return respond({ ok: false, error: "social_media_storage_unavailable" }, 503);
          const object = await mediaStore.get(row.media_key);
          if (!object) return respond({ ok: false, error: "media_not_found" }, 404);
          const mime = ["image/jpeg", "image/png", "image/webp"].includes(row.media_mime) ? row.media_mime : "application/octet-stream";
          return new Response(object.body, { status: 200, headers: corsHeaders(request, env, {
            "Content-Type": mime,
            "Content-Disposition": "inline",
            "Cache-Control": "private, no-store",
            "X-Content-Type-Options": "nosniff",
            "X-Request-ID": requestId
          }) });
        } catch {
          return respond({ ok: false, error: "media_read_failed" }, 503);
        }
      }
      if (sellerShopChatMediaMatch) return methodNotAllowed("GET, OPTIONS");
      const sellerShopChatMessageMatch = url.pathname.match(/^\/api\/seller\/shop-chats\/([^/]+)\/([^/]+)\/messages\/([^/]+)$/);
      if (sellerShopChatMessageMatch && request.method === "OPTIONS") {
        return corsPreflight(request, env, "PATCH, DELETE, OPTIONS", "Content-Type, Authorization", requestId);
      }
      if (sellerShopChatMessageMatch && request.method === "DELETE") {
        if (!env.DB || typeof env.DB.prepare !== "function") return respond({ ok: false, error: "database_not_configured" }, 503);
        const limited = rateLimit(request, "sellerShopChatDelete", RATE_LIMITS.sellerShopChatDelete, requestId);
        if (limited) return limited;
        const user = await getSessionUser(request, env);
        if (!user) return respond({ ok: false, error: "unauthorized" }, 401);
        if (!canManageShop(user)) return respond({ ok: false, error: "seller_only" }, 403);
        let shopId = "", customerId2 = "", messageId = "";
        try {
          shopId = decodeURIComponent(sellerShopChatMessageMatch[1]);
          customerId2 = decodeURIComponent(sellerShopChatMessageMatch[2]);
          messageId = decodeURIComponent(sellerShopChatMessageMatch[3]);
        } catch {
          return respond({ ok: false, error: "message_not_found" }, 404);
        }
        if (!shopId || shopId.includes("/") || shopId.length > 128 || !customerId2 || customerId2.includes("/") || customerId2.length > 128 || !messageId || messageId.includes("/") || messageId.length > 128) return respond({ ok: false, error: "message_not_found" }, 404);
        try {
          const shop = await env.DB.prepare("SELECT id FROM seller_applications WHERE id=? AND user_id=? AND status='approved' LIMIT 1").bind(shopId, user.id).first();
          if (!shop) return respond({ ok: false, error: "chat_not_found" }, 404);
          if (await blockEdgeExists(env.DB, user.id, customerId2)) return respond({ ok: false, error: "chat_not_found" }, 404);
          const row = await env.DB.prepare(
            "SELECT id FROM shop_messages WHERE id=? AND shop_id=? AND customer_user_id=? AND sender_user_id=? AND hidden_at IS NULL AND deleted_at IS NULL AND rowid > COALESCE((SELECT c.cleared_seq FROM shop_chat_clears c WHERE c.user_id=? AND c.shop_id=? AND c.customer_user_id=?),0) LIMIT 1"
          ).bind(messageId, shopId, customerId2, user.id, user.id, shopId, customerId2).first();
          if (!row) return respond({ ok: false, error: "message_not_found" }, 404);
          await env.DB.prepare("UPDATE shop_messages SET deleted_at=CURRENT_TIMESTAMP WHERE id=? AND hidden_at IS NULL AND deleted_at IS NULL").bind(messageId).run();
          const saved = await env.DB.prepare(
            "SELECT m.id,m.sender_user_id,m.body,(m.media_key IS NOT NULL) AS has_media,(m.lat IS NOT NULL) AS has_location,m.lat,m.lng,m.is_auto_reply,m.edited_at,m.deleted_at,m.read_at,m.created_at,m.reply_to_id,rp.body AS reply_body,rp.sender_user_id AS reply_sender_user_id,(rp.media_key IS NOT NULL) AS reply_has_media,(rp.lat IS NOT NULL) AS reply_has_location FROM shop_messages m LEFT JOIN shop_messages rp ON rp.id=m.reply_to_id AND rp.hidden_at IS NULL AND rp.deleted_at IS NULL WHERE m.id=? LIMIT 1"
          ).bind(messageId).first();
          return respond({ ok: true, deleted: true, message: saved ? shopChatMessageView(saved, user.id) : null }, 200, { "Cache-Control": "private, no-store" });
        } catch {
          return respond({ ok: false, error: "database_query_failed" }, 503);
        }
      }
      if (sellerShopChatMessageMatch && request.method === "PATCH") {
        if (!env.DB || typeof env.DB.prepare !== "function") return respond({ ok: false, error: "database_not_configured" }, 503);
        const limited = rateLimit(request, "sellerShopChatEdit", RATE_LIMITS.sellerShopChatEdit, requestId);
        if (limited) return limited;
        const user = await getSessionUser(request, env);
        if (!user) return respond({ ok: false, error: "unauthorized" }, 401);
        if (!canManageShop(user)) return respond({ ok: false, error: "seller_only" }, 403);
        let shopId = "", customerId2 = "", messageId = "";
        try {
          shopId = decodeURIComponent(sellerShopChatMessageMatch[1]);
          customerId2 = decodeURIComponent(sellerShopChatMessageMatch[2]);
          messageId = decodeURIComponent(sellerShopChatMessageMatch[3]);
        } catch {
          return respond({ ok: false, error: "message_not_found" }, 404);
        }
        if (!shopId || shopId.includes("/") || shopId.length > 128 || !customerId2 || customerId2.includes("/") || customerId2.length > 128 || !messageId || messageId.includes("/") || messageId.length > 128) return respond({ ok: false, error: "message_not_found" }, 404);
        if (!requireJsonContentType(request)) return respond({ ok: false, error: "content_type_required" }, 415);
        const parsed = await parseBody(request, 8 * 1024);
        if (parsed.error) return respond({ ok: false, error: parsed.error.code || "invalid_json" }, parsed.error.code === "body_too_large" ? 413 : 400);
        const body = String(parsed.body?.body || "").trim();
        if (utf8ByteLength(body) > 2e3) return respond({ ok: false, error: "invalid_message" }, 400);
        try {
          const shop = await env.DB.prepare("SELECT id FROM seller_applications WHERE id=? AND user_id=? AND status='approved' LIMIT 1").bind(shopId, user.id).first();
          if (!shop) return respond({ ok: false, error: "chat_not_found" }, 404);
          const row = await env.DB.prepare(
            "SELECT id,media_key,lat FROM shop_messages WHERE id=? AND shop_id=? AND customer_user_id=? AND sender_user_id=? AND hidden_at IS NULL AND deleted_at IS NULL AND rowid > COALESCE((SELECT c.cleared_seq FROM shop_chat_clears c WHERE c.user_id=? AND c.shop_id=? AND c.customer_user_id=?),0) LIMIT 1"
          ).bind(messageId, shopId, customerId2, user.id, user.id, shopId, customerId2).first();
          if (!row) return respond({ ok: false, error: "message_not_found" }, 404);
          if (!body && !row.media_key && row.lat == null) return respond({ ok: false, error: "invalid_message" }, 400);
          await env.DB.prepare("UPDATE shop_messages SET body=?,edited_at=CURRENT_TIMESTAMP WHERE id=? AND hidden_at IS NULL AND deleted_at IS NULL").bind(body, messageId).run();
          const saved = await env.DB.prepare(
            "SELECT m.id,m.sender_user_id,m.body,(m.media_key IS NOT NULL) AS has_media,(m.lat IS NOT NULL) AS has_location,m.lat,m.lng,m.is_auto_reply,m.edited_at,m.deleted_at,m.read_at,m.created_at,m.reply_to_id,rp.body AS reply_body,rp.sender_user_id AS reply_sender_user_id,(rp.media_key IS NOT NULL) AS reply_has_media,(rp.lat IS NOT NULL) AS reply_has_location FROM shop_messages m LEFT JOIN shop_messages rp ON rp.id=m.reply_to_id AND rp.hidden_at IS NULL AND rp.deleted_at IS NULL WHERE m.id=? LIMIT 1"
          ).bind(messageId).first();
          return respond({ ok: true, message: saved ? shopChatMessageView(saved, user.id) : null }, 200, { "Cache-Control": "private, no-store" });
        } catch {
          return respond({ ok: false, error: "database_query_failed" }, 503);
        }
      }
      if (sellerShopChatMessageMatch) return methodNotAllowed("PATCH, DELETE, OPTIONS");
      const sellerShopChatPinMatch = url.pathname.match(/^\/api\/seller\/shop-chats\/([^/]+)\/([^/]+)\/pin$/);
      if (sellerShopChatPinMatch && request.method === "OPTIONS") {
        return corsPreflight(request, env, "POST, DELETE, OPTIONS", "Content-Type, Authorization", requestId);
      }
      if (sellerShopChatPinMatch && (request.method === "POST" || request.method === "DELETE")) {
        const user = await getSessionUser(request, env);
        if (!user) return respond({ ok: false, error: "unauthorized" }, 401);
        if (!canManageShop(user)) return respond({ ok: false, error: "seller_only" }, 403);
        const limited = rateLimit(request, "sellerShopChatPin", RATE_LIMITS.sellerShopChatPin, requestId);
        if (limited) return limited;
        let shopId = "", customerId2 = "";
        try {
          shopId = decodeURIComponent(sellerShopChatPinMatch[1]);
          customerId2 = decodeURIComponent(sellerShopChatPinMatch[2]);
        } catch {
          return respond({ ok: false, error: "invalid_chat_id" }, 400);
        }
        if (!shopId || shopId.includes("/") || shopId.length > 128 || !customerId2 || customerId2.includes("/") || customerId2.length > 128) return respond({ ok: false, error: "invalid_chat_id" }, 400);
        try {
          const shop = await env.DB.prepare("SELECT sa.id FROM seller_applications sa JOIN users u ON u.id=sa.user_id AND u.status='active' WHERE sa.id=? AND sa.user_id=? AND sa.status='approved' LIMIT 1").bind(shopId, user.id).first();
          if (!shop) return respond({ ok: false, error: "chat_not_found" }, 404);
          const thread = await env.DB.prepare("SELECT 1 AS x FROM shop_messages WHERE shop_id=? AND customer_user_id=? AND hidden_at IS NULL AND deleted_at IS NULL LIMIT 1").bind(shopId, customerId2).first();
          if (!thread) return respond({ ok: false, error: "chat_not_found" }, 404);
          if (await blockEdgeExists(env.DB, user.id, customerId2)) return respond({ ok: false, error: "chat_not_found" }, 404);
          if (request.method === "POST") {
            await env.DB.prepare("INSERT INTO seller_shop_chat_pins (seller_user_id,shop_id,customer_user_id) VALUES (?,?,?) ON CONFLICT(seller_user_id,shop_id,customer_user_id) DO NOTHING").bind(user.id, shopId, customerId2).run();
            return respond({ ok: true, pinned: true }, 200, { "Cache-Control": "private, no-store" });
          }
          await env.DB.prepare("DELETE FROM seller_shop_chat_pins WHERE seller_user_id=? AND shop_id=? AND customer_user_id=?").bind(user.id, shopId, customerId2).run();
          return respond({ ok: true, pinned: false }, 200, { "Cache-Control": "private, no-store" });
        } catch {
          return respond({ ok: false, error: "database_query_failed" }, 503);
        }
      }
      if (sellerShopChatPinMatch) return methodNotAllowed("POST, DELETE, OPTIONS");
      const sellerShopChatMatch = url.pathname.match(/^\/api\/seller\/shop-chats\/([^/]+)\/([^/]+)$/);
      if (sellerShopChatMatch && request.method === "OPTIONS") {
        return corsPreflight(request, env, "GET, POST, DELETE, OPTIONS", "Content-Type, Authorization", requestId);
      }
      if (url.pathname === "/api/seller/shop-chats" && request.method === "GET") {
        const user = await getSessionUser(request, env);
        if (!user) return respond({ ok: false, error: "unauthorized" }, 401);
        if (!canManageShop(user)) return respond({ ok: false, error: "seller_only" }, 403);
        const limited = rateLimit(request, "sellerShopChatRead", RATE_LIMITS.sellerShopChatRead, requestId);
        if (limited) return limited;
        const rawLimit = Number(url.searchParams.get("limit") || 50);
        const offset = Number(url.searchParams.get("offset") || 0);
        if (!Number.isInteger(rawLimit) || rawLimit < 1 || rawLimit > 100 || !Number.isInteger(offset) || offset < 0 || offset > 1e6) return respond({ ok: false, error: "invalid_pagination" }, 400);
        const q = String(url.searchParams.get("q") || "").trim();
        if (utf8ByteLength(q) > 80) return respond({ ok: false, error: "invalid_search_query" }, 400);
        const rawFilter = String(url.searchParams.get("filter") || "").trim();
        if (rawFilter && rawFilter !== "all" && rawFilter !== "unanswered") return respond({ ok: false, error: "invalid_filter" }, 400);
        const unanswered = rawFilter === "unanswered";
        const pattern = "%" + q.replace(/[\\%_]/g, (ch) => "\\" + ch) + "%";
        try {
          const result = await env.DB.prepare(
            `SELECT sm.shop_id,sa.shop_name,sm.customer_user_id,
                  MAX(sm.created_at) AS last_at,
                  COUNT(*) AS message_count,
                  COALESCE(SUM(CASE WHEN sm.sender_user_id=sm.customer_user_id AND sm.read_at IS NULL THEN 1 ELSE 0 END),0) AS unread,
                  COALESCE(MAX(pr.display_name),'\u0645\u0634\u062A\u0631\u06CC') AS customer_name,
                  MAX(pr.avatar_url) AS customer_avatar,
                  (SELECT x.body FROM shop_messages x WHERE x.deleted_at IS NULL AND x.shop_id=sm.shop_id AND x.customer_user_id=sm.customer_user_id AND x.hidden_at IS NULL AND x.rowid > COALESCE((SELECT cc.cleared_seq FROM shop_chat_clears cc WHERE cc.user_id=? AND cc.shop_id=x.shop_id AND cc.customer_user_id=x.customer_user_id),0) ORDER BY x.created_at DESC,x.rowid DESC LIMIT 1) AS last_body,
                  (SELECT CASE WHEN x.media_key IS NOT NULL THEN 1 ELSE 0 END FROM shop_messages x WHERE x.deleted_at IS NULL AND x.shop_id=sm.shop_id AND x.customer_user_id=sm.customer_user_id AND x.hidden_at IS NULL AND x.rowid > COALESCE((SELECT cc.cleared_seq FROM shop_chat_clears cc WHERE cc.user_id=? AND cc.shop_id=x.shop_id AND cc.customer_user_id=x.customer_user_id),0) ORDER BY x.created_at DESC,x.rowid DESC LIMIT 1) AS last_has_media,
                  (SELECT x.sender_user_id FROM shop_messages x WHERE x.deleted_at IS NULL AND x.shop_id=sm.shop_id AND x.customer_user_id=sm.customer_user_id AND x.hidden_at IS NULL AND x.rowid > COALESCE((SELECT cc.cleared_seq FROM shop_chat_clears cc WHERE cc.user_id=? AND cc.shop_id=x.shop_id AND cc.customer_user_id=x.customer_user_id),0) ORDER BY x.created_at DESC,x.rowid DESC LIMIT 1) AS last_sender_user_id,(SELECT (x.lat IS NOT NULL) FROM shop_messages x WHERE x.deleted_at IS NULL AND x.shop_id=sm.shop_id AND x.customer_user_id=sm.customer_user_id AND x.hidden_at IS NULL AND x.rowid > COALESCE((SELECT cc.cleared_seq FROM shop_chat_clears cc WHERE cc.user_id=? AND cc.shop_id=x.shop_id AND cc.customer_user_id=x.customer_user_id),0) ORDER BY x.created_at DESC,x.rowid DESC LIMIT 1) AS last_has_location,CASE WHEN pin.customer_user_id IS NOT NULL THEN 1 ELSE 0 END AS pinned
           FROM shop_messages sm
           JOIN seller_applications sa ON sa.id=sm.shop_id AND sa.user_id=? AND sa.status='approved'
           LEFT JOIN profiles pr ON pr.user_id=sm.customer_user_id
           LEFT JOIN seller_shop_chat_pins pin ON pin.seller_user_id=? AND pin.shop_id=sm.shop_id AND pin.customer_user_id=sm.customer_user_id
           WHERE sm.hidden_at IS NULL AND sm.deleted_at IS NULL
             AND sm.rowid > COALESCE((SELECT cc.cleared_seq FROM shop_chat_clears cc WHERE cc.user_id=? AND cc.shop_id=sm.shop_id AND cc.customer_user_id=sm.customer_user_id),0)
             AND (?=0 OR (SELECT x.sender_user_id FROM shop_messages x WHERE x.deleted_at IS NULL AND x.shop_id=sm.shop_id AND x.customer_user_id=sm.customer_user_id AND x.hidden_at IS NULL AND x.rowid > COALESCE((SELECT cc.cleared_seq FROM shop_chat_clears cc WHERE cc.user_id=? AND cc.shop_id=x.shop_id AND cc.customer_user_id=x.customer_user_id),0) ORDER BY x.created_at DESC,x.rowid DESC LIMIT 1)=sm.customer_user_id)
             AND (?='' OR COALESCE(pr.display_name,'\u0645\u0634\u062A\u0631\u06CC') LIKE ? ESCAPE '\\' OR EXISTS(SELECT 1 FROM shop_messages x WHERE x.deleted_at IS NULL AND x.shop_id=sm.shop_id AND x.customer_user_id=sm.customer_user_id AND x.hidden_at IS NULL AND x.body LIKE ? ESCAPE '\\' AND x.rowid > COALESCE((SELECT cc.cleared_seq FROM shop_chat_clears cc WHERE cc.user_id=? AND cc.shop_id=x.shop_id AND cc.customer_user_id=x.customer_user_id),0)))
           GROUP BY sm.shop_id,sm.customer_user_id
           ORDER BY pinned DESC,last_at DESC,sm.shop_id DESC,sm.customer_user_id DESC LIMIT ? OFFSET ?`
          ).bind(user.id, user.id, user.id, user.id, user.id, user.id, user.id, unanswered ? 1 : 0, user.id, q, pattern, pattern, user.id, rawLimit + 1, offset).all();
          const rows = (result.results || []).slice(0, rawLimit);
          const total = await env.DB.prepare(
            `SELECT COUNT(*) AS n FROM shop_messages sm JOIN seller_applications sa ON sa.id=sm.shop_id AND sa.user_id=? AND sa.status='approved'
           WHERE sm.sender_user_id=sm.customer_user_id AND sm.read_at IS NULL AND sm.hidden_at IS NULL AND sm.deleted_at IS NULL
             AND sm.rowid > COALESCE((SELECT cc.cleared_seq FROM shop_chat_clears cc WHERE cc.user_id=? AND cc.shop_id=sm.shop_id AND cc.customer_user_id=sm.customer_user_id),0)`
          ).bind(user.id, user.id).first();
          return respond({
            ok: true,
            chats: rows.map((row) => ({
              shop_id: row.shop_id,
              shop_name: row.shop_name || "\u0641\u0631\u0648\u0634\u06AF\u0627\u0647",
              customer_user_id: row.customer_user_id,
              customer_name: row.customer_name || "\u0645\u0634\u062A\u0631\u06CC",
              customer_avatar: row.customer_avatar || null,
              last_body: String(row.last_body || ""),
              last_has_media: Number(row.last_has_media || 0) === 1,
              last_has_location: Number(row.last_has_location || 0) === 1,
              pinned: Number(row.pinned || 0) === 1,
              last_from: row.last_sender_user_id === row.customer_user_id ? "customer" : "seller",
              message_count: Number(row.message_count || 0),
              unread: Number(row.unread || 0),
              last_at: row.last_at || ""
            })),
            total_unread: Number(total?.n || 0),
            filter: unanswered ? "unanswered" : "all",
            pagination: { limit: rawLimit, offset, has_more: (result.results || []).length > rawLimit }
          }, 200, { "Cache-Control": "private, no-store" });
        } catch {
          return respond({ ok: false, error: "database_query_failed" }, 503);
        }
      }
      if (sellerShopChatMatch && (request.method === "GET" || request.method === "POST" || request.method === "DELETE")) {
        const user = await getSessionUser(request, env);
        if (!user) return respond({ ok: false, error: "unauthorized" }, 401);
        if (!canManageShop(user)) return respond({ ok: false, error: "seller_only" }, 403);
        const limited = rateLimit(request, request.method === "GET" ? "sellerShopChatRead" : request.method === "DELETE" ? "sellerShopChatClear" : "sellerShopChatWrite", request.method === "GET" ? RATE_LIMITS.sellerShopChatRead : request.method === "DELETE" ? RATE_LIMITS.sellerShopChatClear : RATE_LIMITS.sellerShopChatWrite, requestId);
        if (limited) return limited;
        let shopId = "", customerId2 = "";
        try {
          shopId = decodeURIComponent(sellerShopChatMatch[1]);
          customerId2 = decodeURIComponent(sellerShopChatMatch[2]);
        } catch {
          return respond({ ok: false, error: "invalid_chat_id" }, 400);
        }
        if (!shopId || shopId.includes("/") || shopId.length > 128 || !customerId2 || customerId2.includes("/") || customerId2.length > 128) return respond({ ok: false, error: "invalid_chat_id" }, 400);
        try {
          const shop = await env.DB.prepare(
            "SELECT sa.id,sa.shop_name FROM seller_applications sa JOIN users u ON u.id=sa.user_id AND u.status='active' WHERE sa.id=? AND sa.user_id=? AND sa.status='approved' LIMIT 1"
          ).bind(shopId, user.id).first();
          if (!shop) return respond({ ok: false, error: "chat_not_found" }, 404);
          const customer = await env.DB.prepare(
            "SELECT u.id,COALESCE(p.display_name,'\u0645\u0634\u062A\u0631\u06CC') AS display_name,p.avatar_url FROM users u LEFT JOIN profiles p ON p.user_id=u.id WHERE u.id=? AND u.status='active' LIMIT 1"
          ).bind(customerId2).first();
          if (!customer) return respond({ ok: false, error: "chat_not_found" }, 404);
          const thread = await env.DB.prepare(
            "SELECT 1 AS x FROM shop_messages WHERE shop_id=? AND customer_user_id=? AND hidden_at IS NULL AND deleted_at IS NULL LIMIT 1"
          ).bind(shopId, customerId2).first();
          if (!thread) return respond({ ok: false, error: "chat_not_found" }, 404);
          if (await blockEdgeExists(env.DB, user.id, customerId2)) return respond({ ok: false, error: "chat_not_found" }, 404);
          if (request.method === "DELETE") {
            const last = await env.DB.prepare("SELECT COALESCE(MAX(rowid),0) AS seq FROM shop_messages WHERE shop_id=? AND customer_user_id=?").bind(shopId, customerId2).first();
            const seq = Number(last?.seq || 0);
            await env.DB.prepare("INSERT INTO shop_chat_clears (user_id,shop_id,customer_user_id,cleared_seq,cleared_at) VALUES (?,?,?,?,CURRENT_TIMESTAMP) ON CONFLICT(user_id,shop_id,customer_user_id) DO UPDATE SET cleared_seq=excluded.cleared_seq,cleared_at=CURRENT_TIMESTAMP").bind(user.id, shopId, customerId2, seq).run();
            return respond({ ok: true, cleared: true, cleared_seq: seq }, 200, { "Cache-Control": "private, no-store" });
          }
          if (request.method === "GET") {
            const limit = Number(url.searchParams.get("limit") || 50);
            const cursor = parseSocialCursor(url.searchParams.get("before"));
            if (!Number.isInteger(limit) || limit < 1 || limit > 100 || !cursor) return respond({ ok: false, error: "invalid_pagination" }, 400);
            const q = String(url.searchParams.get("q") || "").trim();
            if (utf8ByteLength(q) > 80) return respond({ ok: false, error: "invalid_search_query" }, 400);
            const pattern = "%" + q.replace(/[\\%_]/g, (ch) => "\\" + ch) + "%";
            const rows = await env.DB.prepare(
              "SELECT m.id,m.sender_user_id,m.body,(m.media_key IS NOT NULL) AS has_media,(m.lat IS NOT NULL) AS has_location,m.lat,m.lng,m.is_auto_reply,m.edited_at,m.deleted_at,m.read_at,m.created_at,m.rowid AS seq,m.reply_to_id,rp.body AS reply_body,rp.sender_user_id AS reply_sender_user_id,(rp.media_key IS NOT NULL) AS reply_has_media,(rp.lat IS NOT NULL) AS reply_has_location FROM shop_messages m LEFT JOIN shop_messages rp ON rp.id=m.reply_to_id AND rp.hidden_at IS NULL AND rp.deleted_at IS NULL WHERE m.shop_id=? AND m.customer_user_id=? AND m.hidden_at IS NULL AND m.rowid > COALESCE((SELECT c.cleared_seq FROM shop_chat_clears c WHERE c.user_id=? AND c.shop_id=? AND c.customer_user_id=?),0) AND (?='' OR (m.deleted_at IS NULL AND m.body LIKE ? ESCAPE '\\')) AND (?='' OR m.created_at<? OR (m.created_at=? AND m.rowid<?)) ORDER BY m.created_at DESC,m.rowid DESC LIMIT ?"
            ).bind(shopId, customerId2, user.id, shopId, customerId2, q, pattern, cursor.createdAt, cursor.createdAt, cursor.createdAt, cursor.id, limit + 1).all();
            const page = (rows.results || []).slice(0, limit);
            const hasMore = (rows.results || []).length > limit;
            const oldest = page[page.length - 1];
            await env.DB.prepare(
              "UPDATE shop_messages SET read_at=CURRENT_TIMESTAMP WHERE shop_id=? AND customer_user_id=? AND sender_user_id=? AND read_at IS NULL"
            ).bind(shopId, customerId2, customerId2).run();
            return respond({
              ok: true,
              shop: { id: shop.id, name: shop.shop_name || "\u0641\u0631\u0648\u0634\u06AF\u0627\u0647" },
              customer: { user_id: customer.id, display_name: customer.display_name || "\u0645\u0634\u062A\u0631\u06CC", avatar_url: customer.avatar_url || null },
              messages: page.slice().reverse().map((row) => shopChatMessageView(row, user.id)),
              query: q,
              pagination: { limit, has_more: hasMore, next_cursor: hasMore && oldest ? `${oldest.created_at}|${oldest.seq}` : null }
            }, 200, { "Cache-Control": "private, no-store" });
          }
          const contentType = String(request.headers.get("Content-Type") || "").toLowerCase();
          let body = "", mediaBytes = null, mediaMime = null, mediaSize = 0, lat = null, lng = null, locationSet = false, replyToId = null;
          if (contentType.startsWith("multipart/form-data")) {
            const limitedMedia = rateLimit(request, "sellerShopChatMedia", RATE_LIMITS.sellerShopChatMedia, requestId);
            if (limitedMedia) return limitedMedia;
            if (Number(request.headers.get("Content-Length") || 0) > 6 * 1024 * 1024) return respond({ ok: false, error: "body_too_large" }, 413);
            let form;
            try {
              form = await request.formData();
            } catch {
              return respond({ ok: false, error: "invalid_media_form" }, 400);
            }
            body = String(form.get("body") || "").trim();
            const file = form.get("media");
            if (file && typeof file !== "string" && typeof file.arrayBuffer === "function" && file.size > 0) {
              if (file.size > 5 * 1024 * 1024) return respond({ ok: false, error: "message_media_too_large" }, 400);
              mediaMime = String(file.type || "").toLowerCase();
              if (!["image/jpeg", "image/png", "image/webp"].includes(mediaMime)) return respond({ ok: false, error: "unsupported_message_media" }, 400);
              mediaBytes = new Uint8Array(await file.arrayBuffer());
              const signatureOk = mediaMime === "image/jpeg" ? mediaBytes[0] === 255 && mediaBytes[1] === 216 && mediaBytes[2] === 255 : mediaMime === "image/png" ? mediaBytes[0] === 137 && mediaBytes[1] === 80 && mediaBytes[2] === 78 && mediaBytes[3] === 71 : String.fromCharCode(...mediaBytes.slice(0, 4)) === "RIFF" && String.fromCharCode(...mediaBytes.slice(8, 12)) === "WEBP";
              if (!signatureOk) return respond({ ok: false, error: "invalid_media_content" }, 400);
              mediaSize = file.size;
            }
            const formLat = form.has("lat") ? form.get("lat") : void 0;
            const formLng = form.has("lng") ? form.get("lng") : void 0;
            const location = parseShopChatLocation(formLat, formLng);
            if (location.error) return respond({ ok: false, error: location.error }, 400);
            if (location.provided) {
              lat = location.lat;
              lng = location.lng;
              locationSet = true;
            }
            if (!body && !mediaBytes && !locationSet) return respond({ ok: false, error: "invalid_message" }, 400);
            const formReply = String(form.get("reply_to_id") || "").trim();
            if (formReply) replyToId = formReply;
          } else {
            if (!requireJsonContentType(request)) return respond({ ok: false, error: "content_type_required" }, 415);
            const parsed = await parseBody(request, 8 * 1024);
            if (parsed.error) return respond({ ok: false, error: parsed.error.code || "invalid_json" }, parsed.error.code === "body_too_large" ? 413 : 400);
            body = String(parsed.body?.body || "").trim();
            const location = parseShopChatLocation(parsed.body?.lat, parsed.body?.lng);
            if (location.error) return respond({ ok: false, error: location.error }, 400);
            if (location.provided) {
              lat = location.lat;
              lng = location.lng;
              locationSet = true;
            }
            if (!body && !locationSet) return respond({ ok: false, error: "invalid_message" }, 400);
            if (parsed.body?.reply_to_id) replyToId = String(parsed.body.reply_to_id).trim();
          }
          if (body.length > 2e3 || utf8ByteLength(body) > 2e3) return respond({ ok: false, error: "invalid_message" }, 400);
          if (replyToId) {
            const replyCustomerId = user.role === "customer" ? user.id : customerId2;
            if (replyToId.length > 128 || replyToId.includes("/")) return respond({ ok: false, error: "invalid_reply_to" }, 400);
            const replyTarget = await env.DB.prepare(
              "SELECT 1 AS x FROM shop_messages WHERE id=? AND shop_id=? AND customer_user_id=? AND hidden_at IS NULL AND deleted_at IS NULL AND rowid > COALESCE((SELECT cc.cleared_seq FROM shop_chat_clears cc WHERE cc.user_id=? AND cc.shop_id=? AND cc.customer_user_id=?),0) LIMIT 1"
            ).bind(replyToId, shopId, replyCustomerId, user.id, shopId, replyCustomerId).first();
            if (!replyTarget) return respond({ ok: false, error: "reply_not_found" }, 404);
          }
          let mediaKey = null;
          try {
            if (mediaBytes) {
              const mediaStore = socialMediaStore(env);
              if (!mediaStore) return respond({ ok: false, error: "social_media_storage_unavailable" }, 503);
              mediaKey = "shop-chat/" + shopId + "/" + customerId2 + "/" + crypto.randomUUID();
              await mediaStore.put(mediaKey, mediaBytes, { httpMetadata: { contentType: mediaMime } });
            }
            const id = crypto.randomUUID();
            await env.DB.prepare(
              "INSERT INTO shop_messages (id,shop_id,customer_user_id,sender_user_id,body,media_key,media_mime,media_size,lat,lng,reply_to_id) VALUES (?,?,?,?,?,?,?,?,?,?,?)"
            ).bind(id, shopId, customerId2, user.id, body, mediaKey, mediaMime, mediaSize || null, lat, lng, replyToId).run();
            const saved = await env.DB.prepare(
              "SELECT m.id,m.sender_user_id,m.body,(m.media_key IS NOT NULL) AS has_media,(m.lat IS NOT NULL) AS has_location,m.lat,m.lng,m.is_auto_reply,m.edited_at,m.deleted_at,m.read_at,m.created_at,m.reply_to_id,rp.body AS reply_body,rp.sender_user_id AS reply_sender_user_id,(rp.media_key IS NOT NULL) AS reply_has_media,(rp.lat IS NOT NULL) AS reply_has_location FROM shop_messages m LEFT JOIN shop_messages rp ON rp.id=m.reply_to_id AND rp.hidden_at IS NULL AND rp.deleted_at IS NULL WHERE m.id=? LIMIT 1"
            ).bind(id).first();
            await notifySocial(env, {
              userId: customerId2,
              actorUserId: user.id,
              kind: "shop_message_reply",
              shopId: shop.id,
              commentId: id,
              note: body ? body.slice(0, 160) : locationSet ? "\u{1F4CD} \u0645\u0648\u0642\u0639\u06CC\u062A" : "\u{1F4F7} \u062A\u0635\u0648\u06CC\u0631"
            });
            return respond({ ok: true, message: saved ? shopChatMessageView(saved, user.id) : null }, 201, { "Cache-Control": "private, no-store" });
          } catch {
            if (mediaKey) {
              const store = socialMediaStore(env);
              if (store) await store.delete(mediaKey).catch(() => {
              });
            }
            return respond({ ok: false, error: "database_query_failed" }, 503);
          }
        } catch {
          return respond({ ok: false, error: "database_query_failed" }, 503);
        }
      }
      if (url.pathname === "/api/seller/shop-chats" || sellerShopChatMatch) return methodNotAllowed("GET, POST, DELETE, OPTIONS");
      if (url.pathname === "/api/seller/quick-replies" && request.method === "OPTIONS") {
        return corsPreflight(request, env, "GET, POST, OPTIONS", "Content-Type, Authorization", requestId);
      }
      const sellerQuickReplyMatch = url.pathname.match(/^\/api\/seller\/quick-replies\/([^/]+)$/);
      if (sellerQuickReplyMatch && request.method === "OPTIONS") {
        return corsPreflight(request, env, "PATCH, DELETE, OPTIONS", "Content-Type, Authorization", requestId);
      }
      if (url.pathname === "/api/seller/quick-replies" && request.method === "GET") {
        const user = await getSessionUser(request, env);
        if (!user) return respond({ ok: false, error: "unauthorized" }, 401);
        if (!canManageShop(user)) return respond({ ok: false, error: "seller_only" }, 403);
        const limited = rateLimit(request, "sellerQuickReplyRead", RATE_LIMITS.sellerQuickReplyRead, requestId);
        if (limited) return limited;
        try {
          const result = await env.DB.prepare(
            "SELECT id,body,created_at,updated_at FROM seller_quick_replies WHERE seller_user_id=? ORDER BY created_at ASC,id ASC LIMIT 20"
          ).bind(user.id).all();
          return respond({ ok: true, quick_replies: (result.results || []).map((row) => ({ id: row.id, body: String(row.body || ""), created_at: row.created_at || "", updated_at: row.updated_at || "" })), limit: 20 }, 200, { "Cache-Control": "private, no-store" });
        } catch {
          return respond({ ok: false, error: "database_query_failed" }, 503);
        }
      }
      if (url.pathname === "/api/seller/quick-replies" && request.method === "POST") {
        const user = await getSessionUser(request, env);
        if (!user) return respond({ ok: false, error: "unauthorized" }, 401);
        if (!canManageShop(user)) return respond({ ok: false, error: "seller_only" }, 403);
        const limited = rateLimit(request, "sellerQuickReplyWrite", RATE_LIMITS.sellerQuickReplyWrite, requestId);
        if (limited) return limited;
        if (!requireJsonContentType(request)) return respond({ ok: false, error: "content_type_required" }, 415);
        const parsed = await parseBody(request, 2 * 1024);
        if (parsed.error) return respond({ ok: false, error: parsed.error.code || "invalid_json" }, parsed.error.code === "body_too_large" ? 413 : 400);
        const body = String(parsed.body?.body || "").trim();
        if (!body || body.length > 200 || utf8ByteLength(body) > 200) return respond({ ok: false, error: "invalid_quick_reply" }, 400);
        try {
          const count = await env.DB.prepare("SELECT COUNT(*) AS n FROM seller_quick_replies WHERE seller_user_id=?").bind(user.id).first();
          if (Number(count?.n || 0) >= 20) return respond({ ok: false, error: "quick_reply_limit" }, 409);
          const id = crypto.randomUUID();
          await env.DB.prepare("INSERT INTO seller_quick_replies (id,seller_user_id,body) VALUES (?,?,?)").bind(id, user.id, body).run();
          const saved = await env.DB.prepare("SELECT id,body,created_at,updated_at FROM seller_quick_replies WHERE id=? LIMIT 1").bind(id).first();
          return respond({ ok: true, quick_reply: saved ? { id: saved.id, body: String(saved.body || ""), created_at: saved.created_at || "", updated_at: saved.updated_at || "" } : { id, body, created_at: "", updated_at: "" } }, 201, { "Cache-Control": "private, no-store" });
        } catch {
          return respond({ ok: false, error: "database_query_failed" }, 503);
        }
      }
      if (sellerQuickReplyMatch && request.method === "PATCH") {
        const user = await getSessionUser(request, env);
        if (!user) return respond({ ok: false, error: "unauthorized" }, 401);
        if (!canManageShop(user)) return respond({ ok: false, error: "seller_only" }, 403);
        const limited = rateLimit(request, "sellerQuickReplyWrite", RATE_LIMITS.sellerQuickReplyWrite, requestId);
        if (limited) return limited;
        let replyId = "";
        try {
          replyId = decodeURIComponent(sellerQuickReplyMatch[1]);
        } catch {
          return respond({ ok: false, error: "invalid_quick_reply_id" }, 400);
        }
        if (!replyId || replyId.includes("/") || replyId.length > 128) return respond({ ok: false, error: "invalid_quick_reply_id" }, 400);
        if (!requireJsonContentType(request)) return respond({ ok: false, error: "content_type_required" }, 415);
        const parsed = await parseBody(request, 2 * 1024);
        if (parsed.error) return respond({ ok: false, error: parsed.error.code || "invalid_json" }, parsed.error.code === "body_too_large" ? 413 : 400);
        const body = String(parsed.body?.body || "").trim();
        if (!body || body.length > 200 || utf8ByteLength(body) > 200) return respond({ ok: false, error: "invalid_quick_reply" }, 400);
        try {
          const result = await env.DB.prepare("UPDATE seller_quick_replies SET body=?,updated_at=CURRENT_TIMESTAMP WHERE id=? AND seller_user_id=?").bind(body, replyId, user.id).run();
          if (!Number(result?.meta?.changes || 0)) return respond({ ok: false, error: "quick_reply_not_found" }, 404);
          const saved = await env.DB.prepare("SELECT id,body,created_at,updated_at FROM seller_quick_replies WHERE id=? LIMIT 1").bind(replyId).first();
          return respond({ ok: true, quick_reply: { id: replyId, body: String(saved?.body || body), created_at: saved?.created_at || "", updated_at: saved?.updated_at || "" } }, 200, { "Cache-Control": "private, no-store" });
        } catch {
          return respond({ ok: false, error: "database_query_failed" }, 503);
        }
      }
      if (sellerQuickReplyMatch && request.method === "DELETE") {
        const user = await getSessionUser(request, env);
        if (!user) return respond({ ok: false, error: "unauthorized" }, 401);
        if (!canManageShop(user)) return respond({ ok: false, error: "seller_only" }, 403);
        const limited = rateLimit(request, "sellerQuickReplyWrite", RATE_LIMITS.sellerQuickReplyWrite, requestId);
        if (limited) return limited;
        let replyId = "";
        try {
          replyId = decodeURIComponent(sellerQuickReplyMatch[1]);
        } catch {
          return respond({ ok: false, error: "invalid_quick_reply_id" }, 400);
        }
        if (!replyId || replyId.includes("/") || replyId.length > 128) return respond({ ok: false, error: "invalid_quick_reply_id" }, 400);
        try {
          const result = await env.DB.prepare("DELETE FROM seller_quick_replies WHERE id=? AND seller_user_id=?").bind(replyId, user.id).run();
          if (!Number(result?.meta?.changes || 0)) return respond({ ok: false, error: "quick_reply_not_found" }, 404);
          return respond({ ok: true }, 200, { "Cache-Control": "private, no-store" });
        } catch {
          return respond({ ok: false, error: "database_query_failed" }, 503);
        }
      }
      if (url.pathname === "/api/seller/quick-replies" || sellerQuickReplyMatch) return methodNotAllowed("GET, POST, PATCH, DELETE, OPTIONS");
      if (url.pathname === "/api/seller/product-questions" && request.method === "OPTIONS") {
        return corsPreflight(request, env, "GET, OPTIONS", "Content-Type, Authorization", requestId);
      }
      const sellerProductQuestionMatch = url.pathname.match(/^\/api\/seller\/product-questions\/([^/]+)$/);
      if (sellerProductQuestionMatch && request.method === "OPTIONS") {
        return corsPreflight(request, env, "PATCH, OPTIONS", "Content-Type, Authorization", requestId);
      }
      if (url.pathname === "/api/seller/product-questions" && request.method === "GET") {
        const user = await getSessionUser(request, env);
        if (!user) return respond({ ok: false, error: "unauthorized" }, 401);
        if (!canManageShop(user)) return respond({ ok: false, error: "seller_only" }, 403);
        const limited = rateLimit(request, "sellerProductQuestionRead", RATE_LIMITS.sellerProductQuestionRead, requestId);
        if (limited) return limited;
        const rawLimit = Number(url.searchParams.get("limit") || 50);
        const offset = Number(url.searchParams.get("offset") || 0);
        if (!Number.isInteger(rawLimit) || rawLimit < 1 || rawLimit > 100 || !Number.isInteger(offset) || offset < 0 || offset > 1e6) return respond({ ok: false, error: "invalid_pagination" }, 400);
        try {
          const result = await env.DB.prepare(
            `SELECT pq.id,pq.product_id,p.name AS product_name,pq.body,pq.seller_reply,pq.seller_reply_at,pq.created_at
           FROM product_questions pq JOIN products p ON p.id=pq.product_id
           WHERE p.seller_user_id=? AND pq.status='published'
           ORDER BY pq.created_at DESC,pq.id DESC LIMIT ? OFFSET ?`
          ).bind(user.id, rawLimit + 1, offset).all();
          const rows = result.results || [];
          return respond({
            ok: true,
            questions: rows.slice(0, rawLimit).map((row) => ({
              id: row.id,
              product_id: row.product_id,
              product_name: row.product_name || "",
              body: String(row.body || ""),
              reply: String(row.seller_reply || ""),
              reply_at: row.seller_reply_at || "",
              created_at: row.created_at || ""
            })),
            pagination: { limit: rawLimit, offset, has_more: rows.length > rawLimit, next_offset: rows.length > rawLimit ? offset + rawLimit : null }
          }, 200, { "Cache-Control": "private, no-store" });
        } catch {
          return respond({ ok: false, error: "database_query_failed" }, 503);
        }
      }
      if (sellerProductQuestionMatch && request.method === "PATCH") {
        const user = await getSessionUser(request, env);
        if (!user) return respond({ ok: false, error: "unauthorized" }, 401);
        if (!canManageShop(user)) return respond({ ok: false, error: "seller_only" }, 403);
        const limited = rateLimit(request, "sellerProductQuestionWrite", RATE_LIMITS.sellerProductQuestionWrite, requestId);
        if (limited) return limited;
        if (!requireJsonContentType(request)) return respond({ ok: false, error: "content_type_required" }, 415);
        let questionId = "";
        try {
          questionId = decodeURIComponent(sellerProductQuestionMatch[1]);
        } catch {
          return respond({ ok: false, error: "invalid_question_id" }, 400);
        }
        if (!questionId || questionId.includes("/") || questionId.length > 128) return respond({ ok: false, error: "invalid_question_id" }, 400);
        const parsed = await parseBody(request, 2 * 1024);
        if (parsed.error) return respond({ ok: false, error: parsed.error.code || "invalid_json" }, 400);
        const reply = String(parsed.body?.reply || "").trim();
        if (reply.length > 500) return respond({ ok: false, error: "invalid_question_reply" }, 400);
        try {
          const question = await env.DB.prepare(
            `SELECT pq.id,pq.product_id,pq.customer_user_id,pq.seller_reply,p.name AS product_name
           FROM product_questions pq JOIN products p ON p.id=pq.product_id
           WHERE pq.id=? AND p.seller_user_id=? AND pq.status='published' LIMIT 1`
          ).bind(questionId, user.id).first();
          if (!question) return respond({ ok: false, error: "question_not_found" }, 404);
          const hadReply = Boolean(question.seller_reply);
          await env.DB.prepare(
            "UPDATE product_questions SET seller_reply=?, seller_reply_at=CASE WHEN ? IS NULL THEN NULL ELSE CURRENT_TIMESTAMP END WHERE id=?"
          ).bind(reply || null, reply || null, questionId).run();
          if (reply && !hadReply) {
            await notifySocial(env, {
              userId: question.customer_user_id,
              actorUserId: user.id,
              kind: "product_question_reply",
              productId: question.product_id,
              commentId: questionId,
              note: reply.slice(0, 160)
            });
          }
          const saved = await env.DB.prepare("SELECT seller_reply,seller_reply_at FROM product_questions WHERE id=? LIMIT 1").bind(questionId).first();
          return respond({ ok: true, question: { id: questionId, reply: String(saved?.seller_reply || ""), reply_at: saved?.seller_reply_at || "" } }, 200);
        } catch {
          return respond({ ok: false, error: "database_query_failed" }, 503);
        }
      }
      if (url.pathname === "/api/seller/product-questions" || sellerProductQuestionMatch) return methodNotAllowed("GET, PATCH, OPTIONS");
      if (url.pathname === "/api/seller/shop-reviews" && request.method === "OPTIONS") {
        return corsPreflight(request, env, "GET, OPTIONS", "Content-Type, Authorization", requestId);
      }
      const sellerShopReviewMatch = url.pathname.match(/^\/api\/seller\/shop-reviews\/([^/]+)$/);
      if (sellerShopReviewMatch && request.method === "OPTIONS") {
        return corsPreflight(request, env, "PATCH, OPTIONS", "Content-Type, Authorization", requestId);
      }
      if (url.pathname === "/api/seller/shop-reviews" && request.method === "GET") {
        const user = await getSessionUser(request, env);
        if (!user) return respond({ ok: false, error: "unauthorized" }, 401);
        if (!canManageShop(user)) return respond({ ok: false, error: "seller_only" }, 403);
        const rawLimit = Number(url.searchParams.get("limit") || 50);
        const offset = Number(url.searchParams.get("offset") || 0);
        if (!Number.isInteger(rawLimit) || rawLimit < 1 || rawLimit > 100 || !Number.isInteger(offset) || offset < 0 || offset > 1e6) return respond({ ok: false, error: "invalid_pagination" }, 400);
        try {
          const shop = await env.DB.prepare(
            `SELECT sa.id FROM seller_applications sa JOIN users u ON u.id=sa.user_id AND (u.role='seller' OR u.shop_enabled=1) AND u.status='active'
           WHERE sa.user_id=? AND sa.status='approved' ORDER BY sa.created_at DESC,sa.id DESC LIMIT 1`
          ).bind(user.id).first();
          if (!shop) return respond({ ok: false, error: "shop_not_found" }, 404);
          const result = await env.DB.prepare(
            `SELECT id,shop_id,rating,body,created_at,seller_reply,seller_reply_at,photo_key,photo_mime,photo_size,photo_updated_at FROM shop_reviews
           WHERE shop_id=? AND status='published' ORDER BY created_at DESC,id DESC LIMIT ? OFFSET ?`
          ).bind(shop.id, rawLimit + 1, offset).all();
          const rows = result.results || [];
          return respond({
            ok: true,
            shop_id: shop.id,
            reviews: rows.slice(0, rawLimit).map(publicShopReviewView),
            pagination: { limit: rawLimit, offset, has_more: rows.length > rawLimit, next_offset: rows.length > rawLimit ? offset + rawLimit : null }
          }, 200, { "Cache-Control": "private, no-store" });
        } catch {
          return respond({ ok: false, error: "database_query_failed" }, 503);
        }
      }
      if (sellerShopReviewMatch && request.method === "PATCH") {
        const user = await getSessionUser(request, env);
        if (!user) return respond({ ok: false, error: "unauthorized" }, 401);
        if (!canManageShop(user)) return respond({ ok: false, error: "seller_only" }, 403);
        const limited = rateLimit(request, "sellerShopReviewReply", RATE_LIMITS.sellerShopReviewReply, requestId);
        if (limited) return limited;
        if (!requireJsonContentType(request)) return respond({ ok: false, error: "content_type_required" }, 415);
        const parsed = await parseBody(request, 2 * 1024);
        if (parsed.error) return respond({ ok: false, error: parsed.error.code || "invalid_json" }, 400);
        const reply = String(parsed.body?.reply || "").trim();
        if (reply.length > 500) return respond({ ok: false, error: "invalid_review_reply" }, 400);
        let reviewId = "";
        try {
          reviewId = decodeURIComponent(sellerShopReviewMatch[1]);
        } catch {
          return respond({ ok: false, error: "invalid_review_id" }, 400);
        }
        if (!reviewId || reviewId.includes("/") || reviewId.length > 128) return respond({ ok: false, error: "invalid_review_id" }, 400);
        try {
          const shop = await env.DB.prepare(
            `SELECT sa.id FROM seller_applications sa JOIN users u ON u.id=sa.user_id AND (u.role='seller' OR u.shop_enabled=1) AND u.status='active'
           WHERE sa.user_id=? AND sa.status='approved' ORDER BY sa.created_at DESC,sa.id DESC LIMIT 1`
          ).bind(user.id).first();
          if (!shop) return respond({ ok: false, error: "shop_not_found" }, 404);
          const review = await env.DB.prepare(
            "SELECT id,customer_user_id,seller_reply FROM shop_reviews WHERE id=? AND shop_id=? AND status='published' LIMIT 1"
          ).bind(reviewId, shop.id).first();
          if (!review) return respond({ ok: false, error: "review_not_found" }, 404);
          const hadReply = Boolean(review.seller_reply);
          await env.DB.prepare(
            "UPDATE shop_reviews SET seller_reply=?, seller_reply_at=CASE WHEN ? IS NULL THEN NULL ELSE CURRENT_TIMESTAMP END WHERE id=?"
          ).bind(reply || null, reply || null, reviewId).run();
          if (reply && !hadReply) {
            await notifySocial(env, {
              userId: review.customer_user_id,
              actorUserId: user.id,
              kind: "shop_review_reply",
              shopId: shop.id,
              commentId: reviewId,
              note: reply.slice(0, 160)
            });
          }
          const saved = await env.DB.prepare(
            "SELECT id,seller_reply,seller_reply_at FROM shop_reviews WHERE id=? LIMIT 1"
          ).bind(reviewId).first();
          return respond({ ok: true, review: { id: reviewId, reply: saved?.seller_reply || "", reply_at: saved?.seller_reply_at || "" } }, 200, { "Cache-Control": "private, no-store" });
        } catch {
          return respond({ ok: false, error: "database_query_failed" }, 503);
        }
      }
      if (sellerShopReviewMatch) return methodNotAllowed("PATCH, OPTIONS");
      if (url.pathname === "/api/seller/apply" && request.method === "POST") {
        const user = await getSessionUser(request, env);
        if (!user) return respond({ ok: false, error: "unauthorized" }, 401);
        if (user.role === "seller" || user.role === "admin" && Number(user.shop_enabled || 0) === 1) {
          return respond({ ok: false, error: "seller_already_approved" }, 409);
        }
        if (!["customer", "admin"].includes(user.role)) {
          await recordSellerApplyEvent(env, "seller_apply_rejected_role", "warn", requestId, user, { role: user.role });
          return respond({ ok: false, error: "seller_application_not_allowed" }, 403);
        }
        if (!requireJsonContentType(request)) return respond({ ok: false, error: "content_type_required" }, 415);
        const parsed = await parseBody(request, 8 * 1024);
        if (parsed.error) return respond({ ok: false, error: parsed.error.code || "invalid_json" }, 400);
        const body = parsed.body || {};
        await recordSellerApplyEvent(env, "seller_apply_received", "info", requestId, user, {
          role: user.role,
          client_version: String(body.client_version || "").slice(0, 20)
        });
        const shopName = String(body.shop_name || "").trim();
        const ownerName = String(body.owner_name || "").trim();
        const shopType = String(body.shop_type || "").trim();
        const city = String(body.city || "").trim();
        const address = String(body.address || "").trim();
        const openTime = String(body.open_time || "").trim();
        const closeTime = String(body.close_time || "").trim();
        const description = String(body.description || "").trim();
        if (utf8ByteLength(shopName) < 2 || utf8ByteLength(shopName) > 160) return respond({ ok: false, error: "invalid_shop_name" }, 400);
        if (utf8ByteLength(ownerName) < 2 || utf8ByteLength(ownerName) > 160 || utf8ByteLength(shopType) < 2 || utf8ByteLength(shopType) > 80 || utf8ByteLength(city) < 2 || utf8ByteLength(city) > 120 || utf8ByteLength(address) < 3 || utf8ByteLength(address) > 500 || utf8ByteLength(description) > 2e3) return respond({ ok: false, error: "invalid_application_details" }, 400);
        if (openTime && !/^([01]\d|2[0-3]):[0-5]\d$/.test(openTime) || closeTime && !/^([01]\d|2[0-3]):[0-5]\d$/.test(closeTime)) return respond({ ok: false, error: "invalid_business_hours" }, 400);
        const sellerLimit = await authRateLimit(env, request, "seller_apply", user.phone, 5, 3, requestId);
        if (sellerLimit) return sellerLimit;
        try {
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
            ).bind(id, user.id, shopName, ownerName, shopType, city, address, openTime || null, closeTime || null, description, user.id, shopName, city, user.id),
            env.DB.prepare(
              `UPDATE users SET
               role=CASE WHEN role='customer' THEN 'seller' ELSE role END,
               shop_enabled=1
             WHERE id=? AND role IN ('customer','admin') AND status='active'
             AND EXISTS (SELECT 1 FROM seller_applications WHERE user_id=? AND status='approved')`
            ).bind(user.id, user.id)
          ]);
          const saved = await env.DB.prepare(
            `SELECT id,shop_name,owner_name,shop_type,city,address,open_time,close_time,description,announcement_text,announcement_expires_at,announcement_updated_at,auto_reply_enabled,auto_reply_text,auto_reply_updated_at,logo_updated_at,cover_updated_at,gallery_json,status,created_at
           FROM seller_applications WHERE id=? LIMIT 1`
          ).bind(id).first();
          if (!saved) {
            const existing = await env.DB.prepare(
              `SELECT status FROM seller_applications WHERE user_id=? ORDER BY created_at DESC,id DESC LIMIT 1`
            ).bind(user.id).first();
            if (existing?.status === "approved") return respond({ ok: false, error: "seller_already_approved" }, 409);
            if (existing?.status === "pending") return respond({ ok: false, error: "application_pending" }, 409);
            return respond({ ok: false, error: "seller_application_save_failed" }, 503);
          }
          await recordSellerApplyEvent(env, "seller_apply_succeeded", "info", requestId, user, {
            role: user.role,
            status: saved.status
          });
          return respond({
            ok: true,
            application: saved,
            activation: saved.status === "approved" ? "automatic" : "manual_review"
          }, 201);
        } catch {
          await recordSellerApplyEvent(env, "seller_apply_failed", "error", requestId, user, null);
          return respond({ ok: false, error: "database_query_failed" }, 503);
        }
      }
      if (url.pathname === "/api/admin/shop-reviews" && request.method === "OPTIONS") {
        return corsPreflight(request, env, "GET, OPTIONS", "Content-Type, Authorization", requestId);
      }
      if (url.pathname.startsWith("/api/admin/shop-reviews/") && request.method === "OPTIONS") {
        return corsPreflight(request, env, "PATCH, OPTIONS", "Content-Type, Authorization", requestId);
      }
      if (url.pathname === "/api/admin/shop-reviews" && request.method === "GET") {
        const user = await getSessionUser(request, env);
        if (!user) return respond({ ok: false, error: "unauthorized" }, 401);
        if (user.role !== "admin") return respond({ ok: false, error: "forbidden" }, 403);
        const status = String(url.searchParams.get("status") || "published");
        if (!["published", "hidden", "all"].includes(status)) return respond({ ok: false, error: "invalid_review_status" }, 400);
        const rawLimit = Number(url.searchParams.get("limit") || 50);
        const offset = Number(url.searchParams.get("offset") || 0);
        if (!Number.isInteger(rawLimit) || rawLimit < 1 || rawLimit > 100 || !Number.isInteger(offset) || offset < 0 || offset > 1e6) return respond({ ok: false, error: "invalid_pagination" }, 400);
        try {
          const result = await env.DB.prepare(
            `SELECT sr.id,sr.shop_id,sa.shop_name,sr.rating,sr.body,sr.status,sr.created_at,sr.photo_key,sr.photo_updated_at,COALESCE(u.phone,'') AS customer_phone
           FROM shop_reviews sr
           JOIN seller_applications sa ON sa.id=sr.shop_id
           LEFT JOIN users u ON u.id=sr.customer_user_id
           WHERE (?='all' OR sr.status=?)
           ORDER BY sr.created_at DESC,sr.id DESC LIMIT ? OFFSET ?`
          ).bind(status, status, rawLimit + 1, offset).all();
          const rows = result.results || [];
          const reviews = rows.slice(0, rawLimit).map((row) => ({
            id: row.id,
            shop_id: row.shop_id,
            shop_name: row.shop_name || "",
            rating: Number(row.rating || 0),
            text: String(row.body || ""),
            status: row.status,
            customer_phone: row.customer_phone || "",
            created_at: row.created_at || "",
            photo_url: row.photo_key && row.status === "published" ? `/api/shops/${encodeURIComponent(row.shop_id)}/reviews/${encodeURIComponent(row.id)}/photo${row.photo_updated_at ? `?v=${encodeURIComponent(row.photo_updated_at)}` : ""}` : null,
            has_photo: Boolean(row.photo_key)
          }));
          return respond({ ok: true, reviews, pagination: { limit: rawLimit, offset, has_more: rows.length > rawLimit, next_offset: rows.length > rawLimit ? offset + rawLimit : null } }, 200, { "Cache-Control": "private, no-store" });
        } catch {
          return respond({ ok: false, error: "database_query_failed" }, 503);
        }
      }
      if (url.pathname.startsWith("/api/admin/shop-reviews/") && request.method === "PATCH") {
        const user = await getSessionUser(request, env);
        if (!user) return respond({ ok: false, error: "unauthorized" }, 401);
        if (user.role !== "admin") return respond({ ok: false, error: "forbidden" }, 403);
        const limited = rateLimit(request, "adminShopReviewWrite", RATE_LIMITS.adminShopReviewWrite, requestId);
        if (limited) return limited;
        if (!requireJsonContentType(request)) return respond({ ok: false, error: "content_type_required" }, 415);
        let reviewId = "";
        try {
          reviewId = decodeURIComponent(url.pathname.slice("/api/admin/shop-reviews/".length));
        } catch {
          return respond({ ok: false, error: "invalid_review_id" }, 400);
        }
        if (!reviewId || reviewId.includes("/") || reviewId.length > 128) return respond({ ok: false, error: "invalid_review_id" }, 400);
        const parsed = await parseBody(request, 2 * 1024);
        if (parsed.error) return respond({ ok: false, error: parsed.error.code || "invalid_json" }, 400);
        const status = String(parsed.body?.status || "");
        if (!["published", "hidden"].includes(status)) return respond({ ok: false, error: "invalid_review_status" }, 400);
        try {
          const review = await env.DB.prepare("SELECT id FROM shop_reviews WHERE id=? LIMIT 1").bind(reviewId).first();
          if (!review) return respond({ ok: false, error: "review_not_found" }, 404);
          await env.DB.prepare("UPDATE shop_reviews SET status=? WHERE id=?").bind(status, reviewId).run();
          return respond({ ok: true, review: { id: reviewId, status } }, 200);
        } catch {
          return respond({ ok: false, error: "database_query_failed" }, 503);
        }
      }
      if (url.pathname === "/api/admin/shop-review-reports" && request.method === "OPTIONS") {
        return corsPreflight(request, env, "GET, OPTIONS", "Content-Type, Authorization", requestId);
      }
      if (url.pathname.startsWith("/api/admin/shop-review-reports/") && request.method === "OPTIONS") {
        return corsPreflight(request, env, "PATCH, OPTIONS", "Content-Type, Authorization", requestId);
      }
      if (url.pathname === "/api/admin/shop-review-reports" && request.method === "GET") {
        const user = await getSessionUser(request, env);
        if (!user) return respond({ ok: false, error: "unauthorized" }, 401);
        if (user.role !== "admin") return respond({ ok: false, error: "forbidden" }, 403);
        const limited = rateLimit(request, "adminShopReviewReportRead", RATE_LIMITS.adminShopReviewReportRead, requestId);
        if (limited) return limited;
        const status = String(url.searchParams.get("status") || "open");
        if (!["open", "reviewed", "dismissed", "all"].includes(status)) return respond({ ok: false, error: "invalid_report_status" }, 400);
        const rawLimit = Number(url.searchParams.get("limit") || 50);
        const offset = Number(url.searchParams.get("offset") || 0);
        if (!Number.isInteger(rawLimit) || rawLimit < 1 || rawLimit > 100 || !Number.isInteger(offset) || offset < 0 || offset > 1e6) return respond({ ok: false, error: "invalid_pagination" }, 400);
        try {
          const result = await env.DB.prepare(
            `SELECT rr.id,rr.review_id,rr.shop_id,sa.shop_name,rr.reporter_user_id,rr.reason,rr.note,rr.status,rr.created_at,rr.reviewed_at,
                  r.rating AS review_rating,r.body AS review_body,r.status AS review_status,r.photo_key,r.photo_updated_at,
                  COALESCE(rp.display_name,'') AS reporter_name,COALESCE(ru.phone,'') AS reporter_phone
           FROM shop_review_reports rr
           JOIN shop_reviews r ON r.id=rr.review_id
           JOIN seller_applications sa ON sa.id=rr.shop_id
           LEFT JOIN users ru ON ru.id=rr.reporter_user_id
           LEFT JOIN profiles rp ON rp.user_id=rr.reporter_user_id
           WHERE (?='all' OR rr.status=?)
           ORDER BY rr.created_at DESC,rr.id DESC LIMIT ? OFFSET ?`
          ).bind(status, status, rawLimit + 1, offset).all();
          const rows = result.results || [];
          return respond({
            ok: true,
            reports: rows.slice(0, rawLimit).map((row) => ({
              id: row.id,
              review_id: row.review_id,
              shop_id: row.shop_id,
              shop_name: row.shop_name || "",
              reporter_user_id: row.reporter_user_id,
              reporter_name: row.reporter_name || "",
              reporter_phone: row.reporter_phone || "",
              reason: row.reason,
              note: row.note || "",
              status: row.status,
              created_at: row.created_at || "",
              reviewed_at: row.reviewed_at || null,
              review_rating: Number(row.review_rating || 0),
              review_text: String(row.review_body || ""),
              review_status: row.review_status,
              review_hidden: row.review_status === "hidden",
              review_photo_url: row.photo_key && row.review_status === "published" ? `/api/shops/${encodeURIComponent(row.shop_id)}/reviews/${encodeURIComponent(row.review_id)}/photo${row.photo_updated_at ? `?v=${encodeURIComponent(row.photo_updated_at)}` : ""}` : null
            })),
            pagination: { limit: rawLimit, offset, has_more: rows.length > rawLimit, next_offset: rows.length > rawLimit ? offset + rawLimit : null }
          }, 200, { "Cache-Control": "private, no-store" });
        } catch {
          return respond({ ok: false, error: "database_query_failed" }, 503);
        }
      }
      if (url.pathname.startsWith("/api/admin/shop-review-reports/") && request.method === "PATCH") {
        const user = await getSessionUser(request, env);
        if (!user) return respond({ ok: false, error: "unauthorized" }, 401);
        if (user.role !== "admin") return respond({ ok: false, error: "forbidden" }, 403);
        const limited = rateLimit(request, "adminShopReviewReportWrite", RATE_LIMITS.adminShopReviewReportWrite, requestId);
        if (limited) return limited;
        if (!requireJsonContentType(request)) return respond({ ok: false, error: "content_type_required" }, 415);
        let reportId = "";
        try {
          reportId = decodeURIComponent(url.pathname.slice("/api/admin/shop-review-reports/".length));
        } catch {
          return respond({ ok: false, error: "invalid_report_id" }, 400);
        }
        if (!reportId || reportId.includes("/") || reportId.length > 128) return respond({ ok: false, error: "invalid_report_id" }, 400);
        const parsed = await parseBody(request, 2 * 1024);
        if (parsed.error) return respond({ ok: false, error: parsed.error.code || "invalid_json" }, parsed.error.code === "body_too_large" ? 413 : 400);
        const status = String(parsed.body?.status || "");
        if (!["open", "reviewed", "dismissed"].includes(status)) return respond({ ok: false, error: "invalid_report_status" }, 400);
        const hideReview = parsed.body?.hide_review === true;
        const showReview = parsed.body?.show_review === true;
        try {
          const report = await env.DB.prepare(
            "SELECT rr.id,rr.review_id,r.status AS review_status FROM shop_review_reports rr JOIN shop_reviews r ON r.id=rr.review_id WHERE rr.id=? LIMIT 1"
          ).bind(reportId).first();
          if (!report) return respond({ ok: false, error: "report_not_found" }, 404);
          await env.DB.prepare(
            "UPDATE shop_review_reports SET status=?, reviewed_at=CASE WHEN ?='open' THEN NULL ELSE CURRENT_TIMESTAMP END, reviewed_by=CASE WHEN ?='open' THEN NULL ELSE ? END WHERE id=?"
          ).bind(status, status, status, user.id, reportId).run();
          let reviewStatus = report.review_status;
          if (hideReview && reviewStatus !== "hidden") {
            await env.DB.prepare("UPDATE shop_reviews SET status='hidden' WHERE id=?").bind(report.review_id).run();
            reviewStatus = "hidden";
          } else if (showReview && reviewStatus !== "published") {
            await env.DB.prepare("UPDATE shop_reviews SET status='published' WHERE id=?").bind(report.review_id).run();
            reviewStatus = "published";
          }
          return respond({ ok: true, report: { id: reportId, status, review_status: reviewStatus, review_hidden: reviewStatus === "hidden" } }, 200, { "Cache-Control": "private, no-store" });
        } catch {
          return respond({ ok: false, error: "database_query_failed" }, 503);
        }
      }
      if (url.pathname === "/api/admin/shop-review-reports" || url.pathname.startsWith("/api/admin/shop-review-reports/")) return methodNotAllowed("GET, PATCH, OPTIONS");
      if (url.pathname === "/api/admin/product-questions" && request.method === "OPTIONS") {
        return corsPreflight(request, env, "GET, OPTIONS", "Content-Type, Authorization", requestId);
      }
      if (url.pathname.startsWith("/api/admin/product-questions/") && request.method === "OPTIONS") {
        return corsPreflight(request, env, "PATCH, OPTIONS", "Content-Type, Authorization", requestId);
      }
      if (url.pathname === "/api/admin/product-questions" && request.method === "GET") {
        const user = await getSessionUser(request, env);
        if (!user) return respond({ ok: false, error: "unauthorized" }, 401);
        if (user.role !== "admin") return respond({ ok: false, error: "forbidden" }, 403);
        const limited = rateLimit(request, "adminProductQuestionRead", RATE_LIMITS.adminProductQuestionRead, requestId);
        if (limited) return limited;
        const status = String(url.searchParams.get("status") || "published");
        if (!["published", "hidden", "all"].includes(status)) return respond({ ok: false, error: "invalid_question_status" }, 400);
        const rawLimit = Number(url.searchParams.get("limit") || 50);
        const offset = Number(url.searchParams.get("offset") || 0);
        if (!Number.isInteger(rawLimit) || rawLimit < 1 || rawLimit > 100 || !Number.isInteger(offset) || offset < 0 || offset > 1e6) return respond({ ok: false, error: "invalid_pagination" }, 400);
        try {
          const result = await env.DB.prepare(
            `SELECT pq.id,pq.product_id,p.name AS product_name,sa.id AS shop_id,sa.shop_name,
                  COALESCE(u.phone,'') AS customer_phone,pq.body,pq.status,pq.seller_reply,pq.seller_reply_at,pq.created_at
           FROM product_questions pq
           JOIN products p ON p.id=pq.product_id
           JOIN seller_applications sa ON sa.user_id=p.seller_user_id AND sa.status='approved'
             AND sa.id=(SELECT sa2.id FROM seller_applications sa2 WHERE sa2.user_id=p.seller_user_id AND sa2.status='approved' ORDER BY sa2.created_at DESC,sa2.id DESC LIMIT 1)
           LEFT JOIN users u ON u.id=pq.customer_user_id
           WHERE (?='all' OR pq.status=?)
           ORDER BY pq.created_at DESC,pq.id DESC LIMIT ? OFFSET ?`
          ).bind(status, status, rawLimit + 1, offset).all();
          const rows = result.results || [];
          const questions = rows.slice(0, rawLimit).map((row) => ({
            id: row.id,
            product_id: row.product_id,
            product_name: row.product_name || "",
            shop_id: row.shop_id || "",
            shop_name: row.shop_name || "",
            customer_phone: row.customer_phone || "",
            body: String(row.body || ""),
            status: row.status,
            reply: String(row.seller_reply || ""),
            reply_at: row.seller_reply_at || "",
            created_at: row.created_at || ""
          }));
          return respond({ ok: true, questions, pagination: { limit: rawLimit, offset, has_more: rows.length > rawLimit, next_offset: rows.length > rawLimit ? offset + rawLimit : null } }, 200, { "Cache-Control": "private, no-store" });
        } catch {
          return respond({ ok: false, error: "database_query_failed" }, 503);
        }
      }
      if (url.pathname.startsWith("/api/admin/product-questions/") && request.method === "PATCH") {
        const user = await getSessionUser(request, env);
        if (!user) return respond({ ok: false, error: "unauthorized" }, 401);
        if (user.role !== "admin") return respond({ ok: false, error: "forbidden" }, 403);
        const limited = rateLimit(request, "adminProductQuestionWrite", RATE_LIMITS.adminProductQuestionWrite, requestId);
        if (limited) return limited;
        if (!requireJsonContentType(request)) return respond({ ok: false, error: "content_type_required" }, 415);
        let questionId = "";
        try {
          questionId = decodeURIComponent(url.pathname.slice("/api/admin/product-questions/".length));
        } catch {
          return respond({ ok: false, error: "invalid_question_id" }, 400);
        }
        if (!questionId || questionId.includes("/") || questionId.length > 128) return respond({ ok: false, error: "invalid_question_id" }, 400);
        const parsed = await parseBody(request, 2 * 1024);
        if (parsed.error) return respond({ ok: false, error: parsed.error.code || "invalid_json" }, 400);
        const status = String(parsed.body?.status || "");
        if (!["published", "hidden"].includes(status)) return respond({ ok: false, error: "invalid_question_status" }, 400);
        try {
          const question = await env.DB.prepare("SELECT id FROM product_questions WHERE id=? LIMIT 1").bind(questionId).first();
          if (!question) return respond({ ok: false, error: "question_not_found" }, 404);
          await env.DB.prepare("UPDATE product_questions SET status=? WHERE id=?").bind(status, questionId).run();
          return respond({ ok: true, question: { id: questionId, status } }, 200);
        } catch {
          return respond({ ok: false, error: "database_query_failed" }, 503);
        }
      }
      if (url.pathname === "/api/admin/product-questions" || url.pathname.startsWith("/api/admin/product-questions/")) return methodNotAllowed("GET, PATCH, OPTIONS");
      if (url.pathname === "/api/admin/shop-chat-reports" && request.method === "OPTIONS") {
        return corsPreflight(request, env, "GET, OPTIONS", "Content-Type, Authorization", requestId);
      }
      if (url.pathname.startsWith("/api/admin/shop-chat-reports/") && request.method === "OPTIONS") {
        return corsPreflight(request, env, "GET, PATCH, OPTIONS", "Content-Type, Authorization", requestId);
      }
      if (url.pathname === "/api/admin/shop-chat-reports" && request.method === "GET") {
        const user = await getSessionUser(request, env);
        if (!user) return respond({ ok: false, error: "unauthorized" }, 401);
        if (user.role !== "admin") return respond({ ok: false, error: "forbidden" }, 403);
        const limited = rateLimit(request, "adminShopChatReportRead", RATE_LIMITS.adminShopChatReportRead, requestId);
        if (limited) return limited;
        const status = String(url.searchParams.get("status") || "open");
        if (!["open", "reviewed", "dismissed", "all"].includes(status)) return respond({ ok: false, error: "invalid_report_status" }, 400);
        const rawLimit = Number(url.searchParams.get("limit") || 50);
        const offset = Number(url.searchParams.get("offset") || 0);
        if (!Number.isInteger(rawLimit) || rawLimit < 1 || rawLimit > 100 || !Number.isInteger(offset) || offset < 0 || offset > 1e6) return respond({ ok: false, error: "invalid_pagination" }, 400);
        try {
          const result = await env.DB.prepare(
            `SELECT r.id,r.shop_id,sa.shop_name,r.customer_user_id,r.message_id,r.reporter_user_id,
                  COALESCE(rp.display_name,'') AS reporter_name,COALESCE(ru.phone,'') AS reporter_phone,
                  r.reason,r.note,r.status,r.created_at,r.reviewed_at,
                  m.body AS message_body,(m.media_key IS NOT NULL) AS message_has_media,(m.lat IS NOT NULL) AS message_has_location,m.lat AS message_lat,m.lng AS message_lng,(m.hidden_at IS NOT NULL) AS message_hidden,
                  m.sender_user_id,m.created_at AS message_created_at,
                  COALESCE(sp.display_name,'') AS sender_name,COALESCE(cp.display_name,'') AS customer_name
           FROM shop_chat_reports r
           JOIN shop_messages m ON m.id=r.message_id
           JOIN seller_applications sa ON sa.id=r.shop_id
           LEFT JOIN users ru ON ru.id=r.reporter_user_id
           LEFT JOIN profiles rp ON rp.user_id=r.reporter_user_id
           LEFT JOIN profiles sp ON sp.user_id=m.sender_user_id
           LEFT JOIN profiles cp ON cp.user_id=r.customer_user_id
           WHERE (?='all' OR r.status=?)
           ORDER BY r.created_at DESC,r.id DESC LIMIT ? OFFSET ?`
          ).bind(status, status, rawLimit + 1, offset).all();
          const rows = result.results || [];
          return respond({
            ok: true,
            reports: rows.slice(0, rawLimit).map((row) => ({
              id: row.id,
              shop_id: row.shop_id,
              shop_name: row.shop_name || "",
              customer_user_id: row.customer_user_id,
              message_id: row.message_id,
              reporter_user_id: row.reporter_user_id,
              reporter_name: row.reporter_name || "",
              reporter_phone: row.reporter_phone || "",
              reason: row.reason,
              note: row.note || "",
              status: row.status,
              created_at: row.created_at || "",
              reviewed_at: row.reviewed_at || null,
              message_body: String(row.message_body || ""),
              message_has_media: Number(row.message_has_media || 0) === 1,
              message_has_location: Number(row.message_has_location || 0) === 1,
              message_lat: row.message_lat == null ? null : Number(row.message_lat),
              message_lng: row.message_lng == null ? null : Number(row.message_lng),
              message_hidden: Number(row.message_hidden || 0) === 1,
              message_created_at: row.message_created_at || "",
              sender_user_id: row.sender_user_id,
              sender_name: row.sender_name || "",
              customer_name: row.customer_name || ""
            })),
            pagination: { limit: rawLimit, offset, has_more: rows.length > rawLimit, next_offset: rows.length > rawLimit ? offset + rawLimit : null }
          }, 200, { "Cache-Control": "private, no-store" });
        } catch {
          return respond({ ok: false, error: "database_query_failed" }, 503);
        }
      }
      const adminShopChatReportMediaMatch = url.pathname.match(/^\/api\/admin\/shop-chat-reports\/([^/]+)\/media$/);
      if (adminShopChatReportMediaMatch && request.method === "GET") {
        const user = await getSessionUser(request, env);
        if (!user) return respond({ ok: false, error: "unauthorized" }, 401);
        if (user.role !== "admin") return respond({ ok: false, error: "forbidden" }, 403);
        const limited = rateLimit(request, "adminShopChatReportRead", RATE_LIMITS.adminShopChatReportRead, requestId);
        if (limited) return limited;
        let reportId = "";
        try {
          reportId = decodeURIComponent(adminShopChatReportMediaMatch[1]);
        } catch {
          return respond({ ok: false, error: "media_not_found" }, 404);
        }
        try {
          const row = await env.DB.prepare(
            "SELECT m.media_key,m.media_mime FROM shop_chat_reports r JOIN shop_messages m ON m.id=r.message_id WHERE r.id=? LIMIT 1"
          ).bind(reportId).first();
          if (!row || !row.media_key) return respond({ ok: false, error: "media_not_found" }, 404);
          const mediaStore = socialMediaStore(env);
          if (!mediaStore) return respond({ ok: false, error: "social_media_storage_unavailable" }, 503);
          const object = await mediaStore.get(row.media_key);
          if (!object) return respond({ ok: false, error: "media_not_found" }, 404);
          const mime = ["image/jpeg", "image/png", "image/webp"].includes(row.media_mime) ? row.media_mime : "application/octet-stream";
          return new Response(object.body, { status: 200, headers: corsHeaders(request, env, {
            "Content-Type": mime,
            "Content-Disposition": "inline",
            "Cache-Control": "private, no-store",
            "X-Content-Type-Options": "nosniff",
            "X-Request-ID": requestId
          }) });
        } catch {
          return respond({ ok: false, error: "media_read_failed" }, 503);
        }
      }
      if (url.pathname.startsWith("/api/admin/shop-chat-reports/") && request.method === "PATCH") {
        const user = await getSessionUser(request, env);
        if (!user) return respond({ ok: false, error: "unauthorized" }, 401);
        if (user.role !== "admin") return respond({ ok: false, error: "forbidden" }, 403);
        const limited = rateLimit(request, "adminShopChatReportWrite", RATE_LIMITS.adminShopChatReportWrite, requestId);
        if (limited) return limited;
        if (!requireJsonContentType(request)) return respond({ ok: false, error: "content_type_required" }, 415);
        let reportId = "";
        try {
          reportId = decodeURIComponent(url.pathname.slice("/api/admin/shop-chat-reports/".length));
        } catch {
          return respond({ ok: false, error: "invalid_report_id" }, 400);
        }
        if (!reportId || reportId.includes("/") || reportId.length > 128) return respond({ ok: false, error: "invalid_report_id" }, 400);
        const parsed = await parseBody(request, 2 * 1024);
        if (parsed.error) return respond({ ok: false, error: parsed.error.code || "invalid_json" }, parsed.error.code === "body_too_large" ? 413 : 400);
        const status = String(parsed.body?.status || "");
        if (!["open", "reviewed", "dismissed"].includes(status)) return respond({ ok: false, error: "invalid_report_status" }, 400);
        const hideMessage = parsed.body?.hide_message === true;
        try {
          const report = await env.DB.prepare(
            "SELECT r.id,r.message_id,m.media_key,m.hidden_at FROM shop_chat_reports r JOIN shop_messages m ON m.id=r.message_id WHERE r.id=? LIMIT 1"
          ).bind(reportId).first();
          if (!report) return respond({ ok: false, error: "report_not_found" }, 404);
          await env.DB.prepare(
            "UPDATE shop_chat_reports SET status=?, reviewed_at=CASE WHEN ?='open' THEN NULL ELSE CURRENT_TIMESTAMP END, reviewed_by=CASE WHEN ?='open' THEN NULL ELSE ? END WHERE id=?"
          ).bind(status, status, status, user.id, reportId).run();
          let hidden = Boolean(report.hidden_at);
          if (hideMessage && !hidden) {
            await env.DB.prepare("UPDATE shop_messages SET hidden_at=CURRENT_TIMESTAMP,hidden_by=? WHERE id=?").bind(user.id, report.message_id).run();
            if (report.media_key) {
              const store = socialMediaStore(env);
              if (store) await store.delete(report.media_key).catch(() => {
              });
            }
            hidden = true;
          }
          return respond({ ok: true, report: { id: reportId, status, message_hidden: hidden } }, 200, { "Cache-Control": "private, no-store" });
        } catch {
          return respond({ ok: false, error: "database_query_failed" }, 503);
        }
      }
      if (url.pathname === "/api/admin/shop-chat-reports" || url.pathname.startsWith("/api/admin/shop-chat-reports/")) return methodNotAllowed("GET, PATCH, OPTIONS");
      if (url.pathname === "/api/admin/shop-reports" && request.method === "OPTIONS") {
        return corsPreflight(request, env, "GET, OPTIONS", "Content-Type, Authorization", requestId);
      }
      if (url.pathname.startsWith("/api/admin/shop-reports/") && request.method === "OPTIONS") {
        return corsPreflight(request, env, "PATCH, OPTIONS", "Content-Type, Authorization", requestId);
      }
      if (url.pathname === "/api/admin/shop-reports" && request.method === "GET") {
        const user = await getSessionUser(request, env);
        if (!user) return respond({ ok: false, error: "unauthorized" }, 401);
        if (user.role !== "admin") return respond({ ok: false, error: "forbidden" }, 403);
        const limited = rateLimit(request, "adminShopReportRead", RATE_LIMITS.adminShopReportRead, requestId);
        if (limited) return limited;
        const status = String(url.searchParams.get("status") || "open");
        if (!["open", "resolved", "dismissed", "all"].includes(status)) return respond({ ok: false, error: "invalid_report_status" }, 400);
        const rawLimit = Number(url.searchParams.get("limit") || 50);
        const offset = Number(url.searchParams.get("offset") || 0);
        if (!Number.isInteger(rawLimit) || rawLimit < 1 || rawLimit > 100 || !Number.isInteger(offset) || offset < 0 || offset > 1e6) return respond({ ok: false, error: "invalid_pagination" }, 400);
        try {
          const result = await env.DB.prepare(
            `SELECT sr.id,sr.shop_id,sa.shop_name,sr.reporter_user_id,COALESCE(u.phone,'') AS reporter_phone,COALESCE(pr.display_name,'') AS reporter_name,
                  sr.reason,sr.note,sr.status,sr.created_at,sr.reviewed_at
           FROM shop_reports sr
           JOIN seller_applications sa ON sa.id=sr.shop_id
           LEFT JOIN users u ON u.id=sr.reporter_user_id
           LEFT JOIN profiles pr ON pr.user_id=sr.reporter_user_id
           WHERE (?='all' OR sr.status=?)
           ORDER BY sr.created_at DESC,sr.id DESC LIMIT ? OFFSET ?`
          ).bind(status, status, rawLimit + 1, offset).all();
          const rows = result.results || [];
          const reports = rows.slice(0, rawLimit).map((row) => ({
            id: row.id,
            shop_id: row.shop_id,
            shop_name: row.shop_name || "",
            reporter_user_id: row.reporter_user_id,
            reporter_phone: row.reporter_phone || "",
            reporter_name: row.reporter_name || "",
            reason: row.reason,
            note: row.note || "",
            status: row.status,
            created_at: row.created_at || "",
            reviewed_at: row.reviewed_at || null
          }));
          return respond({ ok: true, reports, pagination: { limit: rawLimit, offset, has_more: rows.length > rawLimit, next_offset: rows.length > rawLimit ? offset + rawLimit : null } }, 200, { "Cache-Control": "private, no-store" });
        } catch {
          return respond({ ok: false, error: "database_query_failed" }, 503);
        }
      }
      if (url.pathname.startsWith("/api/admin/shop-reports/") && request.method === "PATCH") {
        const user = await getSessionUser(request, env);
        if (!user) return respond({ ok: false, error: "unauthorized" }, 401);
        if (user.role !== "admin") return respond({ ok: false, error: "forbidden" }, 403);
        const limited = rateLimit(request, "adminShopReportWrite", RATE_LIMITS.adminShopReportWrite, requestId);
        if (limited) return limited;
        if (!requireJsonContentType(request)) return respond({ ok: false, error: "content_type_required" }, 415);
        let reportId = "";
        try {
          reportId = decodeURIComponent(url.pathname.slice("/api/admin/shop-reports/".length));
        } catch {
          return respond({ ok: false, error: "invalid_report_id" }, 400);
        }
        if (!reportId || reportId.includes("/") || reportId.length > 128) return respond({ ok: false, error: "invalid_report_id" }, 400);
        const parsed = await parseBody(request, 2 * 1024);
        if (parsed.error) return respond({ ok: false, error: parsed.error.code || "invalid_json" }, 400);
        const status = String(parsed.body?.status || "");
        if (!["open", "resolved", "dismissed"].includes(status)) return respond({ ok: false, error: "invalid_report_status" }, 400);
        try {
          const report = await env.DB.prepare("SELECT id FROM shop_reports WHERE id=? LIMIT 1").bind(reportId).first();
          if (!report) return respond({ ok: false, error: "report_not_found" }, 404);
          await env.DB.prepare(
            "UPDATE shop_reports SET status=?, reviewed_at=CASE WHEN ?='open' THEN NULL ELSE CURRENT_TIMESTAMP END, reviewed_by=CASE WHEN ?='open' THEN NULL ELSE ? END WHERE id=?"
          ).bind(status, status, status, user.id, reportId).run();
          return respond({ ok: true, report: { id: reportId, status } }, 200);
        } catch {
          return respond({ ok: false, error: "database_query_failed" }, 503);
        }
      }
      if (url.pathname === "/api/admin/shop-reports" || url.pathname.startsWith("/api/admin/shop-reports/")) return methodNotAllowed("GET, PATCH, OPTIONS");
      if (url.pathname === "/api/admin/seller-applications" && request.method === "OPTIONS") {
        return corsPreflight(request, env, "GET, OPTIONS", "Content-Type, Authorization", requestId);
      }
      if (url.pathname === "/api/admin/seller-applications" && request.method === "GET") {
        const user = await getSessionUser(request, env);
        if (!user) return respond({ ok: false, error: "unauthorized" }, 401);
        if (user.role !== "admin") return respond({ ok: false, error: "forbidden" }, 403);
        try {
          const rows = await env.DB.prepare(`SELECT sa.id,sa.user_id,sa.shop_name,sa.owner_name,sa.shop_type,sa.city,sa.address,sa.open_time,sa.close_time,sa.description,sa.status,sa.created_at,u.phone FROM seller_applications sa JOIN users u ON u.id=sa.user_id ORDER BY sa.created_at DESC,sa.id DESC LIMIT 100`).all();
          return respond({ ok: true, applications: rows.results || [] });
        } catch {
          return respond({ ok: false, error: "database_query_failed" }, 503);
        }
      }
      const sellerDecision = url.pathname.match(/^\/api\/admin\/seller-applications\/([^/]+)\/(approve|reject)$/);
      if (sellerDecision && request.method === "OPTIONS") return corsPreflight(request, env, "POST, OPTIONS", "Content-Type, Authorization", requestId);
      if (sellerDecision && request.method === "POST") {
        const user = await getSessionUser(request, env);
        if (!user) return respond({ ok: false, error: "unauthorized" }, 401);
        if (user.role !== "admin") return respond({ ok: false, error: "forbidden" }, 403);
        const applicationId = decodeURIComponent(sellerDecision[1]);
        const decision = sellerDecision[2];
        try {
          const app = await env.DB.prepare(`SELECT id,user_id,status FROM seller_applications WHERE id=? LIMIT 1`).bind(applicationId).first();
          if (!app) return respond({ ok: false, error: "application_not_found" }, 404);
          if (app.status !== "pending") return respond({ ok: false, error: "application_already_reviewed" }, 409);
          if (decision === "approve") {
            await env.DB.batch([
              env.DB.prepare(`UPDATE seller_applications SET status='approved' WHERE id=?`).bind(applicationId),
              env.DB.prepare(`UPDATE users SET
               role=CASE WHEN role='customer' THEN 'seller' ELSE role END,
               shop_enabled=1
             WHERE id=? AND role IN ('customer','admin') AND status='active'`).bind(app.user_id)
            ]);
          } else {
            await env.DB.prepare(`UPDATE seller_applications SET status='rejected' WHERE id=?`).bind(applicationId).run();
          }
          return respond({ ok: true, status: decision === "approve" ? "approved" : "rejected" });
        } catch {
          return respond({ ok: false, error: "database_query_failed" }, 503);
        }
      }
      if (url.pathname === "/api/seller/products" && request.method === "OPTIONS") return corsPreflight(request, env, "GET, POST, OPTIONS", "Content-Type, Authorization", requestId);
      if (url.pathname === "/api/seller/products" && (request.method === "GET" || request.method === "POST")) {
        const user = await getSessionUser(request, env);
        if (!user) return respond({ ok: false, error: "unauthorized" }, 401);
        if (!canManageShop(user)) return respond({ ok: false, error: "seller_only" }, 403);
        if (request.method === "GET") {
          try {
            const rows = await env.DB.prepare(`SELECT p.id,p.name,CASE WHEN dc.id IS NOT NULL AND dc.status='active' AND dc.starts_at<=CURRENT_TIMESTAMP AND dc.ends_at>CURRENT_TIMESTAMP THEN CASE WHEN dc.discount_type='percentage' THEN MAX(0,p.sale_price-CAST((p.sale_price*dc.discount_value)/100 AS INTEGER)) ELSE MAX(0,p.sale_price-dc.discount_value) END ELSE p.sale_price END AS sale_price,p.sale_price AS base_sale_price,CASE WHEN dc.id IS NOT NULL AND dc.status='active' AND dc.starts_at<=CURRENT_TIMESTAMP AND dc.ends_at>CURRENT_TIMESTAMP THEN dc.id ELSE NULL END AS campaign_id,CASE WHEN dc.id IS NOT NULL AND dc.status='active' AND dc.starts_at<=CURRENT_TIMESTAMP AND dc.ends_at>CURRENT_TIMESTAMP THEN dc.title ELSE NULL END AS campaign_title,CASE WHEN dc.id IS NOT NULL AND dc.status='active' AND dc.starts_at<=CURRENT_TIMESTAMP AND dc.ends_at>CURRENT_TIMESTAMP THEN dc.discount_type ELSE NULL END AS campaign_discount_type,CASE WHEN dc.id IS NOT NULL AND dc.status='active' AND dc.starts_at<=CURRENT_TIMESTAMP AND dc.ends_at>CURRENT_TIMESTAMP THEN dc.discount_value ELSE NULL END AS campaign_discount_value,CASE WHEN dc.id IS NOT NULL AND dc.status='active' AND dc.starts_at<=CURRENT_TIMESTAMP AND dc.ends_at>CURRENT_TIMESTAMP THEN dc.ends_at ELSE NULL END AS campaign_ends_at,p.original_price,p.remaining,p.status,p.created_at,p.category,p.description,p.pickup_from,p.pickup_to,p.kind,p.service_type,p.service_mode,p.duration_minutes,p.commission_rate,p.service_details_json,
                  (SELECT COUNT(*) FROM service_date_capacity c WHERE c.product_id=p.id) AS date_capacity_count,
                  COALESCE(sa.id,'') AS shop_id,COALESCE(sa.shop_name,'') AS shop_name,COALESCE(sa.address,'') AS shop_address,
                  COALESCE(sa.shop_type,'') AS shop_type,COALESCE(sa.city,'') AS shop_city,u.phone AS shop_phone
           FROM products p
           LEFT JOIN discount_campaigns dc ON dc.id=p.discount_campaign_id
           JOIN seller_applications sa ON sa.user_id=p.seller_user_id AND sa.status='approved'
           JOIN users u ON u.id=p.seller_user_id
           WHERE p.seller_user_id=? ORDER BY p.created_at DESC LIMIT 100`).bind(user.id).all();
            return respond({ ok: true, products: rows.results || [] });
          } catch {
            return respond({ ok: false, error: "database_query_failed" }, 503);
          }
        }
        if (!requireJsonContentType(request)) return respond({ ok: false, error: "content_type_required" }, 415);
        const parsed = await parseBody(request, 8 * 1024);
        if (parsed.error) return respond({ ok: false, error: parsed.error.code || "invalid_json" }, 400);
        const body = parsed.body || {};
        const name = String(body.name || "").trim();
        const salePrice = Number(body.sale_price);
        const originalPrice = Number(body.original_price ?? body.sale_price);
        const remaining = Number(body.remaining ?? 0);
        const category = String(body.category || "\u0633\u0627\u06CC\u0631").trim();
        const description = String(body.description || "").trim();
        const pickupFrom = String(body.pickup_from || "").trim();
        const pickupTo = String(body.pickup_to || "").trim();
        const kind = body.kind === "service" ? "service" : "goods";
        const serviceType = kind === "service" ? String(body.service_type || "appointment").trim() : "";
        const serviceMode = kind === "service" ? String(body.service_mode || "").trim() : "";
        const needsDuration = kind === "service" && (serviceType === "appointment" || serviceType === "session");
        const durationMinutes = needsDuration ? Number(body.duration_minutes ?? 30) : 0;
        const commissionRate = kind === "service" ? 10 : 0;
        const detailsParsed = parseServiceDetails(body.service_details_json ?? body.service_details ?? {});
        const serviceDetails = detailsParsed || {};
        const serviceDetailsJson = JSON.stringify(serviceDetails);
        const validTime = /* @__PURE__ */ __name22((value) => !value || /^([01]\d|2[0-3]):[0-5]\d$/.test(value), "validTime");
        const validServiceMode = ["\u062D\u0636\u0648\u0631\u06CC", "\u0622\u0646\u0644\u0627\u06CC\u0646", "\u062A\u0644\u0641\u0646\u06CC"].includes(serviceMode);
        const validDetails = detailsParsed !== null && (serviceType !== "stay" || validTime(serviceDetails.check_in_time) && validTime(serviceDetails.check_out_time)) && (serviceType !== "package" || String(serviceDetails.destination || "").trim().length > 0) && (serviceType !== "project" || String(serviceDetails.project_scope || "").trim().length >= 2);
        if (utf8ByteLength(name) < 2 || utf8ByteLength(name) > 200 || !Number.isSafeInteger(salePrice) || salePrice < 0 || !Number.isSafeInteger(originalPrice) || originalPrice < salePrice || !Number.isSafeInteger(remaining) || remaining < 0 || utf8ByteLength(category) < 1 || utf8ByteLength(category) > 80 || utf8ByteLength(description) > 2e3 || !validTime(pickupFrom) || !validTime(pickupTo) || kind === "service" && (!validServiceType(serviceType) || !validServiceMode || !validDetails || needsDuration && (!Number.isInteger(durationMinutes) || durationMinutes < 15 || durationMinutes > 480))) {
          return respond({ ok: false, error: "invalid_product" }, 400);
        }
        try {
          const id = crypto.randomUUID();
          await env.DB.prepare(
            `INSERT INTO products (id,seller_user_id,name,sale_price,original_price,remaining,status,category,description,pickup_from,pickup_to,kind,service_type,service_mode,duration_minutes,commission_rate,service_details_json)
           VALUES (?,?,?,?,?,?,'active',?,?,?,?,?,?,?,?,?,?)`
          ).bind(id, user.id, name, salePrice, originalPrice, remaining, category, description, pickupFrom || null, pickupTo || null, kind, serviceType, serviceMode, durationMinutes, commissionRate, serviceDetailsJson).run();
          if (remaining > 0) {
            try {
              const shop = await env.DB.prepare("SELECT id FROM seller_applications WHERE user_id=? AND status='approved' ORDER BY created_at DESC,id DESC LIMIT 1").bind(user.id).first();
              if (shop) {
                const followers = await env.DB.prepare(
                  "SELECT sf.customer_user_id FROM shop_follows sf JOIN users u ON u.id=sf.customer_user_id AND u.status='active' WHERE sf.shop_id=? AND NOT EXISTS (SELECT 1 FROM notification_mutes nm WHERE nm.user_id=sf.customer_user_id AND nm.kind='shop_new_product') ORDER BY sf.created_at ASC LIMIT 500"
                ).bind(shop.id).all();
                const notices = (followers.results || []).map((follower) => env.DB.prepare(
                  "INSERT INTO notifications (id,user_id,actor_user_id,kind,shop_id,note) VALUES (?,?,?,?,?,?)"
                ).bind(crypto.randomUUID(), follower.customer_user_id, user.id, "shop_new_product", shop.id, name));
                if (notices.length) await env.DB.batch(notices);
              }
            } catch {
            }
          }
          return respond({ ok: true, product: { id, name, sale_price: salePrice, original_price: originalPrice, remaining, status: "active", category, description, pickup_from: pickupFrom || null, pickup_to: pickupTo || null, kind, service_type: serviceType, service_mode: serviceMode, duration_minutes: durationMinutes, commission_rate: commissionRate, service_details_json: serviceDetailsJson } }, 201);
        } catch {
          return respond({ ok: false, error: "database_query_failed" }, 503);
        }
      }
      const sellerAvailability = url.pathname.match(/^\/api\/seller\/products\/([^/]+)\/availability$/);
      if (sellerAvailability && request.method === "OPTIONS") return corsPreflight(request, env, "GET, PUT, POST, DELETE, OPTIONS", "Content-Type, Authorization", requestId);
      if (sellerAvailability && ["GET", "PUT", "POST", "DELETE"].includes(request.method)) {
        const user = await getSessionUser(request, env);
        if (!user) return respond({ ok: false, error: "unauthorized" }, 401);
        if (!canManageShop(user)) return respond({ ok: false, error: "seller_only" }, 403);
        let productId = "";
        try {
          productId = decodeURIComponent(sellerAvailability[1]);
        } catch {
          return respond({ ok: false, error: "invalid_product_id" }, 400);
        }
        try {
          const product = await env.DB.prepare(
            `SELECT id,kind,service_type,remaining FROM products WHERE id=? AND seller_user_id=? LIMIT 1`
          ).bind(productId, user.id).first();
          if (!product) return respond({ ok: false, error: "product_not_found" }, 404);
          const serviceType = product.kind === "service" ? validServiceType(product.service_type) ? product.service_type : "appointment" : "";
          if (product.kind !== "service" || !["appointment", "session", "stay", "package"].includes(serviceType)) {
            return respond({ ok: false, error: "date_capacity_not_supported" }, 400);
          }
          const today = /* @__PURE__ */ new Date();
          today.setUTCHours(0, 0, 0, 0);
          const todayText = today.toISOString().slice(0, 10);
          const defaultTo = new Date(today.getTime() + 89 * 864e5).toISOString().slice(0, 10);
          if (request.method === "GET") {
            const from2 = String(url.searchParams.get("from") || todayText).trim();
            const to2 = String(url.searchParams.get("to") || defaultTo).trim();
            if (!validCalendarDate(from2) || !validCalendarDate(to2) || to2 < from2 || bookingNights(from2, to2) > 365) {
              return respond({ ok: false, error: "invalid_date_range" }, 400);
            }
            const rows2 = await env.DB.prepare(
              `SELECT service_date,capacity,booked FROM service_date_capacity WHERE product_id=? AND service_date>=? AND service_date<=? ORDER BY service_date`
            ).bind(productId, from2, to2).all();
            return respond({ ok: true, service_type: serviceType, from: from2, to: to2, remaining: Number(product.remaining || 0), dates: rows2.results || [] });
          }
          if (request.method === "DELETE") {
            const from2 = String(url.searchParams.get("from") || "").trim();
            const to2 = String(url.searchParams.get("to") || "").trim();
            if (!validCalendarDate(from2) || !validCalendarDate(to2) || to2 < from2 || bookingNights(from2, to2) > 365) {
              return respond({ ok: false, error: "invalid_date_range" }, 400);
            }
            const booked = await env.DB.prepare(
              `SELECT COUNT(*) AS n FROM service_date_capacity WHERE product_id=? AND service_date>=? AND service_date<=? AND booked>0`
            ).bind(productId, from2, to2).first();
            if (Number(booked?.n || 0) > 0) return respond({ ok: false, error: "capacity_has_bookings" }, 409);
            await env.DB.batch([
              env.DB.prepare(`DELETE FROM service_date_capacity WHERE product_id=? AND service_date>=? AND service_date<=?`).bind(productId, from2, to2),
              env.DB.prepare(`UPDATE products SET remaining=(SELECT COALESCE(SUM(capacity-booked),0) FROM service_date_capacity WHERE product_id=?) WHERE id=? AND seller_user_id=?`).bind(productId, productId, user.id)
            ]);
            return respond({ ok: true, deleted: true, from: from2, to: to2, remaining: 0 });
          }
          if (!requireJsonContentType(request)) return respond({ ok: false, error: "content_type_required" }, 415);
          const parsed = await parseBody(request, 4096);
          if (parsed.error) return respond({ ok: false, error: parsed.error.code || "invalid_json" }, parsed.error.code === "body_too_large" ? 413 : 400);
          const body = parsed.body || {};
          const from = String(body.from || "").trim();
          const to = String(body.to || "").trim();
          const capacity = Number(body.capacity);
          if (!validBookingDate(from) || !validBookingDate(to) || to < from || bookingNights(from, to) > 90) {
            return respond({ ok: false, error: "invalid_date_range" }, 400);
          }
          if (!Number.isInteger(capacity) || capacity < 0 || capacity > 1e4) return respond({ ok: false, error: "invalid_capacity" }, 400);
          let weekdays = null;
          if (body.weekdays !== void 0) {
            if (!Array.isArray(body.weekdays) || body.weekdays.length > 7 || body.weekdays.some((day) => !Number.isInteger(Number(day)) || Number(day) < 0 || Number(day) > 6)) {
              return respond({ ok: false, error: "invalid_weekdays" }, 400);
            }
            weekdays = new Set(body.weekdays.map(Number));
          }
          const dates = eachDateInclusive(from, to).filter((date) => !weekdays || weekdays.has(/* @__PURE__ */ (/* @__PURE__ */ new Date(date + "T00:00:00Z")).getUTCDay()));
          if (!dates.length) return respond({ ok: false, error: "no_dates_selected" }, 400);
          const maxBooked = await env.DB.prepare(
            `SELECT COALESCE(MAX(booked),0) AS n FROM service_date_capacity WHERE product_id=? AND service_date>=? AND service_date<=?`
          ).bind(productId, from, to).first();
          if (capacity < Number(maxBooked?.n || 0)) {
            return respond({ ok: false, error: "capacity_below_booked", max_booked: Number(maxBooked?.n || 0) }, 409);
          }
          const statements = dates.map((date) => env.DB.prepare(
            `INSERT INTO service_date_capacity (id,product_id,service_date,capacity,booked) VALUES (?,?,?,?,0)
             ON CONFLICT(product_id,service_date) DO UPDATE SET capacity=excluded.capacity,updated_at=CURRENT_TIMESTAMP`
          ).bind(crypto.randomUUID(), productId, date, capacity));
          statements.push(env.DB.prepare(
            `UPDATE products SET remaining=(SELECT COALESCE(SUM(capacity-booked),0) FROM service_date_capacity WHERE product_id=?) WHERE id=? AND seller_user_id=?`
          ).bind(productId, productId, user.id));
          await env.DB.batch(statements);
          const rows = await env.DB.prepare(
            `SELECT service_date,capacity,booked FROM service_date_capacity WHERE product_id=? AND service_date>=? AND service_date<=? ORDER BY service_date`
          ).bind(productId, from, to).all();
          return respond({ ok: true, service_type: serviceType, from, to, dates: rows.results || [] });
        } catch {
          return respond({ ok: false, error: "database_query_failed" }, 503);
        }
      }
      if (sellerAvailability) return methodNotAllowed("GET, PUT, POST, DELETE, OPTIONS");
      const sellerProduct = url.pathname.match(/^\/api\/seller\/products\/([^/]+)(?:\/(stock))?$/);
      if (sellerProduct && request.method === "OPTIONS") return corsPreflight(request, env, "POST, PATCH, DELETE, OPTIONS", "Content-Type, Authorization", requestId);
      if (sellerProduct && (request.method === "POST" || request.method === "PATCH" || request.method === "DELETE")) {
        const user = await getSessionUser(request, env);
        if (!user) return respond({ ok: false, error: "unauthorized" }, 401);
        if (!canManageShop(user)) return respond({ ok: false, error: "seller_only" }, 403);
        const id = decodeURIComponent(sellerProduct[1]);
        try {
          const product = await env.DB.prepare(`SELECT id,name,sale_price,original_price,remaining,status,category,description,pickup_from,pickup_to,kind,service_type,service_mode,duration_minutes,commission_rate,service_details_json FROM products WHERE id=? AND seller_user_id=? LIMIT 1`).bind(id, user.id).first();
          if (!product) return respond({ ok: false, error: "product_not_found" }, 404);
          if (request.method === "DELETE") {
            if (product.remaining < 0) return respond({ ok: false, error: "invalid_stock" }, 409);
            await env.DB.prepare(`UPDATE products SET status='inactive' WHERE id=? AND seller_user_id=?`).bind(id, user.id).run();
            return respond({ ok: true });
          }
          if (request.method === "PATCH") {
            if (sellerProduct[2]) return respond({ ok: false, error: "stock_endpoint_required" }, 400);
            if (!requireJsonContentType(request)) return respond({ ok: false, error: "content_type_required" }, 415);
            const parsed2 = await parseBody(request, 8 * 1024);
            if (parsed2.error) return respond({ ok: false, error: parsed2.error.code || "invalid_json" }, parsed2.error.code === "body_too_large" ? 413 : 400);
            const body = parsed2.body || {};
            const has = /* @__PURE__ */ __name22((key) => Object.prototype.hasOwnProperty.call(body, key), "has");
            if (!["name", "sale_price", "original_price", "remaining", "category", "description", "pickup_from", "pickup_to", "status", "kind", "service_type", "service_mode", "duration_minutes", "service_details_json"].some(has)) {
              return respond({ ok: false, error: "invalid_product" }, 400);
            }
            const next2 = {
              name: has("name") ? String(body.name || "").trim() : product.name,
              salePrice: has("sale_price") ? Number(body.sale_price) : Number(product.sale_price),
              originalPrice: has("original_price") ? Number(body.original_price) : Number(product.original_price),
              remaining: has("remaining") ? Number(body.remaining) : Number(product.remaining),
              category: has("category") ? String(body.category || "").trim() : product.category,
              description: has("description") ? String(body.description || "").trim() : String(product.description || ""),
              pickupFrom: has("pickup_from") ? String(body.pickup_from || "").trim() : String(product.pickup_from || ""),
              pickupTo: has("pickup_to") ? String(body.pickup_to || "").trim() : String(product.pickup_to || ""),
              status: has("status") ? String(body.status || "") : product.status,
              kind: has("kind") ? body.kind === "service" ? "service" : "goods" : product.kind === "service" ? "service" : "goods",
              serviceType: has("service_type") ? String(body.service_type || "").trim() : String(product.service_type || "appointment"),
              serviceMode: has("service_mode") ? String(body.service_mode || "").trim() : String(product.service_mode || ""),
              durationMinutes: has("duration_minutes") ? Number(body.duration_minutes) : Number(product.duration_minutes || 0),
              serviceDetails: has("service_details_json") ? parseServiceDetails(body.service_details_json) : parseServiceDetails(product.service_details_json || "{}"),
              commissionRate: 0
            };
            if (!next2.serviceDetails) return respond({ ok: false, error: "invalid_product" }, 400);
            next2.commissionRate = next2.kind === "service" ? 10 : 0;
            if (next2.kind !== "service") {
              next2.serviceType = "";
              next2.serviceMode = "";
              next2.durationMinutes = 0;
              next2.serviceDetails = {};
            } else {
              const needsDuration = next2.serviceType === "appointment" || next2.serviceType === "session";
              if (!needsDuration) next2.durationMinutes = 0;
              const validTime = /* @__PURE__ */ __name22((value) => !value || /^([01]\d|2[0-3]):[0-5]\d$/.test(value), "validTime");
              const validDetails = (next2.serviceType !== "stay" || validTime(next2.serviceDetails.check_in_time) && validTime(next2.serviceDetails.check_out_time)) && (next2.serviceType !== "package" || String(next2.serviceDetails.destination || "").trim().length > 0) && (next2.serviceType !== "project" || String(next2.serviceDetails.project_scope || "").trim().length >= 2);
              if (!validServiceType(next2.serviceType) || !["\u062D\u0636\u0648\u0631\u06CC", "\u0622\u0646\u0644\u0627\u06CC\u0646", "\u062A\u0644\u0641\u0646\u06CC"].includes(next2.serviceMode) || !validDetails || needsDuration && (!Number.isInteger(next2.durationMinutes) || next2.durationMinutes < 15 || next2.durationMinutes > 480)) {
                return respond({ ok: false, error: "invalid_product" }, 400);
              }
            }
            const pricePair = has("sale_price") || has("original_price");
            const validTime2 = /* @__PURE__ */ __name22((value) => !value || /^([01]\d|2[0-3]):[0-5]\d$/.test(value), "validTime");
            if (utf8ByteLength(next2.name) < 2 || utf8ByteLength(next2.name) > 200 || !Number.isSafeInteger(next2.salePrice) || next2.salePrice < 0 || !Number.isSafeInteger(next2.originalPrice) || next2.originalPrice < 0 || pricePair && next2.originalPrice < next2.salePrice || !Number.isSafeInteger(next2.remaining) || next2.remaining < 0 || utf8ByteLength(next2.category) < 1 || utf8ByteLength(next2.category) > 80 || utf8ByteLength(next2.description) > 2e3 || !validTime2(next2.pickupFrom) || !validTime2(next2.pickupTo) || !["active", "inactive"].includes(next2.status)) {
              return respond({ ok: false, error: "invalid_product" }, 400);
            }
            const nextDetailsJson = JSON.stringify(next2.serviceDetails);
            await env.DB.prepare(
              `UPDATE products SET name=?,sale_price=?,original_price=?,remaining=?,category=?,description=?,pickup_from=?,pickup_to=?,status=?,kind=?,service_type=?,service_mode=?,duration_minutes=?,commission_rate=?,service_details_json=? WHERE id=? AND seller_user_id=?`
            ).bind(next2.name, next2.salePrice, next2.originalPrice, next2.remaining, next2.category, next2.description, next2.pickupFrom || null, next2.pickupTo || null, next2.status, next2.kind, next2.serviceType, next2.serviceMode, next2.durationMinutes, next2.commissionRate, nextDetailsJson, id, user.id).run();
            return respond({ ok: true, product: { id, name: next2.name, sale_price: next2.salePrice, original_price: next2.originalPrice, remaining: next2.remaining, category: next2.category, description: next2.description, pickup_from: next2.pickupFrom || null, pickup_to: next2.pickupTo || null, status: next2.status, kind: next2.kind, service_type: next2.serviceType, service_mode: next2.serviceMode, duration_minutes: next2.durationMinutes, commission_rate: next2.commissionRate, service_details_json: nextDetailsJson } });
          }
          if (!sellerProduct[2]) return respond({ ok: false, error: "stock_endpoint_required" }, 400);
          const capacityCount = await env.DB.prepare(`SELECT COUNT(*) AS n FROM service_date_capacity WHERE product_id=?`).bind(id).first();
          if (Number(capacityCount?.n || 0) > 0) return respond({ ok: false, error: "date_capacity_managed" }, 409);
          if (!requireJsonContentType(request)) return respond({ ok: false, error: "content_type_required" }, 415);
          const parsed = await parseBody(request, 2048);
          if (parsed.error) return respond({ ok: false, error: parsed.error.code || "invalid_json" }, 400);
          const delta = Number(parsed.body?.delta);
          if (!Number.isSafeInteger(delta) || delta === 0 || Math.abs(delta) > 1e5) return respond({ ok: false, error: "invalid_stock_delta" }, 400);
          const next = Number(product.remaining) + delta;
          if (!Number.isSafeInteger(next) || next < 0) return respond({ ok: false, error: "insufficient_stock" }, 409);
          await env.DB.prepare(`UPDATE products SET remaining=?, status='active' WHERE id=? AND seller_user_id=?`).bind(next, id, user.id).run();
          return respond({ ok: true, product: { ...product, remaining: next, status: "active" } });
        } catch {
          return respond({ ok: false, error: "database_query_failed" }, 503);
        }
      }
      if (url.pathname === "/api/products" && (request.method === "GET" || request.method === "HEAD")) {
        if (!env.DB || typeof env.DB.prepare !== "function") {
          return respond({ ok: false, error: "database_not_configured" }, 503);
        }
        const rawLimit = Number(url.searchParams.get("limit") || 50);
        if (!Number.isInteger(rawLimit) || rawLimit < 1 || rawLimit > 100) {
          return respond({ ok: false, error: "invalid_pagination" }, 400);
        }
        const limit = rawLimit;
        const cursorRaw = url.searchParams.get("cursor");
        const offsetRaw = url.searchParams.get("offset");
        if (cursorRaw && offsetRaw !== null) return respond({ ok: false, error: "invalid_pagination" }, 400);
        try {
          if (cursorRaw) {
            const cursor = await parseProductCursor(env, cursorRaw);
            if (!cursor || cursor.limit !== limit) return respond({ ok: false, error: "invalid_cursor" }, 400);
            const result2 = await env.DB.prepare(
              `SELECT p.id,p.name,CASE WHEN dc.id IS NOT NULL AND dc.status='active' AND dc.starts_at<=CURRENT_TIMESTAMP AND dc.ends_at>CURRENT_TIMESTAMP THEN CASE WHEN dc.discount_type='percentage' THEN MAX(0,p.sale_price-CAST((p.sale_price*dc.discount_value)/100 AS INTEGER)) ELSE MAX(0,p.sale_price-dc.discount_value) END ELSE p.sale_price END AS sale_price,p.sale_price AS base_sale_price,CASE WHEN dc.id IS NOT NULL AND dc.status='active' AND dc.starts_at<=CURRENT_TIMESTAMP AND dc.ends_at>CURRENT_TIMESTAMP THEN dc.id ELSE NULL END AS campaign_id,CASE WHEN dc.id IS NOT NULL AND dc.status='active' AND dc.starts_at<=CURRENT_TIMESTAMP AND dc.ends_at>CURRENT_TIMESTAMP THEN dc.title ELSE NULL END AS campaign_title,CASE WHEN dc.id IS NOT NULL AND dc.status='active' AND dc.starts_at<=CURRENT_TIMESTAMP AND dc.ends_at>CURRENT_TIMESTAMP THEN dc.discount_type ELSE NULL END AS campaign_discount_type,CASE WHEN dc.id IS NOT NULL AND dc.status='active' AND dc.starts_at<=CURRENT_TIMESTAMP AND dc.ends_at>CURRENT_TIMESTAMP THEN dc.discount_value ELSE NULL END AS campaign_discount_value,CASE WHEN dc.id IS NOT NULL AND dc.status='active' AND dc.starts_at<=CURRENT_TIMESTAMP AND dc.ends_at>CURRENT_TIMESTAMP THEN dc.ends_at ELSE NULL END AS campaign_ends_at,p.original_price,p.remaining,p.status,p.created_at,p.category,p.description,p.pickup_from,p.pickup_to,p.kind,p.service_type,p.service_mode,p.duration_minutes,p.commission_rate,p.service_details_json,
                    (SELECT COUNT(*) FROM service_date_capacity c WHERE c.product_id=p.id) AS date_capacity_count,
                    COALESCE(sa.id,'') AS shop_id,COALESCE(sa.shop_name,'') AS shop_name,COALESCE(sa.address,'') AS shop_address,
                    COALESCE(sa.shop_type,'') AS shop_type,COALESCE(sa.city,'') AS shop_city,COALESCE(u.phone,'') AS shop_phone
             FROM products p
           LEFT JOIN discount_campaigns dc ON dc.id=p.discount_campaign_id
             JOIN seller_applications sa ON sa.user_id=p.seller_user_id AND sa.status='approved'
             JOIN users u ON u.id=p.seller_user_id AND (u.role='seller' OR u.shop_enabled=1) AND u.status='active'
             WHERE p.status = 'active' AND p.remaining > 0
               AND (p.created_at < ? OR (p.created_at = ? AND p.id < ?))
             ORDER BY p.created_at DESC, p.id DESC LIMIT ?`
            ).bind(cursor.created_at, cursor.created_at, cursor.id, limit + 1).all();
            const rows2 = result2.results || [];
            const hasMore2 = rows2.length > limit;
            const products2 = rows2.slice(0, limit).map(publicProductView);
            const last2 = products2[products2.length - 1];
            const nextCursor2 = hasMore2 && last2 ? await makeProductCursor(env, { v: 3, scope: "active-in-stock", created_at: last2.created_at, id: last2.id, limit, exp: productCursorExpiry() }) : null;
            const responseBody2 = { ok: true, products: products2, pagination: { limit, has_more: hasMore2, cursor: cursorRaw, next_cursor: nextCursor2 } };
            const etag2 = await etagForJson(responseBody2);
            const cacheHeaders2 = { "Cache-Control": "public, max-age=30, stale-while-revalidate=30", "ETag": etag2, "Vary": "Origin" };
            if (ifNoneMatchMatches(request, etag2)) return new Response(null, { status: 304, headers: corsHeaders(request, env, { "X-Request-ID": requestId, ...cacheHeaders2 }) });
            if (request.method === "HEAD") return new Response(null, { status: 200, headers: corsHeaders(request, env, { "X-Request-ID": requestId, ...cacheHeaders2 }) });
            return respond(responseBody2, 200, cacheHeaders2);
          }
          const offset = offsetRaw === null ? 0 : Number(offsetRaw);
          if (!Number.isInteger(offset) || offset < 0 || offset > 1e6) return respond({ ok: false, error: "invalid_pagination" }, 400);
          const result = await env.DB.prepare(
            `SELECT p.id,p.name,CASE WHEN dc.id IS NOT NULL AND dc.status='active' AND dc.starts_at<=CURRENT_TIMESTAMP AND dc.ends_at>CURRENT_TIMESTAMP THEN CASE WHEN dc.discount_type='percentage' THEN MAX(0,p.sale_price-CAST((p.sale_price*dc.discount_value)/100 AS INTEGER)) ELSE MAX(0,p.sale_price-dc.discount_value) END ELSE p.sale_price END AS sale_price,p.sale_price AS base_sale_price,CASE WHEN dc.id IS NOT NULL AND dc.status='active' AND dc.starts_at<=CURRENT_TIMESTAMP AND dc.ends_at>CURRENT_TIMESTAMP THEN dc.id ELSE NULL END AS campaign_id,CASE WHEN dc.id IS NOT NULL AND dc.status='active' AND dc.starts_at<=CURRENT_TIMESTAMP AND dc.ends_at>CURRENT_TIMESTAMP THEN dc.title ELSE NULL END AS campaign_title,CASE WHEN dc.id IS NOT NULL AND dc.status='active' AND dc.starts_at<=CURRENT_TIMESTAMP AND dc.ends_at>CURRENT_TIMESTAMP THEN dc.discount_type ELSE NULL END AS campaign_discount_type,CASE WHEN dc.id IS NOT NULL AND dc.status='active' AND dc.starts_at<=CURRENT_TIMESTAMP AND dc.ends_at>CURRENT_TIMESTAMP THEN dc.discount_value ELSE NULL END AS campaign_discount_value,CASE WHEN dc.id IS NOT NULL AND dc.status='active' AND dc.starts_at<=CURRENT_TIMESTAMP AND dc.ends_at>CURRENT_TIMESTAMP THEN dc.ends_at ELSE NULL END AS campaign_ends_at,p.original_price,p.remaining,p.status,p.created_at,p.category,p.description,p.pickup_from,p.pickup_to,p.kind,p.service_type,p.service_mode,p.duration_minutes,p.commission_rate,p.service_details_json,
                  (SELECT COUNT(*) FROM service_date_capacity c WHERE c.product_id=p.id) AS date_capacity_count,
                  COALESCE(sa.id,'') AS shop_id,COALESCE(sa.shop_name,'') AS shop_name,COALESCE(sa.address,'') AS shop_address,
                  COALESCE(sa.shop_type,'') AS shop_type,COALESCE(sa.city,'') AS shop_city,COALESCE(u.phone,'') AS shop_phone
           FROM products p
           LEFT JOIN discount_campaigns dc ON dc.id=p.discount_campaign_id
           JOIN seller_applications sa ON sa.user_id=p.seller_user_id AND sa.status='approved'
           JOIN users u ON u.id=p.seller_user_id AND (u.role='seller' OR u.shop_enabled=1) AND u.status='active'
           WHERE p.status = 'active' AND p.remaining > 0
           ORDER BY p.created_at DESC, p.id DESC LIMIT ? OFFSET ?`
          ).bind(limit + 1, offset).all();
          const rows = result.results || [];
          const hasMore = rows.length > limit;
          const products = rows.slice(0, limit).map(publicProductView);
          const last = products[products.length - 1];
          const nextCursor = hasMore && last ? await makeProductCursor(env, { v: 3, scope: "active-in-stock", created_at: last.created_at, id: last.id, limit, exp: productCursorExpiry() }) : null;
          const responseBody = { ok: true, products, pagination: { limit, has_more: hasMore, next_cursor: nextCursor, offset, next_offset: hasMore ? offset + limit : null } };
          const etag = await etagForJson(responseBody);
          const cacheHeaders = { "Cache-Control": "public, max-age=30, stale-while-revalidate=30", "ETag": etag, "Vary": "Origin" };
          if (ifNoneMatchMatches(request, etag)) return new Response(null, { status: 304, headers: corsHeaders(request, env, { "X-Request-ID": requestId, ...cacheHeaders }) });
          if (request.method === "HEAD") return new Response(null, { status: 200, headers: corsHeaders(request, env, { "X-Request-ID": requestId, ...cacheHeaders }) });
          return respond(responseBody, 200, cacheHeaders);
        } catch (error) {
          return respond({ ok: false, error: "database_query_failed" }, 503);
        }
      }
      if (url.pathname === "/api/advertising/tariffs" && request.method === "OPTIONS") {
        return corsPreflight(request, env, "GET, OPTIONS", "Content-Type, Authorization", requestId);
      }
      if (url.pathname === "/api/advertising/tariffs" && request.method === "GET") {
        if (!env.DB || typeof env.DB.prepare !== "function") return respond({ ok: false, error: "database_not_configured" }, 503);
        const section = String(url.searchParams.get("section") || "").trim();
        const segment = String(url.searchParams.get("business_segment") || "").trim();
        const allowedSections = /* @__PURE__ */ new Set(["discounts", "classifieds", "online_shops", "kalabarg", "social"]);
        if (section && !allowedSections.has(section) || segment && !/^[a-z0-9_-]{2,80}$/.test(segment)) {
          return respond({ ok: false, error: "invalid_tariff_filter" }, 400);
        }
        try {
          let sql = `SELECT t.id,t.section_code,t.business_segment,t.placement_code,t.billing_unit,t.duration_count,t.price_toman,
                          s.version,s.effective_from,s.effective_to
                   FROM advertising_tariffs t
                   JOIN advertising_tariff_sets s ON s.id=t.tariff_set_id
                   WHERE s.status='published' AND datetime(s.effective_from)<=CURRENT_TIMESTAMP
                     AND (s.effective_to IS NULL OR datetime(s.effective_to)>CURRENT_TIMESTAMP)`;
          const params = [];
          if (section) {
            sql += " AND t.section_code=?";
            params.push(section);
          }
          if (segment) {
            sql += " AND t.business_segment=?";
            params.push(segment);
          }
          sql += " ORDER BY t.section_code,t.business_segment,t.placement_code,t.billing_unit,t.duration_count LIMIT 500";
          const rows = await env.DB.prepare(sql).bind(...params).all();
          return respond({ ok: true, tariffs: rows.results || [] }, 200, { "Cache-Control": "public, max-age=30, stale-while-revalidate=30" });
        } catch {
          return respond({ ok: false, error: "database_query_failed" }, 503);
        }
      }
      if (url.pathname === "/api/admin/advertising/tariff-sets" && request.method === "OPTIONS") {
        return corsPreflight(request, env, "GET, POST, OPTIONS", "Content-Type, Authorization", requestId);
      }
      if (url.pathname === "/api/admin/advertising/tariff-sets" && (request.method === "GET" || request.method === "POST")) {
        const limited = rateLimit(
          request,
          "adminAdvertisingTariff" + (request.method === "GET" ? "Read" : "Write"),
          request.method === "GET" ? RATE_LIMITS.adminAdvertisingTariffRead : RATE_LIMITS.adminAdvertisingTariffWrite,
          requestId
        );
        if (limited) return limited;
        if (!env.DB || typeof env.DB.prepare !== "function") return respond({ ok: false, error: "database_not_configured" }, 503);
        const user = await getSessionUser(request, env);
        if (!user) return respond({ ok: false, error: "unauthorized" }, 401);
        if (user.role !== "admin") return respond({ ok: false, error: "forbidden" }, 403);
        if (request.method === "GET") {
          try {
            const sets = await env.DB.prepare(`SELECT id,version,status,currency_code,effective_from,effective_to,created_at,published_at
            FROM advertising_tariff_sets ORDER BY version DESC LIMIT 50`).all();
            const tariffs = await env.DB.prepare(`SELECT t.id,t.tariff_set_id,t.section_code,t.business_segment,t.placement_code,t.billing_unit,t.duration_count,t.price_toman
            FROM advertising_tariffs t JOIN advertising_tariff_sets s ON s.id=t.tariff_set_id
            ORDER BY s.version DESC,t.section_code,t.business_segment,t.placement_code LIMIT 500`).all();
            return respond({ ok: true, sets: sets.results || [], tariffs: tariffs.results || [] });
          } catch {
            return respond({ ok: false, error: "database_query_failed" }, 503);
          }
        }
        if (!requireJsonContentType(request)) return respond({ ok: false, error: "content_type_required" }, 415);
        const parsed = await parseBody(request, 32 * 1024);
        if (parsed.error) return respond({ ok: false, error: parsed.error.code || "invalid_json" }, parsed.error.code === "body_too_large" ? 413 : 400);
        const body = parsed.body || {};
        const parseUtc = /* @__PURE__ */ __name22((value) => {
          if (typeof value !== "string" || !/^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d{1,3})?Z$/.test(value)) return null;
          const stamp = Date.parse(value);
          return Number.isFinite(stamp) ? new Date(stamp).toISOString().slice(0, 19).replace("T", " ") : null;
        }, "parseUtc");
        const effectiveFrom = parseUtc(body.effective_from);
        const effectiveTo = body.effective_to === null || body.effective_to === void 0 || body.effective_to === "" ? null : parseUtc(body.effective_to);
        if (!effectiveFrom || body.effective_to && !effectiveTo || effectiveTo && effectiveTo <= effectiveFrom) {
          return respond({ ok: false, error: "invalid_effective_period" }, 400);
        }
        const rows = body.tariffs;
        const sections = /* @__PURE__ */ new Set(["discounts", "classifieds", "online_shops", "kalabarg", "social"]);
        const units = /* @__PURE__ */ new Set(["day", "week", "month"]);
        if (!Array.isArray(rows) || rows.length < 1 || rows.length > 100) return respond({ ok: false, error: "invalid_tariff_rows" }, 400);
        const normalized = [];
        for (const row of rows) {
          const section = String(row?.section_code || "").trim();
          const segment = String(row?.business_segment || "general").trim();
          const placement = String(row?.placement_code || "").trim();
          const unit = String(row?.billing_unit || "").trim();
          const duration = Number(row?.duration_count);
          const price = Number(row?.price_toman);
          if (!sections.has(section) || !/^[a-z0-9_-]{2,80}$/.test(segment) || !/^[a-z0-9_-]{2,80}$/.test(placement) || !units.has(unit) || !Number.isInteger(duration) || duration < 1 || duration > 365 || !Number.isSafeInteger(price) || price < 1 || price > 1e12) {
            return respond({ ok: false, error: "invalid_tariff_row" }, 400);
          }
          normalized.push({ id: crypto.randomUUID(), section, segment, placement, unit, duration, price });
        }
        const setId = crypto.randomUUID();
        try {
          const statements = [
            env.DB.prepare(`INSERT INTO advertising_tariff_sets
            (id,version,status,currency_code,effective_from,effective_to,created_by)
            SELECT ?,COALESCE(MAX(version),0)+1,'draft','IRT',?,?,? FROM advertising_tariff_sets`).bind(setId, effectiveFrom, effectiveTo, user.id),
            ...normalized.map((row) => env.DB.prepare(`INSERT INTO advertising_tariffs
            (id,tariff_set_id,section_code,business_segment,placement_code,billing_unit,duration_count,price_toman)
            VALUES (?,?,?,?,?,?,?,?)`).bind(row.id, setId, row.section, row.segment, row.placement, row.unit, row.duration, row.price))
          ];
          await env.DB.batch(statements);
          const created = await env.DB.prepare("SELECT id,version,status,currency_code,effective_from,effective_to,created_at FROM advertising_tariff_sets WHERE id=?").bind(setId).first();
          return respond({ ok: true, tariff_set: created, tariff_count: normalized.length }, 201);
        } catch {
          return respond({ ok: false, error: "tariff_set_conflict" }, 409);
        }
      }
      const publishTariffSet = url.pathname.match(/^\/api\/admin\/advertising\/tariff-sets\/([0-9a-f-]{36})\/publish$/i);
      if (publishTariffSet && request.method === "OPTIONS") return corsPreflight(request, env, "POST, OPTIONS", "Content-Type, Authorization", requestId);
      if (publishTariffSet && request.method === "POST") {
        const limited = rateLimit(request, "adminAdvertisingTariffWrite", RATE_LIMITS.adminAdvertisingTariffWrite, requestId);
        if (limited) return limited;
        if (!env.DB || typeof env.DB.prepare !== "function") return respond({ ok: false, error: "database_not_configured" }, 503);
        const user = await getSessionUser(request, env);
        if (!user) return respond({ ok: false, error: "unauthorized" }, 401);
        if (user.role !== "admin") return respond({ ok: false, error: "forbidden" }, 403);
        const setId = publishTariffSet[1];
        try {
          const current = await env.DB.prepare("SELECT id,status FROM advertising_tariff_sets WHERE id=?").bind(setId).first();
          if (!current) return respond({ ok: false, error: "tariff_set_not_found" }, 404);
          if (current.status !== "draft") return respond({ ok: false, error: "tariff_set_not_draft" }, 409);
          const result = await env.DB.prepare(`UPDATE advertising_tariff_sets SET status='published',published_at=CURRENT_TIMESTAMP
          WHERE id=? AND status='draft'`).bind(setId).run();
          if (Number(result?.meta?.changes || 0) !== 1) return respond({ ok: false, error: "tariff_set_not_draft" }, 409);
          return respond({ ok: true, id: setId, status: "published" });
        } catch {
          return respond({ ok: false, error: "tariff_publication_conflict" }, 409);
        }
      }
      if (url.pathname === "/api/db/stats" && request.method === "OPTIONS") {
        return corsPreflight(request, env, "GET, OPTIONS", "Content-Type, Authorization", requestId);
      }
      if (url.pathname === "/api/db/stats" && request.method === "GET") {
        const limited = rateLimit(request, "adminDbStatsRead", RATE_LIMITS.adminDbStatsRead, requestId);
        if (limited) return limited;
        if (!env.DB || typeof env.DB.prepare !== "function") {
          return respond({ ok: false, error: "database_not_configured" }, 503);
        }
        try {
          const user = await getSessionUser(request, env);
          if (!user || user.role !== "admin") return respond({ ok: false, error: "forbidden" }, 403);
          const tables = ["users", "seller_applications", "products", "orders", "order_items", "payments"];
          const counts = {};
          for (const table of tables) {
            const row = await env.DB.prepare(`SELECT COUNT(*) AS count FROM ${table}`).first();
            counts[table] = Number(row?.count || 0);
          }
          const commissionRow = await env.DB.prepare("SELECT COALESCE(SUM(platform_fee),0) AS total FROM order_items").first();
          counts.service_commission = Number(commissionRow?.total || 0);
          return respond({ ok: true, counts });
        } catch (error) {
          return respond({ ok: false, error: "database_query_failed" }, 503);
        }
      }
      if (url.pathname === "/api/version" && request.method === "OPTIONS") {
        return corsPreflight(request, env, "GET, HEAD, OPTIONS", "Content-Type", requestId);
      }
      if (url.pathname === "/api/version" && request.method === "HEAD") {
        return new Response(null, { status: 200, headers: corsHeaders(request, env, { "X-Request-ID": requestId }) });
      }
      if (url.pathname === "/api/version" && request.method === "GET") {
        const production = String(env?.ENVIRONMENT || "").trim().toLowerCase() === "production";
        return respond({
          ok: true,
          service: "nejat-bede-api",
          version: RELEASE_VERSION,
          sw_version: SW_RELEASE,
          released_at: RELEASE_DATE,
          page_signature: await pageSignature(env, request),
          environment: production ? "production" : "non-production",
          update: { check_path: "/api/version", sw_path: "/sw.js", app_path: "/" }
        });
      }
      if (url.pathname === "/api/health" && request.method === "OPTIONS") {
        return corsPreflight(request, env, "GET, HEAD, OPTIONS", "Content-Type", requestId);
      }
      if (url.pathname === "/api/health" && request.method === "HEAD") {
        return new Response(null, { status: configError ? 503 : 200, headers: corsHeaders(request, env, { "X-Request-ID": requestId }) });
      }
      if (url.pathname === "/api/health" && request.method === "GET") {
        return respond({
          ok: !configError,
          service: "nejat-bede-api",
          version: RELEASE_VERSION,
          timestamp: (/* @__PURE__ */ new Date()).toISOString(),
          errors: await healthErrorSummary(env),
          ...configError ? { error: "configuration_not_ready" } : {}
        }, configError ? 503 : 200);
      }
      if (url.pathname === "/api/health/config" && request.method === "OPTIONS") {
        return corsPreflight(request, env, "GET, HEAD, OPTIONS", "Content-Type", requestId);
      }
      if (url.pathname === "/api/health/config" && request.method === "HEAD") {
        return new Response(null, { status: configError ? 503 : 200, headers: corsHeaders(request, env, { "X-Request-ID": requestId }) });
      }
      if (url.pathname === "/api/health/config" && request.method === "GET") {
        const production = String(env?.ENVIRONMENT || "").trim().toLowerCase() === "production";
        const secretConfigured = productCursorSecret(env).length >= 32;
        const originsConfigured = allowedOrigins(env).length > 0;
        return respond({ ok: !configError, environment: production ? "production" : "non-production", checks: { cursor_secret: secretConfigured, allowed_origins: originsConfigured } }, configError ? 503 : 200);
      }
      if (url.pathname === "/api/health/db" && (request.method === "GET" || request.method === "HEAD")) {
        if (!env.DB || typeof env.DB.prepare !== "function") {
          if (request.method === "HEAD") return new Response(null, { status: 503, headers: corsHeaders(request, env, { "X-Request-ID": requestId }) });
          return respond({ ok: false, error: "database_not_configured" }, 503);
        }
        try {
          await env.DB.prepare("SELECT 1 AS ok").first();
          const requiredSchema = {
            users: ["id", "phone", "role", "password_hash", "status", "created_at"],
            profiles: ["id", "user_id", "display_name", "is_private", "follower_count", "following_count", "post_count"],
            posts: ["id", "user_id", "content", "post_type", "visibility", "is_published", "is_deleted", "like_count", "comment_count"],
            follows: ["follower_user_id", "followed_user_id", "created_at"],
            post_likes: ["post_id", "user_id", "created_at"],
            post_comments: ["id", "post_id", "user_id", "content", "is_deleted", "created_at"],
            classified_ads: ["id", "user_id", "title", "description", "category", "price", "is_negotiable", "location", "image_urls", "status", "expires_at", "created_at"],
            products: ["id", "seller_user_id", "name", "sale_price", "remaining", "status", "created_at"],
            sessions: ["id", "user_id", "token_hash", "expires_at", "created_at"],
            orders: ["id", "customer_user_id", "total_amount", "status", "created_at"],
            order_items: ["id", "order_id", "product_id", "quantity", "unit_price"],
            payments: ["id", "order_id", "amount", "status", "provider_ref", "created_at"],
            order_status_audit: ["id", "order_id", "actor_user_id", "from_status", "to_status", "created_at"],
            payment_status_audit: ["id", "payment_id", "order_id", "actor_user_id", "from_status", "to_status", "created_at"],
            security_audit: ["id", "user_id", "event", "request_id", "session_id", "created_at"],
            auth_rate_limits: ["bucket", "key_hash", "window_start", "request_count", "expires_at"]
          };
          const requiredTables = Object.keys(requiredSchema);
          const tableRows = await env.DB.prepare(
            `SELECT name FROM sqlite_master WHERE type = 'table' AND name IN (${requiredTables.map(() => "?").join(", ")})`
          ).bind(...requiredTables).all();
          const foundTables = new Set((tableRows.results || []).map((row) => row.name));
          if (requiredTables.some((name) => !foundTables.has(name))) {
            if (request.method === "HEAD") return new Response(null, { status: 503, headers: corsHeaders(request, env, { "X-Request-ID": requestId }) });
            return respond({ ok: false, error: "database_schema_not_ready" }, 503);
          }
          for (const [table, columns] of Object.entries(requiredSchema)) {
            const rows = await env.DB.prepare(`SELECT name FROM pragma_table_info(?)`).bind(table).all();
            const foundColumns = new Set((rows.results || []).map((row) => row.name));
            if (columns.some((column) => !foundColumns.has(column))) {
              if (request.method === "HEAD") return new Response(null, { status: 503, headers: corsHeaders(request, env, { "X-Request-ID": requestId }) });
              return respond({ ok: false, error: "database_schema_not_ready" }, 503);
            }
          }
          if (request.method === "HEAD") return new Response(null, { status: 200, headers: corsHeaders(request, env, { "X-Request-ID": requestId }) });
          return respond({ ok: true, database: "reachable", schema: "ready" });
        } catch (error) {
          if (request.method === "HEAD") return new Response(null, { status: 503, headers: corsHeaders(request, env, { "X-Request-ID": requestId }) });
          return respond({ ok: false, error: "database_unreachable" }, 503);
        }
      }
      if (url.pathname === "/api/health") {
        return methodNotAllowed("GET, HEAD, OPTIONS");
      }
      if (url.pathname === "/api/health/db") return methodNotAllowed("GET, HEAD, OPTIONS");
      if (url.pathname === "/api/health/config") return methodNotAllowed("GET, HEAD, OPTIONS");
      if (url.pathname === "/api/auth/register") return methodNotAllowed("POST, OPTIONS");
      if (url.pathname === "/api/auth/login") return methodNotAllowed("POST, OPTIONS");
      if (url.pathname === "/api/auth/me") return methodNotAllowed("GET, OPTIONS");
      if (url.pathname === "/api/auth/change-password") return methodNotAllowed("POST, OPTIONS");
      if (url.pathname === "/api/auth/recovery-codes") return methodNotAllowed("POST, OPTIONS");
      if (url.pathname === "/api/auth/forgot-password") return methodNotAllowed("POST, OPTIONS");
      if (url.pathname === "/api/auth/logout") return methodNotAllowed("POST, OPTIONS");
      if (url.pathname === "/api/auth/logout-all") return methodNotAllowed("POST, OPTIONS");
      if (url.pathname === "/api/auth/logout-others") return methodNotAllowed("POST, OPTIONS");
      if (url.pathname === "/api/classifieds") return methodNotAllowed("GET, POST, OPTIONS");
      if (url.pathname === "/api/social/profile") return methodNotAllowed("PATCH, OPTIONS");
      if (url.pathname === "/api/social/profile/avatar") return methodNotAllowed("POST, DELETE, OPTIONS");
      if (/^\/api\/social\/avatars\/[^/]+$/.test(url.pathname)) return methodNotAllowed("GET, HEAD, OPTIONS");
      if (/^\/api\/social\/profiles\/[^/]+$/.test(url.pathname)) return methodNotAllowed("GET, PATCH, OPTIONS");
      if (url.pathname === "/api/social/messages") return methodNotAllowed("GET, OPTIONS");
      if (url.pathname === "/api/social/messages/requests") return methodNotAllowed("GET, OPTIONS");
      if (url.pathname === "/api/social/messages/search") return methodNotAllowed("GET, OPTIONS");
      if (/^\/api\/social\/messages\/media\/[^/]+$/.test(url.pathname)) return methodNotAllowed("GET, OPTIONS");
      if (/^\/api\/social\/messages\/[^/]+\/(accept|decline)$/.test(url.pathname)) return methodNotAllowed("POST, OPTIONS");
      if (url.pathname === "/api/social/messages") return methodNotAllowed("GET, OPTIONS");
      if (/^\/api\/social\/messages\/[^/]+\/read$/.test(url.pathname)) return methodNotAllowed("POST, OPTIONS");
      if (/^\/api\/social\/messages\/[^/]+\/pin$/.test(url.pathname)) return methodNotAllowed("POST, DELETE, OPTIONS");
      if (url.pathname === "/api/social/groups") return methodNotAllowed("GET, POST, OPTIONS");
      if (/^\/api\/social\/groups\/[^/]+$/.test(url.pathname)) return methodNotAllowed("GET, DELETE, OPTIONS");
      if (/^\/api\/social\/groups\/[^/]+\/messages$/.test(url.pathname)) return methodNotAllowed("GET, POST, OPTIONS");
      if (/^\/api\/social\/groups\/[^/]+\/messages\/[^/]+$/.test(url.pathname)) return methodNotAllowed("DELETE, PATCH, OPTIONS");
      if (/^\/api\/social\/groups\/[^/]+\/messages\/media\/[^/]+$/.test(url.pathname)) return methodNotAllowed("GET, OPTIONS");
      if (/^\/api\/social\/groups\/[^/]+\/read$/.test(url.pathname)) return methodNotAllowed("POST, OPTIONS");
      if (/^\/api\/social\/groups\/[^/]+\/members$/.test(url.pathname)) return methodNotAllowed("POST, OPTIONS");
      if (/^\/api\/social\/groups\/[^/]+\/members\/[^/]+$/.test(url.pathname)) return methodNotAllowed("DELETE, OPTIONS");
      if (/^\/api\/social\/messages\/[^/]+\/[^/]+$/.test(url.pathname)) return methodNotAllowed("DELETE, PATCH, OPTIONS");
      if (/^\/api\/social\/messages\/[^/]+\/[^/]+\/report$/.test(url.pathname)) return methodNotAllowed("POST, OPTIONS");
      if (url.pathname === "/api/admin/message-reports") return methodNotAllowed("GET, OPTIONS");
      if (/^\/api\/admin\/message-reports\/[^/]+\/resolve$/.test(url.pathname)) return methodNotAllowed("POST, OPTIONS");
      if (/^\/api\/social\/messages\/[^/]+$/.test(url.pathname)) return methodNotAllowed("GET, POST, DELETE, OPTIONS");
      if (url.pathname === "/api/social/mutes") return methodNotAllowed("GET, OPTIONS");
      if (url.pathname === "/api/social/comments/search") return methodNotAllowed("GET, OPTIONS");
      if (url.pathname === "/api/social/notification-preferences") return methodNotAllowed("GET, PUT, OPTIONS");
      if (/^\/api\/social\/posts\/[^/]+\/pin$/.test(url.pathname)) return methodNotAllowed("POST, DELETE, OPTIONS");
      if (/^\/api\/social\/users\/[^/]+\/report$/.test(url.pathname)) return methodNotAllowed("POST, OPTIONS");
      if (/^\/api\/social\/users\/[^/]+\/mute$/.test(url.pathname)) return methodNotAllowed("POST, DELETE, OPTIONS");
      if (url.pathname === "/api/admin/user-reports") return methodNotAllowed("GET, OPTIONS");
      if (/^\/api\/admin\/user-reports\/[^/]+\/resolve$/.test(url.pathname)) return methodNotAllowed("POST, OPTIONS");
      if (/^\/api\/admin\/social-posts\/[^/]+\/restore$/.test(url.pathname)) return methodNotAllowed("POST, OPTIONS");
      if (["/api/social/people", "/api/social/following", "/api/social/followers"].includes(url.pathname)) return methodNotAllowed("GET, OPTIONS");
      if (url.pathname === "/api/social/feed") return methodNotAllowed("GET, OPTIONS");
      if (url.pathname === "/api/social/posts") return methodNotAllowed("POST, OPTIONS");
      if (/^\/api\/social\/posts\/[^/]+$/.test(url.pathname)) return methodNotAllowed("GET, DELETE, PATCH, OPTIONS");
      if (/^\/api\/social\/posts\/[^/]+\/like$/.test(url.pathname)) return methodNotAllowed("POST, DELETE, OPTIONS");
      if (/^\/api\/social\/posts\/[^/]+\/comments$/.test(url.pathname)) return methodNotAllowed("GET, POST, OPTIONS");
      if (/^\/api\/social\/posts\/[^/]+\/comments\/[^/]+\/like$/.test(url.pathname)) return methodNotAllowed("POST, DELETE, OPTIONS");
      if (/^\/api\/social\/posts\/[^/]+\/comments\/[^/]+\/report$/.test(url.pathname)) return methodNotAllowed("POST, OPTIONS");
      if (/^\/api\/social\/posts\/[^/]+\/comments\/[^/]+$/.test(url.pathname)) return methodNotAllowed("DELETE, OPTIONS");
      if (url.pathname === "/api/social/search" || url.pathname === "/api/social/saved" || url.pathname === "/api/social/blocks") return methodNotAllowed("GET, OPTIONS");
      if (/^\/api\/social\/posts\/[^/]+\/report$/.test(url.pathname)) return methodNotAllowed("POST, OPTIONS");
      if (/^\/api\/social\/posts\/[^/]+\/save$/.test(url.pathname)) return methodNotAllowed("POST, DELETE, OPTIONS");
      if (/^\/api\/social\/blocks\/[^/]+$/.test(url.pathname)) return methodNotAllowed("POST, DELETE, OPTIONS");
      if (url.pathname === "/api/admin/social-reports") return methodNotAllowed("GET, OPTIONS");
      if (/^\/api\/admin\/social-reports\/[^/]+\/resolve$/.test(url.pathname)) return methodNotAllowed("POST, OPTIONS");
      if (url.pathname === "/api/admin/comment-reports") return methodNotAllowed("GET, OPTIONS");
      if (/^\/api\/admin\/comment-reports\/[^/]+\/resolve$/.test(url.pathname)) return methodNotAllowed("POST, OPTIONS");
      if (url.pathname === "/api/social/notifications") return methodNotAllowed("GET, OPTIONS");
      if (url.pathname === "/api/social/notifications/read") return methodNotAllowed("POST, OPTIONS");
      if (url.pathname === "/api/orders") return methodNotAllowed("GET, POST, OPTIONS");
      if (url.pathname === "/api/seller/payouts") return methodNotAllowed("GET, OPTIONS");
      if (/^\/api\/seller\/payouts\/[^/]+$/.test(url.pathname)) return methodNotAllowed("GET, OPTIONS");
      if (url.pathname === "/api/admin/payouts") return methodNotAllowed("GET, POST, OPTIONS");
      if (/^\/api\/admin\/payouts\/[^/]+$/.test(url.pathname)) return methodNotAllowed("GET, OPTIONS");
      if (/^\/api\/admin\/payouts\/[^/]+\/(pay|cancel)$/.test(url.pathname)) return methodNotAllowed("POST, OPTIONS");
      if (url.pathname === "/api/admin/refunds") return methodNotAllowed("GET, OPTIONS");
      if (/^\/api\/admin\/refunds\/[^/]+$/.test(url.pathname)) return methodNotAllowed("GET, OPTIONS");
      if (/^\/api\/admin\/refunds\/[^/]+\/(complete|cancel)$/.test(url.pathname)) return methodNotAllowed("POST, OPTIONS");
      if (/^\/api\/admin\/orders\/[^/]+\/refund$/.test(url.pathname)) return methodNotAllowed("POST, OPTIONS");
      if (url.pathname === "/api/products") return methodNotAllowed("GET, HEAD, OPTIONS");
      if (url.pathname === "/api/seller/apply") return methodNotAllowed("POST, OPTIONS");
      if (url.pathname === "/api/admin/seller-applications") return methodNotAllowed("GET, OPTIONS");
      if (url.pathname === "/api/seller/products") return methodNotAllowed("GET, POST, OPTIONS");
      if (/^\/api\/seller\/products\/[^/]+$/.test(url.pathname)) return methodNotAllowed("POST, PATCH, DELETE, OPTIONS");
      if (url.pathname === "/api/advertising/tariffs") return methodNotAllowed("GET, OPTIONS");
      if (url.pathname === "/api/admin/advertising/tariff-sets") return methodNotAllowed("GET, POST, OPTIONS");
      if (/^\/api\/admin\/advertising\/tariff-sets\/[^/]+\/publish$/.test(url.pathname)) return methodNotAllowed("POST, OPTIONS");
      if (url.pathname === "/api/db/stats") return methodNotAllowed("GET, OPTIONS");
      return respond({ ok: false, error: "not_found" }, 404);
    } catch (error) {
      await recordBoundaryError(env, { error, request, requestId, route: url.pathname });
      return respond({ ok: false, error: "internal_error" }, 500);
    }
  }
};
export {
  index_default as default
};
//# sourceMappingURL=index.js.map