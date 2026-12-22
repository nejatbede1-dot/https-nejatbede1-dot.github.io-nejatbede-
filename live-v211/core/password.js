import { bytesToHex, randomHex } from './crypto.js';

export const PASSWORD_HASH_ALGORITHM = 'pbkdf2_sha256';
// Workers Free allows 10 ms of CPU per request and the production runtime
// refuses the legacy 120k work factor outright, so the work factor stays at 10k
// to fit the Free CPU budget. Hashes written with any other work factor still
// verify through parsePasswordHash() and are upgraded on the next login.
export const PASSWORD_HASH_ITERATIONS = 10000;
const PASSWORD_SALT_BYTES = 16;
const PASSWORD_DERIVED_BITS = 256;
const MIN_PASSWORD_ITERATIONS = 1000;
const MAX_PASSWORD_ITERATIONS = 1000000;
const HEX_32 = /^[0-9a-f]{32}$/i;
const HEX_64 = /^[0-9a-f]{64}$/i;

// Raised when the runtime rejects the PBKDF2 parameters. Callers answer with
// `password_hash_unsupported` instead of a generic database failure, and the
// original runtime error name is kept for logs.
export class PasswordHashUnsupportedError extends Error {
  constructor(operation, cause) {
    super('password_hash_unsupported');
    this.name = 'PasswordHashUnsupportedError';
    this.passwordHashError = true;
    this.passwordCryptoOperation = operation;
    this.runtimeErrorName = /^[A-Za-z][A-Za-z0-9]{0,40}$/.test(String(cause?.name || ''))
      ? String(cause.name)
      : 'Error';
  }
}

const hexToBytes = (hex) => {
  const bytes = new Uint8Array(hex.length / 2);
  for (let i = 0; i < bytes.length; i += 1) {
    bytes[i] = Number.parseInt(hex.slice(i * 2, i * 2 + 2), 16);
  }
  return bytes;
};

const deriveDigestHex = async (password, saltHex, iterations) => {
  const salt = hexToBytes(saltHex);
  let key;
  try {
    key = await crypto.subtle.importKey(
      'raw',
      new TextEncoder().encode(String(password)),
      'PBKDF2',
      false,
      ['deriveBits']
    );
  } catch (error) {
    throw new PasswordHashUnsupportedError('import_key', error);
  }

  try {
    const bits = await crypto.subtle.deriveBits(
      { name: 'PBKDF2', salt, iterations, hash: 'SHA-256' },
      key,
      PASSWORD_DERIVED_BITS
    );
    return bytesToHex(new Uint8Array(bits));
  } catch (error) {
    throw new PasswordHashUnsupportedError('derive_bits', error);
  }
};

// Reads the work factor recorded in the row instead of assuming the current
// constant, so hashes written by an older build keep verifying. Malformed rows
// (including the legacy TEST_HASH marker) return null rather than throwing.
export const parsePasswordHash = (stored) => {
  if (typeof stored !== 'string') return null;
  const parts = stored.split('$');
  if (parts.length !== 4) return null;
  const [algorithm, iterationsText, saltHex, digestHex] = parts;
  if (algorithm !== PASSWORD_HASH_ALGORITHM) return null;
  if (!/^[1-9][0-9]{0,6}$/.test(iterationsText)) return null;
  const iterations = Number(iterationsText);
  if (iterations < MIN_PASSWORD_ITERATIONS || iterations > MAX_PASSWORD_ITERATIONS) return null;
  if (!HEX_32.test(saltHex) || !HEX_64.test(digestHex)) return null;
  return { algorithm, iterations, saltHex: saltHex.toLowerCase(), digestHex: digestHex.toLowerCase() };
};

// Only weaker hashes are upgraded. A stored work factor above the current one is
// left untouched: re-deriving it would cost more CPU than the request budget.
export const needsRehash = (parsed) => !!parsed
  && (parsed.algorithm !== PASSWORD_HASH_ALGORITHM || parsed.iterations < PASSWORD_HASH_ITERATIONS);

export const hashPassword = async (password, saltHex = randomHex(PASSWORD_SALT_BYTES)) => {
  if (typeof password !== 'string') throw new TypeError('password_must_be_string');
  if (typeof saltHex !== 'string' || !HEX_32.test(saltHex)) throw new TypeError('invalid_password_salt');
  const digestHex = await deriveDigestHex(password, saltHex, PASSWORD_HASH_ITERATIONS);
  return `${PASSWORD_HASH_ALGORITHM}$${PASSWORD_HASH_ITERATIONS}$${saltHex.toLowerCase()}$${digestHex}`;
};

const constantTimeHexEqual = (left, right) => {
  if (left.length !== right.length) return false;
  let difference = 0;
  for (let i = 0; i < left.length; i += 1) {
    difference |= left.charCodeAt(i) ^ right.charCodeAt(i);
  }
  return difference === 0;
};

export const verifyPassword = async (password, stored) => {
  if (typeof password !== 'string') return false;
  const parsed = parsePasswordHash(stored);
  if (!parsed) return false;
  const digestHex = await deriveDigestHex(password, parsed.saltHex, parsed.iterations);
  return constantTimeHexEqual(digestHex, parsed.digestHex);
};
