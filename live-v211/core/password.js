import { bytesToHex, randomHex } from './crypto.js';

// Keep this format and work factor stable: existing Production password hashes
// use pbkdf2_sha256$120000$<32 hex chars>$<64 hex chars>.
export const PASSWORD_HASH_ALGORITHM = 'pbkdf2_sha256';
export const PASSWORD_HASH_ITERATIONS = 120000;
const PASSWORD_SALT_BYTES = 16;
const PASSWORD_DERIVED_BITS = 256;
const HEX_32 = /^[0-9a-f]{32}$/i;
const HEX_64 = /^[0-9a-f]{64}$/i;

const hexToBytes = (hex) => {
  const bytes = new Uint8Array(hex.length / 2);
  for (let i = 0; i < bytes.length; i += 1) {
    bytes[i] = Number.parseInt(hex.slice(i * 2, i * 2 + 2), 16);
  }
  return bytes;
};

// Attach only a fixed operation label to WebCrypto failures. The original
// exception name is preserved, while no password, salt, digest, or raw message
// is added to logs.
const markPasswordCryptoOperation = (error, operation) => {
  if (error && (typeof error === 'object' || typeof error === 'function')) {
    try {
      Object.defineProperty(error, 'passwordCryptoOperation', {
        value: operation,
        configurable: true
      });
      return error;
    } catch {}
  }
  const wrapped = new Error('password_crypto_operation_failed');
  wrapped.name = /^[A-Za-z][A-Za-z0-9]{0,40}$/.test(String(error?.name || ''))
    ? String(error.name)
    : 'Error';
  wrapped.passwordCryptoOperation = operation;
  return wrapped;
};

const derivePasswordBits = async (password, salt) => {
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
    throw markPasswordCryptoOperation(error, 'import_key');
  }

  try {
    return await crypto.subtle.deriveBits(
      {
        name: 'PBKDF2',
        salt,
        iterations: PASSWORD_HASH_ITERATIONS,
        hash: 'SHA-256'
      },
      key,
      PASSWORD_DERIVED_BITS
    );
  } catch (error) {
    throw markPasswordCryptoOperation(error, 'derive_bits');
  }
};

export const hashPassword = async (password, saltHex = randomHex(PASSWORD_SALT_BYTES)) => {
  if (typeof password !== 'string') throw new TypeError('password_must_be_string');
  if (typeof saltHex !== 'string' || !HEX_32.test(saltHex)) throw new TypeError('invalid_password_salt');
  const salt = hexToBytes(saltHex);
  const bits = await derivePasswordBits(password, salt);
  return `${PASSWORD_HASH_ALGORITHM}$${PASSWORD_HASH_ITERATIONS}$${saltHex.toLowerCase()}$${bytesToHex(new Uint8Array(bits))}`;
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
  if (typeof password !== 'string' || typeof stored !== 'string') return false;
  const parts = stored.split('$');
  if (
    parts.length !== 4 ||
    parts[0] !== PASSWORD_HASH_ALGORITHM ||
    parts[1] !== String(PASSWORD_HASH_ITERATIONS) ||
    !HEX_32.test(parts[2]) ||
    !HEX_64.test(parts[3])
  ) return false;

  const candidate = await hashPassword(password, parts[2]);
  const candidateDigest = candidate.split('$')[3];
  return constantTimeHexEqual(candidateDigest, parts[3].toLowerCase());
};
