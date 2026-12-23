import {
  createCipheriv,
  createDecipheriv,
  createPrivateKey,
  createPublicKey,
  diffieHellman,
  generateKeyPairSync,
  hkdfSync,
  randomBytes,
} from 'node:crypto';
import { AppError } from '../util/errors.js';
import { trimTrailingEquals } from '../util/text.js';

/**
 * Value encryption for the .env file (dotenvx-style, no dependency).
 *
 * Scheme: X25519 ECIES + HKDF-SHA256 + AES-256-GCM.
 *   - The recipient key pair is X25519; the private key lives outside the
 *     encrypted file (`.env.key`, `PCB_ENV_PRIVATE_KEY`).
 *   - Every encrypted value gets its own ephemeral X25519 key pair, so two
 *     encryptions of the same plaintext produce different tokens and one
 *     leaked value never helps decrypt another.
 *   - The shared secret is expanded with HKDF per value; the nonce is random
 *     and the token is authenticated, including the format version as AAD.
 *
 * Wire format (ASCII only, safe in an editor and in an unquoted .env value):
 *
 *   enc:v1:<base64url(ephemeralPublicKey 32 | nonce 12 | tag 16 | ciphertext)>
 *
 * Changing this layout requires a new version prefix; existing tokens must
 * stay decryptable forever.
 */

export const ENV_VALUE_PREFIX = 'enc:v1:';
const PAYLOAD_HEADER_LENGTH = 32 + 12 + 16;
const AAD = Buffer.from('pcloud-backup-env-v1', 'utf8');
const HKDF_INFO = Buffer.from('pcloud-backup-env-v1', 'utf8');

// DER prefixes for raw 32-byte X25519 keys. Node's createPrivateKey /
// createPublicKey accept these on every supported version; raw key objects
// were added later, so building the DER keeps Node 18.17 working.
const PKCS8_X25519_PREFIX = Buffer.from('302e020100300506032b656e04220420', 'hex');
const SPKI_X25519_PREFIX = Buffer.from('302a300506032b656e032100', 'hex');

function decodeKeyText(value, label) {
  const text = String(value ?? '').trim();
  if (!text) {
    throw new AppError(`${label} is empty`, { status: 400, code: 'env_key_invalid' });
  }
  let raw;
  if (/^[0-9a-fA-F]{64}$/.test(text)) {
    raw = Buffer.from(text, 'hex');
  } else {
    // Accept standard base64 as well as base64url; both are common ways to
    // move a key between machines.
    const normalised = trimTrailingEquals(text.replace(/\+/g, '-').replace(/\//g, '_'));
    if (!/^[A-Za-z0-9_-]+$/.test(normalised)) {
      throw new AppError(`${label} is not valid base64 or hex`, { status: 400, code: 'env_key_invalid' });
    }
    raw = Buffer.from(normalised, 'base64url');
  }
  if (raw.length !== 32) {
    throw new AppError(`${label} must decode to exactly 32 bytes`, {
      status: 400,
      code: 'env_key_invalid',
    });
  }
  return raw;
}

function keyObjectFromPrivateRaw(raw) {
  return createPrivateKey({
    key: Buffer.concat([PKCS8_X25519_PREFIX, raw]),
    format: 'der',
    type: 'pkcs8',
  });
}

function keyObjectFromPublicRaw(raw) {
  return createPublicKey({
    key: Buffer.concat([SPKI_X25519_PREFIX, raw]),
    format: 'der',
    type: 'spki',
  });
}

function rawPrivateFromKeyObject(keyObject) {
  const der = keyObject.export({ format: 'der', type: 'pkcs8' });
  return der.subarray(der.length - 32);
}

function rawPublicFromKeyObject(keyObject) {
  const der = keyObject.export({ format: 'der', type: 'spki' });
  return der.subarray(der.length - 32);
}

/** Generates a fresh recipient key pair. Both values are base64url strings. */
export function generateEnvKey() {
  const { publicKey, privateKey } = generateKeyPairSync('x25519');
  return {
    privateKey: rawPrivateFromKeyObject(privateKey).toString('base64url'),
    publicKey: rawPublicFromKeyObject(publicKey).toString('base64url'),
  };
}

/** Normalises a private key to base64url after validating its length. */
export function normaliseEnvPrivateKey(value) {
  return decodeKeyText(value, 'Env private key').toString('base64url');
}

/** Normalises a public key to base64url after validating its length. */
export function normaliseEnvPublicKey(value) {
  return decodeKeyText(value, 'Env public key').toString('base64url');
}

/** Derives the base64url public key from a private key. */
export function deriveEnvPublicKey(privateKey) {
  const keyObject = keyObjectFromPrivateRaw(decodeKeyText(privateKey, 'Env private key'));
  return rawPublicFromKeyObject(createPublicKey(keyObject)).toString('base64url');
}

/** Returns true when a value carries the encrypted-value prefix. */
export function isEncryptedEnvValue(value) {
  return typeof value === 'string' && value.startsWith(ENV_VALUE_PREFIX);
}

/**
 * Encrypts one plaintext value for the given recipient public key.
 * Returns '' for the empty string so an unset placeholder stays unset.
 */
export function encryptEnvValue(plaintext, publicKey) {
  const text = String(plaintext ?? '');
  if (text === '') return '';
  const recipient = keyObjectFromPublicRaw(decodeKeyText(publicKey, 'Env public key'));
  const ephemeral = generateKeyPairSync('x25519');
  const shared = diffieHellman({ privateKey: ephemeral.privateKey, publicKey: recipient });
  const nonce = randomBytes(12);
  const key = Buffer.from(hkdfSync('sha256', shared, nonce, HKDF_INFO, 32));
  const cipher = createCipheriv('aes-256-gcm', key, nonce);
  cipher.setAAD(AAD);
  const ciphertext = Buffer.concat([cipher.update(Buffer.from(text, 'utf8')), cipher.final()]);
  const tag = cipher.getAuthTag();
  const payload = Buffer.concat([rawPublicFromKeyObject(ephemeral.publicKey), nonce, tag, ciphertext]);
  return `${ENV_VALUE_PREFIX}${payload.toString('base64url')}`;
}

/**
 * Decrypts one `enc:v1:` value with the recipient private key.
 * Throws a generic error on a wrong key or tampered payload; neither the
 * ciphertext nor any key material is included in the message.
 */
export function decryptEnvValue(token, privateKey) {
  if (!isEncryptedEnvValue(token)) {
    throw new AppError('Value is not an encrypted env value', { status: 400, code: 'env_value_invalid' });
  }
  const body = token.slice(ENV_VALUE_PREFIX.length);
  if (!/^[A-Za-z0-9_-]+$/.test(body)) {
    throw new AppError('Encrypted env value is malformed', { status: 400, code: 'env_value_invalid' });
  }
  const payload = Buffer.from(body, 'base64url');
  if (payload.length < PAYLOAD_HEADER_LENGTH) {
    throw new AppError('Encrypted env value is truncated', { status: 400, code: 'env_value_invalid' });
  }
  const ephemeralPublic = payload.subarray(0, 32);
  const nonce = payload.subarray(32, 44);
  const tag = payload.subarray(44, 60);
  const ciphertext = payload.subarray(60);

  try {
    const privateObject = keyObjectFromPrivateRaw(decodeKeyText(privateKey, 'Env private key'));
    const publicObject = keyObjectFromPublicRaw(ephemeralPublic);
    const shared = diffieHellman({ privateKey: privateObject, publicKey: publicObject });
    const key = Buffer.from(hkdfSync('sha256', shared, nonce, HKDF_INFO, 32));
    const decipher = createDecipheriv('aes-256-gcm', key, nonce);
    decipher.setAAD(AAD);
    decipher.setAuthTag(tag);
    return Buffer.concat([decipher.update(ciphertext), decipher.final()]).toString('utf8');
  } catch (err) {
    if (err instanceof AppError) throw err;
    throw new AppError('Encrypted env value could not be decrypted (wrong key or corrupted value)', {
      status: 400,
      code: 'env_decrypt_failed',
    });
  }
}
