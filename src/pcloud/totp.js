import { createHmac } from 'node:crypto';
import { AppError } from '../util/errors.js';
import { trimTrailingEquals } from '../util/text.js';

/**
 * RFC 6238 TOTP (HMAC-SHA1, 6 digits, 30 s) for pCloud's two-factor login.
 *
 * pCloud's `/login` answers a 2FA-enabled account with result 2297, a
 * `tfatype` and a short-lived `token`, and wants the 6 digit code at
 * `/tfa_login`. The code can come from an authenticator app or be computed
 * from the same base32 secret, which is what `PCLOUD_TFA_SECRET` holds.
 *
 * The secret is `base32` only — the `otpauth://` URI an authenticator exports
 * also works, its `secret=` parameter is extracted. No dependency: the
 * standard library has HMAC but no TOTP implementation.
 */

const BASE32_ALPHABET = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';

/** Decodes RFC 4648 base32 (padding optional) into bytes. */
export function decodeBase32(input) {
  const clean = trimTrailingEquals(String(input ?? '').replace(/[\s-]/g, '')).toUpperCase();
  if (!clean) throw new AppError('Empty TOTP secret', { status: 400, code: 'bad_request' });
  const bytes = [];
  let buffer = 0;
  let bits = 0;
  for (const ch of clean) {
    const value = BASE32_ALPHABET.indexOf(ch);
    if (value === -1) {
      throw new AppError('TOTP secret is not valid base32', { status: 400, code: 'bad_request' });
    }
    buffer = (buffer << 5) | value;
    bits += 5;
    if (bits >= 8) {
      bytes.push((buffer >>> (bits - 8)) & 0xff);
      bits -= 8;
    }
  }
  if (bytes.length === 0) {
    throw new AppError('TOTP secret is too short', { status: 400, code: 'bad_request' });
  }
  return Buffer.from(bytes);
}

/**
 * Pulls the `secret=` value out of an `otpauth://` URI, or returns the trimmed
 * input when it is already a bare base32 secret. Keeps the URI form working
 * because that is what an authenticator app or pCloud's QR code prints.
 */
export function extractTotpSecret(value) {
  const text = String(value ?? '').trim();
  if (!text) return '';
  if (/^otpauth:\/\//i.test(text)) {
    try {
      const url = new URL(text);
      const secret = (url.searchParams.get('secret') ?? '').replace(/\s+/g, '');
      if (!secret) {
        throw new Error('missing secret');
      }
      return secret;
    } catch {
      throw new AppError('TOTP secret is a malformed otpauth:// URI', {
        status: 400,
        code: 'bad_request',
      });
    }
  }
  return text.replace(/\s+/g, '');
}

/**
 * Computes the current TOTP code.
 *
 * @param {string} secret base32 secret or an otpauth:// URI
 * @param {object} [options]
 * @param {number} [options.now] milliseconds since the epoch (for tests)
 * @param {number} [options.step] time step in seconds, default 30
 * @param {number} [options.digits] code length, default 6
 * @param {'sha1'|'sha256'|'sha512'} [options.algorithm] default sha1
 */
export function totpCode(secret, { now = Date.now(), step = 30, digits = 6, algorithm = 'sha1' } = {}) {
  const key = decodeBase32(extractTotpSecret(secret));
  const counter = Math.floor(now / 1000 / step);
  const counterBytes = Buffer.alloc(8);
  counterBytes.writeBigUInt64BE(BigInt(counter));
  const mac = createHmac(algorithm, key).update(counterBytes).digest();
  const offset = mac[mac.length - 1] & 0x0f;
  const binary =
    ((mac[offset] & 0x7f) << 24) |
    ((mac[offset + 1] & 0xff) << 16) |
    ((mac[offset + 2] & 0xff) << 8) |
    (mac[offset + 3] & 0xff);
  return String(binary % 10 ** digits).padStart(digits, '0');
}

/** Reads the algorithm/digits/period hints from an otpauth:// URI. */
export function totpParams(value) {
  const text = String(value ?? '').trim();
  if (!/^otpauth:\/\//i.test(text)) return {};
  try {
    const url = new URL(text);
    const algorithm = (url.searchParams.get('algorithm') || 'sha1').toLowerCase();
    const digits = Number(url.searchParams.get('digits') || 6);
    const step = Number(url.searchParams.get('period') || 30);
    return {
      algorithm: ['sha1', 'sha256', 'sha512'].includes(algorithm) ? algorithm : 'sha1',
      digits: Number.isInteger(digits) && digits >= 6 && digits <= 10 ? digits : 6,
      step: Number.isInteger(step) && step > 0 ? step : 30,
    };
  } catch {
    return {};
  }
}

/** Current TOTP honours the parameters embedded in an otpauth:// URI. */
export function totpFromConfig(value, { now = Date.now() } = {}) {
  return totpCode(value, { now, ...totpParams(value) });
}
