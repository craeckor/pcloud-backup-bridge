import test from 'node:test';
import assert from 'node:assert/strict';
import { totpCode, totpFromConfig, extractTotpSecret } from '../src/pcloud/totp.js';

/**
 * RFC 6238 test vectors: the TOTP implementation is the one part of the 2FA
 * login that must be exactly right, and an authenticator app agrees with these
 * values. A wrong HOTP truncation or a decimal counter produces a plausible
 * looking 6-digit code that pCloud always rejects.
 */
test('RFC 6238 test vector (SHA1, 8 digits)', () => {
  const secret = 'GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ'; // "12345678901234567890"
  const vectors = [
    [59, '94287082'],
    [1111111109, '07081804'],
    [1234567890, '89005924'],
    [2000000000, '69279037'],
  ];
  for (const [seconds, expected] of vectors) {
    assert.equal(totpCode(secret, { now: seconds * 1000, digits: 8 }), expected, `t=${seconds}`);
  }
});

test('an otpauth:// URI is accepted and its parameters honoured', () => {
  const uri = 'otpauth://totp/a@b.c?secret=GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ&algorithm=SHA1&digits=8&period=30';
  assert.equal(extractTotpSecret(uri), 'GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ');
  assert.equal(totpFromConfig(uri, { now: 59_000 }), '94287082');
  // A bare secret uses the 6-digit default.
  assert.equal(totpCode('GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ', { now: 59_000 }), '287082');
});

test('malformed secrets are rejected, never silently turned into a code', () => {
  assert.throws(() => totpCode(''), /Empty TOTP secret/);
  assert.throws(() => totpCode('not base32!'), /not valid base32/);
  assert.throws(() => totpCode('otpauth://totp/x'), /malformed otpauth/);
  assert.throws(() => totpCode('otpauth://%'), /malformed otpauth/);
});

test('the code changes every 30 seconds', () => {
  const secret = 'JBSWY3DPEHPK3PXP';
  const a = totpCode(secret, { now: 1_000_000_000_000 });
  const b = totpCode(secret, { now: 1_000_000_000_000 + 30_000 });
  assert.notEqual(a, b);
});
