import { Algorithm, hash, parseOptions, verify } from '@node-rs/argon2';
import { randomBytes } from 'node:crypto';

// `Algorithm`/`Version` are declared as const enums in the package's types and
// are erased at compile time; the runtime object still carries the members.
// 2 is Argon2id, the normative recommendation.
export const ARGON2_ALGORITHM = Algorithm?.Argon2id ?? 2;
export const ARGON2_OUTPUT_LEN = 32;

/**
 * Caps concurrent Argon2 derivations.
 *
 * Each derivation allocates `memoryCost` KiB (19 MiB default, up to 1 GiB by
 * config) and every authenticated request verifies the session token. Without
 * a cap a burst of requests (many dashboard tabs polling, or an attacker with
 * a valid cookie) multiplies that transient allocation. The bridge serialises
 * its scrypt for the same reason.
 */
const MAX_CONCURRENT_ARGON2 = 4;
let argon2Active = 0;
const argon2Waiters = [];

async function withArgon2Slot(fn) {
  if (argon2Active >= MAX_CONCURRENT_ARGON2) {
    await new Promise((resolve) => argon2Waiters.push(resolve));
  }
  argon2Active += 1;
  try {
    return await fn();
  } finally {
    argon2Active -= 1;
    const next = argon2Waiters.shift();
    if (next) next();
  }
}

/**
 * Hashes a password or session token with Argon2id.
 *
 * Passwords and session tokens are never stored in plaintext: only the PHC
 * string returned here is persisted (users.json / sessions.json).
 */
export async function hashSecret(secret, params) {
  return withArgon2Slot(() =>
    hash(String(secret), {
      algorithm: ARGON2_ALGORITHM,
      memoryCost: params.memoryCost,
      timeCost: params.timeCost,
      parallelism: params.parallelism,
      outputLen: ARGON2_OUTPUT_LEN,
    }),
  );
}

/** Constant-time-ish verification through the native Argon2 verifier. */
export async function verifySecret(encoded, secret) {
  if (typeof encoded !== 'string' || !encoded.startsWith('$argon2')) return false;
  return withArgon2Slot(async () => {
    try {
      return await verify(encoded, String(secret));
    } catch {
      return false;
    }
  });
}

/** True when a stored hash was produced with weaker/different parameters. */
export function secretNeedsRehash(encoded, params) {
  try {
    const parsed = parseOptions(encoded);
    return (
      parsed.algorithm !== ARGON2_ALGORITHM ||
      parsed.memoryCost < params.memoryCost ||
      parsed.timeCost < params.timeCost ||
      parsed.parallelism !== params.parallelism ||
      parsed.outputLen < ARGON2_OUTPUT_LEN
    );
  } catch {
    return true;
  }
}

let dummyPromise = null;

/**
 * A valid hash of a random secret, used to spend the same Argon2 work when a
 * login names an unknown user. Without it, response timing reveals whether a
 * username exists.
 */
export function dummySecretHash(params) {
  dummyPromise ??= hashSecret(randomBytes(32).toString('base64url'), params);
  return dummyPromise;
}
