import { timingSafeEqual } from 'node:crypto';
import { unauthorized } from '../util/errors.js';

/**
 * Bearer token authentication.
 *
 * Accepts `Authorization: Bearer <token>` or `X-API-Token: <token>`.
 * When no token is configured the bridge refuses to start (see server.js),
 * so this middleware only runs with a token present.
 */
export function createAuth({ token, logger }) {
  // `token` may be a string or a getter: the bridge can reload its environment
  // while serving, and a rotated BRIDGE_API_TOKEN must apply to the next
  // request without restarting the process.
  const getToken = typeof token === 'function' ? token : () => token;
  let cachedToken;
  let cachedPadded = null;
  let compareLength = 512;

  const paddedFor = (value) => {
    const current = String(value ?? '');
    if (current === cachedToken && cachedPadded) return cachedPadded;
    cachedToken = current;
    const expected = Buffer.from(current, 'utf8');
    // timingSafeEqual throws unless both buffers have the same length. Padding
    // both sides to one fixed span keeps the comparison free of an early return
    // that would reveal whether the length matched. The token is compared, never
    // stored or derived into a password digest, so a hash would add nothing —
    // and CodeQL js/insufficient-password-hash flags any non-password hash (even
    // an HMAC) whose input is a secret token.
    compareLength = Math.max(expected.length, 512);
    cachedPadded = Buffer.alloc(compareLength);
    expected.copy(cachedPadded);
    return cachedPadded;
  };

  const matches = (candidate, expectedPadded) => {
    if (typeof candidate !== 'string' || candidate.length === 0) return false;
    const actual = Buffer.from(candidate, 'utf8');
    if (actual.length > compareLength) return false;
    const actualPadded = Buffer.alloc(compareLength);
    actual.copy(actualPadded);
    return timingSafeEqual(actualPadded, expectedPadded);
  };

  return function authenticate(req) {
    // An empty token after a live reload must fail closed: comparing against
    // an all-zero padded buffer could otherwise accept a crafted candidate.
    if (!String(getToken() ?? '')) {
      logger?.debug('Authentication failed (no token configured)', { path: req.url });
      throw unauthorized();
    }
    const expected = paddedFor(getToken());
    const header = req.headers.authorization;
    let candidate;
    if (header && /^Bearer\s+/i.test(header)) {
      candidate = header.replace(/^Bearer\s+/i, '').trim();
    } else if (typeof req.headers['x-api-token'] === 'string') {
      candidate = req.headers['x-api-token'].trim();
    }
    if (!matches(candidate, expected)) {
      logger?.debug('Authentication failed', { path: req.url, ip: req.socket?.remoteAddress });
      throw unauthorized();
    }
  };
}
