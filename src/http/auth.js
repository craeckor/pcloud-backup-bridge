import { createHash, timingSafeEqual } from 'node:crypto';
import { unauthorized } from '../util/errors.js';

/**
 * Bearer token authentication.
 *
 * Accepts `Authorization: Bearer <token>` or `X-API-Token: <token>`.
 * When no token is configured the bridge refuses to start (see server.js),
 * so this middleware only runs with a token present.
 */
export function createAuth({ token, logger }) {
  const expected = Buffer.from(token, 'utf8');
  const expectedHash = createHash('sha256').update(expected).digest();

  const matches = (candidate) => {
    if (typeof candidate !== 'string' || candidate.length === 0) return false;
    const actual = createHash('sha256').update(Buffer.from(candidate, 'utf8')).digest();
    return timingSafeEqual(actual, expectedHash);
  };

  return function authenticate(req) {
    const header = req.headers.authorization;
    let candidate;
    if (header && /^Bearer\s+/i.test(header)) {
      candidate = header.replace(/^Bearer\s+/i, '').trim();
    } else if (typeof req.headers['x-api-token'] === 'string') {
      candidate = req.headers['x-api-token'].trim();
    }
    if (!matches(candidate)) {
      logger?.debug('Authentication failed', { path: req.url, ip: req.socket?.remoteAddress });
      throw unauthorized();
    }
  };
}
