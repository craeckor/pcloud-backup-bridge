import { createHash, randomBytes } from 'node:crypto';

/**
 * Random session material. `token` is the cookie value; `id` is the stored
 * session identifier (never secret on its own).
 */
export function generateSessionMaterial() {
  return {
    id: randomBytes(16).toString('base64url'),
    token: randomBytes(32).toString('base64url'),
  };
}

/** Stable SHA-256 lookup id for a session token. Not reversible in practice. */
export function hashedSessionId(token) {
  return createHash('sha256')
    .update('pcb-ui-session-lookup:')
    .update(String(token))
    .digest('base64url');
}
