/**
 * Typed application error carrying an HTTP status and a stable machine code.
 */
export class AppError extends Error {
  constructor(message, { status = 500, code = 'internal_error', details, cause } = {}) {
    super(message, cause ? { cause } : undefined);
    this.name = 'AppError';
    this.status = status;
    this.code = code;
    if (details !== undefined) this.details = details;
  }

  toJSON() {
    const out = { error: { code: this.code, message: this.message } };
    if (this.details !== undefined) out.error.details = this.details;
    return out;
  }
}

export const badRequest = (message, details) =>
  new AppError(message, { status: 400, code: 'bad_request', details });

export const unauthorized = (message = 'Missing or invalid API token') =>
  new AppError(message, { status: 401, code: 'unauthorized' });

export const forbidden = (message = 'Forbidden') =>
  new AppError(message, { status: 403, code: 'forbidden' });

export const notFound = (message = 'Not found') =>
  new AppError(message, { status: 404, code: 'not_found' });

export const conflict = (message, details) =>
  new AppError(message, { status: 409, code: 'conflict', details });

export const payloadTooLarge = (message = 'Payload too large') =>
  new AppError(message, { status: 413, code: 'payload_too_large' });

export const upstreamError = (message, details) =>
  new AppError(message, { status: 502, code: 'upstream_error', details });

export const notImplemented = (message) =>
  new AppError(message, { status: 501, code: 'not_implemented' });

/**
 * Maps a pCloud API error payload onto an AppError.
 * pCloud returns `{ result: <code>, error: "<message>" }` for failures.
 *
 * Auth-related codes, verified against the live API:
 *   1000 - "Log in required."        no credential supplied
 *   2000 - "Log in failed."          legacy `auth` token rejected
 *   2094 - "Invalid 'access_token'." OAuth bearer token rejected/expired
 *   2095 - "Revoked 'access_token'." token was revoked, re-authorization needed
 */
export function fromPCloud(payload, method) {
  const code = payload?.result;
  const message = payload?.error || `pCloud method ${method} failed with result ${code}`;

  // These mean the *upstream* pCloud credential was rejected, which is a
  // different failure from a bad BRIDGE_API_TOKEN. Surface it distinctly so
  // operators do not chase the wrong credential.
  if (code === 1000 || code === 2000 || code === 2094 || code === 2095) {
    const isPasswordLogin = method === 'login' || method === 'tfa_login';
    let hint;
    if (isPasswordLogin) {
      hint =
        'Check PCLOUD_USERNAME, PCLOUD_PASSWORD and PCLOUD_API_HOST (US vs EU host), then try `pcloud-backup login-password`.';
    } else if (code === 1000) {
      // 1000 is "Log in required" — no credential reached pCloud (or this
      // method did not accept the one that did). It is not necessarily an
      // expired token, so do not send the operator chasing a new one.
      hint =
        'No pCloud credential was accepted for this call. Check that PCLOUD_AUTH (or ' +
        'PCLOUD_USERNAME/PCLOUD_PASSWORD) is set for this process, then re-run; if the ' +
        'token was revoked, obtain a new one with `pcloud-backup login` and restart the bridge.';
    } else {
      hint =
        'The PCLOUD_AUTH token has expired or been revoked; obtain a new one with ' +
        '`pcloud-backup login` and restart the bridge.';
    }
    return new AppError(`pCloud rejected the configured credential (${message}). ${hint}`, {
      status: 502,
      code: 'pcloud_auth_failed',
      details: { method, result: code, upstream: true },
    });
  }

  // pCloud error classes (docs.pcloud.com/errors/):
  //   1xxx client misuse / 19xx transient sync, 2xxx invalid operation on user
  //   data, 3xxx cannot be done, 4xxx server unwilling to process (retryable),
  //   5xxx server (retryable), 6xxx legitimate "action not required" replies,
  //   7xxx user-facing conditions that are not real errors. The client retries
  //   only 19xx/4xxx/5xxx, so a bad filename or missing folder is reported
  //   immediately instead of after three attempts, and 6xxx/7xxx are never
  //   presented as a server-side 502.
  let status = 502;
  if (code === 2003) status = 403;
  else if (code === 2009 || code === 2005) status = 404;
  else if (code === 2004) status = 409;
  else if (code === 2008) status = 507;
  else if (code === 4000) status = 429;
  else if (code >= 4000 && code < 5000) status = 429;
  else if (code >= 6000 && code < 8000) status = 400;
  else if (code >= 2000 && code < 3000) status = 400;
  else if (code >= 3000 && code < 4000) status = 502;
  // 19xx is the transient sync class (docs.pcloud.com/errors: "safe to retry
  // the request later"), retried by the client. When retries are exhausted the
  // caller must see an upstream failure (502), not a 400 that says its request
  // was malformed.
  else if (code >= 1900 && code < 2000) status = 502;
  else if (code >= 1000 && code < 2000) status = 400;

  return new AppError(message, {
    status,
    code: `pcloud_${code}`,
    details: { method, result: code },
  });
}
