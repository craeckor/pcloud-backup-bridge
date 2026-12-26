/**
 * Strips a query string from an error message.
 *
 * pCloud credentials travel in the request URL, and fetch implementations echo
 * the URL in connection errors. That message is surfaced by /health (which is
 * unauthenticated), written to logs, and returned in HTTP error bodies, so any
 * text after '?' is removed before it can be stored or sent anywhere.
 *
 * Undici puts the interesting text one level deeper than `err.message`
 * ("fetch failed" carries the real cause in `err.cause`), so the cause chain is
 * flattened into the result. Without that a stack or `util.inspect` of the
 * error would still show the URL with the token in it.
 */
export function redact(text) {
  const seen = new Set();
  const parts = [];
  const walk = (value, depth) => {
    if (value === undefined || value === null || depth > 5) return;
    if (typeof value === 'object') {
      if (seen.has(value)) return;
      seen.add(value);
      if (value.message !== undefined) walk(value.message, depth + 1);
      if (value.cause !== undefined) walk(value.cause, depth + 1);
      return;
    }
    parts.push(String(value));
  };
  walk(text, 0);
  return (
    parts
      .join(': ')
      // Drop a query string entirely: it can carry access_token / auth.
      .replace(/\?[^\s]*/g, '?<redacted>')
      // Login credentials travel in a form body, but an upstream error message
      // or a fetch error echoing the body would not have a '?'. Strip any
      // credential-shaped key=value anywhere in the text.
      .replace(
        /\b(password|passwd|username|access_token|client_secret|auth|token|code)=([^\s&]+)/gi,
        '$1=<redacted>',
      )
  );
}

/**
 * Tracks the operational state of the bridge so /health can report something
 * meaningful instead of a hardcoded "ok".
 *
 * The monitor is fed by the pCloud client: every call records success or
 * failure. That makes the health endpoint reflect reality without polling
 * pCloud on every probe.
 */
export class HealthMonitor {
  /**
   * @param {object} [options]
   * @param {number} [options.staleAfterMs] how long without a successful
   *   upstream call before the bridge is considered stale
   * @param {number} [options.degradedAfterFailures] consecutive failures that
   *   flip the status from ok to degraded
   */
  constructor({ staleAfterMs = 15 * 60_000, degradedAfterFailures = 1 } = {}) {
    this.staleAfterMs = staleAfterMs;
    this.degradedAfterFailures = degradedAfterFailures;
    this.startedAt = Date.now();
    this.lastSuccessAt = null;
    this.lastSuccessMethod = null;
    // Any call (success or failure). Distinguishes "idle" from "silently broken".
    this.lastActivityAt = 0;
    this.lastError = null;
    this.consecutiveFailures = 0;
    this.totalCalls = 0;
    this.totalFailures = 0;
    this.authFailed = false;
    this.transfers = { uploadsActive: 0, downloadsActive: 0, uploadsFailed: 0, downloadsFailed: 0 };
  }

  /**
   * Applies a reloaded stale window without resetting live counters.
   * `credentialsChanged` clears the sticky auth-failure state: after an
   * operator fixes the credential a live reload should return /health to a
   * non-error state even before the next upstream call arrives.
   */
  updateConfig({ staleAfterMs, credentialsChanged } = {}) {
    if (staleAfterMs !== undefined) this.staleAfterMs = staleAfterMs;
    if (credentialsChanged) {
      this.authFailed = false;
      this.consecutiveFailures = 0;
    }
  }

  recordSuccess(method) {
    this.totalCalls += 1;
    this.lastActivityAt = Date.now();
    this.lastSuccessAt = Date.now();
    this.lastSuccessMethod = method;
    this.consecutiveFailures = 0;
    this.authFailed = false;
  }

  recordFailure(err, method) {
    this.totalCalls += 1;
    this.totalFailures += 1;
    this.lastActivityAt = Date.now();
    this.consecutiveFailures += 1;
    this.lastError = {
      at: new Date().toISOString(),
      method,
      code: err?.code ?? 'unknown',
      // /health is unauthenticated, so nothing credential-bearing may be
      // stored here. Upstream URLs carry the token in their query string and
      // fetch echoes the whole URL in some errors; drop everything after '?'.
      message: redact(String(err?.message ?? err)),
    };
    if (err?.code === 'pcloud_auth_failed') this.authFailed = true;
  }

  beginTransfer(kind) {
    if (kind === 'upload') this.transfers.uploadsActive += 1;
    else this.transfers.downloadsActive += 1;
  }

  endTransfer(kind, ok) {
    if (kind === 'upload') {
      this.transfers.uploadsActive = Math.max(0, this.transfers.uploadsActive - 1);
      if (!ok) this.transfers.uploadsFailed += 1;
    } else {
      this.transfers.downloadsActive = Math.max(0, this.transfers.downloadsActive - 1);
      if (!ok) this.transfers.downloadsFailed += 1;
    }
  }

  /**
   * Computes the current status.
   *
   *   ok       - last upstream call succeeded and was recent
   *   degraded - recent failures, or no successful call within staleAfterMs
   *   error    - the credential is rejected; nothing will work until it is fixed
   *
   * @returns {{status:'ok'|'degraded'|'error', reasons:string[]}}
   */
  evaluate() {
    const reasons = [];
    let status = 'ok';

    if (this.authFailed) {
      status = 'error';
      reasons.push('pCloud rejected the configured credential (token expired or revoked)');
    }

    if (this.consecutiveFailures >= this.degradedAfterFailures && status !== 'error') {
      status = 'degraded';
      reasons.push(`${this.consecutiveFailures} consecutive upstream failure(s)`);
    }

    const now = Date.now();
    // Staleness means "we used to talk to pCloud and then silently stopped",
    // not "nobody happened to make a request". An event-driven bridge that is
    // idle overnight is healthy; flagging it would page the operator every
    // night and make the signal useless for detecting a wedged process.
    if (this.lastSuccessAt === null) {
      // Never succeeded. Only concerning once calls have actually been made —
      // a bridge that has simply received no traffic has nothing to fail.
      if (this.totalCalls > 0 && now - this.startedAt > this.staleAfterMs && status === 'ok') {
        status = 'degraded';
        reasons.push('no successful pCloud call since startup');
      }
    } else if (
      status !== 'error' &&
      this.lastActivityAt > this.lastSuccessAt &&
      now - this.lastSuccessAt > this.staleAfterMs
    ) {
      // We have attempted calls since the last success and it is now stale, so
      // calls are failing to reach pCloud. A bridge with no traffic at all has
      // lastActivityAt === lastSuccessAt and is idle, not broken. Never let the
      // staleness branch overwrite an 'error' (rejected credential): /health
      // must stay 503 so the healthcheck keeps failing.
      status = 'degraded';
      reasons.push(`no successful pCloud call in ${Math.round((now - this.lastSuccessAt) / 1000)}s`);
    }

    return { status, reasons };
  }

  snapshot() {
    const { status, reasons } = this.evaluate();
    return {
      status,
      reasons,
      uptimeSeconds: Math.round((Date.now() - this.startedAt) / 1000),
      upstream: {
        lastSuccessAt: this.lastSuccessAt ? new Date(this.lastSuccessAt).toISOString() : null,
        lastSuccessMethod: this.lastSuccessMethod,
        consecutiveFailures: this.consecutiveFailures,
        totalCalls: this.totalCalls,
        totalFailures: this.totalFailures,
        authFailed: this.authFailed,
        lastError: this.lastError,
      },
      transfers: { ...this.transfers },
    };
  }
}
