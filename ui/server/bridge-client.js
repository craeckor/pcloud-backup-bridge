import { AppError, badRequest, notFound, upstreamError } from './util/errors.js';
import { safeMessage } from './util/redact.js';

/**
 * Thin client for the pCloud Backup Bridge HTTP API.
 *
 * The dashboard never talks to pCloud itself; it proxies to the bridge with
 * the configured bearer token. Errors are normalised so the token or an
 * upstream URL never reaches a browser.
 */
export class BridgeClient {
  constructor({ baseUrl, token, logger, timeoutMs = 120_000, headersTimeoutMs = 120_000, verifyTimeoutMs = 0, fetchImpl = globalThis.fetch }) {
    this.baseUrl = String(baseUrl).replace(/\/+$/, '');
    this.token = String(token || '');
    this.logger = logger;
    this.timeoutMs = timeoutMs;
    this.headersTimeoutMs = headersTimeoutMs;
    this.verifyTimeoutMs = verifyTimeoutMs;
    this.fetchImpl = fetchImpl;
  }

  _url(path, query) {
    const url = new URL(`${this.baseUrl}${path}`);
    if (query) {
      for (const [key, value] of Object.entries(query)) {
        if (value === undefined || value === null || value === '') continue;
        url.searchParams.set(key, String(value));
      }
    }
    return url;
  }

  _headers(extra = {}) {
    return {
      Authorization: `Bearer ${this.token}`,
      Accept: 'application/json',
      ...extra,
    };
  }

  async _request(method, path, { query, body, headers, timeoutMs, signal, expectStream = false } = {}) {
    const url = this._url(path, query);
    const controller = new AbortController();
    const onAbort = () => controller.abort(signal?.reason ?? new Error('client disconnected'));
    if (signal) {
      if (signal.aborted) controller.abort(signal.reason);
      else signal.addEventListener('abort', onAbort, { once: true });
    }

    // Bound only the wait for response headers, not a streaming body: a large
    // download legitimately takes longer than any fixed deadline. The timer is
    // cleared as soon as headers arrive.
    let timer = null;
    if (!expectStream && timeoutMs && timeoutMs > 0) {
      timer = setTimeout(() => controller.abort(new Error('bridge request timed out')), timeoutMs);
      timer.unref?.();
    } else if (expectStream && this.headersTimeoutMs > 0) {
      timer = setTimeout(() => controller.abort(new Error('bridge response headers timed out')), this.headersTimeoutMs);
      timer.unref?.();
    }

    let res;
    try {
      res = await this.fetchImpl(url, {
        method,
        headers: this._headers(headers),
        body,
        redirect: 'manual',
        signal: controller.signal,
      });
    } catch (err) {
      if (timer) clearTimeout(timer);
      if (signal) signal.removeEventListener('abort', onAbort);
      if (signal?.aborted) throw clientDisconnected();
      this.logger?.warn?.('Bridge request failed', { method, path, message: safeMessage(err) });
      throw upstreamError(`The bridge could not be reached (${safeMessage(err, 'connection failed')})`);
    }
    if (timer) clearTimeout(timer);

    const removeAbort = () => signal?.removeEventListener('abort', onAbort);

    if (res.status >= 300 && res.status < 400) {
      await res.body?.cancel?.().catch(() => {});
      removeAbort();
      throw upstreamError('The bridge answered with an unexpected redirect');
    }

    if (expectStream) {
      if (!res.ok) {
        // A streamed download that the bridge rejected (404, 401, 500) must be
        // mapped to an error before any response headers are written to the
        // browser, otherwise the JSON error body would be saved as a backup.
        let text = '';
        try {
          text = await res.text();
        } catch {
          text = '';
        }
        removeAbort();
        let parsed = null;
        try {
          parsed = text ? JSON.parse(text) : null;
        } catch {
          parsed = null;
        }
        const code = parsed?.error?.code;
        const message = parsed?.error?.message || `Bridge returned HTTP ${res.status}`;
        throw mapBridgeError(res.status, code, message);
      }
      return { res, controller, cleanup: removeAbort };
    }

    let text = '';
    try {
      text = await res.text();
    } catch (err) {
      removeAbort();
      throw upstreamError(`Reading the bridge response failed (${safeMessage(err)})`);
    }
    removeAbort();
    let parsed;
    try {
      parsed = text ? JSON.parse(text) : {};
    } catch {
      parsed = null;
    }

    if (!res.ok) {
      const code = parsed?.error?.code;
      const message = parsed?.error?.message || `Bridge returned HTTP ${res.status}`;
      this.logger?.warn?.('Bridge API error', { method, path, status: res.status, code });
      throw mapBridgeError(res.status, code, message);
    }
    return parsed;
  }

  async health() {
    return this._request('GET', '/health', { timeoutMs: Math.min(this.timeoutMs || 30_000, 30_000) });
  }

  async info() {
    return this._request('GET', '/api/v1/info');
  }

  async listBackups({ prefix, recursive, metadata } = {}) {
    return this._request('GET', '/api/v1/backups', {
      query: {
        prefix,
        recursive: recursive === undefined ? undefined : String(recursive),
        metadata: metadata === undefined ? undefined : String(metadata),
      },
    });
  }

  async listFolders() {
    return this._request('GET', '/api/v1/folders');
  }

  async meta(fileid) {
    return this._request('GET', `/api/v1/backups/${fileid}/meta`);
  }

  async revisions(fileid) {
    return this._request('GET', `/api/v1/backups/${fileid}/revisions`);
  }

  async verify(fileid, { signal } = {}) {
    return this._request('POST', `/api/v1/backups/${fileid}/verify`, {
      body: '',
      timeoutMs: this.verifyTimeoutMs || 0,
      signal,
    });
  }

  async remove(fileid) {
    return this._request('DELETE', `/api/v1/backups/${fileid}`);
  }

  async download(fileid, { signal } = {}) {
    return this._request('GET', `/api/v1/backups/${fileid}`, {
      expectStream: true,
      signal,
    });
  }
}

export function clientDisconnected() {
  return new AppError('Client disconnected', { status: 499, code: 'client_disconnected' });
}

function mapBridgeError(status, code, message) {
  const safe = safeMessage(message, 'Bridge request failed');
  if (status === 404) return notFound(safe);
  if (status === 400) return badRequest(safe);
  if (status === 401 || status === 403) {
    return new AppError('The bridge rejected the dashboard credential', {
      status: 502,
      code: 'bridge_auth_failed',
    });
  }
  // The bridge answers 503 for its concurrency cap (with Retry-After) and 502
  // for pCloud failures. Collapsing both to 502 told the dashboard "upstream
  // error" when the bridge was merely busy; surface 503 as busy/retryable.
  if (status === 503) {
    return new AppError(safe, { status: 503, code: code || 'bridge_busy' });
  }
  if (status === 429) {
    return new AppError(safe, { status: 429, code: code || 'rate_limited' });
  }
  if (status === 409) return new AppError(safe, { status: 409, code: code || 'conflict' });
  if (status >= 500) {
    return new AppError(safe, { status: 502, code: code || 'upstream_error' });
  }
  return new AppError(safe, { status, code: code || 'upstream_error' });
}
