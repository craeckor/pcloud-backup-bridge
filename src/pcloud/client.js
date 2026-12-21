import { createHash } from 'node:crypto';
import { AppError, fromPCloud, upstreamError } from '../util/errors.js';
import { redact } from '../util/health.js';

/** Strips a query string and, when a credential was sent, the login fields. */
function redactMessage(err, redactParams = false) {
  let text = String(err?.message ?? err).replace(/\?.*/s, '');
  if (redactParams) text = text.replace(/\b(username|password)=[^&\s]*/gi, '$1=<redacted>');
  return text;
}

/** Redacts credential-bearing text from upstream error details before they
 * reach HTTP responses, logs, or /health. */
function redactDetails(details) {
  if (details === undefined) return undefined;
  if (typeof details === 'string') return redact(details);
  if (Array.isArray(details)) return details.map(redactDetails);
  if (details && typeof details === 'object') {
    const out = {};
    for (const [key, value] of Object.entries(details)) out[key] = redactDetails(value);
    return out;
  }
  return details;
}

const DEFAULT_TIMEOUT_MS = 120_000;
const UPLOAD_TIMEOUT_MS = 0; // uploads may legitimately take a long time

/**
 * Thin, dependency-free client for the pCloud HTTP/JSON API.
 *
 * Auth precedence: bearer token (PCLOUD_AUTH) > username/password.
 * All methods return the parsed JSON payload with `result === 0`.
 */
export class PCloudClient {
  /**
   * @param {object} options
   * @param {string} options.apiHost e.g. api.pcloud.com or eapi.pcloud.com
   * @param {string} [options.auth] bearer token
   * @param {string} [options.username]
   * @param {string} [options.password]
   * @param {object} [options.logger]
   * @param {typeof fetch} [options.fetchImpl]
   */
  constructor({
    apiHost,
    auth,
    username,
    password,
    logger,
    fetchImpl = globalThis.fetch,
    retryBaseDelayMs = 500,
    retries = 3,
    health,
  }) {
    if (!apiHost) throw new AppError('apiHost is required', { status: 500, code: 'invalid_config' });
    if (!fetchImpl) throw new AppError('No fetch implementation available (Node 18+ required)', {
      status: 500,
      code: 'invalid_config',
    });
    // apiHost may carry an explicit scheme (http:// for local proxies and tests).
    const schemeMatch = /^(https?):\/\//i.exec(apiHost);
    this.scheme = schemeMatch ? schemeMatch[1].toLowerCase() : 'https';
    this.apiHost = apiHost.replace(/^https?:\/\//i, '').replace(/\/+$/, '');
    this.auth = auth || '';
    this.username = username || '';
    this.password = password || '';
    this.logger = logger;
    this.fetch = fetchImpl;
    this.retryBaseDelayMs = retryBaseDelayMs;
    this.retries = retries;
    this.health = health ?? null;
    this._authToken = this.auth;
    // pCloud accepts two different credential parameters and they are not
    // interchangeable: OAuth2 tokens (from oauth2_token) must be sent as
    // `access_token`, while the legacy token returned by `getauth` must be
    // sent as `auth`. Sending an OAuth token as `auth` fails with result 2000.
    this._tokenParam = this.auth ? 'access_token' : 'auth';
    this._authPromise = null;
  }

  /**
   * Forgets the cached credential after pCloud rejects it.
   *
   * pCloud has no refresh tokens, so a rejected token cannot be renewed from
   * here — but a long-running process that keeps presenting a dead token can
   * never recover either. Dropping it lets the next call re-authenticate from
   * username/password if configured, and lets `/health` stop reporting a
   * permanently failed credential once the operator has fixed the config.
   */
  _invalidateAuth() {
    this._authToken = '';
    this._authPromise = null;
  }

  get baseUrl() {
    return `${this.scheme}://${this.apiHost}`;
  }

  /** Returns a bearer token, logging in with username/password when needed. */
  async token() {
    if (this._authToken) return this._authToken;
    if (!this.username || !this.password) {
      throw new AppError('No pCloud credentials available', { status: 500, code: 'invalid_config' });
    }
    if (!this._authPromise) {
      this._authPromise = (async () => {
        // pCloud login parameters are global: username/password must travel
        // with the getauth request itself, otherwise pCloud returns 1000
        // ("Log in required"). They are sent only on this login call.
        const payload = await this.call(
          'userinfo',
          { getauth: 1, logout: 1, username: this.username, password: this.password },
          { auth: false, redactParams: true },
        );
        if (!payload.auth) throw upstreamError('pCloud did not return an auth token');
        this._authToken = payload.auth;
        // getauth returns a legacy token, which travels in the `auth` parameter.
        this._tokenParam = 'auth';
        this.logger?.info('pCloud login succeeded', { host: this.apiHost });
        return this._authToken;
      })().finally(() => {
        this._authPromise = null;
      });
    }
    return this._authPromise;
  }

  /** Builds the query string for a method call. */
  async _params(method, params, { auth = true } = {}) {
    const search = new URLSearchParams();
    if (auth) search.set(this._tokenParam, await this.token());
    for (const [key, value] of Object.entries(params)) {
      if (value === undefined || value === null) continue;
      search.set(key, String(value));
    }
    return search;
  }

  /**
   * Calls a pCloud method and returns the parsed payload.
   * Retries transient failures (network errors, 5xx, 4xxx rate limits).
   */
  async call(
    method,
    params = {},
    { auth = true, retries = this.retries, timeoutMs = DEFAULT_TIMEOUT_MS, redactParams = false } = {},
  ) {
    const search = await this._params(method, params, { auth });
    const url = `${this.baseUrl}/${method}?${search.toString()}`;

    let lastError;
    for (let attempt = 0; attempt <= retries; attempt += 1) {
      if (attempt > 0) {
        // Exponential backoff with "equal jitter". Every replica of this
        // bridge, and every concurrent request inside one replica, would
        // otherwise retry in lockstep after the same 5xx or rate limit and
        // arrive at pCloud as one burst — which is what earned the rate limit
        // in the first place. Jitter spreads the retries across the window.
        const ceiling = Math.min(this.retryBaseDelayMs * 2 ** (attempt - 1), 8000);
        const delay = Math.round(ceiling / 2 + Math.random() * (ceiling / 2));
        this.logger?.debug('Retrying pCloud call', { method, attempt, delay });
        await new Promise((r) => setTimeout(r, delay));
      }
      try {
        const res = await this.fetch(url, {
          method: 'GET',
          headers: { Accept: 'application/json' },
          signal: timeoutMs ? AbortSignal.timeout(timeoutMs) : undefined,
        });
        const text = await res.text();
        let payload;
        try {
          payload = JSON.parse(text);
        } catch {
          throw upstreamError(`pCloud returned non-JSON response for ${method}`, {
            status: res.status,
            body: redactDetails(text.slice(0, 500)),
          });
        }
        if (payload.result === 0) {
          this.health?.recordSuccess(method);
          return payload;
        }

        const err = fromPCloud(payload, method);
        // Auth failures are terminal: retrying an expired or revoked token
        // just delays the error and burns rate limit.
        const retryable = err.code !== 'pcloud_auth_failed' && (err.status === 429 || err.status >= 500);
        if (!retryable || attempt === retries) {
          this.health?.recordFailure(err, method);
          if (err.code === 'pcloud_auth_failed') this._invalidateAuth();
          throw err;
        }
        lastError = err;
      } catch (err) {
        if (err instanceof AppError && err.code === 'pcloud_auth_failed') {
          this.health?.recordFailure(err, method);
          this._invalidateAuth();
          throw err;
        }
        if (err instanceof AppError && !(err.status === 429 || err.status >= 500)) {
          this.health?.recordFailure(err, method);
          throw err;
        }
        // The URL carries the credential in its query string, and undici echoes
        // the whole URL in fetch-level errors ("Failed to parse URL from ...").
        // That message reaches logs, the HTTP error body and /health, so the
        // query string must never survive into an error. Redact defensively:
        // drop anything from the first '?' onwards.
        const safeMessage = redactMessage(err, redactParams);
        const wrapped =
          err instanceof AppError
            ? err
            : upstreamError(`pCloud request failed for ${method}: ${safeMessage}`, { method });
        if (attempt === retries) {
          this.health?.recordFailure(wrapped, method);
          throw wrapped;
        }
        lastError = wrapped;
      }
    }
    const finalError = lastError ?? upstreamError(`pCloud request failed for ${method}`);
    this.health?.recordFailure(finalError, method);
    throw finalError;
  }

  // ---------------------------------------------------------------- general

  userinfo() {
    return this.call('userinfo');
  }

  getApiServer() {
    return this.call('getapiserver', {}, { auth: false });
  }

  // ----------------------------------------------------------------- folder

  async listFolder(folderid, { recursive = false, nofiles = false } = {}) {
    return this.call('listfolder', {
      folderid,
      recursive: recursive ? 1 : undefined,
      nofiles: nofiles ? 1 : undefined,
    });
  }

  async createFolder(folderid, name) {
    return this.call('createfolder', { folderid, name });
  }

  async createFolderIfNotExists(folderid, name) {
    return this.call('createfolderifnotexists', { folderid, name });
  }

  async deleteFolderRecursive(folderid) {
    return this.call('deletefolderrecursive', { folderid });
  }

  // ------------------------------------------------------------------- file

  async deleteFile(fileid) {
    return this.call('deletefile', { fileid });
  }

  async stat(fileid) {
    return this.call('stat', { fileid });
  }

  async checksumFile(fileid) {
    // pCloud returns sha1 from both regions, md5 only from US, and sha256 only
    // from Europe. Callers must not assume sha256 is present on a US account.
    return this.call('checksumfile', { fileid });
  }

  async getFileLink(fileid, { forcedownload = true } = {}) {
    return this.call('getfilelink', { fileid, forcedownload: forcedownload ? 1 : undefined });
  }

  async listRevisions(fileid) {
    return this.call('listrevisions', { fileid });
  }

  /**
   * Uploads a stream to a folder using multipart/form-data.
   * pCloud requires the parameters to precede the file part.
   *
   * @param {object} options
   * @param {number} options.folderid
   * @param {string} options.filename
   * @param {AsyncIterable<Buffer>|Readable} options.body
   * @param {number} [options.size] known content length
   * @param {number} [options.mtime] unix seconds
   * @param {boolean} [options.renameIfExists]
   * @param {string} [options.progressHash]
   */
  async uploadFile({
    folderid,
    filename,
    body,
    size,
    mtime,
    renameIfExists = false,
    progressHash,
    timeoutMs = UPLOAD_TIMEOUT_MS,
    signal,
  }) {
    const boundary = `----pcb${createHash('sha256')
      .update(`${Date.now()}${Math.random()}`)
      .digest('hex')
      .slice(0, 24)}`;

    const fields = { folderid: String(folderid) };
    if (mtime) fields.mtime = String(mtime);
    if (renameIfExists) fields.renameifexists = '1';
    if (progressHash) fields.progresshash = progressHash;

    const preamble = Buffer.from(
      Object.entries(fields)
        .map(([k, v]) => `--${boundary}\r\nContent-Disposition: form-data; name="${k}"\r\n\r\n${v}\r\n`)
        .join(''),
      'utf8',
    );
    const safeName = filename.replace(/["\r\n]/g, '_');
    const fileHeader = Buffer.from(
      `--${boundary}\r\nContent-Disposition: form-data; name="file"; filename="${safeName}"\r\n` +
        `Content-Type: application/octet-stream\r\n\r\n`,
      'utf8',
    );
    const epilogue = Buffer.from(`\r\n--${boundary}--\r\n`, 'utf8');

    const self = this;
    async function* multipart() {
      yield preamble;
      yield fileHeader;
      for await (const chunk of body) yield chunk;
      yield epilogue;
    }

    const search = await this._params('uploadfile', {});
    const url = `${self.baseUrl}/uploadfile?${search.toString()}`;

    const headers = {
      'Content-Type': `multipart/form-data; boundary=${boundary}`,
      Accept: 'application/json',
    };
    if (size === undefined) {
      // pCloud answers chunked uploads with HTTP 501, so a known length is
      // mandatory. Callers must supply the exact body size.
      throw upstreamError('uploadFile requires a known content size (pCloud rejects chunked uploads)', {
        filename,
      });
    }
    headers['Content-Length'] = String(preamble.length + fileHeader.length + size + epilogue.length);

    const init = {
      method: 'POST',
      headers,
      body: ReadableStreamFrom(multipart()),
      duplex: 'half',
      // A caller-provided signal aborts the upload when the requesting client
      // disconnects, so an abandoned upload cannot hold a concurrency slot and
      // plaintext spool forever. timeoutMs remains an optional hard deadline.
      signal: signal ?? (timeoutMs ? AbortSignal.timeout(timeoutMs) : undefined),
    };

    let res;
    try {
      res = await this.fetch(url, init);
    } catch (err) {
      const safe = redactMessage(err);
      throw upstreamError(`pCloud upload failed: ${safe}`, { method: 'uploadfile' });
    }
    const text = await res.text();
    let payload;
    try {
      payload = JSON.parse(text);
    } catch {
      throw upstreamError('pCloud returned non-JSON response for uploadfile', {
        status: res.status,
        body: redactDetails(text.slice(0, 500)),
      });
    }
    if (payload.result !== 0) throw fromPCloud(payload, 'uploadfile');
    return payload;
  }

  /**
   * Builds the download URL from a `getfilelink` response.
   *
   * The host and path come from pCloud's JSON, so they are a trusted-response
   * boundary: a compromised or MITM'd upstream could return
   * `path: "@evil.com/x"`, which naive concatenation turns into
   * `https://cdn.pcloud.com@evil.com/x` — a URL whose *host* is evil.com, with
   * our credentials-free request going there. `//evil.com/x` is the same trick
   * via protocol-relative syntax. The checks are cheap and eliminate the class.
   */
  downloadUrl(link, fileid) {
    const host = link?.hosts?.[0];
    if (!host || typeof host !== 'string' || /[@/\\?#\s]/.test(host)) {
      throw upstreamError('pCloud returned a malformed download host', { fileid });
    }
    // Syntax validation is not trust: a compromised/MITM'd getfilelink response
    // could otherwise point the download at an internal address (SSRF). Real
    // pCloud download hosts are pcloud.com/pcloudcdn.com (and the local mock is
    // on loopback when the API host itself is loopback).
    const hostname = host.replace(/:\d+$/, '').toLowerCase();
    const mockLoopback = /^(127\.|localhost$|\[?::1\]?)/.test(this.apiHost) && /^\d+\.\d+\.\d+\.\d+$|^localhost$/.test(hostname);
    const isPCloud = hostname === 'pcloud.com' || hostname.endsWith('.pcloud.com') || hostname.endsWith('.pcloudcdn.com');
    if (!isPCloud && !mockLoopback) {
      throw upstreamError('pCloud returned a download host outside pcloud.com', { fileid });
    }
    const path = link?.path;
    // Must be an absolute path. Leading "//" is protocol-relative and would be
    // treated as an authority by some URL parsers.
    if (typeof path !== 'string' || !path.startsWith('/') || path.startsWith('//')) {
      throw upstreamError('pCloud returned a malformed download path', { fileid });
    }
    return `${this.scheme}://${host}${path}`;
  }

  /**
   * Downloads a file by fileid and returns a web ReadableStream.
   *
   * `headersTimeoutMs` bounds only the wait for the first byte. A timeout
   * covering the whole response would abort any download slower than itself:
   * pCloud throttles each connection, so a 1 GiB object legitimately needs many
   * minutes. The abort is cleared as soon as the headers arrive, leaving body
   * streaming unbounded.
   */
  async downloadFile(fileid, { headersTimeoutMs = DEFAULT_TIMEOUT_MS } = {}) {
    const link = await this.getFileLink(fileid);
    const url = this.downloadUrl(link, fileid);

    const controller = new AbortController();
    const timer = headersTimeoutMs
      ? setTimeout(
          () => controller.abort(new Error(`pCloud sent no response body within ${headersTimeoutMs}ms`)),
          headersTimeoutMs,
        )
      : null;
    let res;
    try {
      res = await this.fetch(url, { method: 'GET', signal: controller.signal });
    } finally {
      // Release the timer before the body is consumed: from here on the
      // download is limited by bandwidth, not by a clock.
      if (timer) clearTimeout(timer);
    }
    if (!res.ok) {
      throw upstreamError(`Download failed with HTTP ${res.status}`, { fileid, status: res.status });
    }
    return { stream: res.body, contentLength: Number(res.headers.get('content-length')) || undefined, url };
  }
}

/**
 * Converts an async iterable of Buffers into a web ReadableStream.
 *
 * Uses `pull` rather than `start`: `start` runs the loop to completion
 * immediately, enqueueing the entire body into the stream's internal queue and
 * ignoring backpressure. That buffers the whole upload in memory. `pull` is
 * only called when the consumer wants more data, so the source is read at the
 * rate the network can absorb it.
 *
 * Exported for tests: the difference between `start` and `pull` is invisible
 * against a fast local server but decides whether a 200 MB upload uses 40 MB or
 * 240 MB of RAM.
 */
export function ReadableStreamFrom(iterable) {
  const iterator = iterable[Symbol.asyncIterator]();
  return new ReadableStream({
    async pull(controller) {
      try {
        const { value, done } = await iterator.next();
        if (done) {
          controller.close();
          return;
        }
        controller.enqueue(new Uint8Array(value));
      } catch (err) {
        controller.error(err);
      }
    },
    async cancel(reason) {
      // Let the source release its resources (file handles, temp files).
      try {
        await iterator.return?.(reason);
      } catch {
        // Ignore: cancellation must not throw.
      }
    },
  });
}
