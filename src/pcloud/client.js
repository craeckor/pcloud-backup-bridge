import { createHash } from 'node:crypto';
import { hostname } from 'node:os';
import { AppError, fromPCloud, upstreamError } from '../util/errors.js';
import { redact } from '../util/health.js';
import { trimTrailingSlashes } from '../util/text.js';
import { totpFromConfig } from './totp.js';

const DEVICE_NAME = 'pcloud-backup-bridge';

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
// Upper bound on a JSON API response body. `listfolder recursive=1` on a huge
// archive is large, but a hostile/broken proxy or error page must not be able
// to make the client buffer an arbitrary amount of text into memory.
const MAX_RESPONSE_BYTES = 64 * 1024 * 1024;

/**
 * Reads a response body as text, refusing more than MAX_RESPONSE_BYTES.
 * `res.text()` has no cap, and every JSON call goes through it.
 */
async function readResponseText(res) {
  const declared = Number(res.headers?.get?.('content-length'));
  if (Number.isFinite(declared) && declared > MAX_RESPONSE_BYTES) {
    await res.body?.cancel?.().catch(() => {});
    throw upstreamError(`pCloud response exceeds ${MAX_RESPONSE_BYTES} bytes`, {
      contentLength: declared,
    });
  }
  if (!res.body?.getReader) return res.text();
  const reader = res.body.getReader();
  const chunks = [];
  let total = 0;
  try {
    for (;;) {
      const { value, done } = await reader.read();
      if (done) break;
      total += value.length;
      if (total > MAX_RESPONSE_BYTES) {
        throw upstreamError(`pCloud response exceeds ${MAX_RESPONSE_BYTES} bytes`);
      }
      chunks.push(Buffer.from(value));
    }
  } finally {
    await reader.cancel().catch(() => {});
  }
  return Buffer.concat(chunks, total).toString('utf8');
}

/**
 * Parses a pCloud JSON response body.
 *
 * pCloud occasionally sends two JSON objects concatenated (an internal error
 * followed by the successful payload), which `JSON.parse` rejects as non-JSON.
 * Fall back to scanning balanced objects and prefer a `result: 0` payload.
 */
function parseJsonPayload(text) {
  try {
    return JSON.parse(text);
  } catch {
    // Fall through to the multi-object scanner.
  }
  const objects = [];
  let cursor = 0;
  while (cursor < text.length) {
    const start = text.indexOf('{', cursor);
    if (start === -1) break;
    let depth = 0;
    let inString = false;
    let escaped = false;
    let end = -1;
    for (let i = start; i < text.length; i += 1) {
      const ch = text[i];
      if (inString) {
        if (escaped) escaped = false;
        else if (ch === '\\') escaped = true;
        else if (ch === '"') inString = false;
        continue;
      }
      if (ch === '"') inString = true;
      else if (ch === '{') depth += 1;
      else if (ch === '}') {
        depth -= 1;
        if (depth === 0) {
          end = i;
          break;
        }
      }
    }
    if (end === -1) break;
    try {
      objects.push(JSON.parse(text.slice(start, end + 1)));
    } catch {
      // Ignore a malformed fragment and keep scanning.
    }
    cursor = end + 1;
  }
  if (objects.length === 0) return null;
  return objects.find((obj) => Number(obj?.result) === 0) ?? objects[objects.length - 1];
}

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
   * @param {string} [options.tfaSecret] base32 TOTP secret (or otpauth:// URI)
   *   used to compute the 6 digit code for an account with 2FA enabled
   * @param {typeof fetch} [options.fetchImpl]
   * @param {object} [options.logger]
   */
  constructor({
    apiHost,
    auth,
    authParam = '',
    username,
    password,
    tfaSecret = '',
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
    this.apiHost = trimTrailingSlashes(apiHost.replace(/^https?:\/\//i, ''));
    this.auth = auth || '';
    this.username = username || '';
    this.password = password || '';
    this.tfaSecret = tfaSecret || '';
    this.logger = logger;
    this.fetch = fetchImpl;
    this.retryBaseDelayMs = retryBaseDelayMs;
    this.retries = retries;
    this.health = health ?? null;
    this._authToken = this.auth;
    // pCloud accepts two different credential parameters and they are not
    // interchangeable: OAuth2 tokens (from oauth2_token) must be sent as
    // `access_token`, while the token returned by `getauth`, `/login` or
    // `/tfa_login` must be sent as `auth`. Sending an OAuth token as `auth`
    // fails with result 2000. `authParam` lets an operator say which kind of
    // token PCLOUD_AUTH holds (the `login-password` command prints it).
    this._tokenParam = authParam || (this.auth ? 'access_token' : 'auth');
    this._authPromise = null;
    // Bumped whenever the credential material changes. An in-flight login
    // captures the value and refuses to publish its token if it is stale.
    this._authGeneration = 0;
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
    this._authPromise = null;
    this._authGeneration += 1;
    // Only drop the cached token when username/password can re-authenticate.
    // With an OAuth/session token and no password login, leaving the token
    // empty made the *next* call fail in token() with invalid_config (500)
    // before any request went out — replacing the real pcloud_auth_failed with
    // a misleading configuration error. Keeping the configured token means the
    // next call reports the same upstream credential rejection.
    this._authToken = this.username && this.password ? '' : this.auth;
  }

  /**
   * Applies a reloaded configuration to the live client.
   *
   * Called when the encrypted .env file changes while the bridge is running.
   * The cached credential is dropped whenever the credential material changed,
   * so a rotated PCLOUD_AUTH takes effect on the next call and an in-flight
   * login attempt from the old credentials cannot win a race with the new ones.
   */
  updateConfig({ apiHost, scheme, auth, authParam, username, password, tfaSecret, retries } = {}) {
    const before = {
      scheme: this.scheme,
      apiHost: this.apiHost,
      auth: this.auth,
      authParam: this._tokenParam,
      username: this.username,
      password: this.password,
      tfaSecret: this.tfaSecret,
    };
    if (retries !== undefined) this.retries = retries;
    if (scheme !== undefined) this.scheme = scheme;
    if (apiHost !== undefined) {
      const schemeMatch = /^(https?):\/\//i.exec(apiHost);
      if (schemeMatch) this.scheme = schemeMatch[1].toLowerCase();
      this.apiHost = trimTrailingSlashes(apiHost.replace(/^https?:\/\//i, ''));
    }
    const authChanged = auth !== undefined && (auth || '') !== this.auth;
    if (auth !== undefined) this.auth = auth || '';
    if (authParam !== undefined) this._tokenParam = authParam || (this.auth ? 'access_token' : 'auth');
    else if (authChanged && this.auth) this._tokenParam = 'access_token';
    if (username !== undefined) this.username = username || '';
    if (password !== undefined) this.password = password || '';
    if (tfaSecret !== undefined) this.tfaSecret = tfaSecret || '';

    const credentialsChanged =
      before.auth !== this.auth ||
      before.authParam !== this._tokenParam ||
      before.username !== this.username ||
      before.password !== this.password ||
      before.tfaSecret !== this.tfaSecret ||
      before.scheme !== this.scheme ||
      before.apiHost !== this.apiHost;
    if (credentialsChanged) {
      // Drop any cached session token and in-flight login: the next call must
      // use the new credential, not the one that was valid a moment ago.
      this._authToken = this.auth;
      this._authPromise = null;
      this._authGeneration += 1;
    }
  }

  get baseUrl() {
    return `${this.scheme}://${this.apiHost}`;
  }

  /**
   * POSTs a form-encoded body to a login endpoint.
   *
   * Unlike `call()`, the password and the 2FA token travel in the request body
   * (`application/x-www-form-urlencoded`), not the query string: pCloud accepts
   * both, and a credential in a URL is recorded by every access log, proxy and
   * error page between here and the server.
   *
   * Returns the raw payload — login answers non-zero for expected outcomes
   * (2297 = two-factor required), so the caller decides what is an error.
   */
  async _postLogin(method, params) {
    const body = new URLSearchParams();
    for (const [key, value] of Object.entries(params)) {
      if (value !== undefined && value !== null) body.set(key, String(value));
    }
    let res;
    try {
      res = await this.fetch(`${this.baseUrl}/${method}`, {
        method: 'POST',
        headers: {
          'Content-Type': 'application/x-www-form-urlencoded',
          Accept: 'application/json',
        },
        body: body.toString(),
        // Never follow a redirect here: the body carries the password and the
        // 2FA code, and `fetch` would replay it to whatever host answered.
        redirect: 'manual',
        signal: AbortSignal.timeout(DEFAULT_TIMEOUT_MS),
      });
    } catch (err) {
      throw upstreamError(`pCloud ${method} request failed: ${redactMessage(err, true)}`, { method });
    }
    if (res.status >= 300 && res.status < 400) {
      await res.body?.cancel?.().catch(() => {});
      throw upstreamError(`pCloud ${method} answered with a redirect (HTTP ${res.status}); refusing to follow it`, {
        method,
        status: res.status,
      });
    }
    const text = await readResponseText(res);
    const payload = parseJsonPayload(text);
    if (!payload) {
      throw upstreamError(`pCloud returned non-JSON response for ${method}`, {
        status: res.status,
        body: redactDetails(text.slice(0, 500)),
      });
    }
    return payload;
  }

  /** Computes the 2FA code from PCLOUD_TFA_SECRET, or '' when unset. */
  _totpCode() {
    if (!this.tfaSecret) return '';
    return totpFromConfig(this.tfaSecret);
  }

  _deviceParams() {
    let host = 'host';
    try {
      host = hostname();
    } catch {
      // hostname() only fails on exotic platforms; a stable fallback keeps
      // pCloud's "device" list readable either way.
    }
    return {
      device: DEVICE_NAME,
      deviceid: `${DEVICE_NAME}-${host.replace(/[^A-Za-z0-9._-]/g, '_')}`,
      os: 4,
    };
  }

  /**
   * Logs in with username/password, completing pCloud's two-factor challenge
   * when the account has one.
   *
   * pCloud has no `/login` token in the old `userinfo?getauth=1` sense: a
   * 2FA-enabled account answers that call with result 1022 ("Please provide
   * 'code'"), and a code sent there is not accepted. The working exchange is
   * `POST /login` -> result 2297 with a short-lived `token` -> `POST
   * /tfa_login` with `token` and the 6-digit TOTP `code` -> `auth`. The
   * 2FA-free case gets `auth` straight back from `/login` and never reaches
   * `/tfa_login`.
   *
   * The code is computed from `PCLOUD_TFA_SECRET` (base32 or otpauth:// URI).
   * Without it, a 2FA account fails with a clear message rather than hanging.
   *
   * @param {object} [options]
   * @param {string} [options.code] explicit 2FA code (overrides the secret)
   * @param {boolean} [options.trustDevice] ask pCloud to remember this device
   * @returns {Promise<{auth:string, payload:object}>}
   */
  async loginPassword({ code, trustDevice = false } = {}) {
    if (!this.username || !this.password) {
      throw new AppError('No pCloud username/password configured', {
        status: 500,
        code: 'invalid_config',
      });
    }
    const common = {
      getauth: 1,
      logout: 1,
      ...this._deviceParams(),
      authexpire: 31536000,
      authinactiveexpire: 2678400,
    };

    const first = await this._postLogin('login', {
      ...common,
      username: this.username,
      password: this.password,
    });

    if (first.result === 0 && first.auth) {
      return { auth: first.auth, payload: first };
    }

    // 2297 is the live-verified 2FA challenge (not in the public pCloud docs;
    // see the README note on /login and /tfa_login). 1022 is the same refusal
    // from the legacy getauth path ("Please provide 'code'"). Treat both as 2FA.
    const needsCode =
      first.result === 2297 ||
      first.result === 1022 ||
      (typeof first.error === 'string' && /\bcode\b/i.test(first.error) && Boolean(first.token));
    if (!needsCode) {
      this.health?.recordFailure(fromPCloud(first, 'login'), 'login');
      throw fromPCloud(first, 'login');
    }

    const resolvedCode = String(code ?? this._totpCode() ?? '').trim();
    if (!resolvedCode) {
      const err = new AppError(
        'pCloud account requires two-factor authentication. ' +
          'Set PCLOUD_TFA_SECRET to the account\'s TOTP secret (base32 or the otpauth:// URI) ' +
          'or pass --code <6-digit code>.',
        {
          status: 502,
          code: 'pcloud_tfa_required',
          details: { method: 'login', result: first.result, tfaType: first.tfatype, upstream: true },
        },
      );
      this.health?.recordFailure(err, 'login');
      throw err;
    }

    // tfa_login wants the challenge token; a flow that refused without one
    // (result 1022) is retried with the credentials plus the code.
    const second = first.token
      ? await this._postLogin('tfa_login', {
          ...common,
          token: first.token,
          code: resolvedCode,
          trustdevice: trustDevice ? 1 : 0,
        })
      : await this._postLogin('login', {
          ...common,
          username: this.username,
          password: this.password,
          code: resolvedCode,
          trustdevice: trustDevice ? 1 : 0,
        });

    if (second.result === 0 && second.auth) {
      return { auth: second.auth, payload: second };
    }

    let err;
    if (second.result === 2012) {
      err = new AppError(
        `pCloud rejected the two-factor code (${second.error || `result ${second.result}`}). ` +
          'Check PCLOUD_TFA_SECRET (or the clock) and try again.',
        {
          status: 502,
          code: 'pcloud_tfa_invalid',
          details: { method: 'tfa_login', result: second.result, upstream: true },
        },
      );
    } else if (second.result === 2000 || second.result === 2094 || second.result === 2095 || second.result === 1000) {
      err = fromPCloud(second, 'tfa_login');
    } else if (second.result >= 5000) {
      // A server-side failure is not an invalid code; retrying the code would
      // only make the user generate a fresh TOTP for nothing.
      err = new AppError(`pCloud tfa_login failed with result ${second.result}`, {
        status: 502,
        code: 'upstream_error',
        details: { method: 'tfa_login', result: second.result, upstream: true },
      });
    } else {
      err = fromPCloud(second, 'tfa_login');
    }
    this.health?.recordFailure(err, 'tfa_login');
    throw err;
  }

  /** Returns a pCloud token, logging in with username/password when needed. */
  async token() {
    if (this._authToken) return this._authToken;
    if (!this.username || !this.password) {
      throw new AppError('No pCloud credentials available', { status: 500, code: 'invalid_config' });
    }
    if (!this._authPromise) {
      this._authPromise = (async () => {
        // The credential can be rotated (live .env reload) while a login is in
        // flight. Retry with the new credential rather than publishing a token
        // that belongs to the old one — that would silently undo the rotation.
        for (let attempt = 0; attempt < 3; attempt += 1) {
          if (this._authToken) return this._authToken;
          const generation = this._authGeneration;
          const { auth } = await this.loginPassword();
          if (!auth) throw upstreamError('pCloud did not return an auth token');
          if (generation !== this._authGeneration) continue;
          this._authToken = auth;
          // The login endpoint returns a session token, which travels in `auth`.
          this._tokenParam = 'auth';
          this.logger?.info('pCloud login succeeded', { host: this.apiHost });
          return this._authToken;
        }
        throw new AppError('pCloud credentials changed repeatedly during login', {
          status: 401,
          code: 'pcloud_auth_failed',
        });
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
          // The URL carries the token in its query string. Following a
          // redirect would replay that credential to the redirect target (a
          // compromised/MITM'd response could point anywhere).
          redirect: 'manual',
          signal: timeoutMs ? AbortSignal.timeout(timeoutMs) : undefined,
        });
        if (res.status >= 300 && res.status < 400) {
          await res.body?.cancel?.().catch(() => {});
          throw upstreamError(`pCloud answered ${method} with a redirect (HTTP ${res.status}); refusing to follow it`, {
            method,
            status: res.status,
            retryable: false,
          });
        }
        const text = await readResponseText(res);
        const payload = parseJsonPayload(text);
        if (!payload) {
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
        // just delays the error and burns rate limit. Per pCloud's error
        // classes (docs.pcloud.com/errors/) only 19xx (sync/transient),
        // 4xxx (rate limit / server unwilling to process) and 5xxx (server)
        // are retryable. 2xxx is bad user data, 3xxx cannot-be-done, and
        // 6xxx/7xxx are legitimate non-error answers — those must never be
        // retried. The previous `>= 5000` also matched 6xxx/7xxx.
        const result = Number(payload.result);
        const transientResult =
          (result >= 1900 && result < 2000) || (result >= 4000 && result < 6000);
        const retryable = err.code !== 'pcloud_auth_failed' && transientResult;
        if (!retryable || attempt === retries) throw err;
        lastError = err;
      } catch (err) {
        if (err instanceof AppError && err.code === 'pcloud_auth_failed') {
          this.health?.recordFailure(err, method);
          this._invalidateAuth();
          throw err;
        }
        if (err instanceof AppError && err.details?.result !== undefined) {
          // Classified from a pCloud result code: retryability was already
          // decided above, so a non-transient result (3xxx, 2008, ...) must
          // not sneak back in just because its HTTP status is >= 500.
          this.health?.recordFailure(err, method);
          throw err;
        }
        if (err instanceof AppError && err.details?.retryable === false) {
          // A refused redirect is not transient: retrying would just replay it.
          this.health?.recordFailure(err, method);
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
    // Every exit path in the loop returns or throws, so this is unreachable in
    // practice; keep a defensive throw rather than an implicit undefined return.
    const finalError = lastError ?? upstreamError(`pCloud request failed for ${method}`);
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
   * @param {number} [options.ctime] unix seconds; requires `mtime` (docs)
   * @param {boolean} [options.renameIfExists]
   * @param {string} [options.progressHash]
   */
  async uploadFile({
    folderid,
    filename,
    body,
    size,
    mtime,
    ctime,
    renameIfExists = false,
    noPartial = true,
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
    // docs.pcloud.com/methods/file/uploadfile.html: ctime sets the created
    // time and "it's required to provide mtime to set ctime".
    if (mtime && ctime) fields.ctime = String(ctime);
    if (renameIfExists) fields.renameifexists = '1';
    // docs.pcloud.com/methods/file/uploadfile.html: with nopartial set a
    // partially uploaded file is not saved when the connection breaks. Without
    // it a dropped connection can leave a truncated object under the backup
    // name, which a later listing/retention/restore would treat as a real backup.
    if (noPartial) fields.nopartial = '1';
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
      // The URL carries the token and the body carries the backup. A redirect
      // would replay both to another host, so it is refused, not followed.
      redirect: 'manual',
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
      const wrapped = upstreamError(`pCloud upload failed: ${safe}`, { method: 'uploadfile' });
      // A client that disconnects mid-upload aborts this request through the
      // caller's signal. That is normal traffic, not a pCloud outage, so it
      // must not flip /health to degraded.
      if (!signal?.aborted) this.health?.recordFailure(wrapped, 'uploadfile');
      throw wrapped;
    }
    if (res.status >= 300 && res.status < 400) {
      await res.body?.cancel?.().catch(() => {});
      const wrapped = upstreamError(
        `pCloud answered uploadfile with a redirect (HTTP ${res.status}); refusing to follow it`,
        { method: 'uploadfile', status: res.status },
      );
      this.health?.recordFailure(wrapped, 'uploadfile');
      throw wrapped;
    }
    const text = await readResponseText(res);
    const payload = parseJsonPayload(text);
    if (!payload) {
      const wrapped = upstreamError('pCloud returned non-JSON response for uploadfile', {
        status: res.status,
        body: redactDetails(text.slice(0, 500)),
      });
      this.health?.recordFailure(wrapped, 'uploadfile');
      throw wrapped;
    }
    if (payload.result !== 0) {
      // A rejected upload is an upstream failure like any other; without this
      // /health stayed "ok" through a run of failed uploads because they never
      // go through call().
      const err = fromPCloud(payload, 'uploadfile');
      this.health?.recordFailure(err, 'uploadfile');
      // `call()` drops a rejected credential so username/password can
      // re-authenticate on the next request. Uploads must do the same, or an
      // expired session token left uploads failing until a restart while
      // listing/downloading recovered on their own.
      if (err.code === 'pcloud_auth_failed') this._invalidateAuth();
      throw err;
    }
    this.health?.recordSuccess('uploadfile');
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
    // Real pCloud CDN hosts always use https. A plain-http client scheme
    // (loopback proxy/test or PCLOUD_ALLOW_INSECURE_HTTP) must not downgrade a
    // pCloud CDN download to cleartext; only the loopback mock keeps http.
    const isPCloudCdn = hostname === 'pcloud.com' || hostname.endsWith('.pcloud.com') || hostname.endsWith('.pcloudcdn.com');
    const downloadScheme = isPCloudCdn ? 'https' : this.scheme;
    const isLoopbackHost =
      hostname === 'localhost' ||
      hostname === '::1' ||
      hostname === '[::1]' ||
      /^127(\.\d{1,3}){3}$/.test(hostname);
    // Strip a port from the configured API host too: a proxy configured as
    // `localhost:9000` was not recognised as loopback (the 127.x branch did
    // strip it), so local downloads and metadata reads were refused.
    const apiHostname = String(this.apiHost || '')
      .replace(/^\[|\]$/g, '')
      .replace(/:\d+$/, '')
      .toLowerCase();
    const isLocalApi =
      apiHostname === 'localhost' ||
      apiHostname === '::1' ||
      apiHostname === '[::1]' ||
      /^127(\.\d{1,3}){3}$/.test(apiHostname);
    // The mock exception must be loopback-to-loopback and the *same* loopback
    // endpoint as the configured API host: accepting any 127.0.0.1 port would
    // let a hostile getfilelink response probe another local service (or a
    // local proxy's admin port). Any non-loopback IP (169.254.169.254 metadata,
    // 10.x.x.x) is refused outright.
    const mockLoopback =
      isLocalApi && isLoopbackHost && host.toLowerCase() === String(this.apiHost || '').toLowerCase();
    const isPCloud = isPCloudCdn;
    if (!isPCloud && !mockLoopback) {
      throw upstreamError('pCloud returned a download host outside pcloud.com', { fileid });
    }
    const path = link?.path;
    // Must be an absolute path. Leading "//" is protocol-relative and would be
    // treated as an authority by some URL parsers.
    if (typeof path !== 'string' || !path.startsWith('/') || path.startsWith('//')) {
      throw upstreamError('pCloud returned a malformed download path', { fileid });
    }
    return `${downloadScheme}://${host}${path}`;
  }

  /**
   * GETs a download URL, following redirects only to a validated pCloud host.
   *
   * `fetch` follows redirects automatically by default, which bypassed the
   * `downloadUrl` allow-list: a compromised/MITM'd getfilelink or CDN response
   * could answer with `Location: http://169.254.169.254/...` and undici would
   * issue that request from the bridge's network position (SSRF). Each hop is
   * re-validated through `downloadUrl`.
   */
  async fetchDownload(url, { headers = {}, signal, maxRedirects = 5 } = {}) {
    let current = url;
    for (let hop = 0; hop <= maxRedirects; hop += 1) {
      const res = await this.fetch(current, { method: 'GET', headers, signal, redirect: 'manual' });
      if (res.status < 300 || res.status >= 400) return res;
      const location = res.headers.get('location');
      await res.body?.cancel?.().catch(() => {});
      if (!location) {
        throw upstreamError(`Download redirect (HTTP ${res.status}) without a Location header`);
      }
      let next;
      try {
        next = new URL(location, current);
      } catch {
        throw upstreamError('Download redirect pointed at a malformed URL');
      }
      if (next.protocol !== 'https:' && next.protocol !== 'http:') {
        throw upstreamError('Download redirect used an unsupported scheme');
      }
      const validated = this.downloadUrl(
        { hosts: [next.host], path: `${next.pathname}${next.search}` },
        0,
      );
      // Compare normalised hrefs so an explicit default port (`cdn.pcloud.com:443`)
      // in the Location is not rejected as if it were a different origin.
      let validatedHref;
      try {
        validatedHref = new URL(validated).href;
      } catch {
        validatedHref = null;
      }
      if (validatedHref !== next.href) {
        // downloadUrl rebuilds the URL; reconstructing must match exactly, or
        // something about the Location (userinfo, odd authority) was not
        // validated.
        throw upstreamError('Download redirect pointed outside pcloud.com');
      }
      current = next.toString();
    }
    throw upstreamError('Too many download redirects');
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
  async downloadFile(fileid, { headersTimeoutMs = DEFAULT_TIMEOUT_MS, signal } = {}) {
    const link = await this.getFileLink(fileid);
    const url = this.downloadUrl(link, fileid);

    const controller = new AbortController();
    const onAbort = () => controller.abort(signal.reason ?? new Error('download aborted'));
    if (signal) {
      if (signal.aborted) controller.abort(signal.reason);
      else signal.addEventListener('abort', onAbort, { once: true });
    }
    const timer = headersTimeoutMs
      ? setTimeout(
          () => controller.abort(new Error(`pCloud sent no response body within ${headersTimeoutMs}ms`)),
          headersTimeoutMs,
        )
      : null;
    let res;
    try {
      res = await this.fetchDownload(url, { signal: controller.signal });
    } catch (err) {
      signal?.removeEventListener?.('abort', onAbort);
      throw err;
    } finally {
      // Release the timer before the body is consumed: from here on the
      // download is limited by bandwidth, not by a clock.
      if (timer) clearTimeout(timer);
    }
    // The caller's abort must also tear down the body, not just the header
    // wait: a client that disconnects mid-verify has no consumer to stop it.
    if (signal) {
      if (signal.aborted) controller.abort(signal.reason);
      else signal.addEventListener('abort', onAbort, { once: true });
    }
    if (!res.ok) {
      // Cancel the unused body so the socket is returned to the pool now
      // instead of waiting for garbage collection.
      signal?.removeEventListener?.('abort', onAbort);
      await res.body?.cancel?.().catch(() => {});
      const err = upstreamError(`Download failed with HTTP ${res.status}`, { fileid, status: res.status });
      this.health?.recordFailure(err, 'download');
      throw err;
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
        // A Buffer already is a Uint8Array. Wrapping it in `new Uint8Array(value)`
        // copied every chunk (up to 64 MiB each). Every producer here yields a
        // fresh buffer that is not mutated or reused after being yielded, so the
        // view can be enqueued directly.
        controller.enqueue(value instanceof Uint8Array ? value : new Uint8Array(value));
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
