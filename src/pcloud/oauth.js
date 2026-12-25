import { createServer } from 'node:http';
import { randomBytes } from 'node:crypto';
import { AppError, upstreamError } from '../util/errors.js';
import { trimTrailingSlashes } from '../util/text.js';

/**
 * OAuth 2.0 helpers for pCloud.
 *
 * Three flows are supported:
 *  - token flow (implicit): open the authorize URL, the token comes back in the
 *    URL fragment. Good for a one-off manual setup.
 *  - code flow with a local listener: starts a tiny redirect server on a local
 *    port. Convenient on a workstation, useless on a remote server.
 *  - manual code flow: no listener at all. The user registers `http://localhost`
 *    as the redirect URI, approves in their own browser, and pastes the
 *    resulting URL back. This is the one that works over SSH.
 *
 * The resulting token is what you put in PCLOUD_AUTH.
 */

/**
 * fetch with two retries on a transport error (not on an HTTP status).
 *
 * Used only for the OAuth token exchange, which is user-facing and interactive:
 * a transient DNS or socket blip should not abort a login the user just
 * completed in their browser.
 */
async function retryFetch(url, { attempts = 3, baseDelayMs = 500 } = {}) {
  let lastErr;
  for (let attempt = 0; attempt < attempts; attempt += 1) {
    try {
      const res = await fetch(url, {
        headers: { Accept: 'application/json' },
        // The URL carries client_secret and the authorization code. Following
        // a redirect would send both to the redirect target.
        redirect: 'manual',
      });
      if (res.status >= 300 && res.status < 400) {
        await res.body?.cancel?.().catch(() => {});
        throw upstreamError(
          `OAuth token exchange was redirected (HTTP ${res.status}); refusing to follow it`,
          { status: res.status, redirect: true },
        );
      }
      return res;
    } catch (err) {
      // A refused redirect is not transient; retrying would replay it.
      if (err instanceof AppError) throw err;
      lastErr = err;
      if (attempt === attempts - 1) break;
      await new Promise((resolve) => setTimeout(resolve, baseDelayMs * 2 ** attempt));
    }
  }
  // Never echo the URL: it carries client_secret and code.
  throw upstreamError(`OAuth token exchange failed: ${String(lastErr?.message ?? lastErr).replace(/\?.*/s, '')}`);
}

export function authorizeUrl({ clientId, redirectUri, responseType = 'code', state }) {
  if (!clientId) throw new AppError('PCLOUD_APP_KEY is required', { status: 400, code: 'bad_request' });
  const url = new URL('https://my.pcloud.com/oauth2/authorize');
  url.searchParams.set('client_id', clientId);
  url.searchParams.set('response_type', responseType);
  if (redirectUri) url.searchParams.set('redirect_uri', redirectUri);
  if (state) url.searchParams.set('state', state);
  return url.toString();
}

/**
 * Runs the code flow: starts a local server on `port`, prints the authorize
 * URL, waits for the redirect, then exchanges the code for a bearer token.
 *
 * @returns {Promise<{accessToken:string, hostname:string, locationId:number, uid:number}>}
 */
export async function runCodeFlow({
  clientId,
  clientSecret,
  port = 53682,
  host = '127.0.0.1',
  state,
  timeoutMs = 300_000,
  apiHost,
  onUrl = (url) => process.stdout.write(`Open this URL to authorize:\n\n${url}\n\n`),
}) {
  if (!clientId || !clientSecret) {
    throw new AppError('PCLOUD_APP_KEY and PCLOUD_APP_SECRET are required for the code flow', {
      status: 400,
      code: 'bad_request',
    });
  }

  const redirectUri = `http://${host}:${port}/callback`;
  // A random per-attempt state, not a constant. A fixed state lets any web
  // page the operator has open during login complete the redirect with an
  // attacker's code (login CSRF).
  const expectedState = state || randomBytes(16).toString('hex');
  const url = authorizeUrl({ clientId, redirectUri, responseType: 'code', state: expectedState });

  const result = await new Promise((resolve, reject) => {
    let settled = false;
    const server = createServer((req, res) => {
      const reqUrl = new URL(req.url, `http://${host}:${port}`);
      if (reqUrl.pathname !== '/callback') {
        res.writeHead(404).end('not found');
        return;
      }
      // Only accept a callback addressed to this listener; a DNS-rebinding
      // page can otherwise direct a request to 127.0.0.1 with another Host.
      const hostHeader = String(req.headers.host || '').toLowerCase();
      const allowedHost = new Set([
        `${host}:${port}`.toLowerCase(),
        `localhost:${port}`,
        `127.0.0.1:${port}`,
        `[::1]:${port}`,
      ]);
      if (!allowedHost.has(hostHeader)) {
        res.writeHead(400, { 'Content-Type': 'text/plain' }).end('Invalid host.');
        fail(new AppError('OAuth callback came with an unexpected Host header', { status: 400, code: 'bad_request' }));
        return;
      }
      const code = reqUrl.searchParams.get('code');
      const returnedState = reqUrl.searchParams.get('state');
      const hostname = reqUrl.searchParams.get('hostname');
      const locationId = Number(reqUrl.searchParams.get('locationid'));

      if (!code) {
        res.writeHead(400, { 'Content-Type': 'text/plain' }).end('Missing authorization code.');
        fail(new AppError('pCloud did not return an authorization code', { status: 400, code: 'bad_request' }));
        return;
      }
      if (returnedState !== expectedState) {
        res.writeHead(400, { 'Content-Type': 'text/plain' }).end('State mismatch.');
        fail(new AppError('OAuth state mismatch', { status: 400, code: 'bad_request' }));
        return;
      }
      res.writeHead(200, { 'Content-Type': 'text/html; charset=utf-8' }).end(
        '<h1>Authorization complete</h1><p>You can close this window and return to the terminal.</p>',
      );
      succeed({ code, hostname, locationId });
    });

    // Every terminal path closes the listener, so the port is never left bound
    // and the server object is not retained after the flow ends.
    const succeed = (value) => {
      if (settled) return;
      settled = true;
      server.close();
      resolve(value);
    };
    const fail = (err) => {
      if (settled) return;
      settled = true;
      server.close();
      reject(err);
    };

    server.on('error', fail);
    server.listen(port, host, () => onUrl(url));

    const timer = setTimeout(() => {
      fail(new AppError('Timed out waiting for pCloud authorization', { status: 408, code: 'timeout' }));
    }, timeoutMs);
    timer.unref?.();

    server.on('close', () => clearTimeout(timer));
  });

  const token = await exchangeCode({
    clientId,
    clientSecret,
    code: result.code,
    // A configured host wins; otherwise use the one the redirect named.
    apiHost: apiHost || normaliseApiHost(result.hostname),
  });

  return {
    accessToken: token.access_token,
    uid: token.uid,
    hostname: apiHost || normaliseApiHost(result.hostname),
    locationId: result.locationId,
  };
}

/**
 * Validates the `hostname` pCloud hands back in the redirect.
 *
 * The authorize page documents exactly two possible values, `api.pcloud.com`
 * (US) and `eapi.pcloud.com` (Europe). This value is attacker-influencable in
 * the manual flow: the operator pastes a URL from their address bar, and that
 * URL also feeds `exchangeCode`, which posts `client_secret` to it. Accepting
 * an arbitrary host there would exfiltrate the app secret and the one-time
 * code to whoever crafted the link. Anything unexpected falls back to the US
 * host rather than failing.
 *
 * Only apply this to the `hostname` that came back in the redirect. A host the
 * operator configured (PCLOUD_API_HOST) is trusted and is passed to
 * `exchangeCode` directly.
 */
export function normaliseApiHost(hostname) {
  if (typeof hostname !== 'string') return 'api.pcloud.com';
  const host = hostname.trim().toLowerCase();
  if (host === 'api.pcloud.com' || host === 'eapi.pcloud.com') return host;
  return 'api.pcloud.com';
}

/** Exchanges an authorization code for a bearer token.
 *
 * `apiHost` is a trusted, caller-supplied value (normally
 * `config.apiHost`), so it is honoured verbatim. Values that arrive from the
 * redirect must be passed through `normaliseApiHost()` first — that is the
 * boundary this function must not make assumptions about.
 */
export async function exchangeCode({ clientId, clientSecret, code, apiHost = 'api.pcloud.com' }) {
  const host = trimTrailingSlashes(String(apiHost || 'api.pcloud.com').replace(/^https?:\/\//i, ''));
  const url = new URL(`https://${host}/oauth2_token`);
  url.searchParams.set('client_id', clientId);
  url.searchParams.set('client_secret', clientSecret);
  url.searchParams.set('code', code);

  // Token exchange is user-facing and sits in the middle of an interactive
  // login, so a single transient network blip should not fail the whole flow.
  // The code is single-use, but a *failed* exchange does not consume it, so
  // retrying a transport error is safe. A non-zero `result` is final.
  const res = await retryFetch(url);
  const text = await res.text();
  let payload;
  try {
    payload = JSON.parse(text);
  } catch {
    throw upstreamError('pCloud returned a non-JSON token response', { body: text.slice(0, 300) });
  }
  if (payload.result !== 0 || !payload.access_token) {
    throw upstreamError(payload.error || 'Token exchange failed', { result: payload.result });
  }
  return payload;
}

/**
 * Extracts the authorization code from whatever the user pasted.
 *
 * Accepts a full redirect URL (`http://localhost/?code=...&state=...`), a bare
 * query string (`code=...&state=...`), or a raw code. This is deliberately
 * forgiving because the browser will fail to load `http://localhost` on a
 * remote server, leaving the user with only the address bar contents.
 *
 * @param {string} input
 * @returns {{code:string, state:string|null, hostname:string|null, locationId:number|null}}
 */
export function parseRedirectInput(input) {
  const raw = String(input ?? '').trim();
  if (!raw) throw new AppError('No authorization code provided', { status: 400, code: 'bad_request' });

  // Strip surrounding quotes a terminal may have added on paste.
  const cleaned = raw.replace(/^['"]|['"]$/g, '').trim();

  const looksLikeUrl = /^[a-z][a-z0-9+.-]*:\/\//i.test(cleaned);
  const looksLikeQuery = !looksLikeUrl && cleaned.includes('=');

  if (looksLikeUrl || looksLikeQuery) {
    let params;
    try {
      params = looksLikeUrl
        ? new URL(cleaned).searchParams
        : new URLSearchParams(cleaned.replace(/^\?/, ''));
    } catch {
      // Do not echo the pasted URL: it contains the one-time authorization code.
      throw new AppError('Could not parse the pasted value as a URL', {
        status: 400,
        code: 'bad_request',
      });
    }
    const code = params.get('code');
    if (!code) {
      const err = params.get('error');
      if (err) {
        throw new AppError(`pCloud returned an error instead of a code: ${err}`, {
          status: 400,
          code: 'bad_request',
        });
      }
      throw new AppError(
        'The pasted URL does not contain a "code" parameter. ' +
          'Copy the full address bar contents after approving the app.',
        { status: 400, code: 'bad_request' },
      );
    }
    const locationId = Number(params.get('locationid'));
    return {
      code,
      state: params.get('state'),
      hostname: params.get('hostname'),
      locationId: Number.isFinite(locationId) && locationId > 0 ? locationId : null,
    };
  }

  // Bare code.
  if (!/^[A-Za-z0-9._~-]+$/.test(cleaned)) {
    throw new AppError('The pasted value is not a valid authorization code or URL', {
      status: 400,
      code: 'bad_request',
    });
  }
  return { code: cleaned, state: null, hostname: null, locationId: null };
}

/**
 * Runs the code flow without opening a local listener.
 *
 * Designed for remote servers: the user registers `http://localhost` as the
 * app's redirect URI, opens the authorize URL in their own browser, approves,
 * and pastes the resulting redirect URL back into the terminal. Nothing is
 * bound locally, so this works over SSH and inside containers.
 *
 * @param {object} options
 * @param {string} options.clientId
 * @param {string} options.clientSecret
 * @param {string} [options.redirectUri] must match the app's registered URI
 * @param {string} [options.state] CSRF token; a random one is generated
 * @param {string} [options.code] skip the prompt and use this code/URL
 * @param {string} [options.apiHost] trusted, operator-configured API host
 * @param {(question:string)=>Promise<string>} [options.prompt] line reader
 * @param {(text:string)=>void} [options.onUrl]
 * @returns {Promise<{accessToken:string, uid:number, hostname:string, locationId:number}>}
 */
export async function runManualCodeFlow({
  clientId,
  clientSecret,
  redirectUri = 'http://localhost',
  state,
  code,
  prompt,
  apiHost,
  onUrl = (url) => process.stdout.write(`\nOpen this URL in your browser:\n\n${url}\n\n`),
}) {
  if (!clientId || !clientSecret) {
    throw new AppError('PCLOUD_APP_KEY and PCLOUD_APP_SECRET are required for the code flow', {
      status: 400,
      code: 'bad_request',
    });
  }

  const expectedState = state || randomBytes(16).toString('hex');
  const url = authorizeUrl({ clientId, redirectUri, responseType: 'code', state: expectedState });

  let pasted = code;
  // State can only be verified when this invocation produced the URL the user
  // approved. If the code was supplied up front (--code), there is no prior
  // state to compare against, so validation is skipped.
  const canVerifyState = !code;
  if (!pasted) {
    onUrl(url);
    process.stdout.write(
      [
        'After approving, your browser will try to open the redirect URI and fail',
        'to load it. That is expected — copy the FULL URL from the address bar',
        '(it contains ?code=...) and paste it below.',
        '',
      ].join('\n'),
    );
    if (!prompt) {
      throw new AppError(
        'No prompt available to read the authorization code. Pass --code <url-or-code>.',
        { status: 400, code: 'bad_request' },
      );
    }
    pasted = await prompt('Redirect URL or code: ');
  }

  const parsed = parseRedirectInput(pasted);

  // When this invocation printed the URL, the pasted value MUST carry the
  // matching state. A missing state used to skip the check, so a crafted
  // redirect URL (`http://localhost/?code=<attacker's code>`, no state) was
  // exchanged and the attacker's token printed as the operator's credential
  // (login CSRF / account confusion). A bare code with no state is only
  // accepted when the code was supplied explicitly (`--code`), where no state
  // was ever generated.
  if (canVerifyState && parsed.state !== expectedState) {
    throw new AppError(
      'OAuth state mismatch: the pasted URL was not produced by this login attempt. ' +
        'Start the login again and use the URL printed by this run.',
      { status: 400, code: 'bad_request' },
    );
  }

  const token = await exchangeCode({
    clientId,
    clientSecret,
    code: parsed.code,
    // A configured host wins; otherwise use the one the redirect named.
    apiHost: apiHost || normaliseApiHost(parsed.hostname),
  });

  return {
    accessToken: token.access_token,
    uid: token.uid,
    hostname: apiHost || normaliseApiHost(parsed.hostname),
    locationId: parsed.locationId ?? 0,
  };
}
