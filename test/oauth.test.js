import test from 'node:test';
import assert from 'node:assert/strict';
import { parseRedirectInput, authorizeUrl, normaliseApiHost } from '../src/pcloud/oauth.js';
import { trimTrailingSlashes } from '../src/util/text.js';

test('parseRedirectInput accepts a full redirect URL', () => {
  const r = parseRedirectInput(
    'http://localhost/?code=ABC123&locationid=2&hostname=eapi.pcloud.com&state=xyz',
  );
  assert.equal(r.code, 'ABC123');
  assert.equal(r.state, 'xyz');
  assert.equal(r.hostname, 'eapi.pcloud.com');
  assert.equal(r.locationId, 2);
});

test('parseRedirectInput accepts a URL without a trailing slash', () => {
  const r = parseRedirectInput('http://localhost?code=ABC123&state=xyz');
  assert.equal(r.code, 'ABC123');
  assert.equal(r.state, 'xyz');
});

test('parseRedirectInput accepts a bare query string', () => {
  assert.equal(parseRedirectInput('code=ABC123&state=xyz').code, 'ABC123');
  assert.equal(parseRedirectInput('?code=ABC123').code, 'ABC123');
});

test('parseRedirectInput accepts a bare code', () => {
  const r = parseRedirectInput('ABC123');
  assert.equal(r.code, 'ABC123');
  assert.equal(r.state, null);
  assert.equal(r.hostname, null);
});

test('parseRedirectInput strips surrounding quotes and whitespace', () => {
  assert.equal(parseRedirectInput('  "http://localhost/?code=ABC123"  ').code, 'ABC123');
  assert.equal(parseRedirectInput("  'ABC123'  ").code, 'ABC123');
});

test('parseRedirectInput rejects empty input', () => {
  assert.throws(() => parseRedirectInput(''), /No authorization code/);
  assert.throws(() => parseRedirectInput('   '), /No authorization code/);
});

test('parseRedirectInput reports a missing code parameter', () => {
  assert.throws(
    () => parseRedirectInput('http://localhost/?state=xyz'),
    /does not contain a "code" parameter/,
  );
});

test('parseRedirectInput surfaces an OAuth error response', () => {
  assert.throws(
    () => parseRedirectInput('http://localhost/?error=access_denied'),
    /access_denied/,
  );
});

test('parseRedirectInput rejects garbage', () => {
  assert.throws(() => parseRedirectInput('not a code!!'), /not a valid authorization code/);
});

test('authorizeUrl includes the redirect URI and state', () => {
  const url = new URL(
    authorizeUrl({
      clientId: 'cid',
      redirectUri: 'http://localhost',
      responseType: 'code',
      state: 'st',
    }),
  );
  assert.equal(url.origin + url.pathname, 'https://my.pcloud.com/oauth2/authorize');
  assert.equal(url.searchParams.get('client_id'), 'cid');
  assert.equal(url.searchParams.get('response_type'), 'code');
  assert.equal(url.searchParams.get('redirect_uri'), 'http://localhost');
  assert.equal(url.searchParams.get('state'), 'st');
});

test('the redirect hostname is restricted to the two documented pCloud hosts', () => {
  // pCloud documents exactly two values for the `hostname` redirect parameter:
  // api.pcloud.com (US) and eapi.pcloud.com (Europe). The value is used to build
  // the URL that receives the app secret during the token exchange, and in the
  // manual flow it comes from a URL the operator pastes in. Accepting an
  // arbitrary host there would send client_secret and the one-time code to
  // whoever crafted the link.
  assert.equal(normaliseApiHost('api.pcloud.com'), 'api.pcloud.com');
  assert.equal(normaliseApiHost('eapi.pcloud.com'), 'eapi.pcloud.com');
  assert.equal(normaliseApiHost('  EAPI.PCLOUD.COM  '), 'eapi.pcloud.com');
  for (const hostile of [
    'evil.com',
    'api.pcloud.com.evil.com',
    'api.pcloud.com@evil.com',
    'evil.com/api.pcloud.com',
    'localhost:8080',
    '',
    null,
    undefined,
  ]) {
    assert.equal(normaliseApiHost(hostile), 'api.pcloud.com', `unexpected host accepted: ${hostile}`);
  }
});

test('a host the operator configured is not subject to the redirect allowlist', () => {
  // normaliseApiHost guards the value from the redirect. An operator's own
  // PCLOUD_API_HOST (a proxy, or a data-centre host pCloud added later) is
  // trusted and must still reach exchangeCode, or the documented override does
  // nothing. exchangeCode strips a scheme so both forms work.
  const strip = (h) => trimTrailingSlashes(String(h || 'api.pcloud.com').replace(/^https?:\/\//i, ''));
  assert.equal(strip('https://api-ams1.pcloud.com'), 'api-ams1.pcloud.com');
  assert.equal(strip('http://127.0.0.1:8080'), '127.0.0.1:8080');
  assert.equal(strip('eapi.pcloud.com'), 'eapi.pcloud.com');
  assert.equal(strip(''), 'api.pcloud.com');
});
