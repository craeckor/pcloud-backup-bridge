import test from 'node:test';
import assert from 'node:assert/strict';
import { randomBytes } from 'node:crypto';
import { Readable } from 'node:stream';
import { MockPCloud } from './mock-pcloud.js';
import { PCloudClient } from '../src/pcloud/client.js';
import { silentLogger } from '../src/util/log.js';

/**
 * These tests pin the timeout behaviour of the download path.
 *
 * The bug they exist for: `downloadFile` used `AbortSignal.timeout(120_000)`
 * over the entire response. That signal stays attached to the body stream, so
 * every download slower than 120 s was aborted with "The operation was aborted
 * due to timeout". pCloud throttles per connection, so a 1 GiB object takes far
 * longer than that — meaning large backups could be uploaded but never read
 * back. The timeout must bound only the wait for response headers.
 */

async function setup() {
  const mock = await new MockPCloud().listen();
  const client = new PCloudClient({
    apiHost: `http://${mock.host}`,
    auth: 'test-token',
    logger: silentLogger,
    retryBaseDelayMs: 1,
  });
  return { mock, client };
}

/**
 * Puts a file in the mock's store directly.
 *
 * The test below is about download timeouts, so it does not need a real upload:
 * a 256 KiB multipart POST through loopback adds moving parts (and, under load,
 * occasional connect failures) without exercising anything it asserts.
 */
function seedFile(mock, data) {
  const fileid = mock.nextFileId++;
  const now = new Date(0).toUTCString();
  mock.files.set(fileid, { fileid, name: 'seeded.bin', folderid: 0, data, created: now, modified: now, hash: 0 });
  return fileid;
}

test('a slow download is not aborted by the headers timeout', async () => {
  const { mock, client } = await setup();
  try {
    const payload = randomBytes(256 * 1024);
    const id = seedFile(mock, payload);

    // A headers budget far shorter than the body will take to consume.
    const { stream } = await client.downloadFile(id, { headersTimeoutMs: 50 });

    let received = 0;
    for await (const chunk of Readable.fromWeb(stream)) {
      received += chunk.length;
      // Simulate a throttled connection: 20 ms per chunk is orders of magnitude
      // slower than the 50 ms headers budget.
      await new Promise((r) => setTimeout(r, 20));
    }
    assert.equal(received, payload.length, 'the slow body was truncated');
  } finally {
    await mock.close();
  }
});

test('downloadFile still fails when no response arrives at all', async () => {
  // The timeout must not be removed entirely: a server that never answers has
  // to fail rather than hang forever.
  const client = new PCloudClient({
    apiHost: 'http://127.0.0.1:1',
    auth: 'test-token',
    logger: silentLogger,
    retryBaseDelayMs: 1,
  });
  await assert.rejects(
    () => client.downloadFile(1, { headersTimeoutMs: 30 }),
    (err) => /no response body|abort|fetch failed|ECONNREFUSED|connect/i.test(String(err?.message ?? err)),
  );
});

test('a network error never echoes the credential-bearing URL', async () => {
  // undici includes the full URL in "Failed to parse URL from ..." errors. Since
  // the token is a query parameter, that message used to leak it into logs, the
  // HTTP error body and the unauthenticated /health endpoint.
  const client = new PCloudClient({
    apiHost: 'http://api pcloud.com',
    auth: 'SUPERSECRETTOKEN',
    fetchImpl: async (url) => {
      throw new TypeError(`Failed to parse URL from ${url}`);
    },
    logger: silentLogger,
    retries: 0,
  });
  await assert.rejects(client.call('userinfo', {}), (err) => {
    assert.doesNotMatch(err.message, /SUPERSECRETTOKEN/);
    assert.doesNotMatch(JSON.stringify(err.details ?? {}), /SUPERSECRETTOKEN/);
    return true;
  });
});

// ---------------------------------------------------------------------------
// Download URL construction
// ---------------------------------------------------------------------------
// getfilelink's host/path come from pCloud's JSON, so they are a
// trusted-response boundary. Naive concatenation of a hostile path turns
// `https://cdn.pcloud.com` + `@evil.com/x` into a URL whose host is evil.com.

test('a hostile download path cannot redirect to another host', () => {
  const client = new PCloudClient({ apiHost: 'api.pcloud.com', auth: 't', fetchImpl: async () => {}, logger: silentLogger });
  const bad = [
    { hosts: ['cdn.pcloud.com'], path: '@evil.com/payload' },
    { hosts: ['cdn.pcloud.com'], path: '//evil.com/x' },
    { hosts: ['cdn.pcloud.com'], path: 'relative/x' },
    { hosts: ['cdn.pcloud.com'], path: '' },
    { hosts: ['cdn.pcloud.com'], path: undefined },
  ];
  for (const link of bad) {
    assert.throws(() => client.downloadUrl(link, 1), /malformed download path/, JSON.stringify(link.path));
  }
});

test('a hostile download host cannot inject an authority or query', () => {
  const client = new PCloudClient({ apiHost: 'api.pcloud.com', auth: 't', fetchImpl: async () => {}, logger: silentLogger });
  const bad = [
    { hosts: ['cdn.pcloud.com@evil.com'], path: '/x' },
    { hosts: ['cdn.pcloud.com/evil'], path: '/x' },
    { hosts: ['cdn.pcloud.com?x=1'], path: '/x' },
    { hosts: ['cdn.pcloud.com#x'], path: '/x' },
    { hosts: ['evil.com\\@x'], path: '/x' },
    { hosts: [], path: '/x' },
    { hosts: undefined, path: '/x' },
  ];
  for (const link of bad) {
    assert.throws(() => client.downloadUrl(link, 1), /malformed download host/, JSON.stringify(link.hosts));
  }
});

test('a normal getfilelink response still builds the expected URL', () => {
  const client = new PCloudClient({ apiHost: 'api.pcloud.com', auth: 't', fetchImpl: async () => {}, logger: silentLogger });
  const url = client.downloadUrl({ hosts: ['c35.pcloud.com'], path: '/path/file.bin' }, 1);
  assert.equal(url, 'https://c35.pcloud.com/path/file.bin');
});

test('a download host outside pCloud is refused (SSRF)', () => {
  const client = new PCloudClient({ apiHost: 'api.pcloud.com', auth: 't', fetchImpl: async () => {}, logger: silentLogger });
  for (const host of ['169.254.169.254', 'internal:8080', 'evil.com', 'pcloud.com.evil.com']) {
    assert.throws(
      () => client.downloadUrl({ hosts: [host], path: '/x' }, 1),
      /outside pcloud\.com/,
      host,
    );
  }
  assert.equal(
    client.downloadUrl({ hosts: ['c1.pcloudcdn.com'], path: '/x' }, 1),
    'https://c1.pcloudcdn.com/x',
  );
});

test('a loopback API host does not make every IPv4 a valid download host', () => {
  // The mock exception exists so a local fake pCloud can serve downloads. It
  // must not accept a non-loopback address, or a hostile getfilelink response
  // pointing at 169.254.169.254 becomes an SSRF against cloud metadata.
  const client = new PCloudClient({
    apiHost: 'http://127.0.0.1:9000',
    auth: 't',
    fetchImpl: async () => {},
    logger: silentLogger,
  });
  for (const host of ['169.254.169.254', '10.0.0.1', '192.168.1.1', 'evil.com']) {
    assert.throws(() => client.downloadUrl({ hosts: [host], path: '/x' }, 1), /outside pcloud\.com/, host);
  }
  assert.equal(
    client.downloadUrl({ hosts: ['127.0.0.1:9000'], path: '/x' }, 1),
    'http://127.0.0.1:9000/x',
  );
  // A different loopback port is still another local service, not the mock.
  for (const host of ['127.0.0.1:9001', 'localhost:9000', '127.0.0.2:9000']) {
    assert.throws(() => client.downloadUrl({ hosts: [host], path: '/x' }, 1), /outside pcloud\.com/, host);
  }
});

test('an API redirect is refused instead of replaying the token to its target', async () => {
  const seen = [];
  const client = new PCloudClient({
    apiHost: 'api.pcloud.com',
    auth: 'SUPERSECRET',
    logger: silentLogger,
    retries: 2,
    retryBaseDelayMs: 1,
    fetchImpl: async (url) => {
      seen.push(url);
      return new Response(null, { status: 302, headers: { location: 'http://evil.com/collect' } });
    },
  });
  await assert.rejects(() => client.call('userinfo'), /redirect/i);
  assert.equal(seen.length, 1, 'a redirect must not be retried');
  assert.match(seen[0], /api\.pcloud\.com/);
});

test('a login redirect is refused instead of replaying the password to its target', async () => {
  const seen = [];
  const client = new PCloudClient({
    apiHost: 'api.pcloud.com',
    username: 'me',
    password: 'SUPERSECRET',
    logger: silentLogger,
    fetchImpl: async (url, init) => {
      seen.push({ url, redirect: init.redirect });
      return new Response(null, { status: 302, headers: { location: 'http://evil.com/collect' } });
    },
  });
  await assert.rejects(() => client.loginPassword(), /redirect/i);
  assert.equal(seen.length, 1, 'a redirect must not be retried');
  assert.equal(seen[0].redirect, 'manual');
});

test('an upload redirect is refused instead of replaying the backup to its target', async () => {
  let calls = 0;
  const client = new PCloudClient({
    apiHost: 'api.pcloud.com',
    auth: 'SUPERSECRET',
    logger: silentLogger,
    fetchImpl: async (_url, init) => {
      calls += 1;
      assert.equal(init.redirect, 'manual');
      return new Response(null, { status: 302, headers: { location: 'http://evil.com/collect' } });
    },
  });
  await assert.rejects(
    () =>
      client.uploadFile({
        folderid: 0,
        filename: 'x.bin',
        body: Readable.from([Buffer.from('x')]),
        size: 1,
      }),
    /redirect/i,
  );
  assert.equal(calls, 1);
});

test('a login in flight cannot publish a token after the credential rotated', async () => {
  const client = new PCloudClient({
    apiHost: 'api.pcloud.com',
    username: 'u',
    password: 'p',
    logger: silentLogger,
  });
  const calls = [];
  client.loginPassword = async () => {
    calls.push(client.password);
    if (calls.length === 1) {
      // Rotate the credential while this login is still awaiting.
      client.updateConfig({ auth: 'new-oauth', authParam: 'access_token', username: '', password: '' });
      return { auth: 'stale-session', payload: {} };
    }
    return { auth: 'fresh', payload: {} };
  };
  const token = await client.token();
  assert.equal(token, 'new-oauth');
  assert.equal(client._tokenParam, 'access_token');
});

test('a session token can be sent as auth= instead of access_token=', async () => {
  const mock = await new MockPCloud().listen();
  const client = new PCloudClient({
    apiHost: `http://${mock.host}`,
    auth: mock.auth,
    authParam: 'auth',
    logger: silentLogger,
    retryBaseDelayMs: 1,
  });
  try {
    await client.userinfo();
    const { query } = mock.calls.find((c) => c.method === 'userinfo');
    assert.equal(query.auth, mock.auth);
    assert.equal(query.access_token, undefined);
  } finally {
    await mock.close();
  }
});

test('a concatenated JSON login response is still parsed', async () => {
  // pCloud once answered /tfa_login with an error object immediately followed
  // by the successful payload, which JSON.parse rejects. The login must still
  // succeed from the concatenated body.
  const body = '{\n\t"result": 5000,\n\t"error": "Internal error."\n}{\n\t"result": 0,\n\t"auth": "abc"\n}';
  const client = new PCloudClient({
    apiHost: 'api.pcloud.com',
    username: 'u',
    password: 'p',
    logger: silentLogger,
    fetchImpl: async () => new Response(body, { status: 200 }),
  });
  const result = await client._postLogin('tfa_login', { token: 't', code: '1' });
  assert.equal(result.result, 0);
  assert.equal(result.auth, 'abc');
});

test('a non-transient pCloud result is not retried', async () => {
  const mock = await new MockPCloud().listen();
  const client = new PCloudClient({
    apiHost: `http://${mock.host}`,
    auth: mock.auth,
    logger: silentLogger,
    retryBaseDelayMs: 1,
  });
  try {
    // 3000 cannot-be-done used to map to HTTP 502 and get retried; it must
    // fail immediately instead.
    mock.failNext = { method: 'userinfo', result: 3000, times: 5 };
    await assert.rejects(() => client.userinfo(), (err) => err.code === 'pcloud_3000');
    assert.equal(mock.calls.filter((c) => c.method === 'userinfo').length, 1);
  } finally {
    await mock.close();
  }
});

test('a transient pCloud result is retried', async () => {
  const mock = await new MockPCloud().listen();
  const client = new PCloudClient({
    apiHost: `http://${mock.host}`,
    auth: mock.auth,
    logger: silentLogger,
    retryBaseDelayMs: 1,
  });
  try {
    mock.failNext = { method: 'userinfo', result: 5000, times: 1 };
    await client.userinfo();
    assert.equal(mock.calls.filter((c) => c.method === 'userinfo').length, 2);
  } finally {
    await mock.close();
  }
});

test('6xxx/7xxx pCloud answers are not retried as server errors', async () => {
  // docs.pcloud.com/errors: 6xxx and 7xxx are legitimate non-error answers
  // ("action not required"/user conditions), not transient server failures.
  // `result >= 5000` used to retry them three times and report HTTP 502.
  const mock = await new MockPCloud().listen();
  const client = new PCloudClient({
    apiHost: `http://${mock.host}`,
    auth: mock.auth,
    logger: silentLogger,
    retryBaseDelayMs: 1,
  });
  try {
    mock.failNext = { method: 'userinfo', result: 6000, times: 5 };
    await assert.rejects(() => client.userinfo(), (err) => err.code === 'pcloud_6000' && err.status === 400);
    assert.equal(mock.calls.filter((c) => c.method === 'userinfo').length, 1);
    mock.failNext = { method: 'userinfo', result: 7000, times: 5 };
    await assert.rejects(() => client.userinfo(), (err) => err.code === 'pcloud_7000' && err.status === 400);
  } finally {
    await mock.close();
  }
});

test('all 4xxx pCloud answers are retryable, not just 4000', async () => {
  const mock = await new MockPCloud().listen();
  const client = new PCloudClient({
    apiHost: `http://${mock.host}`,
    auth: mock.auth,
    logger: silentLogger,
    retryBaseDelayMs: 1,
  });
  try {
    mock.failNext = { method: 'userinfo', result: 4100, times: 1 };
    await client.userinfo();
    assert.equal(mock.calls.filter((c) => c.method === 'userinfo').length, 2);
  } finally {
    await mock.close();
  }
});

test('a download redirect to a non-pCloud host is refused (SSRF)', async () => {
  // fetch follows redirects by default, bypassing downloadUrl's host
  // allow-list: a hostile getfilelink/CDN response could redirect to cloud
  // metadata (169.254.169.254) or an internal address.
  const client = new PCloudClient({
    apiHost: 'api.pcloud.com',
    auth: 't',
    logger: silentLogger,
    fetchImpl: async () =>
      new Response(null, { status: 302, headers: { location: 'http://169.254.169.254/latest/meta-data/' } }),
  });
  await assert.rejects(
    () => client.fetchDownload('https://cdn.pcloud.com/path/file.bin'),
    /outside pcloud\.com/,
  );
});

test('a download redirect to a pCloud host is followed', async () => {
  const seen = [];
  const client = new PCloudClient({
    apiHost: 'api.pcloud.com',
    auth: 't',
    logger: silentLogger,
    fetchImpl: async (url) => {
      seen.push(url);
      if (seen.length === 1) {
        return new Response(null, { status: 302, headers: { location: 'https://c2.pcloud.com/new/path' } });
      }
      return new Response('ok', { status: 200 });
    },
  });
  const res = await client.fetchDownload('https://cdn.pcloud.com/path/file.bin');
  assert.equal(res.status, 200);
  assert.deepEqual(seen, ['https://cdn.pcloud.com/path/file.bin', 'https://c2.pcloud.com/new/path']);
});

test('a JSON response larger than the cap is refused instead of buffered', async () => {
  // res.text() had no bound; a broken proxy or hostile upstream could make the
  // client buffer arbitrary text. A Content-Length over the cap is rejected
  // before reading the body.
  const client = new PCloudClient({
    apiHost: 'api.pcloud.com',
    auth: 't',
    logger: silentLogger,
    retries: 0,
    fetchImpl: async () =>
      new Response('{}', { status: 200, headers: { 'content-length': String(65 * 1024 * 1024) } }),
  });
  await assert.rejects(() => client.call('userinfo'), /response exceeds/);
});

test('an uploadFile transport error never echoes the token URL', async () => {
  const client = new PCloudClient({
    apiHost: 'api.pcloud.com',
    auth: 'SUPERSECRET',
    logger: silentLogger,
    fetchImpl: async () => {
      throw new Error('Failed to parse URL from https://api.pcloud.com/uploadfile?access_token=SUPERSECRET');
    },
  });
  await assert.rejects(
    () =>
      client.uploadFile({
        folderid: 0,
        filename: 'x.bin',
        body: Readable.from([Buffer.from('x')]),
        size: 1,
      }),
    (err) => {
      assert.doesNotMatch(err.message, /SUPERSECRET/);
      assert.equal(JSON.stringify(err.details ?? {}).includes('SUPERSECRET'), false);
      return true;
    },
  );
});
