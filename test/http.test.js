import test from 'node:test';
import assert from 'node:assert/strict';
import { randomBytes } from 'node:crypto';
import { MockPCloud, listenOnFetchablePort } from './mock-pcloud.js';
import { createApp } from '../src/index.js';
import { silentLogger } from '../src/util/log.js';

const KEY = randomBytes(32).toString('base64');
const TOKEN = 'bridge-secret-token';

async function setup({
  encryption = true,
  maxUploadBytes = 0,
  maxConcurrentRequests = 32,
  uploadStallTimeoutMs = 0,
  retention = {},
  logger,
} = {}) {
  const mock = await new MockPCloud().listen();
  const config = {
    apiHost: `http://${mock.host}`,
    location: 'us',
    auth: 'test-token',
    username: '',
    password: '',
    appKey: '',
    appSecret: '',
    backupFolder: '/Backups',
    encryption: encryption
      ? { enabled: true, key: KEY, passphrase: '', scrypt: { N: 1024, r: 8, p: 1 } }
      : { enabled: false, key: '', passphrase: '', scrypt: { N: 1024, r: 8, p: 1 } },
    server: {
      host: '127.0.0.1',
      port: 0,
      apiToken: TOKEN,
      maxUploadBytes,
      requestTimeoutMs: 0,
      uploadStallTimeoutMs,
      maxConcurrentRequests,
    },
    cache: { metadataEntries: 5000, folderEntries: 2048 },
    retention: { keepLast: 0, keepDays: 0, keepDaily: 0, keepWeekly: 0, keepMonthly: 0, ...retention },
    log: { level: 'error', format: 'text' },
    upload: { chunkSize: 64 * 1024, concurrency: 2, retries: 3 },
  };

  const realFetch = globalThis.fetch;
  const app = createApp({ config, logger: logger ?? silentLogger });

  await listenOnFetchablePort(app.server);
  const { port } = app.server.address();
  const base = `http://127.0.0.1:${port}`;

  const api = async (path, { method = 'GET', body, headers = {}, auth = true } = {}) => {
    const res = await realFetch(`${base}${path}`, {
      method,
      headers: {
        ...(auth ? { Authorization: `Bearer ${TOKEN}` } : {}),
        ...headers,
      },
      body,
    });
    const text = await res.text();
    let json;
    try {
      json = JSON.parse(text);
    } catch {
      json = undefined;
    }
    return { status: res.status, json, text, headers: res.headers };
  };

  return {
    mock,
    app,
    base,
    api,
    async close() {
      // Node 19 made `server.close()` drop idle keep-alive connections. Node 18
      // does not: it waits for them to time out, and `keepAliveTimeout` is 65 s,
      // so a single test took a full minute on 18 while taking 2 ms on 20+. The
      // client's keep-alive socket must be closed explicitly there, or the whole
      // suite crawls on the oldest supported Node.
      app.server.closeAllConnections?.();
      await new Promise((resolve) => app.server.close(resolve));
      await mock.close();
    },
  };
}

test('health endpoint is public', async () => {
  const ctx = await setup();
  try {
    const res = await ctx.api('/health', { auth: false });
    assert.equal(res.status, 200);
    assert.equal(res.json.status, 'ok');
    assert.equal(res.json.encryption, true);
  } finally {
    await ctx.close();
  }
});

test('a local /health probe is logged at debug level, other requests stay at info', async () => {
  const { createLogger } = await import('../src/util/log.js');
  const lines = [];
  const logger = createLogger({
    level: 'debug',
    format: 'json',
    stream: { write: (s) => lines.push(s) },
  });
  const ctx = await setup({ logger });
  try {
    await ctx.api('/health', { auth: false });
    await new Promise((r) => setTimeout(r, 20));
    const records = lines.map((l) => JSON.parse(l));
    const healthRecords = records.filter((r) => r.path === '/health');
    assert.equal(healthRecords.length, 1);
    assert.equal(healthRecords[0].level, 'debug', 'loopback /health must not log at info');

    lines.length = 0;
    await ctx.api('/api/v1/backups');
    await new Promise((r) => setTimeout(r, 20));
    const apiRecords = lines.map((l) => JSON.parse(l)).filter((r) => r.path === '/api/v1/backups');
    assert.equal(apiRecords.length, 1);
    assert.equal(apiRecords[0].level, 'info', 'other requests keep their info log');
  } finally {
    await ctx.close();
  }
});

test('the health log filter classifies loopback, Docker and public addresses', async () => {
  const { isLocalOrPrivateAddress } = await import('../src/util/net.js');
  for (const addr of [
    '127.0.0.1',
    '127.0.0.2',
    '::1',
    '::ffff:127.0.0.1',
    '10.0.0.5',
    '172.17.0.2',
    '172.18.0.2',
    '172.31.255.1',
    '192.168.1.10',
    '169.254.1.1',
    '::ffff:172.18.0.2',
    'fe80::1%eth0',
    'fd00::1',
  ]) {
    assert.equal(isLocalOrPrivateAddress(addr), true, `${addr} must be treated as local/private`);
  }
  for (const addr of ['8.8.8.8', '1.1.1.1', '172.32.0.1', '2001:4860:4860::8888', '', null, undefined, 'not-an-ip']) {
    assert.equal(isLocalOrPrivateAddress(addr), false, `${addr} must be treated as remote`);
  }
});

test('a client disconnecting during store.open releases the slot', async () => {
  // The close listener was attached after store.open() (several round-trips),
  // so a disconnect during those awaits was missed; the handler then wrote to
  // a destroyed response and waited for a drain that never came, holding its
  // concurrency slot forever.
  const net = await import('node:net');
  const ctx = await setup({ maxConcurrentRequests: 1 });
  try {
    const up = await ctx.api('/api/v1/backups?name=db%2Fslow.bin', { method: 'PUT', body: Buffer.from('x') });
    ctx.mock.delayMs = 400;
    ctx.mock.delayMethods = ['stat', 'getfilelink'];
    const { port } = ctx.app.server.address();
    const socket = net.connect(port, '127.0.0.1');
    socket.on('error', () => {});
    socket.write(
      `GET /api/v1/backups/${up.json.id} HTTP/1.1\r\n` +
        'Host: x\r\n' +
        `Authorization: Bearer ${TOKEN}\r\n\r\n`,
    );
    await new Promise((resolve) => setTimeout(resolve, 100));
    socket.destroy();
    await new Promise((resolve) => setTimeout(resolve, 1200));
    ctx.mock.delayMs = 0;
    const health = await ctx.api('/health', { auth: false });
    assert.equal(health.status, 200, 'the concurrency slot must be free again');
  } finally {
    await ctx.close();
  }
});

test('the prune policy is validated before the upload is committed', async () => {
  // prune=true with no policy used to return 400 *after* storing the backup,
  // so a retry uploaded a duplicate.
  const ctx = await setup();
  try {
    const res = await ctx.api('/api/v1/backups?name=db%2Fx.bin&prune=true', {
      method: 'PUT',
      body: Buffer.from('x'),
    });
    assert.equal(res.status, 400);
    const list = await ctx.api('/api/v1/backups');
    assert.equal(list.json.count, 0, 'a rejected prune request must not leave a backup behind');
  } finally {
    await ctx.close();
  }
});

test('health does not expose the backup folder or API host and only answers GET', async () => {
  const ctx = await setup();
  try {
    const res = await ctx.api('/health', { auth: false });
    assert.equal(res.status, 200);
    assert.equal(res.json.backupFolder, undefined);
    assert.equal(res.json.apiHost, undefined);
    assert.equal(res.json.upstream.lastError, null);

    const post = await ctx.api('/health', { method: 'POST', auth: false });
    assert.equal(post.status, 401, 'POST /health must not bypass auth');

    const authed = await ctx.api('/api/v1/info');
    assert.equal(authed.json.bridge.backupFolder, '/Backups');
  } finally {
    await ctx.close();
  }
});

test('health answers even when the concurrency cap is full', async () => {
  const ctx = await setup({ maxConcurrentRequests: 1 });
  try {
    ctx.mock.delayMs = 400;
    ctx.mock.delayMethods = ['listfolder'];
    const slow = ctx.api('/api/v1/backups');
    await new Promise((resolve) => setTimeout(resolve, 100));
    const health = await ctx.api('/health', { auth: false });
    assert.equal(health.status, 200);
    const probe = await ctx.api('/api/v1/backups');
    assert.equal(probe.status, 503);
    await slow;
  } finally {
    await ctx.close();
  }
});

test('a stalled JSON request body is aborted instead of holding a slot', async () => {
  // requestTimeout is 0 (large uploads), so a client dribbling bytes on a JSON
  // endpoint could hold a concurrency slot forever. The body watchdog applies
  // to JSON reads too.
  const net = await import('node:net');
  const ctx = await setup({ maxConcurrentRequests: 1, uploadStallTimeoutMs: 300 });
  try {
    const { port } = ctx.app.server.address();
    const socket = net.connect(port, '127.0.0.1');
    socket.on('error', () => {});
    socket.write(
      'POST /api/v1/retention/plan HTTP/1.1\r\n' +
        'Host: x\r\n' +
        `Authorization: Bearer ${TOKEN}\r\n` +
        'Content-Type: application/json\r\n' +
        'Content-Length: 100\r\n\r\n{',
    );
    await new Promise((resolve) => setTimeout(resolve, 900));
    const health = await ctx.api('/health', { auth: false });
    assert.equal(health.status, 200, 'the concurrency slot must be free again');
    socket.destroy();
  } finally {
    await ctx.close();
  }
});

test('an internal exception does not reflect its raw message to the client', async () => {
  const ctx = await setup();
  try {
    const original = ctx.app.store.client.listFolder;
    ctx.app.store.client.listFolder = async () => {
      throw new Error('ENOENT: /tmp/secret-path/leak');
    };
    const res = await ctx.api('/api/v1/backups');
    assert.equal(res.status, 500);
    assert.doesNotMatch(res.text, /secret-path/);
    assert.equal(res.json.error.code, 'internal_error');
    ctx.app.store.client.listFolder = original;
  } finally {
    await ctx.close();
  }
});

test('a test server tears down promptly even with a keep-alive socket open', async () => {
  // Node 18's `server.close()` waits for idle keep-alive connections to time out
  // and `keepAliveTimeout` is 65 s, so forgetting closeAllConnections() made every
  // test that had issued a request block for a full minute on Node 18 while the
  // same suite took 8 s on 20+. The suite is meant to be fast on the oldest
  // supported Node too, so guard the teardown rather than the symptom.
  const ctx = await setup();
  // Leave the keep-alive socket open on purpose: this fetch is not disposed.
  await ctx.api('/health', { auth: false });
  const started = Date.now();
  await ctx.close();
  const elapsed = Date.now() - started;
  assert.ok(elapsed < 5000, `teardown waited ${elapsed}ms for an idle keep-alive socket`);
});

test('API requires a bearer token', async () => {
  const ctx = await setup();
  try {
    const res = await ctx.api('/api/v1/backups', { auth: false });
    assert.equal(res.status, 401);
    assert.equal(res.json.error.code, 'unauthorized');

    const wrong = await ctx.api('/api/v1/backups', { headers: { Authorization: 'Bearer nope' }, auth: false });
    assert.equal(wrong.status, 401);
  } finally {
    await ctx.close();
  }
});

test('X-API-Token header is accepted', async () => {
  const ctx = await setup();
  try {
    const res = await ctx.api('/api/v1/backups', { headers: { 'X-API-Token': TOKEN }, auth: false });
    assert.equal(res.status, 200);
  } finally {
    await ctx.close();
  }
});

test('info endpoint reports account and bridge config', async () => {
  const ctx = await setup();
  try {
    const res = await ctx.api('/api/v1/info');
    assert.equal(res.status, 200);
    assert.equal(res.json.account.email, 'test@example.com');
    assert.equal(res.json.bridge.backupFolder, '/Backups');
    assert.equal(res.json.bridge.encryption, true);
    assert.equal(res.json.bridge.encryptionMode, 'raw-key');
  } finally {
    await ctx.close();
  }
});

test('upload via PUT then list, download, delete', async () => {
  const ctx = await setup();
  try {
    const payload = randomBytes(150 * 1024);

    const up = await ctx.api('/api/v1/backups?name=db%2Fnightly.bin&source=db-01', {
      method: 'PUT',
      body: payload,
      headers: { 'Content-Type': 'application/octet-stream' },
    });
    assert.equal(up.status, 201);
    assert.equal(up.json.name, 'db/nightly.bin');
    assert.equal(up.json.size, payload.length);
    const id = up.json.id;

    const list = await ctx.api('/api/v1/backups');
    assert.equal(list.status, 200);
    assert.equal(list.json.count, 1);
    assert.equal(list.json.backups[0].name, 'db/nightly.bin');
    assert.equal(list.json.backups[0].plaintextSize, payload.length);
    assert.equal(list.json.backups[0].source, 'db-01');

    const dl = await ctx.api(`/api/v1/backups/${id}`);
    assert.equal(dl.status, 200);
    assert.equal(dl.headers.get('x-backup-encrypted'), 'true');
    const dlBuf = await fetch(`${ctx.base}/api/v1/backups/${id}`, {
      headers: { Authorization: `Bearer ${TOKEN}` },
    }).then((r) => r.arrayBuffer());
    assert.equal(Buffer.from(dlBuf).length, payload.length);

    const meta = await ctx.api(`/api/v1/backups/${id}/meta`);
    assert.equal(meta.status, 200);
    assert.equal(meta.json.plaintextSize, payload.length);

    const verify = await ctx.api(`/api/v1/backups/${id}/verify`, { method: 'POST' });
    assert.equal(verify.status, 200);
    assert.equal(verify.json.ok, true);

    const del = await ctx.api(`/api/v1/backups/${id}`, { method: 'DELETE' });
    assert.equal(del.status, 200);
    assert.equal(del.json.deleted, true);

    const after = await ctx.api('/api/v1/backups');
    assert.equal(after.json.count, 0);
  } finally {
    await ctx.close();
  }
});

test('download returns byte-identical plaintext', async () => {
  const ctx = await setup();
  try {
    const payload = randomBytes(300 * 1024);
    const up = await ctx.api('/api/v1/backups?name=exact.bin', { method: 'PUT', body: payload });
    const id = up.json.id;

    const res = await fetch(`${ctx.base}/api/v1/backups/${id}`, {
      headers: { Authorization: `Bearer ${TOKEN}` },
    });
    assert.equal(res.headers.get('content-length'), String(payload.length));
    const buf = Buffer.from(await res.arrayBuffer());
    assert.ok(buf.equals(payload));
  } finally {
    await ctx.close();
  }
});

test('upload without a name is rejected', async () => {
  const ctx = await setup();
  try {
    const res = await ctx.api('/api/v1/backups', { method: 'PUT', body: Buffer.from('x') });
    assert.equal(res.status, 400);
    assert.match(res.json.error.message, /name/i);
  } finally {
    await ctx.close();
  }
});

test('path traversal in names is rejected', async () => {
  const ctx = await setup();
  try {
    const res = await ctx.api('/api/v1/backups?name=..%2F..%2Fetc%2Fpasswd', {
      method: 'PUT',
      body: Buffer.from('x'),
    });
    assert.equal(res.status, 400);
  } finally {
    await ctx.close();
  }
});

test('unknown route returns 404 JSON', async () => {
  const ctx = await setup();
  try {
    const res = await ctx.api('/api/v1/nope');
    assert.equal(res.status, 404);
    assert.equal(res.json.error.code, 'not_found');
  } finally {
    await ctx.close();
  }
});

test('wrong method returns 405', async () => {
  const ctx = await setup();
  try {
    const res = await ctx.api('/api/v1/info', { method: 'DELETE' });
    assert.equal(res.status, 405);
  } finally {
    await ctx.close();
  }
});

test('retention plan and apply over HTTP', async () => {
  const ctx = await setup();
  try {
    for (let i = 0; i < 4; i += 1) {
      await ctx.api(`/api/v1/backups?name=db%2Fb-${i}.bin&createdAt=${encodeURIComponent(
        new Date(Date.UTC(2026, 0, i + 1)).toISOString(),
      )}`, { method: 'PUT', body: Buffer.from(`p${i}`) });
    }

    const plan = await ctx.api('/api/v1/retention/plan', {
      method: 'POST',
      body: JSON.stringify({ policy: { keepLast: 1 } }),
      headers: { 'Content-Type': 'application/json' },
    });
    assert.equal(plan.status, 200);
    assert.equal(plan.json.remove.length, 3);

    const dry = await ctx.api('/api/v1/retention/apply', {
      method: 'POST',
      body: JSON.stringify({ policy: { keepLast: 1 }, dryRun: true }),
      headers: { 'Content-Type': 'application/json' },
    });
    assert.equal(dry.json.deleted.length, 0);

    const applied = await ctx.api('/api/v1/retention/apply', {
      method: 'POST',
      body: JSON.stringify({ policy: { keepLast: 1 } }),
      headers: { 'Content-Type': 'application/json' },
    });
    assert.equal(applied.json.deleted.length, 3);

    const list = await ctx.api('/api/v1/backups');
    assert.equal(list.json.count, 1);
    assert.equal(list.json.backups[0].name, 'db/b-3.bin');
  } finally {
    await ctx.close();
  }
});

test('upload with prune=true keeps only the newest N in that directory', async () => {
  const ctx = await setup();
  try {
    for (let i = 0; i < 4; i += 1) {
      const res = await ctx.api(
        `/api/v1/backups?name=db%2Fp-${i}.bin&prune=true&keepLast=2&createdAt=${encodeURIComponent(
          new Date(Date.UTC(2026, 0, i + 1)).toISOString(),
        )}`,
        { method: 'PUT', body: Buffer.from(`p${i}`) },
      );
      assert.equal(res.status, 201);
      assert.equal(res.json.pruned.directory, 'db');
    }

    const list = await ctx.api('/api/v1/backups');
    assert.equal(list.json.count, 2);
    assert.deepEqual(
      list.json.backups.map((b) => b.name).sort(),
      ['db/p-2.bin', 'db/p-3.bin'],
    );
  } finally {
    await ctx.close();
  }
});

test('upload with prune=true at the archive root does not prune subdirectories', async () => {
  const ctx = await setup();
  try {
    for (const [name, day] of [
      ['root-0.bin', 1],
      ['db/db-0.bin', 1],
      ['web/web-0.bin', 1],
    ]) {
      const res = await ctx.api(
        `/api/v1/backups?name=${encodeURIComponent(name)}&createdAt=${encodeURIComponent(
          new Date(Date.UTC(2026, 0, day)).toISOString(),
        )}`,
        { method: 'PUT', body: Buffer.from('x') },
      );
      assert.equal(res.status, 201);
    }
    const res = await ctx.api(
      `/api/v1/backups?name=root-1.bin&prune=true&keepLast=1&createdAt=${encodeURIComponent(
        new Date(Date.UTC(2026, 0, 2)).toISOString(),
      )}`,
      { method: 'PUT', body: Buffer.from('y') },
    );
    assert.equal(res.status, 201);
    assert.deepEqual(res.json.pruned.deleted.map((d) => d.name), ['root-0.bin']);

    const list = await ctx.api('/api/v1/backups');
    assert.equal(list.json.count, 3);
  } finally {
    await ctx.close();
  }
});

test('upload with prune=true falls back to the configured retention defaults', async () => {
  const ctx = await setup({ retention: { keepLast: 2 } });
  try {
    for (let i = 0; i < 4; i += 1) {
      // No keepLast in the query: the policy must come from config.retention.
      const res = await ctx.api(
        `/api/v1/backups?name=db%2Fe-${i}.bin&prune=true&createdAt=${encodeURIComponent(
          new Date(Date.UTC(2026, 0, i + 1)).toISOString(),
        )}`,
        { method: 'PUT', body: Buffer.from(`p${i}`) },
      );
      assert.equal(res.status, 201);
    }

    const list = await ctx.api('/api/v1/backups');
    assert.equal(list.json.count, 2);
    assert.deepEqual(
      list.json.backups.map((b) => b.name).sort(),
      ['db/e-2.bin', 'db/e-3.bin'],
    );
  } finally {
    await ctx.close();
  }
});

test('upload with prune=true and no keep policy is rejected', async () => {
  const ctx = await setup();
  try {
    const res = await ctx.api('/api/v1/backups?name=db%2Fx.bin&prune=true', {
      method: 'PUT',
      body: Buffer.from('x'),
    });
    assert.equal(res.status, 400);
    assert.match(res.json.error.message, /prune=true needs at least one keep/);
  } finally {
    await ctx.close();
  }
});

test('retention apply over HTTP refuses a rule-less policy', async () => {
  const ctx = await setup();
  try {
    for (let i = 0; i < 3; i += 1) {
      await ctx.api(`/api/v1/backups?name=db%2Fr-${i}.bin`, { method: 'PUT', body: Buffer.from(`p${i}`) });
    }
    const res = await ctx.api('/api/v1/retention/apply', {
      method: 'POST',
      body: JSON.stringify({ policy: { keepLast: 0, keepDays: 0 } }),
      headers: { 'Content-Type': 'application/json' },
    });
    assert.equal(res.status, 400);
    assert.match(res.json.error.message, /no rules/);
    // Nothing may have been deleted.
    const list = await ctx.api('/api/v1/backups');
    assert.equal(list.json.count, 3);
  } finally {
    await ctx.close();
  }
});

test('a download is counted in the health transfer stats', async () => {
  const ctx = await setup();
  try {
    const up = await ctx.api('/api/v1/backups?name=db%2Fd.bin', { method: 'PUT', body: Buffer.from('payload') });
    await ctx.api(`/api/v1/backups/${up.json.id}`);
    const health = await ctx.api('/health', { auth: false });
    // Downloads were previously invisible here, so failures always read 0.
    assert.equal(health.json.transfers.downloadsActive, 0, 'no download should still be in flight');
    assert.equal(health.json.transfers.downloadsFailed, 0);
  } finally {
    await ctx.close();
  }
});

test('folders endpoint lists the tree', async () => {
  const ctx = await setup();
  try {
    await ctx.api('/api/v1/backups?name=a%2Fb%2Fc.bin', { method: 'PUT', body: Buffer.from('x') });
    const res = await ctx.api('/api/v1/folders');
    assert.equal(res.status, 200);
    assert.equal(res.json.root, '/Backups');
    assert.deepEqual(res.json.folders.map((f) => f.path).sort(), ['a', 'a/b']);
  } finally {
    await ctx.close();
  }
});

test('upload limit is enforced while streaming', async () => {
  const ctx = await setup({ maxUploadBytes: 1024 });
  try {
    const res = await ctx.api('/api/v1/backups?name=big.bin', {
      method: 'PUT',
      body: randomBytes(4096),
    });
    assert.equal(res.status, 413);
    assert.equal(res.json.error.code, 'payload_too_large');
  } finally {
    await ctx.close();
  }
});

test('upload under the limit succeeds', async () => {
  const ctx = await setup({ maxUploadBytes: 1024 * 1024 });
  try {
    const res = await ctx.api('/api/v1/backups?name=small.bin', {
      method: 'PUT',
      body: randomBytes(2048),
    });
    assert.equal(res.status, 201);
  } finally {
    await ctx.close();
  }
});

test('invalid JSON body returns 400', async () => {
  const ctx = await setup();
  try {
    const res = await ctx.api('/api/v1/retention/plan', {
      method: 'POST',
      body: '{not json',
      headers: { 'Content-Type': 'application/json' },
    });
    assert.equal(res.status, 400);
  } finally {
    await ctx.close();
  }
});

test('server refuses to start without an API token', async () => {
  const mock = await new MockPCloud().listen();
  try {
    const config = {
      apiHost: `http://${mock.host}`,
      location: 'us',
      auth: 'test-token',
      username: '',
      password: '',
      backupFolder: '/Backups',
      encryption: { enabled: false, key: '', passphrase: '', scrypt: { N: 1024, r: 8, p: 1 } },
      server: { host: '127.0.0.1', port: 0, apiToken: '', maxUploadBytes: 0, requestTimeoutMs: 0 },
      retention: {},
      log: { level: 'error', format: 'text' },
      upload: { chunkSize: 65536, concurrency: 1, retries: 0 },
    };
    assert.throws(() => createApp({ config, logger: silentLogger }).server, /BRIDGE_API_TOKEN/);
  } finally {
    await mock.close();
  }
});

test('health reports ok and 200 when upstream is healthy', async () => {
  const ctx = await setup();
  try {
    await ctx.api('/api/v1/backups');
    const res = await ctx.api('/health', { auth: false });
    assert.equal(res.status, 200);
    assert.equal(res.json.status, 'ok');
    assert.ok(res.json.upstream.lastSuccessAt);
  } finally {
    await ctx.close();
  }
});

test('health returns 503 when the pCloud credential is rejected', async () => {
  const ctx = await setup();
  try {
    // Make every upstream call fail with an auth error.
    ctx.mock.failNext = { method: 'listfolder', result: 2094, times: 99 };
    await ctx.api('/api/v1/backups');
    const res = await ctx.api('/health', { auth: false });
    assert.equal(res.status, 503);
    assert.equal(res.json.status, 'error');
    assert.equal(res.json.upstream.authFailed, true);
    assert.match(res.json.reasons[0], /credential/);
    // The public endpoint carries the error code and timestamp only: the
    // message is free-form upstream text.
    assert.equal(res.json.upstream.lastError.message, undefined);
    assert.equal(res.json.upstream.lastError.code, 'pcloud_auth_failed');
  } finally {
    await ctx.close();
  }
});

test('health returns 200 but degraded when pCloud is unreachable', async () => {
  const ctx = await setup();
  try {
    ctx.mock.failNext = { method: 'listfolder', result: 5000, times: 99 };
    await ctx.api('/api/v1/backups');
    const res = await ctx.api('/health', { auth: false });
    // Degraded is transient, so it must not trigger a container restart loop.
    assert.equal(res.status, 200);
    assert.equal(res.json.status, 'degraded');
    assert.equal(res.json.upstream.authFailed, false);
  } finally {
    await ctx.close();
  }
});

test('health recovers to ok after a successful call', async () => {
  const ctx = await setup();
  try {
    // The client retries transient failures 3 times, so 4 injected failures
    // are needed to make one logical call actually fail.
    ctx.mock.failNext = { method: 'listfolder', result: 5000, times: 4 };
    await ctx.api('/api/v1/backups');
    assert.equal((await ctx.api('/health', { auth: false })).json.status, 'degraded');

    await ctx.api('/api/v1/backups');
    const res = await ctx.api('/health', { auth: false });
    assert.equal(res.status, 200);
    assert.equal(res.json.status, 'ok');
  } finally {
    await ctx.close();
  }
});

test('concurrent requests beyond the cap are rejected with 503', async () => {
  const ctx = await setup({ maxConcurrentRequests: 1 });
  try {
    // Make the mock slow so the first request stays in flight.
    ctx.mock.delayMs = 400;
    ctx.mock.delayMethods = ['listfolder'];

    const slow = ctx.api('/api/v1/backups');
    await new Promise((r) => setTimeout(r, 100));
    const probe = await ctx.api('/api/v1/backups');
    const slowRes = await slow;

    assert.equal(slowRes.status, 200);
    assert.equal(probe.status, 503);
    assert.equal(probe.json.error.code, 'busy');
  } finally {
    await ctx.close();
  }
});

test('a client disconnecting mid-upload does not crash the bridge', async () => {
  // Readable.from(req).pipe(meter) left the request stream's 'error' unhandled,
  // so an ECONNRESET from an aborted upload terminated the whole process. A
  // service that dies when a backup client gives up is unusable in production.
  const net = await import('node:net');
  const ctx = await setup({ encryption: false });
  try {
    const { port } = ctx.app.server.address();
    const socket = net.connect(port, '127.0.0.1');
    socket.on('error', () => {});
    socket.write(
      'PUT /api/v1/backups?name=abort.bin HTTP/1.1\r\n' +
        'Host: x\r\n' +
        `Authorization: Bearer ${TOKEN}\r\n` +
        'Content-Length: 10485760\r\n\r\n',
    );
    socket.write('A'.repeat(1024));
    await new Promise((resolve) => setTimeout(resolve, 150));
    socket.destroy();

    // Give the abort time to propagate through the upload path.
    await new Promise((resolve) => setTimeout(resolve, 600));

    // The process would already be dead if the error were unhandled; prove the
    // server still answers.
    const health = await ctx.api('/health', { auth: false });
    assert.equal(health.status, 200);
    assert.equal(health.json.status, 'ok');
  } finally {
    await ctx.close();
  }
});

test('an upload that stops sending bytes is aborted, not left holding a slot', async () => {
  // requestTimeout cannot bound this (it would also kill slow multi-GB
  // uploads), so a stall watchdog runs instead. With one concurrency slot
  // available, a silently stalled client used to disable the bridge forever:
  // every subsequent request, including /health, got 503.
  const net = await import('node:net');
  const ctx = await setup({ encryption: false, maxConcurrentRequests: 1, uploadStallTimeoutMs: 300 });
  try {
    const { port } = ctx.app.server.address();
    const socket = net.connect(port, '127.0.0.1');
    socket.on('error', () => {});
    socket.write(
      'PUT /api/v1/backups?name=stalled.bin HTTP/1.1\r\n' +
        'Host: x\r\n' +
        `Authorization: Bearer ${TOKEN}\r\n` +
        'Content-Length: 104857600\r\n\r\n',
    );
    socket.write('A'.repeat(32));
    // Silence past the watchdog: the slot must be released.
    await new Promise((resolve) => setTimeout(resolve, 900));

    const health = await ctx.api('/health', { auth: false });
    assert.equal(health.status, 200, 'the concurrency slot must be free again');
    socket.destroy();
  } finally {
    await ctx.close();
  }
});
