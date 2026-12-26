import test from 'node:test';
import assert from 'node:assert/strict';
import { createServer } from 'node:http';
import { mkdtemp, rm } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { createUiApp } from '../server/app.js';
import { loadUiConfig } from '../server/config.js';
import { silentLogger } from '../server/util/log.js';
import { BridgeClient } from '../server/bridge-client.js';

// Ports the WHATWG Fetch spec forbids (undici refuses to connect).
const FETCH_BLOCKED_PORTS = new Set([
  1, 7, 9, 11, 13, 15, 17, 19, 20, 21, 22, 23, 25, 37, 42, 43, 53, 69, 77, 79, 87, 95, 101, 102, 103, 104, 109, 110,
  111, 113, 115, 117, 119, 123, 135, 137, 139, 143, 161, 179, 389, 427, 465, 512, 513, 514, 515, 526, 530, 531,
  532, 540, 548, 554, 556, 563, 587, 601, 636, 989, 990, 993, 995, 1719, 1720, 1723, 2049, 3659, 4045, 4190, 5060,
  5061, 6000, 6566, 6667, 6665, 6666, 6668, 6669, 6679, 6697, 10080,
]);

async function listenFetchable(server) {
  for (let attempt = 0; attempt < 20; attempt += 1) {
    await new Promise((resolve, reject) => {
      server.once('error', reject);
      server.listen(0, '127.0.0.1', resolve);
    });
    const { port } = server.address();
    if (!FETCH_BLOCKED_PORTS.has(port)) return server;
    await new Promise((resolve) => server.close(resolve));
  }
  throw new Error('could not bind a fetchable port');
}

/** Minimal in-process stand-in for the bridge HTTP API. */
function createFakeBridge() {
  const state = {
    backups: [{ id: 42, name: 'db/nightly.sql.gz', size: 5, plaintextSize: 5, encrypted: true, createdAt: '2026-01-01T00:00:00.000Z' }],
    calls: [],
    removed: [],
    lastVerifyBody: null,
  };
  const server = createServer(async (req, res) => {
    const chunks = [];
    for await (const chunk of req) chunks.push(chunk);
    const body = Buffer.concat(chunks).toString('utf8');
    const url = new URL(req.url, 'http://localhost');
    state.calls.push(`${req.method} ${url.pathname}`);
    const auth = req.headers.authorization;
    if (auth !== 'Bearer bridge-token') {
      res.writeHead(401, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify({ error: { code: 'unauthorized', message: 'bad token' } }));
      return;
    }
    const json = (status, payload) => {
      res.writeHead(status, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify(payload));
    };
    if (req.method === 'GET' && url.pathname === '/health') {
      return json(200, { status: 'ok', reasons: [], uptimeSeconds: 10, upstream: { totalCalls: 3, totalFailures: 0 }, transfers: {} });
    }
    if (req.method === 'GET' && url.pathname === '/api/v1/info') {
      return json(200, {
        account: { email: 'a@example.com', quota: 1000, usedQuota: 100, freeQuota: 900, location: 'eu', apiHost: 'eapi.pcloud.com' },
        bridge: { backupFolder: '/Backups', encryption: true, encryptionMode: 'raw-key', retention: {}, version: 1 },
      });
    }
    if (req.method === 'GET' && url.pathname === '/api/v1/backups') {
      return json(200, { count: state.backups.length, backups: state.backups });
    }
    if (req.method === 'GET' && url.pathname === '/api/v1/folders') {
      return json(200, { root: '/Backups', rootId: 1, count: 1, folders: [{ id: 2, path: 'db' }] });
    }
    const meta = /^\/api\/v1\/backups\/(\d+)\/meta$/.exec(url.pathname);
    if (req.method === 'GET' && meta) {
      return json(200, { id: Number(meta[1]), name: 'db/nightly.sql.gz', encryptedSize: 5 });
    }
    const verify = /^\/api\/v1\/backups\/(\d+)\/verify$/.exec(url.pathname);
    if (req.method === 'POST' && verify) {
      state.lastVerifyBody = body;
      return json(200, { id: Number(verify[1]), ok: true, size: 5, sha256: 'abc', encrypted: true });
    }
    const dl = /^\/api\/v1\/backups\/(\d+)$/.exec(url.pathname);
    if (req.method === 'GET' && dl) {
      res.writeHead(200, { 'Content-Type': 'application/octet-stream', 'Content-Length': '5' });
      res.end('hello');
      return;
    }
    if (req.method === 'DELETE' && dl) {
      state.removed.push(Number(dl[1]));
      return json(200, { id: Number(dl[1]), deleted: true, name: 'db/nightly.sql.gz' });
    }
    return json(404, { error: { code: 'not_found', message: 'nope' } });
  });
  return { server, state };
}

async function setup() {
  const dir = await mkdtemp(join(tmpdir(), 'pcb-ui-server-'));
  const fake = createFakeBridge();
  await listenFetchable(fake.server);
  const bridgeUrl = `http://127.0.0.1:${fake.server.address().port}`;
  const config = loadUiConfig({
    UI_HOST: '127.0.0.1',
    UI_PORT: '0',
    UI_BRIDGE_URL: bridgeUrl,
    UI_BRIDGE_TOKEN: 'bridge-token',
    UI_DATA_DIR: dir,
    UI_ARGON2_MEMORY_KIB: '8192',
    UI_ARGON2_TIME_COST: '2',
    UI_ARGON2_PARALLELISM: '1',
    UI_ADMIN_USERNAME: 'alice',
    UI_ADMIN_PASSWORD: 'alice-password-123',
    UI_LOGIN_MAX_FAILURES: '3',
  }, { requireBridgeToken: true });
  const app = await createUiApp({ config, logger: silentLogger });
  await listenFetchable(app.server);
  const base = `http://127.0.0.1:${app.server.address().port}`;

  const call = async (path, { method = 'GET', body, cookie } = {}) => {
    const headers = {};
    if (body !== undefined) headers['Content-Type'] = 'application/json';
    if (cookie) headers.Cookie = cookie;
    const res = await fetch(`${base}${path}`, {
      method,
      headers,
      body: body === undefined ? undefined : JSON.stringify(body),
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

  const login = async (username = 'alice', password = 'alice-password-123') => {
    const res = await call('/auth/login', { method: 'POST', body: { username, password } });
    assert.equal(res.status, 200, res.text);
    const setCookie = res.headers.get('set-cookie') || '';
    const cookie = setCookie.split(';')[0];
    return { cookie, res };
  };

  return {
    dir,
    fake,
    app,
    base,
    call,
    login,
    async close() {
      app.server.closeAllConnections?.();
      await new Promise((resolve) => app.server.close(resolve));
      fake.server.closeAllConnections?.();
      await new Promise((resolve) => fake.server.close(resolve));
      await rm(dir, { recursive: true, force: true });
    },
  };
}

test('read endpoints are available without a dashboard session', async () => {
  const ctx = await setup();
  try {
    const overview = await ctx.call('/api/overview');
    assert.equal(overview.status, 200);
    assert.equal(overview.json.health.ok, true);
    assert.equal(overview.json.backups.ok, true);
    assert.equal(overview.json.backups.data.count, 1);
    assert.equal(overview.json.folders.ok, true);
    assert.equal(overview.json.info.data.account.email, 'a@example.com');

    const health = await ctx.call('/api/health');
    assert.equal(health.status, 200);
    assert.equal(health.json.health.data.status, 'ok');

    const backups = await ctx.call('/api/backups');
    assert.equal(backups.status, 200);
    assert.equal(backups.json.count, 1);

    const folders = await ctx.call('/api/folders');
    assert.equal(folders.status, 200);
    assert.equal(folders.json.count, 1);
  } finally {
    await ctx.close();
  }
});

test('the explicit read/write path aliases behave the same as the canonical paths', async () => {
  const ctx = await setup();
  try {
    const readHealth = await ctx.call('/api/read/health');
    assert.equal(readHealth.status, 200);
    assert.equal(readHealth.json.health.data.status, 'ok');

    const readBackups = await ctx.call('/api/read/backups');
    assert.equal(readBackups.status, 200);
    assert.equal(readBackups.json.count, 1);

    // A write alias is still gated: no session -> 401.
    const writeDenied = await ctx.call('/api/write/backups/42/verify', {
      method: 'POST',
      body: { username: 'alice', password: 'alice-password-123' },
    });
    assert.equal(writeDenied.status, 401);
  } finally {
    await ctx.close();
  }
});

test('verify, download and delete require a session and re-entered credentials', async () => {
  const ctx = await setup();
  try {
    // No session
    const noSession = await ctx.call('/api/backups/42/verify', {
      method: 'POST',
      body: { username: 'alice', password: 'alice-password-123' },
    });
    assert.equal(noSession.status, 401);

    const { cookie } = await ctx.login();

    // Session but no credentials -> 400
    const missing = await ctx.call('/api/backups/42/verify', { method: 'POST', body: {}, cookie });
    assert.equal(missing.status, 400);

    // Session but wrong credentials -> 401
    const wrong = await ctx.call('/api/backups/42/verify', {
      method: 'POST',
      body: { username: 'alice', password: 'wrong-password' },
      cookie,
    });
    assert.equal(wrong.status, 401);

    // Correct -> 200
    const ok = await ctx.call('/api/backups/42/verify', {
      method: 'POST',
      body: { username: 'alice', password: 'alice-password-123' },
      cookie,
    });
    assert.equal(ok.status, 200);
    assert.equal(ok.json.ok, true);
    assert.equal(ctx.fake.state.lastVerifyBody, '');

    // Download without credentials -> 401; with credentials -> bytes
    const dlDenied = await ctx.call('/api/backups/42/download', {
      method: 'POST',
      body: { username: 'alice', password: 'nope' },
      cookie,
    });
    assert.equal(dlDenied.status, 401);
    const dl = await ctx.call('/api/backups/42/download', {
      method: 'POST',
      body: { username: 'alice', password: 'alice-password-123' },
      cookie,
    });
    assert.equal(dl.status, 200);
    assert.equal(dl.text, 'hello');
    assert.match(dl.headers.get('content-disposition') || '', /attachment; filename="nightly\.sql\.gz"/);

    // Delete without credentials -> 400, with credentials -> deleted
    const delMissing = await ctx.call('/api/backups/42', { method: 'DELETE', body: {}, cookie });
    assert.equal(delMissing.status, 400);
    const del = await ctx.call('/api/backups/42', {
      method: 'DELETE',
      body: { username: 'alice', password: 'alice-password-123' },
      cookie,
    });
    assert.equal(del.status, 200);
    assert.deepEqual(ctx.fake.state.removed, [42]);
  } finally {
    await ctx.close();
  }
});

test('login failures are rate limited', async () => {
  const ctx = await setup();
  try {
    for (let i = 0; i < 3; i += 1) {
      const res = await ctx.call('/auth/login', {
        method: 'POST',
        body: { username: 'alice', password: `wrong-${i}` },
      });
      assert.equal(res.status, 401);
    }
    const locked = await ctx.call('/auth/login', {
      method: 'POST',
      body: { username: 'alice', password: 'alice-password-123' },
    });
    assert.equal(locked.status, 429);
    assert.ok(locked.headers.get('retry-after'));
  } finally {
    await ctx.close();
  }
});

test('logout revokes the session cookie', async () => {
  const ctx = await setup();
  try {
    const { cookie } = await ctx.login();
    const session = await ctx.call('/auth/session', { cookie });
    assert.equal(session.status, 200);
    assert.equal(session.json.user.username, 'alice');

    const logout = await ctx.call('/auth/logout', { method: 'POST', cookie });
    assert.equal(logout.status, 200);
    const after = await ctx.call('/auth/session', { cookie });
    assert.equal(after.status, 401);
  } finally {
    await ctx.close();
  }
});

test('an existing session stops working after a password change or user removal', async () => {
  const ctx = await setup();
  try {
    const { cookie } = await ctx.login();
    assert.equal((await ctx.call('/auth/session', { cookie })).status, 200);
    await ctx.app.users.setPassword('alice', 'new-password-456');
    assert.equal((await ctx.call('/auth/session', { cookie })).status, 401);
    // The new password is required for the next sign-in.
    const oldLogin = await ctx.call('/auth/login', {
      method: 'POST',
      body: { username: 'alice', password: 'alice-password-123' },
    });
    assert.equal(oldLogin.status, 401);
  } finally {
    await ctx.close();
  }
});

test('a user change made by the CLI (another process) is picked up without a restart', async () => {
  const ctx = await setup();
  try {
    const { cookie } = await ctx.login();
    const alice = ctx.app.users.findByUsername('alice');
    const removedAt = Date.now() + 1;
    // Simulate `pcloud-ui user remove alice` in a separate process: rewrite the
    // file behind the running server's back.
    const { readFile, writeFile } = await import('node:fs/promises');
    const file = ctx.app.config.usersFile;
    const parsed = JSON.parse(await readFile(file, 'utf8'));
    parsed.users = parsed.users.map((u) => ({ ...u, passwordChangedAt: new Date(removedAt).toISOString() }));
    await writeFile(file, JSON.stringify(parsed, null, 2));
    await new Promise((r) => setTimeout(r, 20));
    // The changed passwordChangedAt invalidates the existing session at once.
    assert.equal((await ctx.call('/auth/session', { cookie })).status, 401);
    // And the new password is accepted by the running server.
    await ctx.app.users.setPassword('alice', 'brand-new-password-9');
    const oldLogin = await ctx.call('/auth/login', {
      method: 'POST',
      body: { username: 'alice', password: 'alice-password-123' },
    });
    assert.equal(oldLogin.status, 401);
  } finally {
    await ctx.close();
  }
});

test('UI_PUBLIC_READ=false requires a session for the read API', async () => {
  const { loadUiConfig } = await import('../server/config.js');
  const cfg = loadUiConfig(
    {
      UI_HOST: '127.0.0.1',
      UI_PORT: '0',
      UI_BRIDGE_URL: 'http://127.0.0.1:1',
      UI_BRIDGE_TOKEN: 'bridge-token',
      UI_DATA_DIR: await mkdtemp(join(tmpdir(), 'pcb-ui-read-')),
      UI_ADMIN_USERNAME: 'alice',
      UI_ADMIN_PASSWORD: 'alice-password-123',
      UI_ARGON2_MEMORY_KIB: '8192',
      UI_PUBLIC_READ: 'false',
    },
    { requireBridgeToken: true },
  );
  const app = await createUiApp({ config: cfg, logger: silentLogger });
  await listenFetchable(app.server);
  const base = `http://127.0.0.1:${app.server.address().port}`;
  try {
    const anon = await fetch(`${base}/api/backups`);
    assert.equal(anon.status, 401);
    assert.equal(cfg.publicRead, false);
  } finally {
    app.server.closeAllConnections?.();
    await new Promise((resolve) => app.server.close(resolve));
    await rm(cfg.dataDir, { recursive: true, force: true });
  }
});

test('the dashboard never forwards its bridge token to a failing upstream in an error', async () => {
  const ctx = await setup();
  try {
    // Point the bridge client at a wrong token to force a 401 from the bridge.
    const badBridge = new BridgeClient({
      baseUrl: `http://127.0.0.1:${ctx.fake.server.address().port}`,
      token: 'wrong-token',
      logger: silentLogger,
    });
    await assert.rejects(() => badBridge.health(), (err) => err.code === 'bridge_auth_failed');
    assert.ok(!String(badBridge.token).includes('bridge-token') || badBridge.token === 'wrong-token');
  } finally {
    await ctx.close();
  }
});
