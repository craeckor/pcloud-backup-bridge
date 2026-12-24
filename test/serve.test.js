import test from 'node:test';
import assert from 'node:assert/strict';
import { spawn } from 'node:child_process';
import { randomBytes } from 'node:crypto';
import { MockPCloud } from './mock-pcloud.js';

const ROOT = new URL('..', import.meta.url).pathname.replace(/^\/([A-Za-z]:)/, '$1');

/**
 * Boots the real `serve` command as a child process against the mock pCloud
 * and exercises it over HTTP, exactly like a backup server would.
 */
test('serve: full lifecycle over HTTP', async () => {
  const mock = await new MockPCloud().listen();
  const port = 18000 + Math.floor(Math.random() * 1000);
  const token = 'e2e-bridge-token';
  const key = randomBytes(32).toString('base64');

  const child = spawn(process.execPath, ['bin/pcloud-backup.js', 'serve'], {
    cwd: ROOT,
    env: {
      PATH: process.env.PATH,
      SystemRoot: process.env.SystemRoot,
      TEMP: process.env.TEMP,
      TMP: process.env.TMP,
      PCLOUD_API_HOST: `http://${mock.host}`,
      PCLOUD_AUTH: 'test-token',
      PCLOUD_BACKUP_FOLDER: '/Backups',
      PCLOUD_ENCRYPTION_KEY: key,
      BRIDGE_HOST: '127.0.0.1',
      BRIDGE_PORT: String(port),
      BRIDGE_API_TOKEN: token,
      PCB_LOG_LEVEL: 'error',
    },
    stdio: ['ignore', 'pipe', 'pipe'],
  });

  let stderr = '';
  child.stderr.on('data', (d) => {
    stderr += d;
  });

  const base = `http://127.0.0.1:${port}`;
  const auth = { Authorization: `Bearer ${token}` };

  try {
    // Wait for readiness.
    let ready = false;
    for (let i = 0; i < 100; i += 1) {
      try {
        const res = await fetch(`${base}/health`);
        if (res.ok) {
          ready = true;
          break;
        }
      } catch {
        /* not up yet */
      }
      await new Promise((r) => setTimeout(r, 100));
    }
    assert.ok(ready, `server did not start: ${stderr}`);

    const health = await (await fetch(`${base}/health`)).json();
    assert.equal(health.status, 'ok');
    assert.equal(health.encryption, true);

    // Unauthenticated access is refused.
    assert.equal((await fetch(`${base}/api/v1/backups`)).status, 401);

    const payload = randomBytes(256 * 1024);
    const up = await fetch(`${base}/api/v1/backups?name=db%2Fnightly.bin&source=db-01`, {
      method: 'PUT',
      headers: { ...auth, 'Content-Type': 'application/octet-stream' },
      body: payload,
    });
    assert.equal(up.status, 201);
    const uploaded = await up.json();
    assert.equal(uploaded.size, payload.length);

    const list = await (await fetch(`${base}/api/v1/backups`, { headers: auth })).json();
    assert.equal(list.count, 1);
    assert.equal(list.backups[0].name, 'db/nightly.bin');
    assert.equal(list.backups[0].plaintextSize, payload.length);
    assert.equal(list.backups[0].source, 'db-01');

    const dl = await fetch(`${base}/api/v1/backups/${uploaded.id}`, { headers: auth });
    assert.equal(dl.status, 200);
    const restored = Buffer.from(await dl.arrayBuffer());
    assert.ok(restored.equals(payload));

    const verify = await (
      await fetch(`${base}/api/v1/backups/${uploaded.id}/verify`, { method: 'POST', headers: auth })
    ).json();
    assert.equal(verify.ok, true);
    assert.equal(verify.sha256, uploaded.sha256);

    const info = await (await fetch(`${base}/api/v1/info`, { headers: auth })).json();
    assert.equal(info.account.email, 'test@example.com');
    assert.equal(info.bridge.backupFolder, '/Backups');

    const del = await fetch(`${base}/api/v1/backups/${uploaded.id}`, { method: 'DELETE', headers: auth });
    assert.equal(del.status, 200);

    const after = await (await fetch(`${base}/api/v1/backups`, { headers: auth })).json();
    assert.equal(after.count, 0);
  } finally {
    child.kill();
    await new Promise((resolve) => child.on('close', resolve));
    await mock.close();
  }
});

test('serve: a mounted env file is watched, encrypted in place and reloaded live', async () => {
  // The Docker deployment mounts the config directory and points PCB_ENV_FILE
  // at it instead of using `env_file:` (which is a one-shot injection).
  // Without a real file to watch, live reload and in-place encryption silently
  // do nothing; this pins the mount-based path end to end.
  const { mkdtempSync, writeFileSync, readFileSync, rmSync } = await import('node:fs');
  const { tmpdir } = await import('node:os');
  const { join } = await import('node:path');
  const { createEnvKeyFile } = await import('../src/env/vault.js');
  const mock = await new MockPCloud().listen();
  const dir = mkdtempSync(join(tmpdir(), 'pcb-serve-env-'));
  const envFile = join(dir, '.env');
  const port = 20000 + Math.floor(Math.random() * 1000);
  const key = randomBytes(32).toString('base64');
  writeFileSync(
    envFile,
    [
      `PCLOUD_API_HOST=http://${mock.host}`,
      'PCLOUD_AUTH=test-token',
      'PCLOUD_BACKUP_FOLDER=/Backups',
      `PCLOUD_ENCRYPTION_KEY=${key}`,
      'BRIDGE_HOST=127.0.0.1',
      `BRIDGE_PORT=${port}`,
      'BRIDGE_API_TOKEN=first-token',
      '',
    ].join('\n'),
  );
  createEnvKeyFile({ envFile });

  const child = spawn(process.execPath, ['bin/pcloud-backup.js', 'serve'], {
    cwd: ROOT,
    env: {
      PATH: process.env.PATH,
      SystemRoot: process.env.SystemRoot,
      TEMP: process.env.TEMP,
      TMP: process.env.TMP,
      PCB_ENV_FILE: envFile,
      PCB_LOG_LEVEL: 'error',
    },
    stdio: ['ignore', 'pipe', 'pipe'],
  });
  let stderr = '';
  child.stderr.on('data', (d) => {
    stderr += d;
  });
  const base = `http://127.0.0.1:${port}`;

  try {
    let ready = false;
    for (let i = 0; i < 100; i += 1) {
      try {
        if ((await fetch(`${base}/health`)).ok) {
          ready = true;
          break;
        }
      } catch {
        /* not up yet */
      }
      await new Promise((r) => setTimeout(r, 100));
    }
    assert.ok(ready, `server did not start: ${stderr}`);

    const first = await fetch(`${base}/api/v1/backups`, { headers: { Authorization: 'Bearer first-token' } });
    assert.equal(first.status, 200);
    // serve encrypts plaintext values in place when .env.key sits next to the file.
    assert.match(readFileSync(envFile, 'utf8'), /PCLOUD_AUTH=enc:v1:/);

    // Overwrite the token with plaintext, like an operator editing the mounted
    // file: it must be re-encrypted and take effect without a restart.
    const edited = readFileSync(envFile, 'utf8').replace(/^BRIDGE_API_TOKEN=.*$/m, 'BRIDGE_API_TOKEN=second-token');
    writeFileSync(envFile, edited);
    let rotated = false;
    for (let i = 0; i < 60; i += 1) {
      const res = await fetch(`${base}/api/v1/backups`, { headers: { Authorization: 'Bearer second-token' } });
      if (res.status === 200) {
        rotated = true;
        break;
      }
      await new Promise((r) => setTimeout(r, 100));
    }
    assert.ok(rotated, `the rotated token must take effect live: ${stderr}`);
    assert.equal(
      (await fetch(`${base}/api/v1/backups`, { headers: { Authorization: 'Bearer first-token' } })).status,
      401,
    );
    assert.match(readFileSync(envFile, 'utf8'), /BRIDGE_API_TOKEN=enc:v1:/);
  } finally {
    child.kill();
    await new Promise((resolve) => child.on('close', resolve));
    await mock.close();
    rmSync(dir, { recursive: true, force: true });
  }
});

test('serve: graceful shutdown on SIGTERM', async (t) => {
  if (process.platform === 'win32') {
    // Windows has no real SIGTERM: child.kill() force-terminates the process,
    // so the graceful path cannot be observed from a parent process.
    t.skip('SIGTERM is not deliverable to child processes on Windows');
    return;
  }

  const mock = await new MockPCloud().listen();
  const port = 19000 + Math.floor(Math.random() * 1000);

  const child = spawn(process.execPath, ['bin/pcloud-backup.js', 'serve'], {
    cwd: ROOT,
    env: {
      PATH: process.env.PATH,
      SystemRoot: process.env.SystemRoot,
      TEMP: process.env.TEMP,
      TMP: process.env.TMP,
      PCLOUD_API_HOST: `http://${mock.host}`,
      PCLOUD_AUTH: 'test-token',
      BRIDGE_PORT: String(port),
      BRIDGE_API_TOKEN: 'tok',
      PCB_LOG_LEVEL: 'error',
    },
    stdio: ['ignore', 'pipe', 'pipe'],
  });

  try {
    let ready = false;
    for (let i = 0; i < 100; i += 1) {
      try {
        if ((await fetch(`http://127.0.0.1:${port}/health`)).ok) {
          ready = true;
          break;
        }
      } catch {
        /* not up yet */
      }
      await new Promise((r) => setTimeout(r, 100));
    }
    assert.ok(ready);

    child.kill('SIGTERM');
    const code = await new Promise((resolve) => child.on('close', resolve));
    assert.equal(code, 0);
  } finally {
    if (!child.killed) child.kill();
    await mock.close();
  }
});
