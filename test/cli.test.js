import test from 'node:test';
import assert from 'node:assert/strict';
import { randomBytes } from 'node:crypto';
import { existsSync } from 'node:fs';
import { join } from 'node:path';
import { startCliHarness } from './cli-harness.js';

test('CLI: env keygen/encrypt/show/decrypt round-trip in a scratch dir', async () => {
  const { mkdtempSync, writeFileSync, rmSync, readFileSync } = await import('node:fs');
  const { tmpdir } = await import('node:os');
  const { spawn } = await import('node:child_process');
  const dir = mkdtempSync(join(tmpdir(), 'pcb-cli-env-'));
  const script = new URL('../bin/pcloud-backup.js', import.meta.url).pathname.replace(/^\/([A-Za-z]:)/, '$1');
  const run = (args) =>
    new Promise((resolve) => {
      const child = spawn(process.execPath, [script, ...args], {
        cwd: dir,
        env: { PATH: process.env.PATH, SystemRoot: process.env.SystemRoot },
      });
      let stdout = '';
      let stderr = '';
      child.stdout.on('data', (d) => (stdout += d));
      child.stderr.on('data', (d) => (stderr += d));
      child.on('close', (code) => resolve({ code, stdout, stderr }));
    });

  try {
    writeFileSync(join(dir, '.env'), 'PCLOUD_AUTH=secret-value\nEMPTY=\n');
    assert.equal((await run(['env', 'keygen'])).code, 0);

    const encrypted = await run(['env', 'encrypt', '--in-place']);
    assert.equal(encrypted.code, 0, encrypted.stderr);
    const onDisk = readFileSync(join(dir, '.env'), 'utf8');
    assert.match(onDisk, /PCLOUD_AUTH=enc:v1:/);
    assert.doesNotMatch(onDisk, /secret-value/);

    const shown = await run(['env', 'show', '--json']);
    assert.equal(shown.code, 0, shown.stderr);
    assert.equal(JSON.parse(shown.stdout).values.PCLOUD_AUTH, 'secret-value');

    const decrypted = await run(['env', 'decrypt']);
    assert.equal(decrypted.code, 0, decrypted.stderr);
    assert.match(decrypted.stdout, /PCLOUD_AUTH=secret-value/);

    const status = await run(['env', 'status', '--json']);
    assert.equal(status.code, 0, status.stderr);
    assert.equal(JSON.parse(status.stdout).encrypted, 1);

    const exported = await run(['env', 'export-key', '--public', '--json']);
    assert.equal(exported.code, 0, exported.stderr);
    assert.match(JSON.parse(exported.stdout).value, /^[A-Za-z0-9_-]{40,}$/);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test('CLI: PCB_ENV_FILE selects the env file for env subcommands', async () => {
  const { mkdtempSync, writeFileSync, rmSync, readFileSync, existsSync } = await import('node:fs');
  const { tmpdir } = await import('node:os');
  const { spawn } = await import('node:child_process');
  const dir = mkdtempSync(join(tmpdir(), 'pcb-cli-envfile-'));
  const script = new URL('../bin/pcloud-backup.js', import.meta.url).pathname.replace(/^\/([A-Za-z]:)/, '$1');
  const file = join(dir, 'mounted.env');
  const run = (args) =>
    new Promise((resolve) => {
      const child = spawn(process.execPath, [script, ...args], {
        cwd: dir,
        env: { PATH: process.env.PATH, SystemRoot: process.env.SystemRoot, PCB_ENV_FILE: file },
      });
      let stdout = '';
      let stderr = '';
      child.stdout.on('data', (d) => (stdout += d));
      child.stderr.on('data', (d) => (stderr += d));
      child.on('close', (code) => resolve({ code, stdout, stderr }));
    });
  try {
    writeFileSync(file, 'PCLOUD_AUTH=from-mounted-file\n');
    assert.equal((await run(['env', 'keygen'])).code, 0);
    assert.ok(existsSync(join(dir, '.env.key')), 'the key file is created next to PCB_ENV_FILE');
    const encrypted = await run(['env', 'encrypt', '--in-place']);
    assert.equal(encrypted.code, 0, encrypted.stderr);
    assert.match(readFileSync(file, 'utf8'), /PCLOUD_AUTH=enc:v1:/);
    const shown = await run(['env', 'show', '--json']);
    assert.equal(shown.code, 0, shown.stderr);
    assert.equal(JSON.parse(shown.stdout).values.PCLOUD_AUTH, 'from-mounted-file');

    // An explicit --env still wins over PCB_ENV_FILE.
    const other = join(dir, 'other.env');
    writeFileSync(other, 'PCLOUD_AUTH=from-other-file\n');
    const otherShown = await run(['--env', other, 'env', 'show', '--json']);
    assert.equal(otherShown.code, 0, otherShown.stderr);
    assert.equal(JSON.parse(otherShown.stdout).values.PCLOUD_AUTH, 'from-other-file');
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test('CLI: env encrypt without --in-place writes the encrypted file to stdout', async () => {
  const { mkdtempSync, writeFileSync, rmSync, readFileSync } = await import('node:fs');
  const { tmpdir } = await import('node:os');
  const { spawn } = await import('node:child_process');
  const dir = mkdtempSync(join(tmpdir(), 'pcb-cli-encstdout-'));
  const script = new URL('../bin/pcloud-backup.js', import.meta.url).pathname.replace(/^\/([A-Za-z]:)/, '$1');
  const run = (args) =>
    new Promise((resolve) => {
      const child = spawn(process.execPath, [script, ...args], {
        cwd: dir,
        env: { PATH: process.env.PATH, SystemRoot: process.env.SystemRoot },
      });
      let stdout = '';
      let stderr = '';
      child.stdout.on('data', (d) => (stdout += d));
      child.stderr.on('data', (d) => (stderr += d));
      child.on('close', (code) => resolve({ code, stdout, stderr }));
    });
  try {
    writeFileSync(join(dir, '.env'), 'PCLOUD_AUTH=secret-value\n');
    assert.equal((await run(['env', 'keygen'])).code, 0);
    const result = await run(['env', 'encrypt']);
    assert.equal(result.code, 0, result.stderr);
    assert.match(result.stdout, /PCLOUD_AUTH=enc:v1:/);
    assert.doesNotMatch(result.stdout, /secret-value/);
    // The file itself is untouched without --in-place.
    assert.match(readFileSync(join(dir, '.env'), 'utf8'), /PCLOUD_AUTH=secret-value/);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test('CLI: an explicit --env path that does not exist is an error, not a silent fallback', async () => {
  const { startCliHarness } = await import('./cli-harness.js');
  const h = await startCliHarness();
  try {
    const res = await h.run(['--env', join(h.dir, 'missing.env'), 'list']);
    assert.notEqual(res.code, 0, 'missing --env file must fail');
    assert.match(res.stderr + res.stdout, /Cannot read env file/);
  } finally {
    await h.close();
  }
});

test('CLI: --overwrite=0/false/no/off all disable overwriting', async () => {
  const { startCliHarness } = await import('./cli-harness.js');
  const h = await startCliHarness();
  try {
    const file = join(h.dir, 'payload.bin');
    const { writeFileSync } = await import('node:fs');
    writeFileSync(file, 'data');
    const first = await h.run(['upload', file, '--name', 'ow/test.bin', '--json']);
    assert.equal(first.code, 0, first.stderr);
    for (const value of ['0', 'false', 'no', 'off']) {
      const res = await h.run(['upload', file, '--name', 'ow/test.bin', `--overwrite=${value}`, '--json']);
      assert.notEqual(res.code, 0, `--overwrite=${value} must reject an existing name`);
    }
  } finally {
    await h.close();
  }
});

test('CLI: env show never prints key variables', async () => {
  const { mkdtempSync, writeFileSync, rmSync } = await import('node:fs');
  const { tmpdir } = await import('node:os');
  const { spawn } = await import('node:child_process');
  const dir = mkdtempSync(join(tmpdir(), 'pcb-cli-show-'));
  const script = new URL('../bin/pcloud-backup.js', import.meta.url).pathname.replace(/^\/([A-Za-z]:)/, '$1');
  const run = (args) =>
    new Promise((resolve) => {
      const child = spawn(process.execPath, [script, ...args], {
        cwd: dir,
        env: { PATH: process.env.PATH, SystemRoot: process.env.SystemRoot },
      });
      let stdout = '';
      let stderr = '';
      child.stdout.on('data', (d) => (stdout += d));
      child.stderr.on('data', (d) => (stderr += d));
      child.on('close', (code) => resolve({ code, stdout, stderr }));
    });
  try {
    const { generateEnvKey, encryptEnvValue } = await import('../src/env/crypto.js');
    const key = generateEnvKey();
    writeFileSync(
      join(dir, '.env'),
      [
        `PCB_ENV_PUBLIC_KEY=${key.publicKey}`,
        `PCB_ENV_PRIVATE_KEY=${key.privateKey}`,
        `PCLOUD_AUTH=${encryptEnvValue('top-secret', key.publicKey)}`,
      ].join('\n'),
    );
    const shown = await run(['env', 'show', '--json']);
    assert.equal(shown.code, 0, shown.stderr);
    const values = JSON.parse(shown.stdout).values;
    assert.equal(values.PCLOUD_AUTH, 'top-secret');
    assert.equal(values.PCB_ENV_PRIVATE_KEY, '<redacted>');
    assert.doesNotMatch(shown.stdout, new RegExp(key.privateKey.slice(0, 16)));
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test('CLI: env encrypt refuses to mint a key when ciphertext already exists', async () => {
  const { mkdtempSync, writeFileSync, rmSync } = await import('node:fs');
  const { tmpdir } = await import('node:os');
  const { spawn } = await import('node:child_process');
  const dir = mkdtempSync(join(tmpdir(), 'pcb-cli-mint-'));
  const script = new URL('../bin/pcloud-backup.js', import.meta.url).pathname.replace(/^\/([A-Za-z]:)/, '$1');
  const run = (args) =>
    new Promise((resolve) => {
      const child = spawn(process.execPath, [script, ...args], {
        cwd: dir,
        env: { PATH: process.env.PATH, SystemRoot: process.env.SystemRoot },
      });
      let stdout = '';
      let stderr = '';
      child.stdout.on('data', (d) => (stdout += d));
      child.stderr.on('data', (d) => (stderr += d));
      child.on('close', (code) => resolve({ code, stdout, stderr }));
    });
  try {
    const { generateEnvKey, encryptEnvValue } = await import('../src/env/crypto.js');
    const key = generateEnvKey();
    writeFileSync(join(dir, '.env'), `PCLOUD_AUTH=${encryptEnvValue('old', key.publicKey)}\nNEW=plain\n`);
    const res = await run(['env', 'encrypt', '--in-place']);
    assert.notEqual(res.code, 0, 'must not silently create a second key');
    assert.match(res.stderr, /no key was found/i);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test('CLI: keygen prints a 32 byte base64 key', async () => {
  const h = await startCliHarness();
  try {
    const res = await h.run(['keygen']);
    assert.equal(res.code, 0);
    const match = /PCLOUD_ENCRYPTION_KEY=(\S+)/.exec(res.stdout);
    assert.ok(match);
    assert.equal(Buffer.from(match[1], 'base64').length, 32);
  } finally {
    await h.close();
  }
});

test('CLI: info reports the account', async () => {
  const h = await startCliHarness();
  try {
    const res = await h.run(['info']);
    assert.equal(res.code, 0, res.stderr);
    assert.match(res.stdout, /test@example\.com/);
    assert.match(res.stdout, /raw-key/);
  } finally {
    await h.close();
  }
});

test('CLI: check validates connectivity', async () => {
  const h = await startCliHarness();
  try {
    const res = await h.run(['check']);
    assert.equal(res.code, 0, res.stderr);
    assert.match(res.stdout, /OK/);
  } finally {
    await h.close();
  }
});

test('CLI: upload, list, download, verify, delete', async () => {
  const h = await startCliHarness();
  try {
    const payload = randomBytes(120 * 1024);
    const src = await h.write('source.bin', payload);

    const up = await h.run(['upload', src, '--name', 'db/nightly.bin', '--source', 'db-01', '--json']);
    assert.equal(up.code, 0, up.stderr);
    const uploaded = JSON.parse(up.stdout);
    assert.equal(uploaded.name, 'db/nightly.bin');
    assert.equal(uploaded.size, payload.length);
    assert.equal(uploaded.encrypted, true);

    const list = await h.run(['list', '--json']);
    assert.equal(list.code, 0, list.stderr);
    const listed = JSON.parse(list.stdout);
    assert.equal(listed.count, 1);
    assert.equal(listed.backups[0].name, 'db/nightly.bin');
    assert.equal(listed.backups[0].source, 'db-01');

    const dest = `${h.dir}/restored.bin`;
    const dl = await h.run(['download', String(uploaded.id), dest, '--json']);
    assert.equal(dl.code, 0, dl.stderr);
    const restored = await h.read('restored.bin');
    assert.ok(restored.equals(payload));

    const verify = await h.run(['verify', String(uploaded.id), '--json']);
    assert.equal(verify.code, 0, verify.stderr);
    assert.equal(JSON.parse(verify.stdout).ok, true);

    const del = await h.run(['delete', String(uploaded.id), '--json']);
    assert.equal(del.code, 0, del.stderr);
    assert.equal(JSON.parse(del.stdout).deleted, true);

    const after = await h.run(['list', '--json']);
    assert.equal(JSON.parse(after.stdout).count, 0);
  } finally {
    await h.close();
  }
});

test('CLI: retention dry run then apply', async () => {
  const h = await startCliHarness();
  try {
    for (let i = 0; i < 4; i += 1) {
      const src = await h.write(`b${i}.bin`, Buffer.from(`payload-${i}`));
      const res = await h.run([
        'upload',
        src,
        '--name',
        `db/b-${i}.bin`,
        '--created-at',
        new Date(Date.UTC(2026, 0, i + 1)).toISOString(),
        '--json',
      ]);
      assert.equal(res.code, 0, res.stderr);
    }

    const dry = await h.run(['retention', '--keep-last', '1', '--dry-run', '--json']);
    assert.equal(dry.code, 0, dry.stderr);
    const dryJson = JSON.parse(dry.stdout);
    assert.equal(dryJson.remove.length, 3);
    assert.equal(dryJson.deleted.length, 0);

    const apply = await h.run(['retention', '--keep-last', '1', '--json']);
    assert.equal(apply.code, 0, apply.stderr);
    assert.equal(JSON.parse(apply.stdout).deleted.length, 3);

    const list = await h.run(['list', '--json']);
    const listed = JSON.parse(list.stdout);
    assert.equal(listed.count, 1);
    assert.equal(listed.backups[0].name, 'db/b-3.bin');
  } finally {
    await h.close();
  }
});

test('CLI: upload --prune keeps only the newest N in the same directory', async () => {
  const h = await startCliHarness();
  try {
    let last;
    for (let i = 0; i < 4; i += 1) {
      const src = await h.write(`p${i}.bin`, Buffer.from(`payload-${i}`));
      const res = await h.run([
        'upload',
        src,
        '--name',
        `db/p-${i}.bin`,
        '--created-at',
        new Date(Date.UTC(2026, 0, i + 1)).toISOString(),
        '--prune',
        '--keep-last',
        '2',
        '--json',
      ]);
      assert.equal(res.code, 0, res.stderr);
      last = JSON.parse(res.stdout);
    }

    // The JSON result reports what the prune removed.
    assert.equal(last.pruned.directory, 'db');
    assert.equal(last.pruned.keep, 2);
    assert.deepEqual(last.pruned.deleted.map((d) => d.name), ['db/p-1.bin']);

    const list = await h.run(['list', '--json']);
    const listed = JSON.parse(list.stdout);
    assert.equal(listed.count, 2);
    assert.deepEqual(
      listed.backups.map((b) => b.name).sort(),
      ['db/p-2.bin', 'db/p-3.bin'],
    );
  } finally {
    await h.close();
  }
});

test('CLI: upload --prune only touches its own directory', async () => {
  const h = await startCliHarness();
  try {
    const web = await h.write('w.bin', Buffer.from('web'));
    assert.equal((await h.run(['upload', web, '--name', 'web/w-0.bin', '--json'])).code, 0);

    for (let i = 0; i < 3; i += 1) {
      const src = await h.write(`d${i}.bin`, Buffer.from(`db-${i}`));
      const res = await h.run([
        'upload',
        src,
        '--name',
        `db/d-${i}.bin`,
        '--created-at',
        new Date(Date.UTC(2026, 0, i + 1)).toISOString(),
        '--prune',
        '--keep-last',
        '1',
        '--json',
      ]);
      assert.equal(res.code, 0, res.stderr);
    }

    const listed = JSON.parse((await h.run(['list', '--json'])).stdout);
    assert.deepEqual(
      listed.backups.map((b) => b.name).sort(),
      ['db/d-2.bin', 'web/w-0.bin'],
    );
  } finally {
    await h.close();
  }
});

test('CLI: upload --prune at the archive root only touches root-level backups', async () => {
  // `dir` is '' for a root-level upload. Passing that to applyRetention as a
  // prefix meant "the whole archive", so a root upload with --prune deleted
  // backups in unrelated subdirectories.
  const h = await startCliHarness();
  try {
    for (const [name, body] of [
      ['root-0.bin', 'r0'],
      ['db/db-0.bin', 'd0'],
      ['web/web-0.bin', 'w0'],
    ]) {
      const src = await h.write(name.replace(/\//g, '_'), Buffer.from(body));
      assert.equal(
        (await h.run(['upload', src, '--name', name, '--created-at', '2026-01-01T00:00:00Z', '--json'])).code,
        0,
      );
    }
    const src = await h.write('root-1.bin', Buffer.from('r1'));
    const res = await h.run([
      'upload', src, '--name', 'root-1.bin',
      '--created-at', '2026-01-02T00:00:00Z',
      '--prune', '--keep-last', '1', '--json',
    ]);
    assert.equal(res.code, 0, res.stderr);
    assert.deepEqual(JSON.parse(res.stdout).pruned.deleted.map((d) => d.name), ['root-0.bin']);

    const listed = JSON.parse((await h.run(['list', '--json'])).stdout);
    assert.deepEqual(
      listed.backups.map((b) => b.name).sort(),
      ['db/db-0.bin', 'root-1.bin', 'web/web-0.bin'],
    );
  } finally {
    await h.close();
  }
});

test('CLI: upload --prune falls back to BACKUP_KEEP_* env defaults', async () => {
  const h = await startCliHarness({ env: { BACKUP_KEEP_LAST: '2' } });
  try {
    for (let i = 0; i < 4; i += 1) {
      const src = await h.write(`e${i}.bin`, Buffer.from(`payload-${i}`));
      // No --keep-last here: the policy must come from the environment.
      const res = await h.run([
        'upload',
        src,
        '--name',
        `db/e-${i}.bin`,
        '--created-at',
        new Date(Date.UTC(2026, 0, i + 1)).toISOString(),
        '--prune',
        '--json',
      ]);
      assert.equal(res.code, 0, res.stderr);
    }

    const listed = JSON.parse((await h.run(['list', '--json'])).stdout);
    assert.equal(listed.count, 2);
    assert.deepEqual(
      listed.backups.map((b) => b.name).sort(),
      ['db/e-2.bin', 'db/e-3.bin'],
    );
  } finally {
    await h.close();
  }
});

test('CLI: an explicit --keep-last overrides BACKUP_KEEP_LAST', async () => {
  const h = await startCliHarness({ env: { BACKUP_KEEP_LAST: '5' } });
  try {
    for (let i = 0; i < 4; i += 1) {
      const src = await h.write(`o${i}.bin`, Buffer.from(`payload-${i}`));
      const res = await h.run([
        'upload',
        src,
        '--name',
        `db/o-${i}.bin`,
        '--created-at',
        new Date(Date.UTC(2026, 0, i + 1)).toISOString(),
        '--prune',
        '--keep-last',
        '1',
        '--json',
      ]);
      assert.equal(res.code, 0, res.stderr);
    }

    const listed = JSON.parse((await h.run(['list', '--json'])).stdout);
    assert.equal(listed.count, 1);
    assert.equal(listed.backups[0].name, 'db/o-3.bin');
  } finally {
    await h.close();
  }
});

test('CLI: upload --prune without a keep policy is rejected', async () => {
  const h = await startCliHarness();
  try {
    const src = await h.write('x.bin', Buffer.from('x'));
    const res = await h.run(['upload', src, '--name', 'db/x.bin', '--prune']);
    assert.notEqual(res.code, 0);
    assert.match(res.stderr, /--prune needs at least one --keep-/);
  } finally {
    await h.close();
  }
});

test('CLI: --key=value allows a value that starts with dashes', async () => {
  const h = await startCliHarness();
  try {
    const src = await h.write('weird.bin', Buffer.from('payload'));
    // Without --name=..., the value "--dashy" would be parsed as a flag.
    const res = await h.run(['upload', src, '--name=--dashy.bin', '--json']);
    assert.equal(res.code, 0, res.stderr);
    assert.equal(JSON.parse(res.stdout).name, '--dashy.bin');

    const listed = JSON.parse((await h.run(['list', '--json'])).stdout);
    assert.equal(listed.backups[0].name, '--dashy.bin');
  } finally {
    await h.close();
  }
});

test('CLI: a failed download does not leave a partial file behind', async () => {
  const h = await startCliHarness();
  try {
    const src = await h.write('ok.bin', Buffer.from('payload'));
    const up = JSON.parse((await h.run(['upload', src, '--name', 'db/ok.bin', '--json'])).stdout);

    // Delete it remotely, then try to download: the transfer must fail and must
    // not leave a truncated file that looks like a usable backup.
    assert.equal((await h.run(['delete', String(up.id), '--json'])).code, 0);
    const target = join(h.dir, 'restored.bin');
    const res = await h.run(['download', String(up.id), target]);
    assert.notEqual(res.code, 0);
    assert.equal(existsSync(target), false, 'no partial file may be left on a failed download');
    assert.equal(existsSync(`${target}.part`), false, 'no .part file may be left behind');
  } finally {
    await h.close();
  }
});

test('CLI: unencrypted mode stores plaintext', async () => {
  const h = await startCliHarness({ encryption: false });
  try {
    const payload = Buffer.from('plain text backup');
    const src = await h.write('plain.txt', payload);
    const up = await h.run(['upload', src, '--name', 'plain.txt', '--json']);
    assert.equal(up.code, 0, up.stderr);
    const uploaded = JSON.parse(up.stdout);
    assert.equal(uploaded.encrypted, false);

    const remote = h.mock.files.get(uploaded.id);
    assert.ok(remote.data.equals(payload));
  } finally {
    await h.close();
  }
});

test('CLI: missing credentials produce a clear error', async () => {
  const h = await startCliHarness();
  try {
    const { spawn } = await import('node:child_process');
    const { tmpdir } = await import('node:os');
    // Run outside the repo so a developer's own .env (which may hold real
    // credentials) cannot turn this into a live login attempt.
    const script = new URL('../bin/pcloud-backup.js', import.meta.url);
    const child = spawn(process.execPath, [script.pathname.replace(/^\/([A-Za-z]:)/, '$1'), 'info'], {
      cwd: tmpdir(),
      env: { PATH: process.env.PATH, SystemRoot: process.env.SystemRoot },
    });
    let stderr = '';
    child.stderr.on('data', (d) => {
      stderr += d;
    });
    const code = await new Promise((resolve) => child.on('close', resolve));
    assert.equal(code, 1);
    assert.match(stderr, /No pCloud credentials configured/);
  } finally {
    await h.close();
  }
});

test('CLI: login-password prints the token for a 2FA account', async () => {
  const secret = 'JBSWY3DPEHPK3PXP';
  const h = await startCliHarness({
    mockOptions: { tfaSecret: secret },
    env: {
      PCLOUD_AUTH: '',
      PCLOUD_USERNAME: 'user',
      PCLOUD_PASSWORD: 'pass',
      PCLOUD_TFA_SECRET: secret,
    },
  });
  try {
    const res = await h.run(['login-password', '--json']);
    assert.equal(res.code, 0, res.stderr);
    const payload = JSON.parse(res.stdout);
    assert.equal(payload.auth, 'test-token');
    assert.ok(h.mock.calls.some((c) => c.method === 'login'));
    assert.ok(h.mock.calls.some((c) => c.method === 'tfa_login'));
  } finally {
    await h.close();
  }
});

test('CLI: boolean flags do not swallow positional arguments', async () => {
  const h = await startCliHarness();
  try {
    const payload = Buffer.from('flag-order');
    const src = await h.write('flag-order.bin', payload);
    // `--json` before the path, and `--json` before the download arguments.
    const up = await h.run(['upload', '--json', src, '--name=db/flag-order.bin']);
    assert.equal(up.code, 0, up.stderr);
    const uploaded = JSON.parse(up.stdout);
    assert.equal(uploaded.name, 'db/flag-order.bin');

    const dest = join(h.dir, 'flag-order-restored.bin');
    const dl = await h.run(['download', '--json', String(uploaded.id), dest]);
    assert.equal(dl.code, 0, dl.stderr);
    assert.ok((await h.read('flag-order-restored.bin')).equals(payload));
  } finally {
    await h.close();
  }
});

test('CLI: a boolean flag given =false is not treated as enabled', async () => {
  const h = await startCliHarness();
  try {
    for (let i = 0; i < 3; i += 1) {
      const src = await h.write(`bf-${i}.bin`, Buffer.from(`bf-${i}`));
      assert.equal((await h.run(['upload', src, '--name', `db/bf-${i}.bin`, '--json'])).code, 0);
    }
    // --prune=false must NOT prune (it used to be a truthy string 'false').
    const src = await h.write('bf-new.bin', Buffer.from('new'));
    const up = await h.run([
      'upload', src, '--name', 'db/bf-new.bin',
      '--prune=false', '--keep-last=1', '--json',
    ]);
    assert.equal(up.code, 0, up.stderr);
    assert.equal(JSON.parse(up.stdout).pruned, undefined);
    const listed = JSON.parse((await h.run(['list', '--json'])).stdout);
    assert.equal(listed.backups.length, 4, 'nothing may be pruned when --prune=false');

    // --dry-run=false must actually apply retention.
    const dry = await h.run(['retention', '--keep-last', '1', '--dry-run=false', '--json']);
    assert.equal(dry.code, 0, dry.stderr);
    assert.equal(JSON.parse(dry.stdout).dryRun, false);
  } finally {
    await h.close();
  }
});

test('CLI: global options may appear before the command', async () => {
  const h = await startCliHarness();
  try {
    const src = await h.write('pre-flag.bin', Buffer.from('pre'));
    const up = await h.run(['upload', src, '--name=db/pre-flag.bin']);
    assert.equal(up.code, 0, up.stderr);
    const listed = await h.run(['--json', 'list']);
    assert.equal(listed.code, 0, listed.stderr);
    assert.equal(JSON.parse(listed.stdout).count, 1);
  } finally {
    await h.close();
  }
});

test('CLI: unknown command exits with code 2', async () => {
  const h = await startCliHarness();
  try {
    const res = await h.run(['bogus']);
    assert.equal(res.code, 2);
    assert.match(res.stderr, /Unknown command/);
  } finally {
    await h.close();
  }
});

test('CLI: help is printed without configuration', async () => {
  const h = await startCliHarness();
  try {
    const res = await h.run(['--help']);
    assert.equal(res.code, 0);
    assert.match(res.stdout, /pcloud-backup serve/);
  } finally {
    await h.close();
  }
});
