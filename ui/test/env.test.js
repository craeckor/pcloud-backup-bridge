import test from 'node:test';
import assert from 'node:assert/strict';
import { mkdtemp, readFile, rm, stat, utimes, writeFile } from 'node:fs/promises';
import { hostname, tmpdir } from 'node:os';
import { join } from 'node:path';
import { loadUiEnv } from '../server/env/loader.js';
import {
  createEnvKeyFile,
  encryptEnvText,
  hasEncryptedValues,
  isEncryptedEnvValue,
  withEnvFileLock,
  withEnvFileLockSync,
} from '../server/env/vault.js';
import { parseDotEnv } from '../server/env/parse.js';
import { encryptEnvValue, decryptEnvValue } from '../server/env/crypto.js';

test('enc:v1: values round-trip and the env loader decrypts them', async () => {
  const dir = await mkdtemp(join(tmpdir(), 'pcb-ui-env-'));
  try {
    const envFile = join(dir, '.env');
    const keyFile = join(dir, '.env.key');
    const pair = createEnvKeyFile({ envFile, keyFile });
    const token = encryptEnvValue('correct horse battery staple', pair.publicKey);
    assert.ok(isEncryptedEnvValue(token));
    assert.equal(decryptEnvValue(token, pair.privateKey), 'correct horse battery staple');

    const text = [
      'UI_PORT=8789',
      `UI_ADMIN_PASSWORD=${token}`,
      'UI_HOST=127.0.0.1',
      '',
    ].join('\n');
    await writeFile(envFile, text, 'utf8');
    const env = {};
    const result = loadUiEnv({ file: envFile, keyFile, env });
    assert.equal(result.loaded, true);
    assert.equal(env.UI_PORT, '8789');
    assert.equal(env.UI_ADMIN_PASSWORD, 'correct horse battery staple');
    assert.equal(env.UI_HOST, '127.0.0.1');
  } finally {
    await rm(dir, { recursive: true, force: true });
  }
});

test('a real environment variable wins over the env file, and plaintext is untouched', async () => {
  const dir = await mkdtemp(join(tmpdir(), 'pcb-ui-env-'));
  try {
    const envFile = join(dir, '.env');
    await writeFile(envFile, 'UI_PORT=9000\nBRIDGE_API_TOKEN=from-file\n', 'utf8');
    const env = { UI_PORT: '7000' };
    loadUiEnv({ file: envFile, env });
    assert.equal(env.UI_PORT, '7000');
    assert.equal(env.BRIDGE_API_TOKEN, 'from-file');
  } finally {
    await rm(dir, { recursive: true, force: true });
  }
});

test('the shared env file lock serialises writers and reclaims a stale lock', async () => {
  const dir = await mkdtemp(join(tmpdir(), 'pcb-ui-env-lock-'));
  try {
    const file = join(dir, '.env');
    await writeFile(file, 'UI_PORT=8788\n', 'utf8');
    const lockPath = `${file}.lock`;

    let ran = false;
    await withEnvFileLock(file, () => {
      ran = true;
    });
    assert.equal(ran, true);
    await assert.rejects(() => readFile(lockPath), { code: 'ENOENT' });

    // A lock left by a dead process on this host is reclaimed immediately.
    await writeFile(lockPath, `${hostname()}\n999999\n${new Date().toISOString()}\n`, 'utf8');
    withEnvFileLockSync(file, () => {});
    await assert.rejects(() => readFile(lockPath), { code: 'ENOENT' });

    // An aged lock from another container is reclaimed after staleMs.
    await writeFile(lockPath, 'other-container\n1\n', 'utf8');
    const old = new Date(Date.now() - 60_000);
    await utimes(lockPath, old, old);
    assert.ok((await stat(lockPath)).mtimeMs < Date.now() - 30_000);
    await withEnvFileLock(file, () => {});
    await assert.rejects(() => readFile(lockPath), { code: 'ENOENT' });
  } finally {
    await rm(dir, { recursive: true, force: true });
  }
});

test('encryptEnvText converts plaintext assignments in place-style and leaves keys alone', async () => {
  const dir = await mkdtemp(join(tmpdir(), 'pcb-ui-env-'));
  try {
    const pair = createEnvKeyFile({ envFile: join(dir, '.env'), keyFile: join(dir, '.env.key') });
    const text = '# comment\nUI_ADMIN_PASSWORD=plaintext-secret\nPCB_ENV_PUBLIC_KEY=keep-me\nEMPTY=\n';
    const { text: encrypted, changed } = encryptEnvText(text, pair.publicKey);
    assert.equal(changed, true);
    assert.ok(hasEncryptedValues(encrypted));
    const values = parseDotEnv(encrypted);
    assert.equal(values.UI_ADMIN_PASSWORD.startsWith('enc:v1:'), true);
    assert.equal(values.PCB_ENV_PUBLIC_KEY, 'keep-me');
    assert.equal(values.EMPTY, '');
    const fileText = await readFile(join(dir, '.env.key'), 'utf8');
    assert.match(fileText, /PCB_ENV_PRIVATE_KEY=/);
  } finally {
    await rm(dir, { recursive: true, force: true });
  }
});
