import test from 'node:test';
import assert from 'node:assert/strict';
import { mkdtempSync, readFileSync, rmSync, statSync, utimesSync, writeFileSync, existsSync } from 'node:fs';
import { hostname, tmpdir } from 'node:os';
import { join } from 'node:path';
import {
  decryptEnvValue,
  deriveEnvPublicKey,
  encryptEnvValue,
  ENV_VALUE_PREFIX,
  generateEnvKey,
  isEncryptedEnvValue,
} from '../src/env/crypto.js';
import {
  createEnvKeyFile,
  decryptEnvText,
  encryptEnvText,
  listPlaintextKeys,
  resolveEnvKey,
  withEnvFileLockSync,
  writeEnvKeyFile,
} from '../src/env/vault.js';
import { EnvManager, applyEnvValues } from '../src/env/manager.js';
import { parseDotEnv, parseEnvDocument, rewriteEnvText } from '../src/env/parse.js';
import { loadDotEnv } from '../src/config.js';

function tempDir() {
  return mkdtempSync(join(tmpdir(), 'pcb-env-'));
}

test('env values encrypt and decrypt with an X25519 key pair', () => {
  const { publicKey, privateKey } = generateEnvKey();
  assert.equal(deriveEnvPublicKey(privateKey), publicKey);

  for (const plaintext of ['secret', '', 'line1\nline2', 'ünïcode ✓', 'a'.repeat(4096)]) {
    const token = encryptEnvValue(plaintext, publicKey);
    if (plaintext === '') {
      assert.equal(token, '');
      continue;
    }
    assert.ok(token.startsWith(ENV_VALUE_PREFIX));
    assert.match(token, /^[\x21-\x7e]+$/, 'token must be printable ASCII');
    assert.equal(decryptEnvValue(token, privateKey), plaintext);
  }

  // Fresh ephemeral key per value: same plaintext must not produce the same token.
  const a = encryptEnvValue('same', publicKey);
  const b = encryptEnvValue('same', publicKey);
  assert.notEqual(a, b);
});

test('env ciphertext is authenticated and rejects the wrong key or tampering', () => {
  const first = generateEnvKey();
  const second = generateEnvKey();
  const token = encryptEnvValue('top secret', first.publicKey);

  assert.throws(() => decryptEnvValue(token, second.privateKey), /could not be decrypted/);
  // Flip one byte of the decoded ciphertext; the GCM tag must reject it.
  // (Flipping a trailing base64url character is not reliable: the last
  // character's low bits can be padding that the decoder discards, which
  // produced the same bytes and made this test flaky.)
  const payload = Buffer.from(token.slice(ENV_VALUE_PREFIX.length), 'base64url');
  payload[payload.length - 1] ^= 0x01;
  const flipped = `${ENV_VALUE_PREFIX}${payload.toString('base64url')}`;
  assert.throws(() => decryptEnvValue(flipped, first.privateKey), /could not be decrypted/);
  assert.throws(() => decryptEnvValue('not-encrypted', first.privateKey), /not an encrypted/);
});

test('encryptEnvText converts plaintext values and preserves structure', () => {
  const { publicKey, privateKey } = generateEnvKey();
  const input = [
    '# comment stays',
    'PCLOUD_AUTH=token-123',
    'export QUOTED="hello world"   # trailing note',
    'EMPTY=',
    'SPACED = padded ',
    '',
  ].join('\r\n');
  const { text, changed } = encryptEnvText(input, publicKey);
  assert.equal(changed, true);
  assert.ok(text.startsWith('# comment stays\r\n'));
  assert.match(text, /export QUOTED="?enc:v1:/);
  assert.match(text, /EMPTY=\r\n/);
  assert.match(text, /SPACED = enc:v1:/);

  const encryptedValues = parseDotEnv(text);
  assert.ok(isEncryptedEnvValue(encryptedValues.PCLOUD_AUTH));
  assert.equal(encryptedValues.EMPTY, '');
  assert.equal(decryptEnvValue(encryptedValues.PCLOUD_AUTH, privateKey), 'token-123');
  assert.equal(decryptEnvValue(encryptedValues.QUOTED, privateKey), 'hello world');
  assert.equal(decryptEnvValue(encryptedValues.SPACED, privateKey), 'padded');

  // Idempotent: an already-encrypted file is left byte-identical.
  const again = encryptEnvText(text, publicKey);
  assert.equal(again.changed, false);
  assert.equal(again.text, text);

  // Decryption round-trips the original values.
  const decrypted = decryptEnvText(text, privateKey);
  assert.deepEqual(parseDotEnv(decrypted), {
    PCLOUD_AUTH: 'token-123',
    QUOTED: 'hello world',
    EMPTY: '',
    SPACED: 'padded',
  });
});

test('listPlaintextKeys reports only plaintext, non-empty entries', () => {
  const { publicKey } = generateEnvKey();
  const text = 'A=plain\nB=\nC=enc:v1:abc\n# D=comment\nE="quoted"\n';
  assert.deepEqual(listPlaintextKeys(text), ['A', 'E']);
  void publicKey;
});

test('env key file creation, resolution and import/export round-trip', () => {
  const dir = tempDir();
  try {
    const envFile = join(dir, '.env');
    writeFileSync(envFile, 'A=1\n');
    const created = createEnvKeyFile({ envFile });
    assert.equal(created.path, join(dir, '.env.key'));
    assert.equal(created.publicKey, deriveEnvPublicKey(created.privateKey));
    const keyMode = readFileSync(created.path, 'utf8');
    assert.match(keyMode, /PCB_ENV_PRIVATE_KEY=/);

    const resolved = resolveEnvKey({ envFile, env: {} });
    assert.equal(resolved.privateKey, created.privateKey);
    assert.equal(resolved.publicKey, created.publicKey);
    assert.equal(resolved.keyFile, created.path);

    // Refuses to overwrite without force.
    assert.throws(() => createEnvKeyFile({ envFile }), /already exists/);

    // Explicit env values win over the file.
    const other = generateEnvKey();
    const fromEnv = resolveEnvKey({
      envFile,
      env: { PCB_ENV_PRIVATE_KEY: other.privateKey },
    });
    assert.equal(fromEnv.privateKey, other.privateKey);
    assert.equal(fromEnv.publicKey, other.publicKey);

    // Imported key pair is validated and written.
    const imported = writeEnvKeyFile({
      envFile,
      keyFile: join(dir, 'imported.key'),
      privateKey: other.privateKey,
    });
    assert.equal(imported.publicKey, other.publicKey);
    assert.equal(resolveEnvKey({ envFile, env: {}, keyFile: imported.path }).privateKey, other.privateKey);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test('a mismatched private/public key pair is rejected', () => {
  const dir = tempDir();
  try {
    const envFile = join(dir, '.env');
    writeFileSync(envFile, 'A=1\n');
    const first = generateEnvKey();
    const second = generateEnvKey();
    writeFileSync(
      join(dir, '.env.key'),
      `PCB_ENV_PUBLIC_KEY=${second.publicKey}\nPCB_ENV_PRIVATE_KEY=${first.privateKey}\n`,
    );
    assert.throws(() => resolveEnvKey({ envFile, env: {} }), /does not match/);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test('loadDotEnv decrypts encrypted values from a file', () => {
  const dir = tempDir();
  const env = {};
  const prevCwd = process.cwd();
  try {
    const keys = generateEnvKey();
    const envFile = join(dir, '.env');
    writeFileSync(envFile, `PCLOUD_AUTH=${encryptEnvValue('token-xyz', keys.publicKey)}\n`);
    writeFileSync(join(dir, '.env.key'), `PCB_ENV_PRIVATE_KEY=${keys.privateKey}\n`);

    process.chdir(dir);
    const result = loadDotEnv({ path: envFile, env });
    assert.equal(result.loaded, true);
    assert.deepEqual(result.encryptedKeys, ['PCLOUD_AUTH']);
    assert.equal(env.PCLOUD_AUTH, 'token-xyz');
  } finally {
    process.chdir(prevCwd);
    rmSync(dir, { recursive: true, force: true });
  }
});

test('an encrypted value with no key is a configuration error, not a raw ciphertext export', () => {
  const dir = tempDir();
  const env = {};
  const prevCwd = process.cwd();
  try {
    const keys = generateEnvKey();
    const envFile = join(dir, '.env');
    writeFileSync(envFile, `PCLOUD_AUTH=${encryptEnvValue('token-xyz', keys.publicKey)}\n`);
    process.chdir(dir);
    assert.throws(() => loadDotEnv({ path: envFile, env }), /no env key is available/);
    assert.equal(env.PCLOUD_AUTH, undefined);
  } finally {
    process.chdir(prevCwd);
    rmSync(dir, { recursive: true, force: true });
  }
});

test('applyEnvValues layers files while real env vars always win', () => {
  const env = { REAL: 'from-sh', EMPTY: '' };
  const managed = new Set();
  const fixed = new Set(['REAL']);
  const merged = new Map([
    ['REAL', 'from-file'],
    ['EMPTY', 'filled'],
    ['FILE_ONLY', 'yes'],
  ]);
  const first = applyEnvValues(merged, { env, managed, fixed });
  assert.equal(env.REAL, 'from-sh');
  assert.equal(env.EMPTY, 'filled');
  assert.equal(env.FILE_ONLY, 'yes');
  assert.deepEqual(first.applied.sort(), ['EMPTY', 'FILE_ONLY']);

  // Changing the file updates a managed value...
  applyEnvValues(new Map([['FILE_ONLY', 'changed']]), { env, managed, fixed });
  assert.equal(env.FILE_ONLY, 'changed');
  assert.equal(env.EMPTY, undefined, 'a key removed from the file is unset');
});

test('EnvManager encrypts plaintext values on load and on reload', async () => {
  const dir = tempDir();
  try {
    const file = join(dir, '.env');
    writeFileSync(file, 'A=one\nB=two\nEMPTY=\n');
    const keys = createEnvKeyFile({ envFile: file });
    const env = {};
    const manager = new EnvManager({
      path: file,
      env,
      watch: true,
      autoEncrypt: true,
      encryptPlaintext: true,
      debounceMs: 20,
    });
    const loaded = manager.load();
    assert.ok(loaded.keys.includes('A'));
    assert.equal(env.A, 'one');
    assert.equal(env.EMPTY, '');
    const text = readFileSync(file, 'utf8');
    assert.match(text, /A=enc:v1:/);
    assert.match(text, /B=enc:v1:/);
    assert.match(text, /EMPTY=\n/);
    assert.equal(decryptEnvValue(parseDotEnv(text).A, keys.privateKey), 'one');

    // A manual plaintext overwrite is encrypted in place and applied.
    writeFileSync(file, 'A=changed\nEMPTY=\n');
    const reloaded = manager.reload();
    assert.equal(env.A, 'changed');
    assert.equal(env.B, undefined, 'removed key must be unset');
    assert.match(readFileSync(file, 'utf8'), /A=enc:v1:/);
    assert.ok(reloaded.changed);

    // setValue encrypts and the next reload sees it.
    await manager.setValue('NEW_KEY', 'value with spaces');
    const afterSet = manager.reload();
    assert.equal(env.NEW_KEY, 'value with spaces');
    assert.ok(afterSet.applied.includes('NEW_KEY'));
    assert.ok(isEncryptedEnvValue(parseDotEnv(readFileSync(file, 'utf8')).NEW_KEY));

    manager.close();
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test('rotating a PCB_ENV_KEY_FILE key is picked up on reload, not served from cache', () => {
  const dir = tempDir();
  try {
    const envFile = join(dir, '.env');
    const keyFile = join(dir, 'custom.key');
    const first = generateEnvKey();
    const second = generateEnvKey();
    const writeKey = (key) =>
      writeFileSync(keyFile, `PCB_ENV_PUBLIC_KEY=${key.publicKey}\nPCB_ENV_PRIVATE_KEY=${key.privateKey}\n`);
    writeKey(first);
    writeFileSync(envFile, `PCLOUD_AUTH=${encryptEnvValue('one', first.publicKey)}\n`);
    const env = { PCB_ENV_KEY_FILE: keyFile };
    const manager = new EnvManager({ path: envFile, env, encryptPlaintext: false });
    manager.load();
    assert.equal(env.PCLOUD_AUTH, 'one');

    // Rotate the key file and re-encrypt the value under the new key.
    writeKey(second);
    writeFileSync(envFile, `PCLOUD_AUTH=${encryptEnvValue('two', second.publicKey)}\n`);
    manager.reload();
    assert.equal(env.PCLOUD_AUTH, 'two');
    manager.close();
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test('EnvManager reloads and invokes listeners when the watched file changes', async () => {
  const dir = tempDir();
  const prevCwd = process.cwd();
  try {
    const file = join(dir, '.env');
    writeFileSync(file, 'PCLOUD_AUTH=first\n');
    createEnvKeyFile({ envFile: file });
    const env = {};
    const manager = new EnvManager({
      path: file,
      env,
      watch: true,
      autoEncrypt: true,
      encryptPlaintext: true,
      debounceMs: 25,
    });
    manager.load();
    const changes = [];
    manager.onChange((payload) => changes.push(payload));
    manager.startWatching();

    // Write an encrypted value for a rotated credential, exactly like a user
    // editing the file by hand (with the encryptor's output).
    const keyText = readFileSync(join(dir, '.env.key'), 'utf8');
    const privateKey = keyText.match(/PCB_ENV_PRIVATE_KEY=(\S+)/)[1];
    const publicKey = deriveEnvPublicKey(privateKey);
    writeFileSync(file, `PCLOUD_AUTH=${encryptEnvValue('second', publicKey)}\n`);
    await new Promise((resolve) => setTimeout(resolve, 500));
    assert.equal(env.PCLOUD_AUTH, 'second');
    assert.ok(changes.length >= 1, 'listener must fire on a file change');

    manager.close();
    void prevCwd;
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test('parsed documents keep comments, export prefixes and spacing on rewrite', () => {
  const doc = parseEnvDocument('# top\n  export FOO="bar" # note\n\n');
  assert.equal(doc.eol, '\n');
  assert.equal(doc.trailingNewline, true);
  const foo = doc.lines.find((l) => l.kind === 'assignment');
  assert.equal(foo.exportPrefix.trim(), 'export');
  assert.equal(foo.key, 'FOO');
  assert.equal(foo.value, 'bar');
  assert.equal(foo.suffix, ' # note');

  const { text } = rewriteEnvText('# top\n  export FOO="bar" # note\n', (line) =>
    line.key === 'FOO' ? 'new' : null,
  );
  assert.equal(text, '# top\n  export FOO=new # note\n');
});

test('a quoted value with an attached comment is rewritten safely', () => {
  const { publicKey, privateKey } = generateEnvKey();
  const source = 'B="q v"#note\n';
  const { text } = encryptEnvText(source, publicKey);
  assert.match(text, /^B=enc:v1:[A-Za-z0-9_-]+ #note\n$/);
  assert.equal(decryptEnvText(text, privateKey), 'B="q v" #note\n');
  assert.equal(parseDotEnv(text).B.startsWith(ENV_VALUE_PREFIX), true);
});

test('a value containing $ is written single-quoted so Compose cannot interpolate it', () => {
  const { publicKey, privateKey } = generateEnvKey();
  const { text } = encryptEnvText('SECRET=plain\n', publicKey);
  const decrypted = decryptEnvText(text, privateKey);
  assert.equal(decrypted, 'SECRET=plain\n');

  // Round-trip a password that mixes shell/Compose metacharacters.
  const password = 't*XHo&#Jd!g@!RciVZ3$7h$E4Ydqst$Ye7#8fiR#8^okjdZC7Pq9M&b8qjT2DzkC';
  const { text: enc2 } = encryptEnvText(`PCLOUD_PASSWORD=${password}\n`, publicKey);
  const back = decryptEnvText(enc2, privateKey);
  assert.equal(back, `PCLOUD_PASSWORD='${password}'\n`);
  assert.equal(parseDotEnv(back).PCLOUD_PASSWORD, password);

  // A value with both `'` and `$` cannot be single-quoted (the parser has no
  // escape for `'`); it round-trips through the parser in double quotes.
  const tricky = "ab'c$def";
  const { text: enc3 } = encryptEnvText(`P=${tricky}\n`, publicKey);
  const back3 = decryptEnvText(enc3, privateKey);
  assert.equal(parseDotEnv(back3).P, tricky);
});

test('an explicit key file that does not exist does not fall back to another key', () => {
  const dir = tempDir();
  try {
    const envFile = join(dir, '.env');
    writeFileSync(envFile, 'A=1\n');
    createEnvKeyFile({ envFile }); // creates .env.key next to it
    // A typo in --key-file must not silently use .env.key instead.
    const missing = join(dir, 'typo.key');
    const resolved = resolveEnvKey({ envFile, env: {}, keyFile: missing });
    assert.equal(resolved.privateKey, null);
    assert.equal(resolved.publicKey, null);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test('dangerous keys in a .env file never reach the environment', () => {
  const parsed = parseDotEnv('__proto__=x\nconstructor=y\nprototype=z\nSAFE=ok\n');
  assert.equal(Object.prototype.hasOwnProperty.call(parsed, '__proto__'), false);
  assert.equal(parsed.SAFE, 'ok');
  assert.equal(({}).x, undefined);

  const env = {};
  const merged = new Map([
    ['__proto__', 'polluted'],
    ['SAFE', 'ok'],
  ]);
  applyEnvValues(merged, { env, managed: new Set() });
  assert.equal(({}).polluted, undefined);
  assert.equal(env.SAFE, 'ok');
});

test('an invalid reload leaves the environment and snapshots untouched', async () => {
  const dir = tempDir();
  try {
    const file = join(dir, '.env');
    const { publicKey, privateKey } = generateEnvKey();
    writeFileSync(file, `PCLOUD_AUTH=${encryptEnvValue('first', publicKey)}\n`);
    const env = { PCB_ENV_PRIVATE_KEY: privateKey };
    const manager = new EnvManager({ path: file, env, encryptPlaintext: false });
    manager.load();
    assert.equal(env.PCLOUD_AUTH, 'first');

    manager.onChange(() => {
      throw new Error('rejected');
    });
    writeFileSync(file, `PCLOUD_AUTH=${encryptEnvValue('second', publicKey)}\n`);
    assert.throws(() => manager.reload(), /rejected/);
    assert.equal(env.PCLOUD_AUTH, 'first', 'the rejected value must not stay applied');

    // The next reload with a valid listener must still see the change.
    manager.close();
    const manager2 = new EnvManager({ path: file, env: { PCB_ENV_PRIVATE_KEY: privateKey }, encryptPlaintext: false });
    manager2.load();
    assert.equal(manager2.env.PCLOUD_AUTH, 'second');
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test('a rotated inline key pair is honoured on reload', () => {
  const dir = tempDir();
  try {
    const file = join(dir, '.env');
    const first = generateEnvKey();
    const second = generateEnvKey();
    const write = (key, value) =>
      writeFileSync(
        file,
        [
          `PCB_ENV_PUBLIC_KEY=${key.publicKey}`,
          `PCB_ENV_PRIVATE_KEY=${key.privateKey}`,
          `PCLOUD_AUTH=${encryptEnvValue(value, key.publicKey)}`,
        ].join('\n'),
      );
    write(first, 'secret-a');
    const env = {};
    const manager = new EnvManager({ path: file, env, encryptPlaintext: false });
    manager.load();
    assert.equal(env.PCLOUD_AUTH, 'secret-a');
    write(second, 'secret-b');
    manager.reload();
    assert.equal(env.PCLOUD_AUTH, 'secret-b');
    manager.close();
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test('a whitespace-only real env value is unset, not an override', () => {
  const merged = new Map([['PCLOUD_AUTH', 'file-token']]);
  const env = { PCLOUD_AUTH: '   ' };
  const managed = new Set();
  applyEnvValues(merged, { env, managed });
  assert.equal(env.PCLOUD_AUTH, 'file-token');
});

test('the env file lock serialises writers, removes itself, and reclaims a stale lock', () => {
  const dir = tempDir();
  try {
    const file = join(dir, '.env');
    writeFileSync(file, 'A=1\n');

    // While the lock exists, a waiter times out instead of racing the writer.
    const lockPath = `${file}.lock`;
    assert.throws(
      () =>
        withEnvFileLockSync(
          file,
          () => {
            assert.ok(existsSync(lockPath), 'the lock file must exist inside the callback');
            withEnvFileLockSync(file, () => {}, { timeoutMs: 1 });
          },
          { timeoutMs: 1 },
        ),
      /env file lock/,
    );
    assert.equal(existsSync(lockPath), false, 'the lock must be removed after the callback');

    // A lock left by a dead process (same hostname, impossible PID) is reclaimed.
    writeFileSync(lockPath, `${hostname()}\n999999\n${new Date().toISOString()}\n`);
    let ran = false;
    withEnvFileLockSync(file, () => {
      ran = true;
    });
    assert.equal(ran, true);
    assert.equal(existsSync(lockPath), false);

    // An aged lock from another host is also reclaimed after staleMs.
    writeFileSync(lockPath, 'other-container\n1\n');
    const old = new Date(Date.now() - 60_000);
    utimesSync(lockPath, old, old);
    assert.ok(statSync(lockPath).mtimeMs < Date.now() - 30_000);
    withEnvFileLockSync(file, () => {});
    assert.equal(existsSync(lockPath), false);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test('encrypted values survive an .env file written by the CLI encryptor', () => {
  const dir = tempDir();
  try {
    const file = join(dir, '.env');
    const { publicKey, privateKey } = generateEnvKey();
    writeFileSync(file, 'PCLOUD_TFA_SECRET=JBSWY3DPEHPK3PXP\nBRIDGE_API_TOKEN=tok\n');
    const { text } = encryptEnvText(readFileSync(file, 'utf8'), publicKey);
    writeFileSync(file, text);
    assert.ok(existsSync(file));
    const decrypted = decryptEnvText(readFileSync(file, 'utf8'), privateKey);
    assert.deepEqual(parseDotEnv(decrypted), {
      PCLOUD_TFA_SECRET: 'JBSWY3DPEHPK3PXP',
      BRIDGE_API_TOKEN: 'tok',
    });
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});
