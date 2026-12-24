import test from 'node:test';
import assert from 'node:assert/strict';
import { randomBytes } from 'node:crypto';
import { mkdtempSync, writeFileSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { loadConfig, loadDotEnv, parseDotEnv } from '../src/config.js';
import { selectByPolicy, isoWeekKey } from '../src/store/backup-store.js';
import { createApp } from '../src/index.js';
import { silentLogger } from '../src/util/log.js';
import { mergePolicy } from '../src/http/router.js';
import { normaliseName } from '../src/util/bytes.js';

const KEY = randomBytes(32).toString('base64');

const baseEnv = {
  PCLOUD_AUTH: 'token',
  BRIDGE_API_TOKEN: 'bridge',
  PCLOUD_ENCRYPTION_KEY: KEY,
};

test('config defaults', () => {
  const config = loadConfig({ ...baseEnv });
  assert.equal(config.apiHost, 'api.pcloud.com');
  assert.equal(config.backupFolder, '/Backups');
  assert.equal(config.server.port, 8787);
  assert.equal(config.server.host, '127.0.0.1');
  assert.equal(config.encryption.enabled, true);
  assert.equal(config.upload.chunkSize, 8 * 1024 * 1024);
});

test('EU location selects the EU host', () => {
  const config = loadConfig({ ...baseEnv, PCLOUD_LOCATION: 'eu' });
  assert.equal(config.apiHost, 'eapi.pcloud.com');
  assert.equal(config.location, 'eu');
});

test('explicit API host wins over location', () => {
  const config = loadConfig({ ...baseEnv, PCLOUD_LOCATION: 'eu', PCLOUD_API_HOST: 'api-ams1.pcloud.com' });
  assert.equal(config.apiHost, 'api-ams1.pcloud.com');
});

test('backup folder is normalised', () => {
  assert.equal(loadConfig({ ...baseEnv, PCLOUD_BACKUP_FOLDER: 'Backups/servers/' }).backupFolder, '/Backups/servers');
  assert.equal(loadConfig({ ...baseEnv, PCLOUD_BACKUP_FOLDER: '/' }).backupFolder, '/');
  assert.equal(loadConfig({ ...baseEnv, PCLOUD_BACKUP_FOLDER: '\\a\\b' }).backupFolder, '/a/b');
});

test('the token parameter is derived from how the credential was obtained', () => {
  assert.equal(loadConfig({ ...baseEnv }).authParam, 'access_token');
  assert.equal(
    loadConfig({ PCLOUD_USERNAME: 'a@b.c', PCLOUD_PASSWORD: 'pw', BRIDGE_API_TOKEN: 'x' }).authParam,
    'auth',
  );
  // A session token pasted into PCLOUD_AUTH has to travel in `auth`.
  assert.equal(loadConfig({ ...baseEnv, PCLOUD_AUTH_PARAM: 'auth' }).authParam, 'auth');
  assert.equal(loadConfig({ ...baseEnv, PCLOUD_AUTH_PARAM: ' access_token ' }).authParam, 'access_token');
  assert.throws(() => loadConfig({ ...baseEnv, PCLOUD_AUTH_PARAM: 'token' }), /PCLOUD_AUTH_PARAM/);
});

test('missing credentials fail validation', () => {
  assert.throws(() => loadConfig({ BRIDGE_API_TOKEN: 'x' }), /No pCloud credentials/);
});

test('username without password fails', () => {
  assert.throws(() => loadConfig({ PCLOUD_USERNAME: 'a@b.c', BRIDGE_API_TOKEN: 'x' }), /PCLOUD_PASSWORD is missing/);
});

test('username and password are accepted', () => {
  const config = loadConfig({ PCLOUD_USERNAME: 'a@b.c', PCLOUD_PASSWORD: 'pw', BRIDGE_API_TOKEN: 'x' });
  assert.equal(config.username, 'a@b.c');
  assert.equal(config.encryption.enabled, false);
});

test('a 2FA secret is accepted as base32 or an otpauth:// URI', () => {
  const base = { PCLOUD_USERNAME: 'a@b.c', PCLOUD_PASSWORD: 'pw', BRIDGE_API_TOKEN: 'x' };
  assert.equal(loadConfig({ ...base, PCLOUD_TFA_SECRET: 'JBSWY3DPEHPK3PXP' }).tfaSecret, 'JBSWY3DPEHPK3PXP');
  const uri = 'otpauth://totp/a@b.c?secret=JBSWY3DPEHPK3PXP&issuer=pCloud';
  assert.equal(loadConfig({ ...base, PCLOUD_TFA_SECRET: uri }).tfaSecret, uri);
});

test('an invalid 2FA secret fails at startup, not at the first upload', () => {
  const base = { PCLOUD_USERNAME: 'a@b.c', PCLOUD_PASSWORD: 'pw', BRIDGE_API_TOKEN: 'x' };
  // The offending value is a credential and must not be echoed.
  assert.throws(
    () => loadConfig({ ...base, PCLOUD_TFA_SECRET: 'not-base32!!' }),
    (err) => /PCLOUD_TFA_SECRET is not a valid/.test(err.message) && !err.message.includes('not-base32'),
  );
});

test('encryption enabled without a key fails', () => {
  assert.throws(
    () => loadConfig({ PCLOUD_AUTH: 't', BRIDGE_API_TOKEN: 'x', PCLOUD_ENCRYPTION_ENABLED: 'true' }),
    /neither PCLOUD_ENCRYPTION_KEY/,
  );
});

test('wrong key length fails', () => {
  assert.throws(
    () => loadConfig({ ...baseEnv, PCLOUD_ENCRYPTION_KEY: Buffer.alloc(16).toString('base64') }),
    /exactly 32 bytes/,
  );
});

test('passphrase enables encryption', () => {
  const config = loadConfig({
    PCLOUD_AUTH: 't',
    BRIDGE_API_TOKEN: 'x',
    PCLOUD_ENCRYPTION_PASSPHRASE: 'hunter2',
  });
  assert.equal(config.encryption.enabled, true);
  assert.equal(config.encryption.passphrase, 'hunter2');
});

test('invalid port fails', () => {
  assert.throws(() => loadConfig({ ...baseEnv, BRIDGE_PORT: '99999' }), /between 1 and 65535/);
});

test('retention defaults are zero', () => {
  const config = loadConfig({ ...baseEnv });
  assert.deepEqual(config.retention, {
    keepLast: 0,
    keepDays: 0,
    keepDaily: 0,
    keepWeekly: 0,
    keepMonthly: 0,
  });
});

test('normaliseName strips leading slashes and collapses segments', () => {
  assert.equal(normaliseName('/a//b/./c'), 'a/b/c');
  assert.equal(normaliseName('a\\b'), 'a/b');
  assert.throws(() => normaliseName('../x'), /\.\./);
  assert.throws(() => normaliseName(''), /empty/);
});

test('normaliseName rejects names that break on Windows or forge log lines', () => {
  // Newlines reach text logs verbatim, so they must not survive validation.
  assert.throws(() => normaliseName('a\nb'), /control characters/);
  assert.throws(() => normaliseName('a\u0001b'), /control characters/);
  // Windows device names cannot be created.
  assert.throws(() => normaliseName('CON'), /reserved on Windows/);
  assert.throws(() => normaliseName('db/aux.bak'), /reserved on Windows/);
  assert.throws(() => normaliseName('com1'), /reserved on Windows/);
  // Windows strips trailing dots and spaces, silently renaming the file.
  assert.equal(normaliseName('db/name. '), 'db/name');
  assert.equal(normaliseName('db/name...'), 'db/name');
  // A segment longer than a filesystem allows is rejected.
  assert.throws(() => normaliseName('x'.repeat(256)), /segment is too long/);
  // Characters Windows forbids would fail or become alternate data streams on
  // restore, breaking "restores under the same name on any OS".
  for (const name of ['db/a:b.bin', 'foo?bar', 'a*b', 'a"b', 'a<b', 'a>b', 'a|b']) {
    assert.throws(() => normaliseName(name), /character Windows cannot store/, name);
  }
});

test('name and config trimming stays linear on long unmatched runs', () => {
  // Anchored `[. ]+$` / `/+$` regexes backtracked quadratically on a long run
  // that does not reach the end (CodeQL js/polynomial-redos). With the regex
  // forms these inputs take minutes; the linear scans finish immediately.
  const slowDots = 'x' + '. '.repeat(100_000) + 'y';
  assert.throws(() => normaliseName(`dir/${slowDots}`), /too long/);
  const slowSlashes = '/'.repeat(100_000) + 'x';
  assert.equal(loadConfig({ ...baseEnv, PCLOUD_BACKUP_FOLDER: slowSlashes }).backupFolder, slowSlashes);
});

test('config rejects values that would exhaust memory', () => {
  const base = {
    PCLOUD_AUTH: 't',
    PCLOUD_ENCRYPTION_KEY: Buffer.alloc(32, 1).toString('base64'),
  };
  // scrypt cost is a RAM multiplier: 128*N*r per derivation. These combinations
  // demand gigabytes and are baked into every file header, so bad values make
  // backups unreadable elsewhere too.
  assert.throws(() => loadConfig({ ...base, PCLOUD_SCRYPT_N: String(1 << 22) }), /PCLOUD_SCRYPT_N/);
  assert.throws(
    () => loadConfig({ ...base, PCLOUD_SCRYPT_N: String(1 << 20), PCLOUD_SCRYPT_R: '16' }),
    /scrypt parameters need/,
  );
  assert.throws(() => loadConfig({ ...base, PCLOUD_SCRYPT_N: '30000' }), /power of two/);
  // The cipher refuses chunks over 64 MiB, and each encrypt holds a staging
  // buffer of this size.
  assert.throws(
    () => loadConfig({ ...base, PCLOUD_UPLOAD_CHUNK_SIZE: String(2 * 1024 ** 3) }),
    /67108864/,
  );
  // Unbounded caches and concurrency defeat the memory guards.
  assert.throws(() => loadConfig({ ...base, PCLOUD_METADATA_CACHE_ENTRIES: '100000000' }), /1000000/);
  assert.throws(() => loadConfig({ ...base, PCLOUD_FOLDER_CACHE_ENTRIES: '100000000' }), /1000000/);
  assert.throws(() => loadConfig({ ...base, BRIDGE_MAX_CONCURRENT_REQUESTS: '100000' }), /4096/);
  // A negative retention rule made every later prune request fail.
  assert.throws(() => loadConfig({ ...base, BACKUP_KEEP_LAST: '-5' }), /non-negative/);
  // Unbounded fan-out during listing/retention opens one connection per object.
  assert.throws(() => loadConfig({ ...base, PCLOUD_METADATA_CONCURRENCY: '0' }), /at least 1/);
  assert.throws(() => loadConfig({ ...base, PCLOUD_METADATA_CONCURRENCY: '999' }), /64/);
});

test('metadata concurrency reaches the store instead of being a dead setting', () => {
  // Regression: PCLOUD_UPLOAD_CONCURRENCY was parsed and range-checked but never
  // read, so an operator who tuned it saw no effect -- or, worse, believed a
  // fan-out limit was in place that did not exist. It also promised to
  // parallelise uploads, which it never did; the knob is now named for the
  // per-object calls it actually bounds.
  const app = createApp({
    config: loadConfig({
      PCLOUD_AUTH: 't',
      PCLOUD_ENCRYPTION_KEY: Buffer.alloc(32, 1).toString('base64'),
      PCLOUD_METADATA_CONCURRENCY: '5',
    }),
    logger: silentLogger,
  });
  assert.equal(app.store.metadataConcurrency, 5);

  const byDefault = createApp({
    config: loadConfig({
      PCLOUD_AUTH: 't',
      PCLOUD_ENCRYPTION_KEY: Buffer.alloc(32, 1).toString('base64'),
    }),
    logger: silentLogger,
  });
  assert.equal(byDefault.store.metadataConcurrency, 8, 'the default fan-out must not silently change');
});

test('a non-numeric setting is rejected instead of silently truncated', () => {
  const base = {
    PCLOUD_AUTH: 't',
    PCLOUD_ENCRYPTION_KEY: Buffer.alloc(32, 1).toString('base64'),
  };
  // parseInt('12abc') would be 12; Number('12abc') is NaN, so it fails loudly.
  assert.throws(() => loadConfig({ ...base, BRIDGE_PORT: '12abc' }), /Expected an integer/);
  assert.throws(() => loadConfig({ ...base, BRIDGE_PORT: 'eighty' }), /Expected an integer/);
  // A well-formed but out-of-range number still fails the range check.
  assert.throws(() => loadConfig({ ...base, BRIDGE_PORT: '1e9' }), /BRIDGE_PORT must be between/);
});

test('loadDotEnv overrides an empty environment variable', () => {
  // Regression: exporting `PCLOUD_AUTH=` (or a systemd `Environment=` line with
  // no value) used to shadow the .env value, so the operator saw "no
  // credentials configured" while a valid token sat unread in .env.
  //
  // The test runs from an empty temporary cwd: `loadDotEnv` also reads ./.env
  // and a developer may have a real one in the repository root.
  const dir = mkdtempSync(join(tmpdir(), 'pcb-env-'));
  const file = join(dir, '.env');
  writeFileSync(file, 'PCB_TEST_AUTH=token-from-dotenv\n');
  const previous = process.env.PCB_TEST_AUTH;
  const prevCwd = process.cwd();
  try {
    process.chdir(dir);
    process.env.PCB_TEST_AUTH = '';
    const result = loadDotEnv({ path: file });
    assert.ok(result.keys.includes('PCB_TEST_AUTH'));
    assert.equal(process.env.PCB_TEST_AUTH, 'token-from-dotenv');
  } finally {
    process.chdir(prevCwd);
    if (previous === undefined) delete process.env.PCB_TEST_AUTH;
    else process.env.PCB_TEST_AUTH = previous;
    rmSync(dir, { recursive: true, force: true });
  }
});

test('selectByPolicy keepLast', () => {
  const items = [1, 2, 3, 4, 5].map((i) => ({ id: i, createdAt: new Date(Date.UTC(2026, 0, i)).toISOString() }));
  const keep = selectByPolicy(items, { keepLast: 2 });
  assert.deepEqual([...keep].map((i) => i.id), [1, 2]);
});

test('selectByPolicy keepDays', () => {
  const now = Date.now();
  const items = [
    { id: 1, createdAt: new Date(now - 1000).toISOString() },
    { id: 2, createdAt: new Date(now - 10 * 86_400_000).toISOString() },
    { id: 3, createdAt: new Date(now - 100 * 86_400_000).toISOString() },
  ];
  const keep = selectByPolicy(items, { keepDays: 30 });
  assert.deepEqual([...keep].map((i) => i.id).sort(), [1, 2]);
});

test('selectByPolicy keepDaily keeps one per day', () => {
  const items = [
    { id: 1, createdAt: '2026-01-03T10:00:00.000Z' },
    { id: 2, createdAt: '2026-01-03T02:00:00.000Z' },
    { id: 3, createdAt: '2026-01-02T10:00:00.000Z' },
    { id: 4, createdAt: '2026-01-01T10:00:00.000Z' },
  ];
  const keep = selectByPolicy(items, { keepDaily: 2 });
  assert.deepEqual([...keep].map((i) => i.id).sort(), [1, 3]);
});

test('selectByPolicy keepMonthly keeps one per month', () => {
  const items = [
    { id: 1, createdAt: '2026-03-15T10:00:00.000Z' },
    { id: 2, createdAt: '2026-03-01T10:00:00.000Z' },
    { id: 3, createdAt: '2026-02-10T10:00:00.000Z' },
    { id: 4, createdAt: '2026-01-10T10:00:00.000Z' },
  ];
  const keep = selectByPolicy(items, { keepMonthly: 2 });
  assert.deepEqual([...keep].map((i) => i.id).sort(), [1, 3]);
});

test('selectByPolicy combines rules as a union', () => {
  const items = [
    { id: 1, createdAt: '2026-01-05T10:00:00.000Z' },
    { id: 2, createdAt: '2026-01-04T10:00:00.000Z' },
    { id: 3, createdAt: '2026-01-03T10:00:00.000Z' },
  ];
  const keep = selectByPolicy(items, { keepLast: 1, keepDaily: 2 });
  assert.deepEqual([...keep].map((i) => i.id).sort(), [1, 2]);
});

test('isoWeekKey is stable across year boundaries', () => {
  assert.equal(isoWeekKey(new Date('2026-01-01T00:00:00Z')), '2026-W01');
  assert.equal(isoWeekKey(new Date('2025-12-29T00:00:00Z')), '2026-W01');
});

test('mergePolicy validates values', () => {
  assert.deepEqual(mergePolicy({ keepLast: 3 }, { keepDays: 7 }), {
    keepLast: 3,
    keepDays: 7,
    keepDaily: 0,
    keepWeekly: 0,
    keepMonthly: 0,
  });
  assert.throws(() => mergePolicy({}, { keepLast: -1 }), /non-negative/);
  assert.throws(() => mergePolicy({}, { keepLast: 'abc' }), /non-negative/);
});

test('parseDotEnv handles comments, quotes, export and escapes', () => {
  const parsed = parseDotEnv(
    [
      '# a comment',
      '',
      'PLAIN=value',
      'export EXPORTED=yes',
      'SPACED = padded ',
      'QUOTED="hello world"',
      'SINGLE=\'single quoted\'',
      'ESCAPED="line1\\nline2"',
      'HASH=abc#def',
      'TRAILING=value # comment',
      'EMPTY=',
      'NOT_A_PAIR',
      '1INVALID=x',
    ].join('\n'),
  );
  assert.equal(parsed.PLAIN, 'value');
  assert.equal(parsed.EXPORTED, 'yes');
  assert.equal(parsed.SPACED, 'padded');
  assert.equal(parsed.QUOTED, 'hello world');
  assert.equal(parsed.SINGLE, 'single quoted');
  assert.equal(parsed.ESCAPED, 'line1\nline2');
  assert.equal(parsed.HASH, 'abc#def');
  assert.equal(parsed.TRAILING, 'value');
  assert.equal(parsed.EMPTY, '');
  assert.equal(parsed.NOT_A_PAIR, undefined);
  assert.equal(parsed['1INVALID'], undefined);
});

test('loadDotEnv does not overwrite existing environment variables', () => {
  const dir = mkdtempSync(join(tmpdir(), 'pcb-dotenv-'));
  const file = join(dir, '.env');
  writeFileSync(file, 'PCB_TEST_A=file\nPCB_TEST_B=file\n');
  const saved = process.env.PCB_TEST_B;
  const prevCwd = process.cwd();
  try {
    process.chdir(dir);
    process.env.PCB_TEST_B = 'env';
    delete process.env.PCB_TEST_A;
    const result = loadDotEnv({ path: file });
    assert.equal(result.loaded, true);
    assert.equal(process.env.PCB_TEST_A, 'file');
    assert.equal(process.env.PCB_TEST_B, 'env', 'real env var must win');
    assert.ok(result.keys.includes('PCB_TEST_A'));
  } finally {
    process.chdir(prevCwd);
    delete process.env.PCB_TEST_A;
    if (saved === undefined) delete process.env.PCB_TEST_B;
    else process.env.PCB_TEST_B = saved;
    rmSync(dir, { recursive: true, force: true });
  }
});

test('loadDotEnv layers --env over ./.env with real env still winning', () => {
  const dir = mkdtempSync(join(tmpdir(), 'pcb-dotenv-layer-'));
  const cwdFile = join(dir, '.env');
  const explicit = join(dir, 'explicit.env');
  writeFileSync(cwdFile, 'PCB_LAYER_A=cwd\nPCB_LAYER_B=cwd\nPCB_LAYER_C=cwd\n');
  writeFileSync(explicit, 'PCB_LAYER_A=explicit\nPCB_LAYER_B=explicit\n');
  const saved = { ...process.env };
  const prevCwd = process.cwd();
  try {
    process.chdir(dir);
    delete process.env.PCB_LAYER_A;
    delete process.env.PCB_LAYER_B;
    process.env.PCB_LAYER_C = 'real-env';
    const result = loadDotEnv({ path: explicit });
    assert.equal(process.env.PCB_LAYER_A, 'explicit', '--env must win over ./.env');
    assert.equal(process.env.PCB_LAYER_B, 'explicit');
    assert.equal(process.env.PCB_LAYER_C, 'real-env', 'a real env var must win over both files');
    assert.equal(result.loaded, true);
  } finally {
    process.chdir(prevCwd);
    for (const k of ['PCB_LAYER_A', 'PCB_LAYER_B', 'PCB_LAYER_C']) {
      if (saved[k] === undefined) delete process.env[k];
      else process.env[k] = saved[k];
    }
    rmSync(dir, { recursive: true, force: true });
  }
});

test('loadDotEnv tolerates a missing file unless required', () => {
  const dir = mkdtempSync(join(tmpdir(), 'pcb-missing-'));
  const missing = join(dir, 'does-not-exist.env');
  const prevCwd = process.cwd();
  try {
    // An empty cwd: otherwise a real ./.env in the repository root would make
    // this "missing file" test succeed for the wrong reason.
    process.chdir(dir);
    const result = loadDotEnv({ path: missing });
    assert.equal(result.loaded, false);
    assert.deepEqual(result.keys, []);
    assert.throws(() => loadDotEnv({ path: missing, required: true }), /Cannot read env file/);
  } finally {
    process.chdir(prevCwd);
    rmSync(dir, { recursive: true, force: true });
  }
});

test('login does not require pCloud credentials', () => {
  // `login` exists to obtain a credential, so it must load without one.
  const config = loadConfig(
    { PCLOUD_APP_KEY: 'key', PCLOUD_APP_SECRET: 'secret' },
    { requireCredentials: false },
  );
  assert.equal(config.appKey, 'key');
  assert.equal(config.auth, '');

  // Every other command still requires one.
  assert.throws(
    () => loadConfig({ PCLOUD_APP_KEY: 'key' }, { requireCredentials: true }),
    /No pCloud credentials configured/,
  );
});

test('whitespace around a boolean does not silently disable encryption', () => {
  // A systemd `Environment=PCLOUD_ENCRYPTION_ENABLED= ` line, or a trailing
  // space in .env, used to evaluate to false while a valid key was configured:
  // the bridge then wrote plaintext backups that the operator believed were
  // encrypted. The value must be trimmed, and a genuine typo must be refused
  // rather than guessed.
  const config = loadConfig({ ...baseEnv, PCLOUD_ENCRYPTION_ENABLED: 'TRUE ' });
  assert.equal(config.encryption.enabled, true);

  assert.equal(loadConfig({ ...baseEnv, PCLOUD_ENCRYPTION_ENABLED: ' true' }).encryption.enabled, true);
  assert.equal(loadConfig({ ...baseEnv, PCLOUD_ENCRYPTION_ENABLED: 'false' }).encryption.enabled, false);
  assert.throws(() => loadConfig({ ...baseEnv, PCLOUD_ENCRYPTION_ENABLED: 'ture' }), /Expected a boolean/);
});

test('a whitespace-only integer is unset, not zero', () => {
  // Number(' ') is 0, so an untrimmed value silently became zero. For the cache
  // size that means the cache silently switches itself off.
  const config = loadConfig({ ...baseEnv, PCLOUD_METADATA_CACHE_ENTRIES: ' ' });
  assert.equal(config.cache.metadataEntries, 5000);
  assert.equal(loadConfig({ ...baseEnv, BRIDGE_MAX_CONCURRENT_REQUESTS: ' ' }).server.maxConcurrentRequests, 32);
});

test('health stale window is bounded so the watchdog cannot be disabled', () => {
  assert.throws(
    () => loadConfig({ ...baseEnv, BRIDGE_HEALTH_STALE_MS: '1000000000000000000' }),
    /must not exceed 86400000/,
  );
  assert.equal(loadConfig({ ...baseEnv, BRIDGE_HEALTH_STALE_MS: '60000' }).health.staleAfterMs, 60_000);
});

test('a whitespace-only backup folder is unset, not the pCloud root', () => {
  // '   ' trimmed to '' then became '/', so listing/retention operated on the
  // entire account root instead of the configured backup folder.
  assert.equal(loadConfig({ ...baseEnv, PCLOUD_BACKUP_FOLDER: '   ' }).backupFolder, '/Backups');
  assert.equal(loadConfig({ ...baseEnv, PCLOUD_BACKUP_FOLDER: '' }).backupFolder, '/Backups');
  assert.equal(loadConfig({ ...baseEnv, PCLOUD_BACKUP_FOLDER: '/' }).backupFolder, '/');
});

test('location and api host are trimmed and validated', () => {
  assert.equal(loadConfig({ ...baseEnv, PCLOUD_LOCATION: 'eu ' }).apiHost, 'eapi.pcloud.com');
  assert.equal(loadConfig({ ...baseEnv, PCLOUD_LOCATION: ' EU' }).location, 'eu');
  assert.throws(() => loadConfig({ ...baseEnv, PCLOUD_LOCATION: 'mars' }), /PCLOUD_LOCATION/);
  assert.equal(loadConfig({ ...baseEnv, PCLOUD_API_HOST: '  api-ams1.pcloud.com  ' }).apiHost, 'api-ams1.pcloud.com');
  assert.equal(loadConfig({ ...baseEnv, PCLOUD_API_HOST: '   ' }).apiHost, 'api.pcloud.com');
  assert.throws(() => loadConfig({ ...baseEnv, PCLOUD_API_HOST: 'api pcloud.com' }), /PCLOUD_API_HOST/);
});

test('a non-loopback http API host is refused unless explicitly allowed', () => {
  // The pCloud token travels in the query string, so plain http exposes it.
  assert.throws(
    () => loadConfig({ ...baseEnv, PCLOUD_API_HOST: 'http://api.pcloud.com' }),
    /cannot use http/,
  );
  assert.equal(
    loadConfig({ ...baseEnv, PCLOUD_API_HOST: 'http://api.pcloud.com', PCLOUD_ALLOW_INSECURE_HTTP: '1' }).scheme,
    'http',
  );
  // Loopback stays allowed for local proxies and tests.
  assert.equal(loadConfig({ ...baseEnv, PCLOUD_API_HOST: 'http://127.0.0.1:9000' }).apiHost, '127.0.0.1:9000');
  assert.equal(loadConfig({ ...baseEnv, PCLOUD_API_HOST: 'http://localhost:9000' }).scheme, 'http');
});

test('parseDotEnv decodes double-quoted escapes in one pass', () => {
  // Replacing \\n before \\\\ turned a literal Windows path into a newline, and
  // lastIndexOf('"') took a quote from a trailing comment.
  const parsed = parseDotEnv('PASSWORD="c:\\\\new\\\\pass"\nD="v" # "comment"\nE="say \\"hi\\""\n');
  assert.equal(parsed.PASSWORD, 'c:\\new\\pass');
  assert.equal(parsed.D, 'v');
  assert.equal(parsed.E, 'say "hi"');
});

test('upload stall timeout is configured and bounded', () => {
  assert.equal(loadConfig({ ...baseEnv }).server.uploadStallTimeoutMs, 120_000);
  assert.equal(loadConfig({ ...baseEnv, BRIDGE_UPLOAD_STALL_TIMEOUT_MS: '0' }).server.uploadStallTimeoutMs, 0);
  assert.throws(
    () => loadConfig({ ...baseEnv, BRIDGE_UPLOAD_STALL_TIMEOUT_MS: '9999999' }),
    /must not exceed 3600000/,
  );
});
