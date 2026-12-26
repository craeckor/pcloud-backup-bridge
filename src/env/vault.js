import {
  chmodSync,
  closeSync,
  existsSync,
  mkdirSync,
  openSync,
  readFileSync,
  renameSync,
  rmSync,
  statSync,
  unlinkSync,
  writeFileSync,
  writeSync,
} from 'node:fs';
import { chmod, open, readFile, rename, rm, stat, writeFile } from 'node:fs/promises';
import { hostname } from 'node:os';
import { dirname, resolve } from 'node:path';
import { AppError } from '../util/errors.js';
import {
  decryptEnvValue,
  deriveEnvPublicKey,
  encryptEnvValue,
  generateEnvKey,
  isEncryptedEnvValue,
  normaliseEnvPrivateKey,
  normaliseEnvPublicKey,
} from './crypto.js';
import { formatEnvValue, parseDotEnv, parseEnvDocument, rewriteEnvText } from './parse.js';

/**
 * Key management and conversion for encrypted .env values.
 *
 * The key pair is X25519. The private key decrypts values and the public key
 * encrypts them. They live in:
 *   - the environment: PCB_ENV_PRIVATE_KEY / PCB_ENV_PUBLIC_KEY
 *   - a key file: `.env.key` next to the .env file, or PCB_ENV_KEY_FILE
 * The key file is itself a tiny dotenv file containing both values so it can be
 * copied between machines and inspected.
 */

export const ENV_KEY_VARS = { private: 'PCB_ENV_PRIVATE_KEY', public: 'PCB_ENV_PUBLIC_KEY' };
export const DEFAULT_KEY_FILENAME = '.env.key';
// `PCB_ENV_*` are bridge-level env controls (key location, strictness, etc.).
// They must stay readable so the process can find the key that decrypts the
// rest of the file; encrypting PCB_ENV_PRIVATE_KEY with itself is impossible.
function isKeyVar(name) {
  return name === ENV_KEY_VARS.private || name === ENV_KEY_VARS.public || name.startsWith('PCB_ENV_');
}

function asMap(env) {
  if (!env) return new Map();
  if (env instanceof Map) return env;
  return new Map(Object.entries(env));
}

/** Resolves the default key file path for a given env file. */
export function defaultEnvKeyPath(envFile) {
  const dir = envFile ? dirname(resolve(envFile)) : resolve(process.cwd());
  return resolve(dir, DEFAULT_KEY_FILENAME);
}

function readKeyFile(path) {
  let text;
  try {
    text = readFileSync(path, 'utf8');
  } catch (err) {
    if (err.code === 'ENOENT') return null;
    throw new AppError(`Cannot read env key file ${path}: ${err.message}`, {
      status: 500,
      code: 'env_key_error',
    });
  }
  return parseDotEnv(text);
}

/**
 * Finds key material for an env file.
 *
 * Order: explicit `env` values (PCB_ENV_PRIVATE_KEY / PCB_ENV_PUBLIC_KEY),
 * then `--key-file`, then `PCB_ENV_KEY_FILE`, then `.env.key` next to the env
 * file. Returns `{ privateKey, publicKey, keyFile }`; either key may be null.
 * A private key derives its public key when only one is present; a mismatched
 * pair is rejected.
 */
export function resolveEnvKey({ envFile, env = process.env, keyFile } = {}) {
  const map = asMap(env);
  const explicitPrivate = String(map.get(ENV_KEY_VARS.private) || '').trim();
  const explicitPublic = String(map.get(ENV_KEY_VARS.public) || '').trim();
  const mapKeyFile = String(map.get('PCB_ENV_KEY_FILE') || '').trim();

  // An explicitly supplied key file (`--key-file`) is authoritative: if it
  // does not exist, do NOT fall back to PCB_ENV_KEY_FILE or `.env.key`, or a
  // typo silently encrypts/decrypts with a different key than the operator
  // specified.
  const candidates = [];
  if (keyFile) {
    candidates.push(resolve(keyFile));
  } else {
    if (mapKeyFile) candidates.push(resolve(mapKeyFile));
    const fallback = defaultEnvKeyPath(envFile);
    if (!candidates.includes(fallback)) candidates.push(fallback);
  }

  let fileValues = null;
  let fileUsed = null;
  for (const candidate of candidates) {
    if (!existsSync(candidate)) continue;
    fileValues = readKeyFile(candidate);
    fileUsed = candidate;
    break;
  }

  let privateKey = explicitPrivate || String(fileValues?.[ENV_KEY_VARS.private] || '').trim();
  let publicKey = explicitPublic || String(fileValues?.[ENV_KEY_VARS.public] || '').trim();

  // A self-contained env file may carry its own key pair. Honour it as a last
  // resort so `env encrypt`/`env decrypt` agree with what `serve` does at
  // runtime instead of minting a second, different key.
  if (!privateKey && !publicKey && envFile) {
    try {
      const inline = parseDotEnv(readFileSync(envFile, 'utf8'));
      privateKey = String(inline[ENV_KEY_VARS.private] || '').trim();
      publicKey = String(inline[ENV_KEY_VARS.public] || '').trim();
    } catch {
      // Unreadable file: no inline key.
    }
  }

  // An explicit private key in the environment overrides the whole key pair
  // from the file; combining it with the file's public key would report a
  // spurious mismatch even though the operator clearly chose a different key.
  if (explicitPrivate && !explicitPublic) publicKey = '';
  if (privateKey) privateKey = normaliseEnvPrivateKey(privateKey);
  if (publicKey) publicKey = normaliseEnvPublicKey(publicKey);
  if (privateKey && !publicKey) publicKey = deriveEnvPublicKey(privateKey);
  if (privateKey && publicKey && deriveEnvPublicKey(privateKey) !== publicKey) {
    throw new AppError('PCB_ENV_PRIVATE_KEY does not match PCB_ENV_PUBLIC_KEY', {
      status: 400,
      code: 'env_key_mismatch',
    });
  }

  return { privateKey: privateKey || null, publicKey: publicKey || null, keyFile: fileUsed };
}

/** Returns `{ privateKey, publicKey }` from a key file, or null if missing. */
export function readEnvKeyFile(path) {
  const values = readKeyFile(path);
  if (!values) return null;
  let privateKey = String(values[ENV_KEY_VARS.private] || '').trim();
  let publicKey = String(values[ENV_KEY_VARS.public] || '').trim();
  if (privateKey) privateKey = normaliseEnvPrivateKey(privateKey);
  if (publicKey) publicKey = normaliseEnvPublicKey(publicKey);
  if (privateKey && !publicKey) publicKey = deriveEnvPublicKey(privateKey);
  if (!privateKey && !publicKey) return null;
  return { privateKey: privateKey || null, publicKey: publicKey || null };
}

function writeKeyFileSync(path, { privateKey, publicKey }) {
  const dir = dirname(path);
  if (!existsSync(dir)) mkdirSync(dir, { recursive: true });
  const lines = [
    '# pCloud backup bridge env encryption key. Keep this file private.',
    `# Generated ${new Date().toISOString()}`,
    `${ENV_KEY_VARS.public}=${publicKey || ''}`,
    `${ENV_KEY_VARS.private}=${privateKey || ''}`,
    '',
  ];
  writeFileAtomicSync(path, lines.join('\n'), { mode: 0o600 });
}

/** Creates and writes a new key pair. Refuses to overwrite unless `force`. */
export function createEnvKeyFile({ envFile, keyFile, force = false } = {}) {
  const path = resolve(keyFile || defaultEnvKeyPath(envFile));
  if (existsSync(path) && !force) {
    throw new AppError(`Key file already exists: ${path} (use --force to replace it)`, {
      status: 400,
      code: 'env_key_exists',
    });
  }
  const pair = generateEnvKey();
  writeKeyFileSync(path, pair);
  return { ...pair, path };
}

/** Writes an imported key pair to a key file. */
export function writeEnvKeyFile({ envFile, keyFile, privateKey, publicKey, force = true }) {
  const path = resolve(keyFile || defaultEnvKeyPath(envFile));
  if (existsSync(path) && !force) {
    throw new AppError(`Key file already exists: ${path} (use --force to replace it)`, {
      status: 400,
      code: 'env_key_exists',
    });
  }
  const normalisedPrivate = privateKey ? normaliseEnvPrivateKey(privateKey) : null;
  const normalisedPublic = publicKey
    ? normaliseEnvPublicKey(publicKey)
    : normalisedPrivate
      ? deriveEnvPublicKey(normalisedPrivate)
      : null;
  if (!normalisedPrivate && !normalisedPublic) {
    throw new AppError('Import needs a private key (or at least a public key)', {
      status: 400,
      code: 'env_key_invalid',
    });
  }
  if (normalisedPrivate && normalisedPublic && deriveEnvPublicKey(normalisedPrivate) !== normalisedPublic) {
    throw new AppError('Imported private key does not match the public key', {
      status: 400,
      code: 'env_key_mismatch',
    });
  }
  writeKeyFileSync(path, { privateKey: normalisedPrivate, publicKey: normalisedPublic });
  return { path, privateKey: normalisedPrivate, publicKey: normalisedPublic };
}

/**
 * Encrypts every plaintext assignment in `text`.
 * Empty values stay empty; already-encrypted values are left untouched.
 */
export function encryptEnvText(text, publicKey) {
  if (!publicKey) {
    throw new AppError('No env public key available to encrypt values', {
      status: 400,
      code: 'env_key_missing',
    });
  }
  return rewriteEnvText(text, (line) => {
    if (isKeyVar(line.key)) return undefined;
    if (line.value === '') return undefined;
    if (isEncryptedEnvValue(line.value)) return undefined;
    return encryptEnvValue(line.value, publicKey);
  });
}

/** Returns keys whose values are still plaintext (excluding empty values). */
export function listPlaintextKeys(text) {
  const doc = parseEnvDocument(text);
  const keys = [];
  for (const line of doc.lines) {
    if (line.kind !== 'assignment') continue;
    if (isKeyVar(line.key)) continue;
    if (line.value === '') continue;
    if (isEncryptedEnvValue(line.value)) continue;
    keys.push(line.key);
  }
  return keys;
}

/** Returns true when any assignment in the text is encrypted. */
export function hasEncryptedValues(text) {
  return parseEnvDocument(text).lines.some(
    (line) => line.kind === 'assignment' && isEncryptedEnvValue(line.value),
  );
}

/**
 * Returns a copy of `text` with every `enc:v1:` value replaced by its
 * plaintext. Throws when an encrypted value exists and no private key is given.
 */
export function decryptEnvText(text, privateKey, { format = true } = {}) {
  if (!privateKey && hasEncryptedValues(text)) {
    // A file may carry its own key variable; honour it so a self-contained
    // file still decrypts.
    const local = parseDotEnv(text);
    const inlineKey = local[ENV_KEY_VARS.private];
    if (inlineKey) privateKey = normaliseEnvPrivateKey(inlineKey);
  }
  if (!privateKey && hasEncryptedValues(text)) {
    throw new AppError('Encrypted values found but no env key is available', {
      status: 400,
      code: 'env_key_missing',
    });
  }
  const { text: decrypted } = rewriteEnvText(text, (line) => {
    if (!isEncryptedEnvValue(line.value)) return undefined;
    const plain = decryptEnvValue(line.value, privateKey);
    return format ? formatEnvValue(plain) : plain;
  });
  return decrypted;
}

/**
 * Decrypts a key/value object produced by parseDotEnv.
 * Returns `{ values, encryptedKeys }`. Key variables are passed through.
 */
export function decryptEnvValues(values, { privateKey, file } = {}) {
  const encryptedKeys = [];
  const out = {};
  for (const [key, value] of Object.entries(values)) {
    if (isKeyVar(key)) {
      out[key] = value;
      continue;
    }
    if (!isEncryptedEnvValue(value)) {
      out[key] = value;
      continue;
    }
    encryptedKeys.push(key);
    if (!privateKey) {
      throw new AppError(
        `${key} in ${file || 'the env file'} is encrypted but no env key is available ` +
          '(set PCB_ENV_PRIVATE_KEY or create .env.key next to the file)',
        { status: 500, code: 'env_key_missing' },
      );
    }
    out[key] = decryptEnvValue(value, privateKey);
  }
  return { values: out, encryptedKeys };
}

function sleepSync(ms) {
  // Node's main thread can wait in Atomics.wait. The env lock is held for a
  // millisecond-scale read/encrypt/rename, so a short synchronous wait is
  // simpler and safer than turning the synchronous EnvManager API async.
  Atomics.wait(new Int32Array(new SharedArrayBuffer(4)), 0, 0, ms);
}

function parseLockOwner(text) {
  const lines = String(text ?? '').split('\n');
  if (lines.length >= 2 && !/^\d+$/.test(lines[0].trim()) && /^\d+$/.test(lines[1].trim())) {
    return { host: lines[0].trim(), pid: Number(lines[1].trim()) };
  }
  const pid = Number(lines[0]);
  return { host: null, pid: Number.isInteger(pid) && pid > 0 ? pid : null };
}

function pidIsGone(host, pid) {
  // A PID is only meaningful inside its own host/namespace. Containers mount
  // the same config directory but have separate PID namespaces, so checking a
  // foreign PID would either report a live lock as stale or a dead one as live.
  if (!host || !pid || host !== hostname()) return false;
  try {
    process.kill(pid, 0);
    return false;
  } catch (err) {
    return err.code === 'ESRCH';
  }
}

function lockIsStaleSync(lockPath, staleMs) {
  try {
    const info = statSync(lockPath);
    const { host, pid } = parseLockOwner(readFileSync(lockPath, 'utf8'));
    if (pidIsGone(host, pid)) return true;
    // Age is the reliable fallback for a lock left by a crashed process or by
    // a process in another container/namespace.
    return Date.now() - info.mtimeMs > staleMs;
  } catch {
    return false;
  }
}

/**
 * Synchronous advisory lock for env read-modify-write cycles.
 *
 * The bridge's EnvManager is synchronous, and the dashboard runs in a separate
 * container with the same config directory mounted. Both processes use the
 * same `<envfile>.lock` file, so one cannot overwrite the other's encryption
 * or edits. `open(..., 'wx')` is atomic on every supported platform.
 */
export function withEnvFileLockSync(path, fn, { timeoutMs = 5000, staleMs = 30_000 } = {}) {
  const lockPath = `${path}.lock`;
  // A unique token in the lock body proves ownership on release: if this
  // holder ever stalls past staleMs and another process reclaims the lock, the
  // original holder must NOT unlink the new holder's lock.
  const token = `${process.pid}-${Date.now()}-${Math.random().toString(16).slice(2)}`;
  const started = Date.now();
  for (;;) {
    try {
      const fd = openSync(lockPath, 'wx', 0o600);
      try {
        writeSync(fd, `${hostname()}\n${process.pid}\n${token}\n${new Date().toISOString()}\n`);
      } finally {
        closeSync(fd);
      }
      break;
    } catch (err) {
      if (err.code !== 'EEXIST') throw err;
      if (lockIsStaleSync(lockPath, staleMs)) {
        try {
          unlinkSync(lockPath);
        } catch {
          // Another waiter may have removed it first.
        }
        continue;
      }
      if (Date.now() - started > timeoutMs) {
        throw new AppError(`Timed out waiting for the env file lock (${lockPath})`, {
          status: 409,
          code: 'env_file_busy',
        });
      }
      sleepSync(25);
    }
  }
  try {
    return fn();
  } finally {
    try {
      if (readFileSync(lockPath, 'utf8').includes(token)) unlinkSync(lockPath);
    } catch {
      // best effort
    }
  }
}

async function lockIsStale(lockPath, staleMs) {
  try {
    const info = await stat(lockPath);
    const { host, pid } = parseLockOwner(await readFile(lockPath, 'utf8').catch(() => ''));
    if (pidIsGone(host, pid)) return true;
    return Date.now() - info.mtimeMs > staleMs;
  } catch {
    return false;
  }
}

/**
 * Asynchronous advisory lock for env read-modify-write cycles.
 * Uses the same lock file as `withEnvFileLockSync`.
 */
export async function withEnvFileLock(path, fn, { timeoutMs = 5000, staleMs = 30_000 } = {}) {
  const lockPath = `${path}.lock`;
  const token = `${process.pid}-${Date.now()}-${Math.random().toString(16).slice(2)}`;
  const started = Date.now();
  let handle = null;
  for (;;) {
    try {
      handle = await open(lockPath, 'wx', 0o600);
      await handle.writeFile(`${hostname()}\n${process.pid}\n${token}\n${new Date().toISOString()}\n`, 'utf8');
      break;
    } catch (err) {
      if (err.code !== 'EEXIST') throw err;
      if (await lockIsStale(lockPath, staleMs)) {
        await rm(lockPath, { force: true }).catch(() => {});
        continue;
      }
      if (Date.now() - started > timeoutMs) {
        throw new AppError(`Timed out waiting for the env file lock (${lockPath})`, {
          status: 409,
          code: 'env_file_busy',
        });
      }
      await new Promise((resolvePromise) => setTimeout(resolvePromise, 50));
    }
  }
  try {
    return await fn();
  } finally {
    await handle?.close().catch(() => {});
    // Only remove the lock when it is still ours: if a stalled holder had it
    // reclaimed, unlinking would delete the new owner's lock.
    try {
      const body = await readFile(lockPath, 'utf8');
      if (body.includes(token)) await rm(lockPath, { force: true }).catch(() => {});
    } catch {
      // best effort
    }
  }
}

/** Writes a file atomically (temp sibling + rename), applying a mode when given. */
export function writeFileAtomicSync(path, text, { mode } = {}) {
  const temp = `${path}.${process.pid}.${Date.now()}.${Math.random().toString(16).slice(2)}.tmp`;
  writeFileSync(temp, text, { encoding: 'utf8', ...(mode !== undefined ? { mode } : {}) });
  for (let attempt = 0; ; attempt += 1) {
    try {
      renameSync(temp, path);
      break;
    } catch (err) {
      // Windows antivirus/indexers can hold the target open momentarily.
      if (attempt < 3) {
        sleepSync(20);
        continue;
      }
      try {
        rmSync(temp, { force: true });
      } catch {
        // best effort
      }
      throw err;
    }
  }
  if (mode !== undefined) {
    try {
      chmodSync(path, mode);
    } catch {
      // Windows: best effort.
    }
  }
}

/** Writes a file atomically (temp sibling + rename), applying a mode when given. */
export async function writeFileAtomic(path, text, { mode } = {}) {
  const temp = `${path}.${process.pid}.${Date.now()}.${Math.random().toString(16).slice(2)}.tmp`;
  await writeFile(temp, text, { encoding: 'utf8', ...(mode !== undefined ? { mode } : {}) });
  try {
    await rename(temp, path);
  } catch (err) {
    // Do not leave the temp sibling behind when the replace fails.
    await rm(temp, { force: true }).catch(() => {});
    throw err;
  }
  if (mode !== undefined) {
    try {
      await chmod(path, mode);
    } catch {
      // Windows: best effort.
    }
  }
}

export { ENV_VALUE_PREFIX, isEncryptedEnvValue } from './crypto.js';
