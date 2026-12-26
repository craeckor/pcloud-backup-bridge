import { createHash } from 'node:crypto';
import { existsSync, readFileSync, statSync, watch } from 'node:fs';
import { resolve } from 'node:path';
import { AppError } from '../util/errors.js';
import {
  ENV_KEY_VARS,
  ENV_VALUE_PREFIX,
  createEnvKeyFile,
  decryptEnvText,
  decryptEnvValues,
  defaultEnvKeyPath,
  encryptEnvText,
  hasEncryptedValues,
  isEncryptedEnvValue,
  listPlaintextKeys,
  resolveEnvKey,
  withEnvFileLockSync,
  writeEnvKeyFile,
  writeFileAtomicSync,
} from './vault.js';
import { deriveEnvPublicKey, encryptEnvValue } from './crypto.js';
import { isSafeEnvKey, parseEnvDocument, parseDotEnv, serializeEnvDocument } from './parse.js';

/**
 * Live, layered configuration for an encrypted .env file.
 *
 * `EnvManager` owns dotenv state for a process:
 *   - loads `./.env` and an optional `--env <path>` file (explicit wins)
 *   - decrypts `enc:v1:` values (private key from env, `--key-file`, `.env.key`)
 *   - exports values into `process.env`, remembering the ones it wrote so an
 *     external edit is distinguishable from a real environment override
 *   - watches the files and re-applies changes immediately through listeners
 *   - when a plaintext value appears in a file that holds encrypted values,
 *     encrypts it in place and reloads, so the secret never stays on disk
 *
 * Layering rules:
 *   1. A real environment variable set before startup wins and is never touched.
 *   2. A value this process exported is replaced when the file changes.
 *   3. Removing a key from the file removes the value it exported.
 */

const DEFAULT_DEBOUNCE_MS = 75;

function contentHash(text) {
  return createHash('sha256').update(text).digest('hex');
}

function tryMode(file) {
  try {
    return statSync(file).mode & 0o777;
  } catch {
    return undefined;
  }
}

/** Compares two plain objects for exact key/value equality. */
function sameValues(a, b) {
  const aKeys = Object.keys(a);
  const bKeys = Object.keys(b);
  if (aKeys.length !== bKeys.length) return false;
  for (const key of aKeys) {
    if (!Object.prototype.hasOwnProperty.call(b, key)) return false;
    if (a[key] !== b[key]) return false;
  }
  return true;
}

/**
 * Applies decrypted file values to an environment object.
 *
 * @param {Map<string,string>} merged key/value pairs from all files
 * @param {object} [options]
 * @param {object} [options.env] target environment (defaults to process.env)
 * @param {Set<string>} [options.managed] keys the manager previously exported
 * @param {Set<string>} [options.fixed] real environment variables present at
 *   startup: they always win and are never touched
 * @returns {{applied:string[], removed:string[]}}
 */
export function applyEnvValues(merged, { env = process.env, managed = new Set(), fixed = new Set() } = {}) {
  const applied = [];
  const removed = [];
  for (const [key, value] of merged) {
    if (!isSafeEnvKey(key)) continue;
    if (fixed.has(key)) continue;
    const current = env[key];
    const blocked = current !== undefined && String(current).trim() !== '' && !managed.has(key);
    if (blocked) continue;
    if (current !== value) env[key] = value;
    managed.add(key);
    applied.push(key);
  }
  for (const key of [...managed]) {
    if (merged.has(key)) continue;
    if (fixed.has(key)) continue;
    delete env[key];
    managed.delete(key);
    removed.push(key);
  }
  return { applied, removed };
}

export class EnvManager {
  /**
   * @param {object} [options]
   * @param {string} [options.path] explicit env file (`--env`)
   * @param {boolean} [options.required] require the explicit file to exist
   * @param {object} [options.env] environment object (defaults to process.env)
   * @param {object} [options.envKey] pre-resolved `{ privateKey, publicKey, keyFile }`
   * @param {string} [options.keyFile] explicit key file path
   * @param {boolean} [options.watch] watch files for changes
   * @param {boolean} [options.autoEncrypt] encrypt plaintext values written to
   *   an encrypted file (defaults to `watch`)
   * @param {object} [options.logger]
   * @param {number} [options.debounceMs]
   */
  constructor({
    path,
    required = false,
    env = process.env,
    envKey,
    keyFile,
    watch: watchEnabled = false,
    autoEncrypt,
    encryptPlaintext = false,
    logger,
    debounceMs = DEFAULT_DEBOUNCE_MS,
    persistentWatchers = false,
  } = {}) {
    this.env = env;
    this.logger = logger;
    this.persistentWatchers = persistentWatchers;
    this.watchEnabled = watchEnabled;
    this.autoEncrypt = autoEncrypt ?? watchEnabled;
    // Rewriting a fully plaintext file into ciphertext only happens when the
    // caller asked for it (`serve`, `env watch`), and only when a usable key
    // pair is available. A plaintext value appearing in a file that already has
    // encrypted values is re-encrypted regardless of this flag.
    this.encryptPlaintext = encryptPlaintext;
    this.debounceMs = debounceMs;
    this.keyFile = keyFile;
    this.envKeyOption = envKey;

    // Snapshot real environment variables in `load()`, after values that arrive
    // already encrypted (Docker `env_file:`) have been decrypted.
    this.fixed = new Set();

    const cwdFile = resolve(process.cwd(), '.env');
    const explicitFile = path ? resolve(path) : null;
    this.explicitPath = explicitFile;
    this.files = explicitFile && explicitFile !== cwdFile ? [cwdFile, explicitFile] : [explicitFile || cwdFile];
    this.requiredPath = required ? explicitFile : null;

    this.managed = new Set();
    this.listeners = new Set();
    this.watchers = [];
    this.timer = null;
    this.lastLoaded = new Map(); // file -> { text, hash }
    this.lastSnapshot = new Map(); // file -> { values, encryptedKeys }
    this.keyCache = new Map(); // file -> { signature, key }
    this.lastKeySignatures = new Map(); // key file path -> mtime/size signature
    this.warnedPlaintextNoKey = false;
    this._closed = false;
  }

  /** Keys whose values were encrypted in the most recent load. */
  get encryptedKeys() {
    const out = [];
    for (const entry of this.lastSnapshot.values()) {
      for (const key of entry.encryptedKeys ?? []) out.push(key);
    }
    return out;
  }

  /** Loads the files (decrypting values) and exports them to `env`. */
  load() {
    this._prepareEnvironment();
    const loadedFiles = this._readAll({ encryptOnLoad: this.autoEncrypt });
    const merged = this._merge(loadedFiles);
    const result = applyEnvValues(merged, {
      env: this.env,
      managed: this.managed,
      fixed: this.fixed,
    });
    return {
      loaded: loadedFiles.length > 0,
      path: loadedFiles.at(-1)?.path ?? this.files.at(-1),
      files: loadedFiles.map((f) => f.path),
      keys: result.applied,
      removed: result.removed,
    };
  }

  _readAll({ encryptOnLoad = false } = {}) {
    const out = [];
    for (const file of this.files) {
      const entry = this._readOne(file, { encryptOnLoad });
      if (entry) out.push(entry);
    }
    return out;
  }

  /**
   * Decrypts environment variables that carry an `enc:v1:` value (for example
   * passed through Docker's `env_file:`), then snapshots the real environment.
   */
  _prepareEnvironment() {
    const encrypted = [];
    for (const [key, value] of Object.entries(this.env)) {
      if (key.startsWith('PCB_ENV_') || !isSafeEnvKey(key)) continue;
      if (isEncryptedEnvValue(value)) encrypted.push(key);
    }
    if (encrypted.length > 0) {
      // Resolve against the first readable env file so an inline key
      // (PCB_ENV_PRIVATE_KEY in the file) also works when the encrypted values
      // arrived through the process environment.
      const file = this.files.find((f) => existsSync(f)) || this.files[0];
      let fileText = '';
      try {
        fileText = readFileSync(file, 'utf8');
      } catch {
        // No env file: resolve from environment/key file only.
      }
      const key = this._getKey(file, fileText);
      if (!key.privateKey) {
        throw new AppError(
          'Environment contains encrypted values but no env key is available ' +
            '(set PCB_ENV_PRIVATE_KEY or mount .env.key)',
          { status: 500, code: 'env_key_missing' },
        );
      } else {
        for (const name of encrypted) {
          this.env[name] = decryptEnvValues({ [name]: this.env[name] }, {
            privateKey: key.privateKey,
            file: 'environment',
          }).values[name];
        }
      }
    }

    // Only variables present and non-empty are genuine operator overrides.
    // Values that were encrypted in the environment count as operator-provided
    // after decryption and stay fixed for the process lifetime.
    this.fixed = new Set();
    for (const [key, value] of Object.entries(this.env)) {
      if (value !== undefined && String(value).trim() !== '' && !key.startsWith('PCB_ENV_')) this.fixed.add(key);
    }
  }

  /**
   * Resolves the key file path the same way resolveEnvKey does, so the cache
   * signature and the watcher stat the file that is actually used.
   * `--key-file` wins, then PCB_ENV_KEY_FILE, then `.env.key` next to the file.
   */
  _keyFilePath(file) {
    const envKeyFile = String(this.env.PCB_ENV_KEY_FILE || '').trim();
    return resolve(this.keyFile || envKeyFile || defaultEnvKeyPath(file));
  }

  _getKey(file, text, { forceReload = false } = {}) {
    if (this.envKeyOption) return this.envKeyOption;

    const keyFile = this._keyFilePath(file);
    let fileSignature = 'none';
    try {
      const info = statSync(keyFile);
      fileSignature = `${info.mtimeMs}:${info.size}`;
    } catch {
      fileSignature = 'none';
    }
    // A key variable this manager exported itself (from an inline key or a
    // previous load) is not an operator override. Passing it back into
    // resolveEnvKey made the old inline key win forever, so rotating the
    // inline key pair in the file broke decryption on reload.
    const envForResolve = { ...this.env };
    for (const name of [ENV_KEY_VARS.private, ENV_KEY_VARS.public]) {
      if (this.managed.has(name)) delete envForResolve[name];
    }
    // The key can also come from the environment (PCB_ENV_PRIVATE_KEY /
    // PCB_ENV_PUBLIC_KEY) or be inline in the env file. Include those in the
    // cache signature so a rotated key is never served from the cache.
    const envSignature = `${contentHash(envForResolve.PCB_ENV_PRIVATE_KEY || '')}:${contentHash(
      envForResolve.PCB_ENV_PUBLIC_KEY || '',
    )}`;
    let signature = `${fileSignature}:${envSignature}`;
    try {
      signature += `:${contentHash(text)}`;
    } catch {
      // Hashing is best-effort; the file signature alone still invalidates.
    }
    const cached = this.keyCache.get(file);
    if (!forceReload && cached && cached.signature === signature) return cached.key;

    let key = resolveEnvKey({ envFile: file, env: envForResolve, keyFile: this.keyFile });
    // A file may carry its own key variables; honour that for portability.
    if (!key.privateKey && !key.publicKey) {
      const inline = parseDotEnv(text);
      if (inline.PCB_ENV_PRIVATE_KEY) {
        key = resolveEnvKey({
          envFile: file,
          env: {
            ...envForResolve,
            PCB_ENV_PRIVATE_KEY: inline.PCB_ENV_PRIVATE_KEY,
            PCB_ENV_PUBLIC_KEY: inline.PCB_ENV_PUBLIC_KEY || '',
          },
          keyFile: this.keyFile,
        });
      }
    }
    if (!key.publicKey && key.privateKey) key.publicKey = deriveEnvPublicKey(key.privateKey);
    this.keyCache.set(file, { signature, key });
    return key;
  }

  _readOne(file, { encryptOnLoad = false } = {}) {
    let text;
    try {
      text = readFileSync(file, 'utf8');
    } catch (err) {
      if (file === this.requiredPath) {
        throw new AppError(`Cannot read env file ${file}: ${err.message}`, {
          status: 500,
          code: 'invalid_config',
        });
      }
      // Only a missing file means "removed". A transient read failure (EACCES,
      // EBUSY while an editor is mid-save on Windows) must not be treated as a
      // removal: that unsets every key from this file and can apply a partial
      // config. Rethrow so reload() rolls back and the watcher retries later.
      if (err.code !== 'ENOENT') {
        throw new AppError(`Cannot read env file ${file}: ${err.message}`, {
          status: 500,
          code: 'invalid_config',
          cause: err,
        });
      }
      this.lastLoaded.delete(file);
      this.lastSnapshot.delete(file);
      return null;
    }

    const key = this._getKey(file, text);
    const raw = parseDotEnv(text);
    // A value that cannot be decrypted is a configuration error: exporting the
    // ciphertext as if it were the secret would fail later with a confusing
    // upstream auth error. The thrown message names the key, never the value.
    let { values, encryptedKeys } = decryptEnvValues(raw, {
      privateKey: key.privateKey,
      file,
    });

    if (encryptOnLoad && this.autoEncrypt && (this.encryptPlaintext || hasEncryptedValues(text))) {
      const plaintext = listPlaintextKeys(text);
      // Requiring the private key too means we only rewrite plaintext into
      // ciphertext we can ourselves read back: encrypting with a public key
      // alone would make the file undecryptable on the next start.
      if (plaintext.length > 0 && key.publicKey && key.privateKey) {
        let nextText = text;
        let changed = false;
        let encrypted = false;
        let lockedKey = key;
        try {
          // Re-read under the lock: another process (the dashboard CLI) may
          // have edited the file between the read above and this write. The
          // text returned here becomes the snapshot, so this process does not
          // later mistake the other process's change for a fresh edit. Re-resolve
          // the key too: the other process may have rotated an inline key pair.
          ({ text: nextText, changed, key: lockedKey } = withEnvFileLockSync(
            file,
            () => {
              const current = existsSync(file) ? readFileSync(file, 'utf8') : text;
              const currentKey = this._getKey(file, current, { forceReload: true });
              if (!currentKey.publicKey) return { text: current, changed: false, key: currentKey };
              const result = encryptEnvText(current, currentKey.publicKey);
              if (result.changed) writeFileAtomicSync(file, result.text, { mode: tryMode(file) ?? 0o600 });
              return { ...result, key: currentKey };
            },
            // This runs inside a synchronous file-watcher callback. Waiting the
            // full 5 s (with Atomics.wait) for a lock held by the dashboard CLI
            // would freeze every in-flight upload/download on the bridge's event
            // loop. Give up quickly; the next change event retries.
            { timeoutMs: 250 },
          ));
          if (changed) encrypted = true;
        } catch (err) {
          this.logger?.warn('Could not encrypt plaintext .env values', {
            file,
            error: err?.message ?? String(err),
          });
        }
        if (nextText !== text) {
          text = nextText;
          const decrypted = decryptEnvValues(parseDotEnv(text), { privateKey: lockedKey.privateKey, file });
          values = decrypted.values;
          encryptedKeys = decrypted.encryptedKeys;
          if (encrypted) this.logger?.info('Encrypted plaintext .env values in place', { file, keys: plaintext });
        }
      } else if (plaintext.length > 0 && !this.warnedPlaintextNoKey) {
        this.warnedPlaintextNoKey = true;
        this.logger?.warn(
          'Plaintext values in the env file are not encrypted; run `pcloud-backup env keygen` then `env encrypt --in-place`',
          { file, keys: plaintext },
        );
      }
    }

    const hash = contentHash(text);
    this.lastLoaded.set(file, { text, hash });
    this.lastSnapshot.set(file, { values, encryptedKeys });
    return { path: file, values, encryptedKeys, key };
  }

  _merge(loadedFiles) {
    const merged = new Map();
    for (const entry of loadedFiles) {
      for (const [key, value] of Object.entries(entry.values)) {
        // `--env` layers over `./.env`; files arrive in ascending priority.
        merged.set(key, value);
      }
    }
    return merged;
  }

  /**
   * Writes a key/value pair into the highest-priority env file, encrypting the
   * value when an encryption key is available. Used by tests and tooling; the
   * watcher then picks the change up like a manual edit.
   */
  async setValue(key, value) {
    if (!/^[A-Za-z_][A-Za-z0-9_]*$/.test(key) || !isSafeEnvKey(key)) {
      throw new AppError('Env key must be an identifier', { status: 400, code: 'bad_request' });
    }
    const file = this.files.at(-1);
    // Read-modify-write under the same lock the dashboard uses, so a
    // concurrent edit from the other process is not overwritten.
    return withEnvFileLockSync(file, () => {
      const current = readFileSync(file, 'utf8');
      const keyMaterial = this._getKey(file, current, { allowCreate: false, forceReload: true });
      const plain = String(value);
      const encoded = plain === '' ? '' : keyMaterial.publicKey ? encryptEnvValue(plain, keyMaterial.publicKey) : plain;
      const doc = parseEnvDocument(current);
      let found = false;
      for (const line of doc.lines) {
        if (line.kind !== 'assignment' || line.key !== key) continue;
        line.value = encoded;
        line.raw = `${line.lead}${line.exportPrefix}${line.key}${line.beforeEq ?? ''}=${line.afterEq ?? ''}${encoded}${line.suffix}`;
        found = true;
      }
      if (!found) {
        doc.lines.push({ kind: 'assignment', raw: `${key}=${encoded}`, key, value: encoded, suffix: '' });
      }
      writeFileAtomicSync(file, serializeEnvDocument(doc), { mode: tryMode(file) ?? 0o600 });
      return file;
    });
  }

  /** Registers a callback invoked after every reload with `{ changed, applied, removed }`. */
  onChange(listener) {
    this.listeners.add(listener);
    return () => this.listeners.delete(listener);
  }

  /**
   * Re-reads files and applies changes. File contents are compared by value, so
   * a watcher event that did not change a value triggers no listener.
   *
   * The apply is transactional: if any listener rejects the new values (the
   * `serve` listener validates them with `loadConfig`), the environment and the
   * watcher snapshots are restored, so an invalid edit leaves the running
   * configuration exactly as it was. Without this, `process.env` was already
   * mutated while the log claimed the previous configuration was still in use.
   */
  reload() {
    const previousSnapshot = new Map(this.lastSnapshot);
    const previousLoaded = new Map(this.lastLoaded);
    const rollbackSnapshots = () => {
      this.lastSnapshot = new Map(previousSnapshot);
      this.lastLoaded = new Map(previousLoaded);
    };
    // `_readOne` mutates lastSnapshot/lastLoaded for each file as it reads. If
    // a later file throws (a key/decryption failure), those mutations must be
    // rolled back too: otherwise the watcher believes the first file's new
    // content was already applied (hash updated) and silently suppresses the
    // reload once the bad file is fixed.
    let loadedFiles;
    try {
      loadedFiles = this._readAll({ encryptOnLoad: this.autoEncrypt });
    } catch (err) {
      rollbackSnapshots();
      throw err;
    }
    const nowPaths = new Set(loadedFiles.map((f) => f.path));
    let changed = false;
    for (const file of [...this.lastSnapshot.keys()]) {
      if (!nowPaths.has(file)) {
        changed = true;
        this.lastSnapshot.delete(file);
      }
    }
    for (const entry of loadedFiles) {
      const before = previousSnapshot.get(entry.path);
      if (!before) {
        changed = true;
        continue;
      }
      if (!sameValues(before.values, entry.values)) changed = true;
    }

    const merged = this._merge(loadedFiles);
    // Remember every environment entry the apply can touch before it does.
    const savedEnv = new Map();
    for (const key of [...merged.keys(), ...this.managed]) {
      savedEnv.set(key, Object.prototype.hasOwnProperty.call(this.env, key) ? this.env[key] : undefined);
    }
    const savedManaged = new Set(this.managed);
    const restoreEnv = () => {
      for (const [key, value] of savedEnv) {
        if (value === undefined) delete this.env[key];
        else this.env[key] = value;
      }
      for (const key of this.managed) {
        if (!savedManaged.has(key) && !savedEnv.has(key)) delete this.env[key];
      }
      this.managed = savedManaged;
    };

    const result = applyEnvValues(merged, {
      env: this.env,
      managed: this.managed,
      fixed: this.fixed,
    });
    if (changed || result.applied.length || result.removed.length) {
      const payload = {
        changed,
        applied: result.applied,
        removed: result.removed,
        files: loadedFiles.map((f) => f.path),
      };
      let failure = null;
      for (const listener of this.listeners) {
        try {
          listener(payload);
        } catch (err) {
          failure ??= err;
          this.logger?.warn('Env change listener rejected the reload', {
            error: err?.message ?? String(err),
          });
        }
      }
      if (failure) {
        restoreEnv();
        rollbackSnapshots();
        throw failure;
      }
    }
    return { changed, ...result };
  }

  /** Starts watching the env files for changes. */
  startWatching() {
    if (!this.watchEnabled || this.watchers.length > 0) return;
    const targets = new Set();
    for (const file of this.files) {
      const dir = resolve(file, '..');
      if (existsSync(dir)) targets.add(dir);
    }
    for (const target of targets) {
      try {
        const watcher = watch(target, { persistent: this.persistentWatchers }, () => this._scheduleReload());
        watcher.on('error', () => {
          // Drop a failed watcher from the list: leaving it in place made
          // startWatching() believe it was already attached and prevented a
          // retry on the next call.
          const index = this.watchers.indexOf(watcher);
          if (index !== -1) this.watchers.splice(index, 1);
          try {
            watcher.close();
          } catch {
            // ignore
          }
          // A transient watch error (inotify limit, network mount) used to
          // disable live reload until restart. Re-attach once after a delay,
          // unless the manager is shutting down.
          if (!this._closed && !this._watchRetryTimer) {
            this._watchRetryTimer = setTimeout(() => {
              this._watchRetryTimer = null;
              if (!this._closed) this.startWatching();
            }, 5000);
            this._watchRetryTimer.unref?.();
          }
        });
        this.watchers.push(watcher);
      } catch {
        // A filesystem that cannot watch (some network mounts) degrades to
        // load-on-start and manual `env reload`; never fail startup over it.
      }
    }
  }

  /** Debounces filesystem events into one reload. */
  _scheduleReload() {
    if (this._closed) return;
    if (this.timer) clearTimeout(this.timer);
    this.timer = setTimeout(() => {
      this.timer = null;
      this._handleWatch();
    }, this.debounceMs);
    this.timer.unref?.();
  }

  _handleWatch() {
    if (this._closed) return;
    try {
      // A watcher fires for unrelated siblings and twice per atomic save. Only
      // reload when an env file's content hash actually changed; `_readOne`
      // encrypts plaintext values on the way.
      const signaturesChanged = this.files.some((file) => {
        const entry = this.lastLoaded.get(file);
        let current;
        try {
          current = readFileSync(file, 'utf8');
        } catch {
          return Boolean(entry);
        }
        if (!entry) return true;
        return contentHash(current) !== entry.hash;
      });
      // Also reload when any resolved key file appears or changes: a rotated
      // key must not leave values decrypted with the previous one, and when
      // `./.env` and `--env <other>` each have their own `.env.key`, checking
      // only the last one missed a rotation next to the first.
      const keyChanged = this.files.some((file) => {
        // Same resolution as _getKey/resolveEnvKey, so the watcher and the key
        // cache never disagree about which file was rotated.
        const keyPath = this._keyFilePath(file);
        const seen = this.lastKeySignatures.get(keyPath);
        let signature = 'none';
        try {
          const info = statSync(keyPath);
          signature = `${info.mtimeMs}:${info.size}`;
        } catch {
          signature = 'none';
        }
        this.lastKeySignatures.set(keyPath, signature);
        return signature !== (seen ?? 'none');
      });
      if (!signaturesChanged && !keyChanged) return;
      const result = this.reload();
      this.logger?.info('Environment file changed', {
        changed: result.changed,
        applied: result.applied.length,
        removed: result.removed.length,
      });
    } catch (err) {
      this.logger?.error('Failed to reload environment file', {
        error: err?.message ?? String(err),
        code: err?.code,
      });
    }
  }

  /** Stops watching and clears pending timers. */
  close() {
    this._closed = true;
    if (this.timer) clearTimeout(this.timer);
    this.timer = null;
    for (const watcher of this.watchers) {
      try {
        watcher.close();
      } catch {
        // ignore
      }
    }
    this.watchers = [];
    if (this._watchRetryTimer) clearTimeout(this._watchRetryTimer);
    this._watchRetryTimer = null;
    this.listeners.clear();
  }
}

export {
  ENV_VALUE_PREFIX,
  isEncryptedEnvValue,
  createEnvKeyFile,
  writeEnvKeyFile,
  decryptEnvText,
  encryptEnvText,
  listPlaintextKeys,
  hasEncryptedValues,
  resolveEnvKey,
  defaultEnvKeyPath,
  parseDotEnv,
};
