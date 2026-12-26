import { randomUUID } from 'node:crypto';
import { chmodSync, existsSync, mkdirSync, readFileSync, renameSync, rmSync, statSync, writeFileSync } from 'node:fs';
import { dirname, resolve } from 'node:path';
import { AppError, badRequest, conflict, notFound } from '../util/errors.js';
import { validatePassword, validateUsername } from '../config.js';
import { withStoreFileLock } from './store-lock.js';
import {
  dummySecretHash,
  hashSecret,
  secretNeedsRehash,
  verifySecret,
} from './passwords.js';

function normaliseUsername(username) {
  const value = String(username ?? '').trim();
  const problem = validateUsername(value);
  if (problem) throw badRequest(problem);
  return value;
}

function usernameKey(username) {
  return String(username ?? '').toLowerCase();
}

function writeJsonAtomic(file, payload) {
  const dir = dirname(file);
  if (!existsSync(dir)) mkdirSync(dir, { recursive: true, mode: 0o700 });
  const temp = `${file}.${process.pid}.${Date.now()}.tmp`;
  writeFileSync(temp, `${JSON.stringify(payload, null, 2)}\n`, { encoding: 'utf8', mode: 0o600 });
  try {
    chmodSync(temp, 0o600);
  } catch {
    // Windows has no POSIX mode bits.
  }
  try {
    renameSync(temp, file);
  } catch (err) {
    try {
      rmSync(temp, { force: true });
    } catch {
      // best effort
    }
    throw err;
  }
  try {
    chmodSync(file, 0o600);
  } catch {
    // Windows: best effort.
  }
}

/**
 * File-backed dashboard user store. Only Argon2id PHC strings are persisted;
 * plaintext passwords never touch disk.
 */
export class UserStore {
  constructor({ file, logger, argon2, now = () => Date.now(), onChange }) {
    this.file = resolve(file);
    this.logger = logger;
    this.argon2 = argon2;
    this.now = now;
    this.onChange = onChange ?? null;
    this.users = [];
    this._loaded = false;
    this._existedAtInit = false;
    this._queue = Promise.resolve();
    this._fileSignature = null;
  }

  _statFile() {
    try {
      const info = statSync(this.file);
      return `${info.mtimeMs}:${info.size}`;
    } catch {
      return 'missing';
    }
  }

  /**
   * Reloads users.json when another process (the documented `pcloud-ui user`
   * CLI, run in a separate container/process) changed it. Without this, a
   * removed user's session and old password kept working until restart, and a
   * newly added user could not sign in at all.
   */
  reloadIfChanged() {
    if (!this._loaded) return false;
    const signature = this._statFile();
    if (signature === this._fileSignature) return false;
    this._fileSignature = signature;
    if (signature === 'missing') {
      if (this.users.length > 0) {
        this.users = [];
        return true;
      }
      return false;
    }
    let parsed;
    try {
      parsed = JSON.parse(readFileSync(this.file, 'utf8'));
    } catch (err) {
      // A half-written or briefly unreadable file must not wipe the working
      // in-memory user list; keep the previous snapshot and log.
      this.logger?.warn?.('Could not reload users file; keeping previous state', {
        message: err?.message ?? String(err),
      });
      return false;
    }
    if (!parsed || typeof parsed !== 'object' || !Array.isArray(parsed.users)) {
      this.logger?.warn?.('users file is malformed; keeping previous state');
      return false;
    }
    const next = parsed.users.filter(
      (u) => u && typeof u.username === 'string' && typeof u.passwordHash === 'string',
    );
    const before = JSON.stringify(this.users);
    this.users = next;
    return JSON.stringify(next) !== before;
  }

  async init() {
    if (this._loaded) return;
    this._existedAtInit = existsSync(this.file);
    this._fileSignature = this._statFile();
    if (this._existedAtInit) {
      let parsed;
      try {
        parsed = JSON.parse(readFileSync(this.file, 'utf8'));
      } catch (err) {
        throw new AppError(`Cannot read users file ${this.file}: ${err.message}`, {
          status: 500,
          code: 'invalid_config',
        });
      }
      if (!parsed || typeof parsed !== 'object' || !Array.isArray(parsed.users)) {
        throw new AppError(`Users file ${this.file} is malformed`, {
          status: 500,
          code: 'invalid_config',
        });
      }
      this.users = parsed.users.filter(
        (u) => u && typeof u.username === 'string' && typeof u.passwordHash === 'string',
      );
    }
    this._loaded = true;
  }

  _withLock(fn) {
    const run = this._queue.then(fn, fn);
    this._queue = run.then(
      () => undefined,
      () => undefined,
    );
    return run;
  }

  _persist() {
    // Under a cross-process lock, reload first so a CLI user change that
    // landed while this process was running is not overwritten.
    withStoreFileLock(this.file, () => {
      this.reloadIfChanged();
      writeJsonAtomic(this.file, { version: 1, users: this.users });
    });
    this._fileSignature = this._statFile();
  }

  list() {
    this.reloadIfChanged();
    return this.users.map(({ id, username, createdAt, updatedAt, disabled }) => ({
      id,
      username,
      createdAt,
      updatedAt,
      disabled: Boolean(disabled),
    }));
  }

  count() {
    this.reloadIfChanged();
    return this.users.length;
  }

  findByUsername(username) {
    this.reloadIfChanged();
    const key = usernameKey(username);
    return this.users.find((u) => usernameKey(u.username) === key) ?? null;
  }

  findById(id) {
    this.reloadIfChanged();
    return this.users.find((u) => u.id === id) ?? null;
  }

  async createUser({ username, password }) {
    const name = normaliseUsername(username);
    const problem = validatePassword(password);
    if (problem) throw badRequest(problem);
    return this._withLock(async () => {
      if (this.findByUsername(name)) {
        throw conflict(`User "${name}" already exists`);
      }
      const now = new Date(this.now()).toISOString();
      const user = {
        id: randomUUID(),
        username: name,
        passwordHash: await hashSecret(password, this.argon2),
        createdAt: now,
        updatedAt: now,
        passwordChangedAt: now,
        disabled: false,
      };
      this.users.push(user);
      this._persist();
      await this.onChange?.('password', user);
      return this._public(user);
    });
  }

  async setPassword(username, password) {
    const problem = validatePassword(password);
    if (problem) throw badRequest(problem);
    return this._withLock(async () => {
      const user = this.findByUsername(username);
      if (!user) throw notFound(`User "${username}" not found`);
      const now = new Date(this.now()).toISOString();
      user.passwordHash = await hashSecret(password, this.argon2);
      user.updatedAt = now;
      user.passwordChangedAt = now;
      this._persist();
      await this.onChange?.('password', user);
      this.logger?.info?.('Dashboard password changed', { username: user.username });
      return this._public(user);
    });
  }

  async removeUser(username) {
    return this._withLock(async () => {
      const user = this.findByUsername(username);
      if (!user) throw notFound(`User "${username}" not found`);
      this.users = this.users.filter((u) => u.id !== user.id);
      this._persist();
      await this.onChange?.('removed', user);
      this.logger?.info?.('Dashboard user removed', { username: user.username });
      return { username: user.username, removed: true };
    });
  }

  /**
   * Verifies a username/password pair. Returns the public user or null.
   * Unknown users still spend one Argon2 verification against a dummy hash so
   * timing does not disclose which usernames exist.
   */
  async authenticate(username, password) {
    const name = String(username ?? '').trim();
    const candidate = String(password ?? '');
    const user = this.findByUsername(name);
    if (!user || user.disabled) {
      const dummy = await dummySecretHash(this.argon2);
      await verifySecret(dummy, candidate);
      return null;
    }
    const ok = await verifySecret(user.passwordHash, candidate);
    if (!ok) return null;
    if (secretNeedsRehash(user.passwordHash, this.argon2)) {
      // Opportunistic upgrade on a successful login. Failures here must not
      // reject an otherwise valid login.
      this._withLock(async () => {
        const fresh = await hashSecret(candidate, this.argon2);
        const current = this.users.find((u) => u.id === user.id);
        if (!current) return;
        current.passwordHash = fresh;
        current.updatedAt = new Date(this.now()).toISOString();
        this._persist();
      }).catch((err) => this.logger?.warn?.('Could not rehash password', { message: err?.message }));
    }
    return this._public(user);
  }

  /** Creates the configured admin only when the store was empty on startup. */
  async ensureBootstrap({ username, password }) {
    if (!username || !password) return { created: false };
    if (this.users.length > 0) {
      if (!this.findByUsername(username)) {
        this.logger?.debug?.(
          'UI_ADMIN_USERNAME is not created because dashboard users already exist; use `pcloud-ui user add`',
        );
      }
      return { created: false };
    }
    if (this._existedAtInit) return { created: false };
    const user = await this.createUser({ username, password });
    return { created: true, user };
  }

  _public(user) {
    return {
      id: user.id,
      username: user.username,
      createdAt: user.createdAt,
      updatedAt: user.updatedAt,
    };
  }
}

export { generateSessionMaterial } from './session-tokens.js';
