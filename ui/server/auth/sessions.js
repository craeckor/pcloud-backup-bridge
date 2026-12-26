import { timingSafeEqual } from 'node:crypto';
import { chmodSync, existsSync, mkdirSync, readFileSync, renameSync, rmSync, statSync, writeFileSync } from 'node:fs';
import { dirname, resolve } from 'node:path';
import { AppError } from '../util/errors.js';
import { generateSessionMaterial, hashedSessionId } from './session-tokens.js';
import { hashSecret, verifySecret } from './passwords.js';
import { withStoreFileLock } from './store-lock.js';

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
 * File-backed session store.
 *
 * The token itself is a random 32-byte value handed to the browser in an
 * HttpOnly cookie. Only an Argon2id hash of it is persisted, so a leaked
 * sessions.json cannot be replayed. A SHA-256 lookup id (also hashed, with
 * salt) keeps verification to one Argon2 run instead of one per session.
 */
export class SessionStore {
  constructor({ file, logger, argon2, ttlMs = 12 * 60 * 60 * 1000, now = () => Date.now() }) {
    this.file = resolve(file);
    this.logger = logger;
    this.argon2 = argon2;
    this.ttlMs = ttlMs;
    this.now = now;
    this.sessions = [];
    this._loaded = false;
    this._queue = Promise.resolve();
    this._lastPrune = 0;
    this._byLookup = new Map();
    this._byId = new Map();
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

  _rebuildIndex() {
    this._byLookup = new Map(this.sessions.map((s) => [s.lookup, s]));
    this._byId = new Map(this.sessions.map((s) => [s.id, s]));
  }

  /**
   * Picks up changes written by another process (the dashboard CLI, or a
   * second replica) so a CLI logout/revoke or a fresh session is seen here
   * without a restart.
   */
  reloadIfChanged() {
    if (!this._loaded) return false;
    const signature = this._statFile();
    if (signature === this._fileSignature) return false;
    this._fileSignature = signature;
    if (signature === 'missing') {
      if (this.sessions.length > 0) {
        this.sessions = [];
        this._rebuildIndex();
        return true;
      }
      return false;
    }
    let parsed;
    try {
      parsed = JSON.parse(readFileSync(this.file, 'utf8'));
    } catch (err) {
      this.logger?.warn?.('Could not reload sessions file; keeping previous state', {
        message: err?.message ?? String(err),
      });
      return false;
    }
    if (!parsed || typeof parsed !== 'object' || !Array.isArray(parsed.sessions)) return false;
    const next = parsed.sessions.filter(
      (s) => s && typeof s.lookup === 'string' && typeof s.tokenHash === 'string',
    );
    const before = JSON.stringify(this.sessions);
    this.sessions = next;
    this._rebuildIndex();
    return JSON.stringify(next) !== before;
  }

  async init() {
    if (this._loaded) return;
    this._fileSignature = this._statFile();
    if (existsSync(this.file)) {
      let parsed;
      try {
        parsed = JSON.parse(readFileSync(this.file, 'utf8'));
      } catch (err) {
        throw new AppError(`Cannot read sessions file ${this.file}: ${err.message}`, {
          status: 500,
          code: 'invalid_config',
        });
      }
      if (!parsed || typeof parsed !== 'object' || !Array.isArray(parsed.sessions)) {
        throw new AppError(`Sessions file ${this.file} is malformed`, {
          status: 500,
          code: 'invalid_config',
        });
      }
      this.sessions = parsed.sessions.filter(
        (s) => s && typeof s.lookup === 'string' && typeof s.tokenHash === 'string',
      );
    }
    this._loaded = true;
    this._rebuildIndex();
    this._pruneExpired();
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
    // Cross-process lock + reload-before-write, so a CLI user change or a
    // second replica's session write is not overwritten by this snapshot.
    this._rebuildIndex();
    withStoreFileLock(this.file, () => {
      this.reloadIfChanged();
      writeJsonAtomic(this.file, { version: 1, sessions: this.sessions });
    });
    this._fileSignature = this._statFile();
  }

  _pruneExpired() {
    const now = this.now();
    this._lastPrune = now;
    const before = this.sessions.length;
    this.sessions = this.sessions.filter((s) => s.expiresAt > now);
    this._rebuildIndex();
    return this.sessions.length !== before;
  }

  async create(user, { userAgent } = {}) {
    const created = this.now();
    const { token } = generateSessionMaterial();
    const lookup = hashedSessionId(token);
    const tokenHash = await hashSecret(token, this.argon2);
    const session = {
      id: generateSessionMaterial().id,
      userId: user.id,
      username: user.username,
      lookup,
      tokenHash,
      createdAt: created,
      expiresAt: created + this.ttlMs,
      lastSeenAt: created,
      userAgent: String(userAgent ?? '').slice(0, 200),
    };
    return this._withLock(async () => {
      this.reloadIfChanged();
      const now = this.now();
      this.sessions = this.sessions.filter((s) => s.expiresAt > now);
      this.sessions.push(session);
      // Bound the file: a browser that re-logs-in repeatedly must not grow it
      // without limit. Keep the newest 500 sessions.
      if (this.sessions.length > 500) {
        this.sessions.sort((a, b) => b.createdAt - a.createdAt);
        this.sessions.length = 500;
      }
      this._rebuildIndex();
      this._persist();
      return { token, session: this._public(session) };
    });
  }

  /**
   * Resolves a cookie token to a live session.
   * Runs Argon2 verification only for the session whose lookup id matches.
   */
  async verify(token) {
    if (typeof token !== 'string' || token.length < 20 || token.length > 256) return null;
    this.reloadIfChanged();
    const now = this.now();
    const lookup = hashedSessionId(token);
    const candidate = this._findByLookup(lookup);
    if (!candidate) return null;
    if (candidate.expiresAt <= now) {
      await this.revokeByToken(token).catch(() => {});
      return null;
    }
    const ok = await verifySecret(candidate.tokenHash, token);
    if (!ok) return null;
    const session = { ...candidate, lastSeenAt: now };
    return session;
  }

  _findByLookup(lookup) {
    const indexed = this._byLookup.get(lookup);
    if (indexed) return indexed;
    // Fallback for a session list built before the index existed; keep the
    // constant-time comparison for the scan.
    const needle = Buffer.from(lookup, 'utf8');
    let match = null;
    for (const session of this.sessions) {
      const candidate = Buffer.from(session.lookup, 'utf8');
      if (candidate.length === needle.length && timingSafeEqual(candidate, needle)) {
        match = session;
      }
    }
    return match;
  }

  async revokeByToken(token) {
    const lookup = hashedSessionId(token);
    const target = this._findByLookup(lookup);
    if (!target) return false;
    return this._withLock(async () => {
      const before = this.sessions.length;
      this.sessions = this.sessions.filter((s) => s.id !== target.id);
      const changed = this.sessions.length !== before;
      if (changed) this._persist();
      return changed;
    });
  }

  /** Drops every session for a user (password change, removal, disable). */
  async revokeUser(userId) {
    return this._withLock(async () => {
      const before = this.sessions.length;
      this.sessions = this.sessions.filter((s) => s.userId !== userId);
      const changed = this.sessions.length !== before;
      if (changed) this._persist();
      return changed;
    });
  }

  /** Drops every session issued before `cutoffMs` for a user. */
  async revokeUserBefore(userId, cutoffMs) {
    return this._withLock(async () => {
      const before = this.sessions.length;
      this.sessions = this.sessions.filter((s) => !(s.userId === userId && s.createdAt < cutoffMs));
      const changed = this.sessions.length !== before;
      if (changed) this._persist();
      return changed;
    });
  }

  /** Keeps the rolling expiry within the absolute window. */
  async touch(token) {
    const lookup = hashedSessionId(token);
    const target = this._findByLookup(lookup);
    if (!target) return false;
    return this._withLock(async () => {
      const session = this._byId.get(target.id) ?? this.sessions.find((s) => s.id === target.id);
      if (!session) return false;
      const now = this.now();
      if (session.expiresAt <= now) return false;
      session.lastSeenAt = now;
      // Slide expiry, but never past the original absolute deadline (createdAt
      // + 30 days) so a stolen cookie cannot live forever.
      const absolute = session.createdAt + 30 * 24 * 60 * 60 * 1000;
      const nextExpiry = Math.min(now + this.ttlMs, absolute);
      // Only rewrite the file when the expiry actually moves: an unchanged
      // expiry would otherwise rewrite sessions.json on every request.
      const moved = nextExpiry !== session.expiresAt;
      session.expiresAt = nextExpiry;
      if (now - this._lastPrune > 60_000) this._pruneExpired();
      if (moved) this._persist();
      return true;
    });
  }

  listForUser(userId) {
    this.reloadIfChanged();
    return this.sessions.filter((s) => s.userId === userId).map((s) => this._public(s));
  }

  _public(session) {
    return {
      id: session.id,
      createdAt: new Date(session.createdAt).toISOString(),
      expiresAt: new Date(session.expiresAt).toISOString(),
      lastSeenAt: new Date(session.lastSeenAt).toISOString(),
    };
  }
}

