/**
 * Small in-memory login throttle. Keyed by client address and username so one
 * noisy IP cannot lock out every account, and one account cannot be sprayed
 * from a single address.
 */
export class LoginLimiter {
  constructor({ maxFailures = 10, windowMs = 15 * 60_000, lockoutMs = 15 * 60_000, maxEntries = 10_000 } = {}) {
    this.maxFailures = maxFailures;
    this.windowMs = windowMs;
    this.lockoutMs = lockoutMs;
    this.maxEntries = maxEntries;
    this.entries = new Map();
  }

  _key(ip, username) {
    return `${ip}|${String(username ?? '').trim().toLowerCase()}`;
  }

  _prune(now) {
    for (const [key, entry] of this.entries) {
      if (entry.lockedUntil <= now && now - entry.firstAt > this.windowMs) {
        this.entries.delete(key);
      }
    }
    if (this.entries.size > this.maxEntries) {
      const excess = this.entries.size - this.maxEntries;
      let removed = 0;
      for (const key of this.entries.keys()) {
        this.entries.delete(key);
        removed += 1;
        if (removed >= excess) break;
      }
    }
  }

  /** Returns seconds remaining when locked, else 0. */
  blockedFor(ip, username, now = Date.now()) {
    const entry = this.entries.get(this._key(ip, username));
    if (!entry) return 0;
    if (entry.lockedUntil > now) return Math.ceil((entry.lockedUntil - now) / 1000);
    return 0;
  }

  recordFailure(ip, username, now = Date.now()) {
    const key = this._key(ip, username);
    const entry = this.entries.get(key) ?? { failures: 0, firstAt: now, lockedUntil: 0 };
    if (now - entry.firstAt > this.windowMs) {
      entry.failures = 0;
      entry.firstAt = now;
      entry.lockedUntil = 0;
    }
    entry.failures += 1;
    if (entry.failures >= this.maxFailures) {
      entry.lockedUntil = now + this.lockoutMs;
      entry.failures = 0;
      entry.firstAt = now;
    }
    this.entries.delete(key);
    this.entries.set(key, entry);
    this._prune(now);
    return entry;
  }

  reset(ip, username) {
    this.entries.delete(this._key(ip, username));
  }
}
