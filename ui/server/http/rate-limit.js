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
    this._lastSweepAt = 0;
  }

  _key(ip, username) {
    return `${ip}|${String(username ?? '').trim().toLowerCase()}`;
  }

  _prune(now) {
    // Only walk the map when it is over the cap or periodically: scanning
    // 10k entries on every failed login is O(n) per request of an
    // unauthenticated endpoint.
    const dueForSweep = now - this._lastSweepAt > this.windowMs;
    if (this.entries.size <= this.maxEntries && !dueForSweep) return;
    this._lastSweepAt = now;
    for (const [key, entry] of this.entries) {
      if (entry.lockedUntil <= now && now - entry.firstAt > this.windowMs) {
        this.entries.delete(key);
      }
    }
    if (this.entries.size <= this.maxEntries) return;
    // Evict entries that are not currently locked first, so cycling fresh
    // key pairs cannot unlock a genuinely locked-out account.
    let excess = this.entries.size - this.maxEntries;
    for (const [key, entry] of this.entries) {
      if (excess <= 0) break;
      if (entry.lockedUntil <= now) {
        this.entries.delete(key);
        excess -= 1;
      }
    }
    for (const key of this.entries.keys()) {
      if (excess <= 0) break;
      this.entries.delete(key);
      excess -= 1;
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
