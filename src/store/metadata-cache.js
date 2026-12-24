/**
 * Small LRU cache for decrypted container metadata, keyed by fileid+hash.
 * Avoids re-downloading headers on every listing.
 *
 * `delete(fileid)` has to remove every hash variant of one file, which a plain
 * `Map` cannot do without walking all entries and copying the key list on each
 * call -- O(n) allocation, and n is allowed to be a million. A secondary
 * fileid -> keys index makes it O(1) in the common case. Each entry stores its
 * owning fileid rather than re-parsing it out of the key string, because
 * splitting on ':' is only correct as long as no component ever contains one.
 */
export class MetadataCache {
  constructor({ max = 5000 } = {}) {
    this.max = max;
    /** key -> decrypted metadata (the public shape) */
    this.map = new Map();
    /** fileid -> Set of the full keys currently cached for it */
    this.byFileid = new Map();
    /** key -> owning fileid, so eviction never has to parse the key string */
    this.owner = new Map();
  }

  _key(fileid, hash) {
    return `${fileid}:${hash ?? ''}`;
  }

  get(fileid, hash) {
    const key = this._key(fileid, hash);
    const value = this.map.get(key);
    if (value === undefined) return undefined;
    // refresh recency
    this.map.delete(key);
    this.map.set(key, value);
    return value;
  }

  _untrack(fileid, key) {
    const keys = this.byFileid.get(fileid);
    if (!keys) return;
    keys.delete(key);
    if (keys.size === 0) this.byFileid.delete(fileid);
  }

  set(fileid, hash, value) {
    const key = this._key(fileid, hash);
    this.map.delete(key);
    this.map.set(key, value);
    this.owner.set(key, fileid);
    let keys = this.byFileid.get(fileid);
    if (!keys) this.byFileid.set(fileid, (keys = new Set()));
    keys.add(key);

    while (this.map.size > this.max) {
      const oldest = this.map.keys().next().value;
      if (oldest === undefined) break;
      this.map.delete(oldest);
      const owner = this.owner.get(oldest);
      this.owner.delete(oldest);
      if (owner !== undefined) this._untrack(owner, oldest);
    }
  }

  delete(fileid) {
    const keys = this.byFileid.get(fileid);
    if (!keys) return;
    for (const key of keys) {
      this.map.delete(key);
      this.owner.delete(key);
    }
    this.byFileid.delete(fileid);
  }

  /** Changes the entry cap without dropping what is already cached. */
  setMax(max) {
    // 0 is a valid cap (disables the cache): config allows
    // PCLOUD_METADATA_CACHE_ENTRIES=0, and a live reload to 0 must evict.
    if (!Number.isFinite(max) || max < 0) return;
    this.max = max;
    while (this.map.size > this.max) {
      const oldest = this.map.keys().next().value;
      if (oldest === undefined) break;
      this.map.delete(oldest);
      const owner = this.owner.get(oldest);
      this.owner.delete(oldest);
      if (owner !== undefined) this._untrack(owner, oldest);
    }
  }

  clear() {
    this.map.clear();
    this.byFileid.clear();
    this.owner.clear();
  }

  get size() {
    return this.map.size;
  }
}
