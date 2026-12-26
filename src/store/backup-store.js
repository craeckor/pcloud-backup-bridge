import { createHash } from 'node:crypto';
import { createReadStream, createWriteStream } from 'node:fs';
import { mkdtemp, readdir, rm, stat } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { Readable, Transform, pipeline } from 'node:stream';
import { once } from 'node:events';
import { AppError, badRequest, conflict, notFound, payloadTooLarge, upstreamError } from '../util/errors.js';
import { redact } from '../util/health.js';
import { normaliseName } from '../util/bytes.js';
import { trimTrailingSlashes } from '../util/text.js';
import {
  decryptStream,
  encryptStream,
  containerSize,
  looksEncrypted,
  readContainerHeader,
  readContainerMetadata,
  readContainerFooter,
  CryptoError,
  DEFAULT_CHUNK_SIZE,
} from '../crypto/container.js';

// Initial header probe. The writer permits metadata up to 1 MiB, so when the
// header declares a larger length readMetadata fetches the exact remainder
// instead of treating a valid container as truncated.
const HEADER_PROBE_BYTES = 64 * 1024;
const FOOTER_PROBE_BYTES = 4096;
const DEFAULT_FOLDER_CACHE_SIZE = 2048;
// Bounded parallelism for independent remote calls. pCloud throttles per
// connection, so a moderate pool hides latency without hammering the API or
// growing peak memory.
const DEFAULT_METADATA_CONCURRENCY = 8;

/**
 * Runs `fn` over `items` with at most `limit` in flight, preserving input order
 * in the result. Dependency-free equivalent of p-limit.
 *
 * On the first rejection the pool stops pulling new work, but in-flight calls
 * are awaited so no unhandled rejection escapes.
 */
async function mapLimit(items, limit, fn) {
  const size = items.length;
  const out = new Array(size);
  if (size === 0) return out;
  const width = Math.max(1, Math.min(limit || 1, size));
  let next = 0;
  let failure = null;

  const worker = async () => {
    for (;;) {
      if (failure) return;
      const i = next;
      next += 1;
      if (i >= size) return;
      try {
        out[i] = await fn(items[i], i);
      } catch (err) {
        failure ??= err;
        return;
      }
    }
  };

  await Promise.all(Array.from({ length: width }, worker));
  if (failure) throw failure;
  return out;
}

const SPOOL_PREFIX = 'pcb-upload-';

/**
 * Removes spool directories left behind by a previous run.
 *
 * `spoolToTemp` cleans up in a finally block, but a SIGKILL, a power cut or a
 * container stop leaves a full *plaintext* copy of a backup in the temp
 * directory with nothing to ever remove it. Over months that silently fills
 * the disk. Called once at start-up; only directories are touched, and only
 * ones this bridge created (matched by prefix).
 *
 * @param {number} olderThanMs ignore directories newer than this, so two
 *   concurrent bridge processes do not delete each other's live uploads
 * @returns {Promise<{swept:number, bytes:number}>}
 */
export async function sweepOrphanedSpools({ olderThanMs = 6 * 3600_000 } = {}) {
  const root = tmpdir();
  let entries;
  try {
    entries = await readdir(root);
  } catch {
    return { swept: 0, bytes: 0 };
  }
  let swept = 0;
  let bytes = 0;
  const cutoff = Date.now() - olderThanMs;
  for (const name of entries) {
    if (!name.startsWith(SPOOL_PREFIX)) continue;
    const dir = join(root, name);
    try {
      const info = await stat(dir);
      if (!info.isDirectory()) continue;
      // Check the payload file's mtime: a directory's mtime does not change
      // while bytes are appended, so a long upload could be swept by a second
      // starting process.
      let mtimeMs = info.mtimeMs;
      try {
        mtimeMs = (await stat(join(dir, 'payload'))).mtimeMs;
      } catch {
        // Fall back to the directory mtime.
      }
      if (mtimeMs > cutoff) continue;
      bytes += await directorySize(dir);
      await rm(dir, { recursive: true, force: true, maxRetries: 5, retryDelay: 100 });
      swept += 1;
    } catch {
      // Raced with another process, or not ours to delete. Never fatal.
    }
  }
  return { swept, bytes };
}

/** Total bytes of a directory tree, best effort. */
async function directorySize(dir) {
  let total = 0;
  const walk = async (current) => {
    const items = await readdir(current, { withFileTypes: true });
    for (const item of items) {
      const full = join(current, item.name);
      if (item.isDirectory()) await walk(full);
      else total += (await stat(full)).size;
    }
  };
  await walk(dir).catch(() => {});
  return total;
}

/**
 * Buffers an unknown-length stream to a temp file so its exact size is known.
 * pCloud requires a Content-Length, so this is the fallback when a caller
 * cannot declare the plaintext size up front.
 */
// A spooled upload of unknown size has no Content-Length to check up front, so
// without a ceiling a single client could fill the disk before the first byte
// reaches pCloud. This applies only when the configured limit is 0 (unlimited),
// so an operator who set an explicit ceiling keeps exactly their value.
export const DEFAULT_MAX_SPOOL_BYTES = 16 * 1024 ** 3;

export async function spoolToTemp(body, { maxBytes = 0, onProgress, openStream = createWriteStream } = {}) {
  const effectiveMax = maxBytes > 0 ? maxBytes : DEFAULT_MAX_SPOOL_BYTES;
  const dir = await mkdtemp(join(tmpdir(), SPOOL_PREFIX));
  const file = join(dir, 'payload');
  const out = openStream(file);
  const started = Date.now();
  let size = 0;
  // A write stream that fails asynchronously (ENOSPC, EACCES, ENFILE) emits
  // 'error' and never calls end()'s callback. Without a listener that is an
  // unhandled 'error' event, which terminates the process: a full temp
  // filesystem must fail one upload, not every upload the bridge is serving.
  //
  // The listener stays attached for the whole spool so late errors are never
  // unhandled, and `failed` lets the loop and the final flush reject promptly
  // instead of waiting for a 'drain' that will never come.
  let failed = null;
  out.on('error', (err) => {
    failed = failed ?? err;
  });
  // Takes a *factory*, not a promise: the promise must not be constructed until
  // we know the stream is still healthy. `out.end()` on an already-destroyed
  // stream rejects with ERR_STREAM_DESTROYED, and an eagerly-built promise whose
  // rejection nobody observes is an unhandled rejection that exits the process.
  // Rejects as soon as the spool stream breaks, so a broken disk never leaves us
  // awaiting a 'drain' that will never come.
  const guard = (makePromise) =>
    new Promise((resolve, reject) => {
      if (failed) {
        reject(failed);
        return;
      }
      let promise;
      try {
        promise = makePromise();
      } catch (err) {
        reject(err);
        return;
      }
      const onError = (err) => reject(err);
      out.once('error', onError);
      promise.then(
        (value) => {
          out.off('error', onError);
          resolve(value);
        },
        (err) => {
          out.off('error', onError);
          reject(err);
        },
      );
    });
  try {
    for await (const chunk of body) {
      if (failed) throw failed;
      size += chunk.length;
      if (size > effectiveMax) {
        // Destroy the source so a client that keeps streaming past the limit
        // cannot hold the socket open until the write side closes.
        try {
          body?.destroy?.();
        } catch {
          // best effort
        }
        throw payloadTooLarge(
          `Upload exceeds the ${maxBytes > 0 ? 'configured' : 'default spool'} limit of ${effectiveMax} bytes`,
        );
      }
      if (onProgress) {
        try {
          onProgress({ phase: 'spool', bytes: size, total: undefined, elapsedMs: Date.now() - started });
        } catch {
          // Ignore a broken progress callback.
        }
      }
      if (!out.write(chunk)) await guard(() => once(out, 'drain'));
      if (failed) throw failed;
    }
    if (failed) throw failed;
    await guard(
      () =>
        new Promise((resolve, reject) => {
          out.end((err) => (err ? reject(err) : resolve()));
        }),
    );
    if (failed) throw failed;
  } catch (err) {
    out.destroy();
    // On Windows, `rm` on a file whose write stream is still closing fails with
    // EPERM; the `.catch()` would swallow that and orphan the directory until
    // the next start-up sweep. Wait for the descriptor to be released first.
    //
    // The `closed` test is required: a stream whose open failed is already closed
    // by the time we get here, and `events.once()` on an already-emitted event
    // never settles — which would hang the request forever and leave the spooled
    // plaintext on disk.
    if (!out.closed) await once(out, 'close').catch(() => {});
    await rm(dir, { recursive: true, force: true, maxRetries: 5, retryDelay: 100 }).catch(() => {});
    throw err;
  }
  // A spooled read stream may never be consumed (e.g. containerSize throws
  // before the upload starts). Without an error listener, the stream's own
  // 'error' event — emitted when cleanup deletes the file underneath it — is
  // an unhandled 'error' event and kills the process. Cleanup re-throws the
  // real failure, so swallowing the stream error loses nothing.
  const stream = createReadStream(file);
  stream.on('error', () => {});

  return {
    size,
    stream,
    // The read stream must be closed before the directory can be removed on
    // Windows, so cleanup takes the stream and waits for it to close.
    cleanup: async (readStream) => {
      if (readStream && !readStream.closed) {
        readStream.destroy();
        await once(readStream, 'close').catch(() => {});
      }
      await rm(dir, { recursive: true, force: true, maxRetries: 5, retryDelay: 100 }).catch(() => {});
    },
  };
}
/**
 * High level backup store on top of pCloud.
 *
 * Layout: every backup is a single object at
 *   <backupFolder>/<logical name>
 * where the logical name may contain slashes to create sub folders.
 *
 * When encryption is enabled the object is a PCBK container whose header
 * carries the plaintext metadata (name, size, sha256, createdAt, ...).
 */
export class BackupStore {
  /**
   * @param {object} options
   * @param {import('../pcloud/client.js').PCloudClient} options.client
   * @param {string} options.backupFolder absolute pCloud path, e.g. "/Backups"
   * @param {object} options.encryption { enabled, key, passphrase, scrypt }
   * @param {object} [options.logger]
   * @param {object} [options.cache] optional metadata cache
   * @param {number} [options.chunkSize]
   */
  constructor({
    client,
    backupFolder,
    encryption,
    logger,
    cache,
    chunkSize,
    folderCacheSize,
    metadataConcurrency,
    health,
  }) {
    this.client = client;
    this.backupFolder = backupFolder;
    this.encryption = encryption;
    this.logger = logger;
    this.cache = cache;
    this.chunkSize = chunkSize;
    this.health = health ?? null;
    // Bounded LRU: a long-running bridge must not accumulate one entry per
    // folder it has ever touched. Map preserves insertion order, so the first
    // key is the least recently used.
    this._folderIds = new Map();
    this._folderCacheSize = folderCacheSize ?? DEFAULT_FOLDER_CACHE_SIZE;
    // Bounded parallelism for listing metadata reads and retention deletes.
    this.metadataConcurrency = metadataConcurrency ?? DEFAULT_METADATA_CONCURRENCY;
    // One lock per logical name, so two requests cannot both observe "no such
    // backup" and then both upload under overwrite=false. Entries are deleted
    // as soon as the last waiter leaves, so this map never grows unboundedly.
    this._nameLocks = new Map();
    // folderid -> parentfolderid, bounded like the path cache. Used to prove a
    // fileid lies under backupFolder without trusting a client-supplied path.
    this._parentById = new Map();
  }

  /**
   * Applies a reloaded configuration without discarding cached folder ids.
   *
   * When the backup folder, encryption or chunk size changes, cached decrypted
   * metadata is dropped because it belongs to the previous configuration.
   */
  updateConfig({
    backupFolder,
    encryption,
    chunkSize,
    metadataConcurrency,
    folderCacheSize,
    metadataCacheEntries,
  } = {}) {
    let invalidate = false;
    let treeChanged = false;
    if (backupFolder !== undefined && backupFolder !== this.backupFolder) {
      this.backupFolder = backupFolder;
      invalidate = true;
      treeChanged = true;
    }
    if (encryption !== undefined) {
      const before = this.encryption;
      this.encryption = encryption;
      if (
        before?.enabled !== encryption?.enabled ||
        before?.key !== encryption?.key ||
        before?.passphrase !== encryption?.passphrase
      ) {
        invalidate = true;
        treeChanged = true;
      }
    }
    if (chunkSize !== undefined) this.chunkSize = chunkSize;
    if (metadataConcurrency !== undefined) this.metadataConcurrency = metadataConcurrency;
    if (folderCacheSize !== undefined) this._folderCacheSize = folderCacheSize;
    if (metadataCacheEntries !== undefined) this.cache?.setMax?.(metadataCacheEntries);
    if (invalidate) {
      this.cache?.clear?.();
      this._parentById.clear();
    }
    // Folder ids are keyed by pCloud path, so they stay valid across an
    // encryption change but not across a backup-folder change.
    if (treeChanged) this._folderIds.clear();
  }

  /**
   * Runs `fn` while holding the lock for `key`.
   *
   * A keyed mutex rather than a global one: unrelated backups must upload in
   * parallel. The map is self-cleaning — the entry is removed as soon as no
   * other caller is queued behind it — so a months-long process cannot
   * accumulate one promise per backup name it has ever seen.
   */
  async _withNameLock(key, fn) {
    const previous = this._nameLocks.get(key) ?? Promise.resolve();
    let release;
    const held = new Promise((resolve) => {
      release = resolve;
    });
    // The tail of the chain: settles when this holder (and everyone queued
    // behind it) has finished.
    const tail = previous.then(() => held);
    this._nameLocks.set(key, tail);

    await previous;
    try {
      return await fn();
    } finally {
      release();
      // Drop the entry only if nobody queued up behind us. Otherwise our tail
      // is still the one the next caller will await, so it must stay. `tail`
      // settles one microtask after `release()`, hence the deferred check.
      queueMicrotask(() => {
        if (this._nameLocks.get(key) === tail) this._nameLocks.delete(key);
      });
    }
  }

  _rememberFolder(path, id) {
    this._folderIds.delete(path);
    this._folderIds.set(path, id);
    while (this._folderIds.size > this._folderCacheSize) {
      this._folderIds.delete(this._folderIds.keys().next().value);
    }
  }

  _lookupFolder(path) {
    const id = this._folderIds.get(path);
    if (id === undefined) return undefined;
    // Refresh recency.
    this._folderIds.delete(path);
    this._folderIds.set(path, id);
    return id;
  }

  get encryptionEnabled() {
    return Boolean(this.encryption?.enabled);
  }

  _cryptoOptions(metadata) {
    const { key, passphrase, scrypt } = this.encryption;
    return {
      rawKey: key ? Buffer.from(key, 'base64') : undefined,
      passphrase: key ? undefined : passphrase,
      scrypt,
      metadata,
      chunkSize: this.chunkSize,
    };
  }

  _decryptOptions() {
    const { key, passphrase } = this.encryption;
    return {
      rawKey: key ? Buffer.from(key, 'base64') : undefined,
      passphrase: key ? undefined : passphrase,
    };
  }

  // ------------------------------------------------------------- folders

  /** Forgets a cached folder path and every cached descendant of it. */
  _invalidateFolderTree(clean) {
    const prefix = clean === '/' ? '/' : `${clean}/`;
    for (const key of [...this._folderIds.keys()]) {
      if (key === clean || key.startsWith(prefix)) this._folderIds.delete(key);
    }
    // Parent relations for deleted folders are stale too; clearing is rare and
    // cheap compared to tracking which ids belonged to the removed subtree.
    this._parentById.clear();
  }

  _rememberParent(childId, parentId) {
    if (typeof childId !== 'number' || typeof parentId !== 'number') return;
    this._parentById.delete(childId);
    this._parentById.set(childId, parentId);
    while (this._parentById.size > this._folderCacheSize) {
      this._parentById.delete(this._parentById.keys().next().value);
    }
  }

  /** Resolves a pCloud path to a folderid, creating missing segments. */
  async ensureFolder(path, { retried = false } = {}) {
    const clean = trimTrailingSlashes(path) || '/';
    if (clean === '/') return 0;
    const cached = this._lookupFolder(clean);
    if (cached !== undefined) return cached;

    const segments = clean.split('/').filter(Boolean);
    let parentId = 0;
    let current = '';
    try {
      for (const segment of segments) {
        current += `/${segment}`;
        const known = this._lookupFolder(current);
        if (known !== undefined) {
          parentId = known;
          continue;
        }
        const payload = await this.client.createFolderIfNotExists(parentId, segment);
        const id = payload.metadata?.folderid;
        if (typeof id !== 'number') throw upstreamError('pCloud did not return a folderid');
        this._rememberFolder(current, id);
        this._rememberParent(id, parentId);
        parentId = id;
      }
    } catch (err) {
      // A folder deleted or renamed in pCloud while the bridge is running
      // leaves a stale id in the cache. Drop the stale subtree and resolve once
      // more instead of failing every upload. `2002` is documented for
      // createfolderifnotexists (parent component no longer exists); `2004`
      // and `2005` are live-observed responses when a cached parent was
      // removed (docs list them for createfolder, not createfolderifnotexists).
      if (!retried && ['pcloud_2005', 'pcloud_2004', 'pcloud_2002'].includes(err?.code)) {
        this._invalidateFolderTree(clean);
        return this.ensureFolder(path, { retried: true });
      }
      throw err;
    }
    return parentId;
  }

  /** Walks cached/live folder metadata to find a folder by logical path, without creating it. */
  async _findFolderByPath(relPath) {
    const segments = String(relPath || '').split('/').filter(Boolean);
    let parentId = await this.rootFolderId();
    let current = trimTrailingSlashes(this.backupFolder) || '/';
    for (const segment of segments) {
      current = current === '/' ? `/${segment}` : `${current}/${segment}`;
      const known = this._lookupFolder(current);
      if (known !== undefined) {
        parentId = known;
        continue;
      }
      const payload = await this.client.listFolder(parentId);
      const found = (payload.metadata?.contents ?? []).find((e) => e.isfolder && e.name === segment);
      if (!found) return undefined;
      this._rememberFolder(current, found.folderid);
      this._rememberParent(found.folderid, parentId);
      parentId = found.folderid;
    }
    return parentId;
  }

  /** Returns the folderid for the configured backup root. */
  async rootFolderId() {
    return this.ensureFolder(this.backupFolder);
  }

  /** Splits a logical name into { dir, base }. */
  static splitName(name) {
    const clean = normaliseName(name);
    const idx = clean.lastIndexOf('/');
    if (idx === -1) return { dir: '', base: clean };
    return { dir: clean.slice(0, idx), base: clean.slice(idx + 1) };
  }

  /** Resolves the pCloud folder that holds a logical backup name. */
  async folderForName(name) {
    const { dir } = BackupStore.splitName(name);
    const path = dir ? `${this.backupFolder}/${dir}` : this.backupFolder;
    return this.ensureFolder(path);
  }

  // -------------------------------------------------------------- listing

  /**
   * Lists backups under the backup folder.
   * @param {object} [options]
   * @param {string} [options.prefix] logical sub path filter
   * @param {boolean} [options.recursive]
   * @param {boolean} [options.withMetadata] decrypt container headers
   */
  async list({ prefix = '', recursive = true, withMetadata = true } = {}) {
    const cleanPrefix = prefix ? trimTrailingSlashes(prefix) : '';
    let rootId = await this.rootFolderId();
    let listRootRel = '';
    let listRecursive = recursive;
    if (!recursive && cleanPrefix) {
      // A non-recursive root listing contains no nested entries, so a nested
      // prefix always produced an empty list. Resolve the prefix folder first
      // and list its direct children.
      const found = await this._findFolderByPath(cleanPrefix);
      if (found === undefined) return [];
      rootId = found;
      listRootRel = cleanPrefix;
    }
    const payload = await this.client.listFolder(rootId, { recursive: listRecursive });
    const matches = (name) =>
      !cleanPrefix || name === cleanPrefix || name.startsWith(`${cleanPrefix}/`);

    // Collect only the entries that pass the filter, so a large folder tree
    // does not hold two full copies of the listing in memory.
    const files = [];
    const walk = (node, relPath) => {
      for (const entry of node.contents ?? []) {
        const rel = relPath ? `${relPath}/${entry.name}` : entry.name;
        if (entry.isfolder) {
          if (listRecursive) walk(entry, rel);
          continue;
        }
        if (matches(rel)) files.push({ entry, logicalName: rel });
      }
    };
    walk(payload.metadata, listRootRel);

    // Metadata reads are two sequential HTTPS round-trips per object (header +
    // footer). Sequentially, listing 1,000 backups cost 2,000 round-trips —
    // minutes of wall time on a cold cache. They are independent, so run them
    // with a bounded pool: enough to hide latency, small enough that pCloud is
    // not hammered and memory stays flat. Order is restored by the sort below,
    // so results do not depend on completion order.
    const buildEntry = async ({ entry, logicalName }) => {
      const base = {
        id: entry.fileid,
        name: logicalName,
        size: entry.size,
        modified: entry.modified,
        created: entry.created,
        hash: entry.hash,
        encrypted: this.encryptionEnabled,
      };
      if (withMetadata && this.encryptionEnabled) {
        try {
          const meta = await this.readMetadata(entry);
          return { ...base, ...meta, size: entry.size, encryptedSize: entry.size };
        } catch (err) {
          // Error text can carry an upstream URL; never return a query string.
          return { ...base, metadataError: redact(err?.message ?? err) };
        }
      }
      return base;
    };

    const out = await mapLimit(files, this.metadataConcurrency, buildEntry);
    out.sort((a, b) => String(a.name).localeCompare(String(b.name)));
    return out;
  }

  /** Reads and decrypts the container header of a remote file. */
  async readMetadata(entry) {
    const cached = this.cache?.get(entry.fileid, entry.hash);
    // A reused fileid with a changed length is a different object even if the
    // hash matches, so the cached header cannot be trusted.
    if (cached && cached.encryptedSize === entry.size) return cached;

    let head = await this._fetchRange(entry.fileid, 0, HEADER_PROBE_BYTES - 1);
    if (!looksEncrypted(head)) {
      throw new CryptoError('Object is not an encrypted container');
    }
    // The header stores its metadata length. The writer allows up to 1 MiB of
    // metadata while this probe is 64 KiB; when the metadata does not fit,
    // fetch exactly the rest of the header rather than rejecting a valid object.
    const probeHeader = readContainerHeader(head);
    if (head.length < probeHeader.headerLength) {
      head = await this._fetchRange(entry.fileid, 0, probeHeader.headerLength - 1);
      if (head.length < probeHeader.headerLength) throw new CryptoError('Container header is truncated');
    }
    const { header, metadata, key } = await readContainerMetadata(head, this._decryptOptions());

    // The plaintext size and checksum live in the terminator at the tail.
    //
    // No separate "header and footer agree" check is needed: the terminator is
    // sealed with the metadata ciphertext as its AAD, so a terminator lifted
    // from a different (shorter) object fails authentication here and a
    // truncated upload simply has no readable terminator. Both cases fall
    // through to the header metadata below; neither can report a size the
    // writer did not produce.
    let footer = {};
    if (Number.isFinite(entry.size) && entry.size > 0) {
      try {
        const tail = await this._fetchRange(
          entry.fileid,
          Math.max(0, entry.size - FOOTER_PROBE_BYTES),
          entry.size - 1,
        );
        footer = await readContainerFooter(tail, header, { ...this._decryptOptions(), key });
      } catch (err) {
        this.logger?.debug('Could not read container footer', { id: entry.fileid, message: err.message });
      }
    }

    const result = {
      plaintextSize: footer.size ?? metadata.size,
      sha256: footer.sha256 ?? metadata.sha256,
      createdAt: metadata.createdAt,
      source: metadata.source,
      note: metadata.note,
      originalName: metadata.name,
      encryptedAt: metadata.encryptedAt,
      // The remote ciphertext size, so an overwrite that keeps the same
      // fileid and hash but changes length is not served from a stale entry.
      encryptedSize: entry.size,
    };
    this.cache?.set(entry.fileid, entry.hash, result);
    return result;
  }

  /**
   * Fetches an inclusive byte range of a remote file.
   *
   * The abort covers only the wait for response headers. It must not cover
   * reading the body: callers use this to read a container header (64 KiB) or
   * footer (4 KiB), but when pCloud ignores `Range` the fallback path reads
   * forward until it has the bytes it needs, which on a throttled 1 GiB object
   * can take minutes. A wall-clock timeout over the body would abort a download
   * that is working correctly.
   */
  async _fetchRange(fileid, start, end, { headersTimeoutMs = 60_000 } = {}) {
    const link = await this.client.getFileLink(fileid);
    // Shared builder so the host/path validation cannot drift from downloadFile.
    const url = this.client.downloadUrl(link, fileid);

    const controller = new AbortController();
    let timer = null;
    let timeoutMessage = `no response within ${headersTimeoutMs}ms`;
    const arm = (message) => {
      timeoutMessage = message;
      if (!headersTimeoutMs) {
        if (timer) clearTimeout(timer);
        timer = null;
        return;
      }
      // Reuse one Timeout via refresh(): the watchdog is re-armed on every
      // chunk while reading a range, and allocating a fresh timer per chunk
      // churns GC on the metadata path.
      if (timer) {
        timer.refresh();
        return;
      }
      timer = setTimeout(() => controller.abort(new Error(timeoutMessage)), headersTimeoutMs);
    };
    arm(`no response within ${headersTimeoutMs}ms`);
    let res;
    try {
      // Redirects are validated against the pCloud host allow-list by
      // fetchDownload; a plain fetch would follow a hostile Location anywhere.
      res = await this.client.fetchDownload(url, {
        headers: { Range: `bytes=${start}-${end}` },
        signal: controller.signal,
      });
    } finally {
      if (timer) clearTimeout(timer);
    }
    if (!res.ok) {
      // A failed response still holds a body stream and its keep-alive socket;
      // cancel it before throwing so it is released immediately, not on GC.
      await res.body?.cancel?.().catch(() => {});
      throw upstreamError(`Failed to read object range (HTTP ${res.status})`, { fileid });
    }
    // Read only what we need, then cancel. This applies to 206 too: a buggy
    // proxy or pCloud returning the whole object with a 206 status would
    // otherwise be buffered in full before the `wanted` clamp.
    //
    // The headers timer is cleared above, but a stalled body would otherwise
    // hang this read forever (pCloud sends headers and then stops). Re-arm it
    // as a progress watchdog: it resets on every chunk and aborts only after
    // `headersTimeoutMs` of silence, so a slow-but-moving range read (pCloud
    // ignores Range and we read forward from the start of a 1 GiB object) is
    // never killed, while a dead socket releases the concurrency slot.
    const reader = res.body.getReader();
    const wanted = Math.max(0, end - start + 1);
    // Copy into a single preallocated buffer instead of collecting chunks and
    // concatenating them (which held both the chunk list and the joined copy).
    const out = Buffer.allocUnsafe(wanted);
    let total = 0;
    try {
      while (total < wanted) {
        arm(`no data for ${headersTimeoutMs}ms while reading object range`);
        const { value, done } = await reader.read();
        if (done) break;
        const take = Math.min(value.length, wanted - total);
        Buffer.from(value.buffer, value.byteOffset, value.byteLength).copy(out, total, 0, take);
        total += take;
      }
    } finally {
      if (timer) clearTimeout(timer);
      await reader.cancel().catch(() => {});
    }
    return total === wanted ? out : out.subarray(0, total);
  }

  // --------------------------------------------------------------- upload

  /**
   * Uploads a backup.
   *
   * @param {object} options
   * @param {string} options.name logical backup name (may contain slashes)
   * @param {AsyncIterable<Buffer>|Readable} options.body plaintext stream
   * @param {number} [options.size] plaintext size when known
   * @param {string} [options.source] free-form origin label
   * @param {string} [options.note]
   * @param {string} [options.createdAt] ISO timestamp
   * @param {boolean} [options.overwrite] replace an existing object
   * @param {number} [options.maxBytes] reject the upload past this plaintext size
   * @param {(p:object)=>void} [options.onProgress] called as bytes are consumed
   * @returns {Promise<object>} upload result
   */
  async upload({
    name,
    body,
    size,
    source,
    note,
    createdAt,
    overwrite = true,
    maxBytes = 0,
    onProgress,
    signal,
  }) {
    const logicalName = normaliseName(name);
    // Serialise per logical name. Without this, two concurrent uploads can both
    // read "no such backup" and then both write under overwrite=false — both
    // report success with the same fileid and one payload is silently lost.
    return this._withNameLock(logicalName, () =>
      this._uploadLocked({
        logicalName,
        body,
        size,
        source,
        note,
        createdAt,
        overwrite,
        maxBytes,
        onProgress,
        signal,
      }),
    );
  }

  async _uploadLocked({
    logicalName,
    body,
    size,
    source,
    note,
    createdAt,
    overwrite,
    maxBytes,
    onProgress,
    signal,
  }) {
    const { base } = BackupStore.splitName(logicalName);
    let folderid = await this.folderForName(logicalName);

    // `existing` feeds two things: the conflict check when overwrite=false, and
    // the `replaced` flag in the result (public behaviour, so it must stay
    // accurate). One listing is the cost of both; `_findFile` stops scanning as
    // soon as it has a match rather than materialising the whole folder.
    let existing;
    try {
      existing = await this._findFile(folderid, base);
    } catch (err) {
      // The cached folder id can be stale if the folder was deleted in pCloud
      // while the bridge was running. Drop the cache and resolve it once more.
      if (['pcloud_2005', 'pcloud_2004', 'pcloud_2002'].includes(err?.code)) {
        const dir = BackupStore.splitName(logicalName).dir;
        const folderPath = dir ? `${this.backupFolder}/${dir}` : this.backupFolder;
        this._invalidateFolderTree(folderPath);
        folderid = await this.folderForName(logicalName);
        try {
          existing = await this._findFile(folderid, base);
        } catch (retryErr) {
          if (['pcloud_2005', 'pcloud_2004', 'pcloud_2002'].includes(retryErr?.code)) existing = null;
          else throw retryErr;
        }
      } else {
        throw err;
      }
    }
    if (existing && !overwrite) {
      throw conflict(`A backup named "${logicalName}" already exists`, { id: existing.fileid });
    }

    // `new Date(x).toISOString()` throws a raw RangeError on an unparsable
    // value, which surfaced as an opaque 500 instead of a 400. Validate first.
    let createdAtIso;
    if (createdAt) {
      const parsed = new Date(createdAt);
      if (Number.isNaN(parsed.getTime())) throw badRequest('createdAt is not a valid date');
      createdAtIso = parsed.toISOString();
    } else {
      createdAtIso = new Date().toISOString();
    }

    // pCloud rejects chunked uploads (HTTP 501), so the exact byte length must
    // be known before the first byte is sent. When the caller cannot declare a
    // size, spool the plaintext to a temp file first.
    let input = body;
    let plaintextSize = size;
    let spooled = null;
    if (plaintextSize === undefined) {
      spooled = await spoolToTemp(body, { maxBytes, onProgress });
      input = spooled.stream;
      plaintextSize = spooled.size;
    }

    const hash = createHash('sha256');
    let plaintextBytes = 0;
    const started = Date.now();
    let payload;
    let uploadBody;
    let uploadOk = false;
    // Everything after the spool is created must release the temp copy: the
    // meter setup below can throw too. Leaving it behind keeps a full plaintext
    // copy on disk and, worse, an orphaned read stream whose 'error' event
    // would crash the process.
    try {
      const meter = new Transform({
        transform(chunk, _enc, cb) {
          plaintextBytes += chunk.length;
          if (maxBytes > 0 && plaintextBytes > maxBytes) {
            cb(payloadTooLarge(`Upload exceeds the configured limit of ${maxBytes} bytes`));
            return;
          }
          hash.update(chunk);
          if (onProgress) {
            try {
              onProgress({
                phase: 'upload',
                bytes: plaintextBytes,
                total: plaintextSize,
                elapsedMs: Date.now() - started,
              });
            } catch {
              // A broken progress callback must never fail the upload.
            }
          }
          cb(null, chunk);
        },
      });

      const metadata = {
        name: logicalName,
        createdAt: createdAtIso,
        source: source || undefined,
        note: note || undefined,
        size: plaintextSize,
      };

      this.health?.beginTransfer('upload');
      let uploadSize;
      // A source stream that errors mid-body must not take the process down.
      // `src.pipe(dest)` does not forward the source's 'error' to the
      // destination, so an aborted client request (ECONNRESET on the
      // IncomingMessage) emitted an unhandled 'error' event and killed the
      // whole process. pipeline() propagates it to the destination instead.
      // The final stage is an identity generator, so `pipeline` returns a
      // stream (not a promise) that the upload's try/finally already handles.
      const drain = (source) => {
        const piped = pipeline(Readable.from(source), meter, async function* (chunks) {
          yield* chunks;
        });
        // pipeline() returns a stream; attach a no-op error listener so a
        // late source error on an abandoned pipeline (for example when
        // encryptStream throws before consuming it) is never an unhandled
        // 'error' event that kills the process. The real error still rejects
        // through client.uploadFile's own consumption.
        piped.on('error', () => {});
        return piped;
      };
      if (this.encryptionEnabled) {
        // The container size is deterministic given the plaintext size, chunk
        // size and metadata, so it can be computed before streaming.
        const encryptedAt = new Date().toISOString();
        uploadSize = containerSize({
          plaintextSize,
          metadata,
          chunkSize: this.chunkSize ?? DEFAULT_CHUNK_SIZE,
          encryptedAt,
        });
        uploadBody = encryptStream(drain(input), { ...this._cryptoOptions(metadata), encryptedAt });
      } else {
        uploadBody = drain(input);
        uploadSize = plaintextSize;
      }

      const createdUnix = Math.floor(Date.parse(createdAtIso) / 1000);
      payload = await this.client.uploadFile({
        folderid,
        filename: base,
        body: uploadBody,
        size: uploadSize,
        // docs.pcloud.com/methods/file/uploadfile.html: mtime sets the
        // modified time; ctime sets the created time and requires mtime.
        mtime: createdUnix,
        ctime: createdUnix,
        renameIfExists: false,
        signal,
      });
      uploadOk = true;
    } finally {
      this.health?.endTransfer('upload', uploadOk);
      // Tear down the upload body if it was never fully consumed (a pCloud
      // rejection, a client abort, or a synchronous encryptStream throw), so
      // the source stream and its meter are released deterministically.
      if (uploadBody && !uploadBody.readableEnded) uploadBody.destroy?.();
      // Release the temp file (and its directory) on success and on every
      // failure path.
      await spooled?.cleanup(spooled.stream);
    }

    const fileid = payload.fileids?.[0] ?? payload.metadata?.[0]?.fileid;
    if (!fileid) throw upstreamError('pCloud did not return a fileid for the upload');

    const result = {
      id: fileid,
      name: logicalName,
      size: plaintextBytes,
      sha256: hash.digest('hex'),
      createdAt: createdAtIso,
      encrypted: this.encryptionEnabled,
      uploadedBytes: payload.metadata?.[0]?.size,
      durationMs: Date.now() - started,
      replaced: Boolean(existing),
    };

    // Prime the metadata cache with the exact shape readMetadata produces.
    // The entry must carry `encryptedSize`, otherwise readMetadata rejects it
    // (that field is how a stale entry is detected) and every listing re-reads
    // the container header from pCloud — two range requests per object.
    this.cache?.set(fileid, payload.metadata?.[0]?.hash, {
      plaintextSize: result.size,
      sha256: result.sha256,
      createdAt: createdAtIso,
      source,
      note,
      originalName: logicalName,
      encryptedSize: result.uploadedBytes,
    });

    this.logger?.info('Backup uploaded', {
      id: fileid,
      name: logicalName,
      bytes: result.size,
      encrypted: result.encrypted,
      ms: result.durationMs,
    });
    return result;
  }

  /**
   * Proves a fileid is a file inside backupFolder. The API takes raw fileids;
   * without this check a token holder could read, stat, list revisions of, or
   * delete any object anywhere in the account, not just the backup folder.
   * Returns the stat metadata when allowed, throws notFound otherwise.
   */
  async _assertInBackupFolder(fileid) {
    const stat = await this.client.stat(fileid);
    const meta = stat.metadata;
    if (!meta || meta.isfolder) throw notFound(`Backup ${fileid} not found`);
    const rootId = await this.rootFolderId();
    // `stat` returns the object's full path. When a region omits parentfolderid
    // (or a parent's parentfolderid), this is a cheap authoritative scope check
    // that does not depend on the recursive listing having observed the object
    // yet (pCloud listings are eventually consistent right after an upload).
    const pathInBackupFolder = () => {
      const filePath = typeof meta.path === 'string' ? meta.path : '';
      const root = trimTrailingSlashes(this.backupFolder || '');
      return Boolean(filePath && root && filePath.startsWith(`${root}/`));
    };
    if (meta.parentfolderid === undefined || meta.parentfolderid === null) {
      // stat may omit parentfolderid in some API regions; fall back to the
      // authoritative listing of the backup tree, or to the object path.
      const listed = await this.list({ withMetadata: false });
      if (listed.some((b) => b.id === fileid)) return meta;
      if (pathInBackupFolder()) return meta;
      throw notFound(`Backup ${fileid} not found`);
    }
    // Walk parents up to the configured root, caching each relation. A cold
    // process needs one listfolder per nesting level, not a full tree scan.
    let parentId = meta.parentfolderid;
    const seen = new Set();
    let walkComplete = true;
    for (let depth = 0; depth < 512; depth += 1) {
      if (parentId === rootId) return meta;
      if (parentId === 0 || parentId === undefined || parentId === null || seen.has(parentId)) break;
      seen.add(parentId);
      let next = this._parentById.get(parentId);
      if (next === undefined) {
        const payload = await this.client.listFolder(parentId);
        next = payload.metadata?.parentfolderid;
        if (next === undefined || next === null) {
          walkComplete = false;
          break;
        }
        this._rememberParent(parentId, next);
      }
      parentId = next;
    }
    if (parentId === rootId) return meta;
    if (walkComplete) throw notFound(`Backup ${fileid} not found`);
    // The API did not return parentfolderid for some folder on the path; fall
    // back to the authoritative recursive listing of backupFolder, or the path.
    const listed = await this.list({ withMetadata: false });
    if (listed.some((b) => b.id === fileid)) return meta;
    if (pathInBackupFolder()) return meta;
    throw notFound(`Backup ${fileid} not found`);
  }

  /** Finds a direct child file by name inside a folder. */
  async _findFile(folderid, name) {
    const payload = await this.client.listFolder(folderid);
    return (payload.metadata?.contents ?? []).find((e) => !e.isfolder && e.name === name) ?? null;
  }

  // ------------------------------------------------------------- download

  /**
   * Opens a backup for reading. Returns a plaintext stream plus metadata.
   * @param {number} fileid
   * @param {object} [options]
   * @param {AbortSignal} [options.signal] aborts wait for headers AND the body
   */
  async open(fileid, { signal } = {}) {
    const meta = await this._assertInBackupFolder(fileid);

    // Determine the plaintext size BEFORE opening the download body. Doing it
    // afterwards left the upstream response stream open (unconsumed, no
    // timeout) across two extra round-trips, and orphaned it entirely if
    // readMetadata threw. readMetadata caches the result, so repeated downloads
    // do not re-fetch the header.
    let plaintextSize;
    if (this.encryptionEnabled) {
      try {
        const cached = await this.readMetadata(meta);
        plaintextSize = cached.plaintextSize;
      } catch (err) {
        this.logger?.debug('Could not determine plaintext size', { id: fileid, message: err.message });
      }
    }

    const { stream } = await this.client.downloadFile(fileid, { signal });
    const nodeStream = Readable.fromWeb(stream);
    // The handler destroys this stream when the client disconnects
    // (`stream.destroy(new Error('client disconnected'))`). Without a listener
    // that 'error' event is unhandled and terminates the process — a single
    // aborted download of an unencrypted object was a remote crash. The
    // decrypt stream attaches its own error handling; this covers the
    // pass-through case.
    nodeStream.on('error', () => {});

    if (!this.encryptionEnabled) {
      return {
        stream: nodeStream,
        metadata: { id: fileid, name: meta.name, size: meta.size, encrypted: false },
      };
    }

    let decrypted;
    try {
      decrypted = decryptStream(nodeStream, this._decryptOptions());
    } catch (err) {
      // A throw here (e.g. an invalid configured key) must not leave the
      // upstream body open with no consumer.
      nodeStream.destroy(err);
      throw err;
    }
    return {
      stream: decrypted,
      result: decrypted.result,
      metadata: {
        id: fileid,
        name: meta.name,
        size: plaintextSize,
        encryptedSize: meta.size,
        encrypted: true,
      },
    };
  }

  // --------------------------------------------------------------- delete

  /** Stats a file only when it lives inside the configured backup folder. */
  async statBackup(fileid) {
    return this._assertInBackupFolder(fileid);
  }

  /** Lists revisions only for a file inside the configured backup folder. */
  async listRevisions(fileid) {
    await this._assertInBackupFolder(fileid);
    return this.client.listRevisions(fileid);
  }

  async remove(fileid) {
    await this._assertInBackupFolder(fileid);
    const payload = await this.client.deleteFile(fileid);
    this.cache?.delete(fileid);
    this.logger?.info('Backup deleted', { id: fileid });
    return { id: fileid, deleted: true, name: payload.metadata?.name };
  }

  // --------------------------------------------------------------- verify

  /** Verifies a stored backup by decrypting it and comparing checksums. */
  async verify(fileid, { signal } = {}) {
    const { stream, result } = await this.open(fileid, { signal });
    let bytes = 0;
    if (signal) {
      const onAbort = () => {
        stream.destroy(new Error('client disconnected'));
      };
      signal.addEventListener('abort', onAbort, { once: true });
      try {
        for await (const chunk of stream) {
          bytes += chunk.length;
          if (signal.aborted) throw new Error('client disconnected');
        }
      } catch (err) {
        stream.destroy();
        if (signal.aborted) {
          throw new AppError('Verification aborted', { status: 499, code: 'client_disconnected' });
        }
        throw err;
      } finally {
        signal.removeEventListener('abort', onAbort);
      }
    } else {
      for await (const chunk of stream) bytes += chunk.length;
    }

    if (!result) {
      // Unencrypted object: nothing to authenticate, just report the size.
      return { id: fileid, ok: true, size: bytes, sha256: null, encrypted: false };
    }

    const info = await result;
    return {
      id: fileid,
      ok: true,
      size: bytes,
      sha256: info.sha256,
      encrypted: true,
      metadata: info.metadata,
    };
  }

  // ------------------------------------------------------------ retention

  /**
   * Computes which backups a retention policy would delete.
   *
   * Policy fields (all optional, 0/undefined = disabled):
   *   keepLast, keepDays, keepDaily, keepWeekly, keepMonthly
   *
   * Retention is evaluated per directory so independent backup sets do not
   * evict each other.
   */
  async planRetention(policy, { prefix = '', includeUnreadable = false, directory } = {}) {
    assertPolicyNotDestructive(policy);
    let backups = await this.list({ prefix, recursive: true, withMetadata: true });

    // `directory` scopes the policy to one exact directory group (including
    // the root, ''), as opposed to `prefix`, which means "this directory and
    // every subdirectory". Post-upload pruning needs exact-directory scoping:
    // an upload at the archive root has `dir === ''`, and passing that as a
    // prefix meant "the whole archive" — one root-level upload with prune
    // deleted backups from every unrelated subdirectory.
    if (directory !== undefined) {
      const target = directory;
      const dirOf = (name) => (name.includes('/') ? name.slice(0, name.lastIndexOf('/')) : '');
      backups = backups.filter((b) => dirOf(b.name) === target);
    }

    // Objects whose header cannot be decrypted are invisible to the policy:
    // they have no usable createdAt, so they cannot be ordered or age-checked.
    // Dropping them silently means they can never be deleted and they break
    // the total/keep/remove arithmetic. They are reported separately instead,
    // and only deleted when the caller explicitly opts in.
    const unreadable = backups.filter((b) => b.metadataError);
    const readable = backups.filter((b) => !b.metadataError);

    const groups = new Map();
    for (const b of readable) {
      const dir = b.name.includes('/') ? b.name.slice(0, b.name.lastIndexOf('/')) : '';
      if (!groups.has(dir)) groups.set(dir, []);
      groups.get(dir).push(b);
    }

    const keep = new Set();
    const remove = [];
    for (const [dir, items] of groups) {
      const sorted = [...items].sort((a, b) => {
        const ta = itemTimestampMs(a) || 0;
        const tb = itemTimestampMs(b) || 0;
        const d = tb - ta;
        if (d !== 0) return d;
        // Same timestamp (or both unknown): stable tie-break so ordering does
        // not depend on listing order.
        return String(a.name).localeCompare(String(b.name));
      });
      const groupKeep = selectByPolicy(sorted, policy);
      for (const item of groupKeep) keep.add(item.id);
      for (const item of sorted) {
        if (!keep.has(item.id)) remove.push({ ...item, group: dir || '/' });
      }
    }

    if (includeUnreadable) {
      for (const item of unreadable) {
        const dir = item.name.includes('/') ? item.name.slice(0, item.name.lastIndexOf('/')) : '';
        remove.push({ ...item, group: dir || '/', reason: 'unreadable' });
      }
    }

    return {
      policy,
      total: backups.length,
      keep: backups.filter((b) => keep.has(b.id)).length,
      remove,
      unreadable: unreadable.map((b) => ({ id: b.id, name: b.name, error: b.metadataError })),
    };
  }

  /**
   * Applies a retention policy, deleting the selected backups.
   *
   * Refuses a policy with no rules: such a policy selects nothing to keep, so
   * applying it would delete every backup in scope. That is never what an
   * operator means, and it is unrecoverable.
   */
  async applyRetention(policy, { prefix = '', dryRun = false, includeUnreadable = false, directory } = {}) {
    assertPolicyNotDestructive(policy);
    const plan = await this.planRetention(policy, { prefix, includeUnreadable, directory });
    if (dryRun) return { ...plan, dryRun: true, deleted: [] };

    const deleted = [];
    const failed = [];
    // Deletes are independent; run them with a bounded pool so a large prune
    // does not take one round-trip per object. Each result is recorded
    // independently, so one failure never aborts the rest.
    const results = await mapLimit(plan.remove, this.metadataConcurrency, async (item) => {
      try {
        await this.remove(item.id);
        return { ok: true, id: item.id, name: item.name };
      } catch (err) {
        return { ok: false, id: item.id, name: item.name, error: err.message };
      }
    });
    for (const r of results) {
      if (r.ok) deleted.push({ id: r.id, name: r.name });
      else failed.push({ id: r.id, name: r.name, error: r.error });
    }
    this.logger?.info('Retention applied', { deleted: deleted.length, failed: failed.length });
    return { ...plan, dryRun: false, deleted, failed };
  }
}

const POLICY_KEYS = ['keepLast', 'keepDays', 'keepDaily', 'keepWeekly', 'keepMonthly'];

/**
 * Rejects a retention policy that has no rules, or any negative rule.
 *
 * A rule-less policy keeps nothing, so `applyRetention` would remove every
 * backup under the prefix. This is the difference between "misconfigured" and
 * "deleted all my backups", so it is an error rather than a warning.
 */
export function assertPolicyNotDestructive(policy = {}) {
  const values = POLICY_KEYS.map((k) => Number(policy[k] ?? 0));
  if (values.some((v) => !Number.isFinite(v) || v < 0 || !Number.isInteger(v))) {
    throw badRequest('Retention rules must be non-negative integers');
  }
  if (!values.some((v) => v > 0)) {
    throw badRequest(
      'Retention policy has no rules (all keep* values are 0). ' +
        'Applying it would delete every backup in scope, so it is refused.',
    );
  }
}

/**
 * Parses the timestamp retention orders by, in milliseconds.
 *
 * Encrypted backups carry an ISO `createdAt` in the container metadata.
 * Unencrypted ones (or metadata-less entries) fall back to pCloud's `modified`,
 * which the docs describe as an HTTP-date string ("Wed, 02 Oct 2013 ...") but
 * some regions/proxies can return as unix seconds. `Date.parse(1700000000)` is
 * NaN and `Date.parse(0)` is 1 Jan 2000, so both must be handled explicitly —
 * a numeric timestamp silently sorting as 0 is a retention data-loss path.
 */
export function itemTimestampMs(item = {}) {
  for (const raw of [item.createdAt, item.modified, item.created]) {
    if (raw === undefined || raw === null || raw === '') continue;
    if (raw instanceof Date) {
      const t = raw.getTime();
      if (Number.isFinite(t)) return t;
      continue;
    }
    if (typeof raw === 'number') {
      if (Number.isFinite(raw) && raw > 0) return raw < 1e12 ? raw * 1000 : raw;
      continue;
    }
    const text = String(raw).trim();
    if (/^\d+(\.\d+)?$/.test(text)) {
      const n = Number(text);
      if (n > 0) return n < 1e12 ? n * 1000 : n;
      continue;
    }
    const t = Date.parse(text);
    if (Number.isFinite(t)) return t;
  }
  return NaN;
}

/**
 * Given backups sorted newest-first, returns the subset to keep.
 *
 * Rules are a union: an object is kept if ANY rule matches it.
 *
 * Two safety properties matter here, because getting this wrong destroys the
 * user's only copy:
 *
 *  - The newest object in the group is ALWAYS kept, whatever the policy says.
 *    A policy must never be able to empty an archive.
 *  - `keepDays` is measured from the newest object in the group, not from the
 *    wall clock. A backup set that has not been added to for a while (an old
 *    server, a paused cron) would otherwise match nothing and be deleted in
 *    its entirety by `keepDays` alone.
 */
export function selectByPolicy(sortedNewestFirst, policy = {}) {
  // Returns a Set of the item objects themselves (public API; callers read
  // .id). Do NOT change this to a Set of ids without bumping the contract —
  // keep.has(item.id) would silently be false.
  const keep = new Set();
  const { keepLast = 0, keepDays = 0, keepDaily = 0, keepWeekly = 0, keepMonthly = 0 } = policy;

  // Invariant: never let a policy delete the most recent backup.
  if (sortedNewestFirst.length > 0) keep.add(sortedNewestFirst[0]);

  if (keepLast > 0) {
    for (const item of sortedNewestFirst.slice(0, keepLast)) keep.add(item);
  }

  if (keepDays > 0) {
    // Anchor the window to the newest backup rather than "now", so an idle
    // backup set keeps its most recent N days instead of being wiped.
    const newest = sortedNewestFirst.map(itemTimestampMs).find((t) => Number.isFinite(t) && t > 0);
    if (newest !== undefined) {
      const cutoff = newest - keepDays * 86_400_000;
      for (const item of sortedNewestFirst) {
        const t = itemTimestampMs(item);
        if (Number.isFinite(t) && t >= cutoff) keep.add(item);
      }
    }
  }

  const buckets = [
    [keepDaily, (d) => `${d.getUTCFullYear()}-${d.getUTCMonth()}-${d.getUTCDate()}`],
    [keepWeekly, (d) => isoWeekKey(d)],
    [keepMonthly, (d) => `${d.getUTCFullYear()}-${d.getUTCMonth()}`],
  ];

  for (const [count, keyFn] of buckets) {
    if (!count || count <= 0) continue;
    const seen = new Set();
    for (const item of sortedNewestFirst) {
      const t = itemTimestampMs(item);
      if (!Number.isFinite(t) || t <= 0) continue;
      const key = keyFn(new Date(t));
      if (seen.has(key)) continue;
      seen.add(key);
      keep.add(item);
      if (seen.size >= count) break;
    }
  }

  return keep;
}

/** ISO-8601 week key, e.g. "2026-W48". */
export function isoWeekKey(date) {
  const d = new Date(Date.UTC(date.getUTCFullYear(), date.getUTCMonth(), date.getUTCDate()));
  const dayNum = d.getUTCDay() || 7;
  d.setUTCDate(d.getUTCDate() + 4 - dayNum);
  const yearStart = new Date(Date.UTC(d.getUTCFullYear(), 0, 1));
  const week = Math.ceil(((d - yearStart) / 86_400_000 + 1) / 7);
  return `${d.getUTCFullYear()}-W${String(week).padStart(2, '0')}`;
}
