import { AppError, badRequest, notFound, payloadTooLarge } from '../util/errors.js';
import { normaliseName } from '../util/bytes.js';
import { readJson, parseQuery, queryBool } from './respond.js';
import { redact } from '../util/health.js';

/**
 * Wraps a request body so that a client which stops sending bytes is aborted.
 *
 * `server.requestTimeout` cannot be used for this: it bounds the whole request
 * including the body, so any fixed value kills legitimately slow multi-GB
 * uploads. What actually needs bounding is *progress*, not elapsed time — a
 * stalled socket holds a concurrency slot (and any spooled plaintext on disk)
 * forever, while a slow but moving upload is doing exactly what it should.
 *
 * @param {import('node:http').IncomingMessage} req
 * @param {number} stallTimeoutMs 0 disables the watchdog
 * @returns {AsyncIterable<Buffer>}
 */
export function withStallDetection(req, stallTimeoutMs) {
  if (!stallTimeoutMs || stallTimeoutMs <= 0) return req;
  const controller = new AbortController();
  let timer = null;
  const rearm = () => {
    // One reusable Timeout: refresh() avoids allocating a timer per chunk.
    if (timer) {
      timer.refresh();
      return;
    }
    timer = setTimeout(() => {
      // Abort *and* destroy: aborting alone does not necessarily reject a
      // pending read on an IncomingMessage, so the consumer could hang on a
      // socket that will never deliver another byte.
      controller.abort(new Error(`upload stalled: no data for ${stallTimeoutMs}ms`));
      req.destroy(controller.signal.reason);
    }, stallTimeoutMs);
    timer.unref?.();
  };

  return (async function* stalled() {
    try {
      rearm();
      for await (const chunk of req) {
        // Progress resets the clock, so the limit is on silence, not duration.
        rearm();
        yield chunk;
      }
    } finally {
      if (timer) clearTimeout(timer);
    }
  })();
}

/**
 * Minimal path router with `:param` segments.
 */
export class Router {
  constructor() {
    this.routes = [];
  }

  add(method, pattern, handler) {
    const segments = pattern.split('/').filter(Boolean);
    this.routes.push({ method, segments, handler, pattern });
    return this;
  }

  get(p, h) {
    return this.add('GET', p, h);
  }

  post(p, h) {
    return this.add('POST', p, h);
  }

  put(p, h) {
    return this.add('PUT', p, h);
  }

  delete(p, h) {
    return this.add('DELETE', p, h);
  }

  match(method, pathname) {
    const parts = pathname.split('/').filter(Boolean);
    let pathMatched = false;
    for (const route of this.routes) {
      if (route.segments.length !== parts.length) continue;
      const params = {};
      let ok = true;
      for (let i = 0; i < route.segments.length; i += 1) {
        const seg = route.segments[i];
        if (seg.startsWith(':')) {
          try {
            params[seg.slice(1)] = decodeURIComponent(parts[i]);
          } catch {
            throw badRequest(`Malformed path segment in ${pathname}`);
          }
        } else if (seg !== parts[i]) {
          ok = false;
          break;
        }
      }
      if (!ok) continue;
      pathMatched = true;
      if (route.method === method) return { route, params };
    }
    if (pathMatched) {
      throw new AppError(`Method ${method} not allowed for ${pathname}`, {
        status: 405,
        code: 'method_not_allowed',
      });
    }
    return null;
  }
}

/** Builds the API router bound to a store and config. */
export function buildRouter({ store, config, logger, startedAt, health }) {
  const router = new Router();

  router.get('/health', async () => {
    const snapshot = health
      ? health.snapshot()
      : { status: 'ok', reasons: [], uptimeSeconds: Math.round((Date.now() - startedAt) / 1000) };
    // /health is unauthenticated. Keep liveness/readiness, but do not expose
    // the operator's folder layout, API host, or internal error detail. The
    // upstream error *message* is free-form (it can echo pCloud internals or a
    // local path), so only its timestamp and code are published here.
    const { upstream, ...rest } = snapshot;
    const upstreamPublic = upstream
      ? {
          lastSuccessAt: upstream.lastSuccessAt,
          consecutiveFailures: upstream.consecutiveFailures,
          totalCalls: upstream.totalCalls,
          totalFailures: upstream.totalFailures,
          authFailed: upstream.authFailed,
          lastError: upstream.lastError
            ? { at: upstream.lastError.at, code: upstream.lastError.code }
            : null,
        }
      : undefined;
    return {
      ...rest,
      ...(upstreamPublic ? { upstream: upstreamPublic } : {}),
      encryption: store.encryptionEnabled,
    };
  });

  router.get('/api/v1/info', async () => {
    const user = await store.client.userinfo();
    return {
      account: {
        email: user.email,
        userId: user.userid,
        premium: user.premium,
        premiumExpires: user.premiumexpires,
        quota: user.quota,
        usedQuota: user.usedquota,
        freeQuota: user.quota - user.usedquota,
        location: config.location,
        apiHost: config.apiHost,
      },
      bridge: {
        backupFolder: config.backupFolder,
        encryption: store.encryptionEnabled,
        encryptionMode: store.encryptionEnabled
          ? config.encryption.key
            ? 'raw-key'
            : 'passphrase'
          : 'disabled',
        retention: config.retention,
        version: 1,
      },
    };
  });

  router.get('/api/v1/backups', async ({ url }) => {
    const q = parseQuery(url);
    const backups = await store.list({
      prefix: q.prefix ? normaliseName(q.prefix) : '',
      recursive: queryBool(q.recursive, true),
      withMetadata: queryBool(q.metadata, true),
    });
    return { count: backups.length, backups };
  });

  // Upload: raw body, name via ?name= or X-Backup-Name header.
  const uploadHandler = async ({ req, res, url }) => {
    const q = parseQuery(url);
    const rawName = q.name || req.headers['x-backup-name'];
    if (!rawName) throw badRequest('Missing backup name: pass ?name= or the X-Backup-Name header');
    const name = normaliseName(String(rawName));

    const declared = Number(req.headers['content-length']);
    // isSafeInteger, not isFinite: a value beyond 2^53 is not usable as a byte
    // size, and `1e999` becomes Infinity. Both fall back to spooling, where the
    // real limit is enforced against actual bytes.
    const size = Number.isSafeInteger(declared) && declared > 0 ? declared : undefined;

    const limit = config.server.maxUploadBytes;
    if (limit > 0 && size !== undefined && size > limit) {
      throw payloadTooLarge(`Upload exceeds the configured limit of ${limit} bytes`);
    }

    // Validate the prune policy before uploading. Doing it afterwards returned
    // 400 after the backup was already committed, so a retry uploaded a
    // duplicate and the caller believed the request failed.
    const wantsPrune = queryBool(q.prune, false);
    let prunePolicy = null;
    if (wantsPrune) {
      prunePolicy = mergePolicy(config.retention, {
        keepLast: q.keepLast,
        keepDays: q.keepDays,
        keepDaily: q.keepDaily,
        keepWeekly: q.keepWeekly,
        keepMonthly: q.keepMonthly,
      });
      if (!POLICY_KEYS.some((k) => prunePolicy[k] > 0)) {
        throw badRequest('prune=true needs at least one keep* value (query or configured default)');
      }
    }

    // Abort the pCloud upload if the requesting client disconnects, so it
    // cannot hold a concurrency slot, the metered pipeline, and any plaintext
    // spool indefinitely. `res.close` fires on normal completion too, hence
    // the writableFinished guard.
    const controller = new AbortController();
    const onResponseClose = () => {
      if (!res.writableFinished) controller.abort(new Error('client disconnected'));
    };
    res.once('close', onResponseClose);

    let result;
    try {
      result = await store.upload({
        name,
        body: withStallDetection(req, config.server.uploadStallTimeoutMs),
        size,
        source: q.source || req.headers['x-backup-source'],
        note: q.note || req.headers['x-backup-note'],
        createdAt: q.createdAt || req.headers['x-backup-created-at'],
        overwrite: queryBool(q.overwrite, true),
        maxBytes: limit,
        signal: controller.signal,
      });
    } finally {
      res.off('close', onResponseClose);
    }

    // Opt-in: prune the uploaded file's own directory after a successful
    // upload, so a single request can implement "upload and keep last N".
    if (wantsPrune) {
      const policy = prunePolicy;
      const dir = name.includes('/') ? name.slice(0, name.lastIndexOf('/')) : '';
      try {
        // `directory` scopes to this exact directory. Passing `dir` as only a
        // prefix meant a root-level upload (dir '') pruned every subdirectory.
        const pruned = await store.applyRetention(policy, { prefix: dir, directory: dir });
        return {
          status: 201,
          body: {
            ...result,
            pruned: {
              directory: dir || '/',
              deleted: pruned.deleted,
              failed: pruned.failed ?? [],
              keep: pruned.keep,
            },
          },
        };
      } catch (err) {
        // The upload is already durable. Reporting a 4xx/5xx here would tell the
        // caller the backup failed, and a retry would upload a duplicate. Prune
        // is best-effort cleanup, so surface the problem without failing.
        const safeMessage = redact(err?.message ?? err);
        logger?.warn('prune after upload failed', { id: result.id, message: safeMessage });
        return { status: 201, body: { ...result, pruneError: safeMessage } };
      }
    }
    return { status: 201, body: result };
  };
  router.put('/api/v1/backups', uploadHandler);
  router.post('/api/v1/backups', uploadHandler);

  router.get('/api/v1/backups/:id', async ({ params, req, res }) => {
    const fileid = parseFileId(params.id);
    // Observe the client before the first await. store.open() performs several
    // round-trips; if the peer disconnects during them, 'close' has already
    // fired and a listener attached afterwards never runs. The request then
    // wrote into a destroyed response, waited for a drain that never came, and
    // held its concurrency slot forever.
    let clientGone = false;
    const openController = new AbortController();
    const onEarlyClose = () => {
      clientGone = true;
      openController.abort(new Error('client disconnected'));
    };
    res.once('close', onEarlyClose);

    let opened;
    try {
      opened = await store.open(fileid, { signal: openController.signal });
    } catch (err) {
      res.off('close', onEarlyClose);
      // A disconnect during the header wait aborts the fetch; there is no
      // socket left to report to.
      if (clientGone || res.destroyed) return null;
      throw err;
    }
    res.off('close', onEarlyClose);
    const { stream, result, metadata } = opened;
    if (clientGone || res.destroyed) {
      stream.destroy(new Error('client disconnected'));
      res.destroy();
      return null;
    }

    const headers = {
      'Content-Type': 'application/octet-stream',
      'Cache-Control': 'no-store',
      'X-Backup-Id': String(fileid),
      'X-Backup-Encrypted': String(metadata.encrypted),
    };
    if (metadata.name) headers['X-Backup-Name'] = encodeURIComponent(metadata.name);
    if (metadata.size !== undefined) headers['Content-Length'] = String(metadata.size);

    res.writeHead(200, headers);

    // Track the transfer for /health. Downloads were previously invisible
    // there, so `downloadsFailed` always read 0.
    health?.beginTransfer('download');
    let ok = false;

    // A client that disappears must not keep reading from pCloud. Destroying
    // the decrypt stream tears down the underlying fetch body and releases the
    // socket; without this the upstream stays open, unconsumed, with no
    // timeout, for every abandoned download.
    const onClientGone = () => {
      stream.destroy(new Error('client disconnected'));
    };
    res.once('close', onClientGone);

    try {
      for await (const chunk of stream) {
        if (res.destroyed || res.writableEnded) throw new Error('client disconnected');
        if (!res.write(chunk)) {
          await new Promise((resolve, reject) => {
            if (res.destroyed) {
              reject(new Error('client disconnected'));
              return;
            }
            const onDrain = () => {
              res.off('close', onClose);
              resolve();
            };
            const onClose = () => {
              res.off('drain', onDrain);
              reject(new Error('client disconnected'));
            };
            res.once('drain', onDrain);
            res.once('close', onClose);
          });
        }
      }
      res.end();
      if (result) {
        const info = await result;
        logger.info('Backup downloaded', { id: fileid, bytes: info.size });
      }
      ok = true;
    } catch (err) {
      logger.error('Download failed', { id: fileid, message: err.message });
      stream.destroy();
      res.destroy(err);
    } finally {
      res.off('close', onClientGone);
      health?.endTransfer('download', ok);
    }
    return null; // response already handled
  });

  router.get('/api/v1/backups/:id/meta', async ({ params }) => {
    const fileid = parseFileId(params.id);
    const meta = await store.statBackup(fileid);
    const out = {
      id: fileid,
      name: meta.name,
      encryptedSize: meta.size,
      modified: meta.modified,
      created: meta.created,
      hash: meta.hash,
      encrypted: store.encryptionEnabled,
    };
    if (store.encryptionEnabled) {
      try {
        Object.assign(out, await store.readMetadata(meta));
      } catch (err) {
        out.metadataError = redact(err?.message ?? err);
      }
    }
    return out;
  });

  router.delete('/api/v1/backups/:id', async ({ params }) => {
    const fileid = parseFileId(params.id);
    return store.remove(fileid);
  });

  router.post('/api/v1/backups/:id/verify', async ({ params, res }) => {
    const fileid = parseFileId(params.id);
    // Verify streams the whole object through the bridge. A client that
    // disconnects mid-verify must not leave it reading a multi-GB backup to
    // completion while holding a concurrency slot and an upstream socket.
    const controller = new AbortController();
    const onClose = () => {
      if (!res.writableFinished) controller.abort(new Error('client disconnected'));
    };
    res.once('close', onClose);
    try {
      return await store.verify(fileid, { signal: controller.signal });
    } finally {
      res.off('close', onClose);
    }
  });

  router.get('/api/v1/backups/:id/revisions', async ({ params }) => {
    const fileid = parseFileId(params.id);
    const payload = await store.listRevisions(fileid);
    return {
      id: fileid,
      revisions: (payload.revisions ?? []).map((r) => ({
        revisionId: r.revisionid,
        size: r.size,
        created: r.created,
      })),
    };
  });

  router.get('/api/v1/folders', async () => {
    const rootId = await store.rootFolderId();
    const payload = await store.client.listFolder(rootId, { recursive: true, nofiles: true });
    const folders = [];
    const walk = (node, rel) => {
      for (const entry of node.contents ?? []) {
        if (!entry.isfolder) continue;
        const path = rel ? `${rel}/${entry.name}` : entry.name;
        folders.push({ id: entry.folderid, path, modified: entry.modified });
        walk(entry, path);
      }
    };
    walk(payload.metadata, '');
    return { root: config.backupFolder, rootId, count: folders.length, folders };
  });

  router.post('/api/v1/retention/plan', async ({ req }) => {
    const body = await readJson(req, { stallTimeoutMs: config.server.uploadStallTimeoutMs });
    const policy = mergePolicy(config.retention, body.policy ?? body);
    const prefix = body.prefix ? normaliseName(body.prefix) : '';
    return store.planRetention(policy, { prefix });
  });

  router.post('/api/v1/retention/apply', async ({ req }) => {
    const body = await readJson(req, { stallTimeoutMs: config.server.uploadStallTimeoutMs });
    const policy = mergePolicy(config.retention, body.policy ?? body);
    const prefix = body.prefix ? normaliseName(body.prefix) : '';
    // applyRetention itself refuses a rule-less policy; surfacing it here too
    // keeps the 400 identical whether the caller used plan or apply.
    return store.applyRetention(policy, {
      prefix,
      dryRun: Boolean(body.dryRun),
      includeUnreadable: queryBool(body.includeUnreadable, false),
    });
  });

  return router;
}

function parseFileId(raw) {
  const id = Number(raw);
  if (!Number.isSafeInteger(id) || id <= 0) throw badRequest('Backup id must be a positive integer');
  return id;
}

const POLICY_KEYS = ['keepLast', 'keepDays', 'keepDaily', 'keepWeekly', 'keepMonthly'];

/** Merges a request policy over the configured defaults. */
export function mergePolicy(defaults = {}, override = {}) {
  const out = {};
  for (const key of POLICY_KEYS) {
    const value = override[key] ?? defaults[key] ?? 0;
    const n = Number(value);
    if (!Number.isInteger(n) || n < 0) throw badRequest(`Retention "${key}" must be a non-negative integer`);
    out[key] = n;
  }
  return out;
}
