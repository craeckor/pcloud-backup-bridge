import { createServer } from 'node:http';
import { createReadStream, existsSync, statSync } from 'node:fs';
import { extname, resolve, sep } from 'node:path';
import { AppError, badRequest, forbidden, notFound, unauthorized } from './util/errors.js';
import { createLogger } from './util/log.js';
import { safeMessage } from './util/redact.js';
import { loadUiConfig } from './config.js';
import { BridgeClient } from './bridge-client.js';
import { UserStore } from './auth/users.js';
import { SessionStore } from './auth/sessions.js';
import { SESSION_COOKIE, clearCookie, parseCookies, serializeCookie } from './auth/cookies.js';
import { readJson, parseQuery, queryBool, sendError, sendJson, closeIfBodyUnread } from './http/respond.js';
import { LoginLimiter } from './http/rate-limit.js';

const MIME_TYPES = {
  '.html': 'text/html; charset=utf-8',
  '.js': 'text/javascript; charset=utf-8',
  '.css': 'text/css; charset=utf-8',
  '.json': 'application/json; charset=utf-8',
  '.svg': 'image/svg+xml',
  '.png': 'image/png',
  '.ico': 'image/x-icon',
  '.woff2': 'font/woff2',
  '.map': 'application/json; charset=utf-8',
};

const SECURITY_HEADERS = {
  'X-Content-Type-Options': 'nosniff',
  'X-Frame-Options': 'DENY',
  'Referrer-Policy': 'no-referrer',
  'Cross-Origin-Opener-Policy': 'same-origin',
  'Permissions-Policy': 'camera=(), microphone=(), geolocation=()',
  'Content-Security-Policy':
    "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; " +
    "font-src 'self' data:; connect-src 'self'; object-src 'none'; base-uri 'self'; frame-ancestors 'none'; form-action 'self'",
};

function parseFileId(raw) {
  const id = Number(raw);
  if (!Number.isSafeInteger(id) || id <= 0) throw badRequest('Backup id must be a positive integer');
  return id;
}

/**
 * Maps the explicit read/write aliases onto the canonical API paths.
 * Unknown prefixes are left alone so the router can return a 404.
 */
function canonicalPath(pathname) {
  if (pathname.startsWith('/api/read/')) return `/api/${pathname.slice('/api/read/'.length)}`;
  if (pathname.startsWith('/api/write/')) return `/api/${pathname.slice('/api/write/'.length)}`;
  return pathname;
}

function clientIp(req, { trustProxy = false } = {}) {
  if (trustProxy) {
    // The right-most entry is the address the nearest proxy saw. Taking the
    // left-most one let an attacker send `X-Forwarded-For: 1.2.3.4` and get a
    // fresh rate-limit bucket on every request, bypassing login throttling.
    const forwarded = String(req.headers['x-forwarded-for'] || '')
      .split(',')
      .map((part) => part.trim())
      .filter(Boolean)
      .pop();
    if (forwarded) return forwarded.replace(/:\d+$/, '');
  }
  return req.socket?.remoteAddress || 'unknown';
}

/** Rejects a cross-origin write request that carries an Origin header. */
function assertSameOrigin(req) {
  const origin = req.headers.origin;
  if (!origin) return; // curl, server-to-server, same-origin navigation
  let originHost;
  try {
    originHost = new URL(origin).host;
  } catch {
    originHost = null;
  }
  const host = String(req.headers.host || '');
  if (!originHost || !host || originHost !== host) {
    throw forbidden('Cross-origin request refused');
  }
}

function safeFilename(name, fallback = 'backup.bin') {
  const base = String(name || '').split('/').pop() || fallback;
  // Strip control characters and characters that break a Content-Disposition
  // quoted string. The logical name has already been validated by the bridge.
  const cleaned = base.replace(/[\u0000-\u001f\u007f"\\]/g, '').trim();
  return cleaned || fallback;
}

function encodeContentDisposition(filename) {
  const ascii = filename.replace(/[^\x20-\x7e]/g, '_') || 'backup.bin';
  const encoded = encodeURIComponent(filename).replace(/['()*]/g, (ch) =>
    `%${ch.charCodeAt(0).toString(16).toUpperCase()}`,
  );
  return `attachment; filename="${ascii}"; filename*=UTF-8''${encoded}`;
}

export async function createUiApp({
  config,
  logger,
  users,
  sessions,
  bridge,
  limiter,
} = {}) {
  const cfg = config ?? loadUiConfig(process.env);
  const log = logger ?? createLogger(cfg.log);
  const userStore = users ?? new UserStore({ file: cfg.usersFile, logger: log.child({ component: 'users' }), argon2: cfg.argon2 });
  const sessionStore =
    sessions ??
    new SessionStore({
      file: cfg.sessionsFile,
      logger: log.child({ component: 'sessions' }),
      argon2: cfg.argon2,
      ttlMs: cfg.sessionTtlMs,
    });
  // A password change or user removal must also drop persisted sessions, not
  // just rely on the per-request check (which does not run until the next
  // request and leaves stale entries in sessions.json).
  if (!users) {
    userStore.onChange = async (kind, user) => {
      if (!user?.id) return;
      if (kind === 'removed') await sessionStore.revokeUser(user.id);
      else if (kind === 'password') {
        await sessionStore.revokeUserBefore(user.id, Date.parse(user.passwordChangedAt) || Date.now());
      }
    };
  }
  const bridgeClient =
    bridge ??
    new BridgeClient({
      baseUrl: cfg.bridgeUrl,
      token: cfg.bridgeToken,
      logger: log.child({ component: 'bridge' }),
      timeoutMs: cfg.bridgeTimeoutMs,
      headersTimeoutMs: cfg.bridgeHeadersTimeoutMs,
      verifyTimeoutMs: cfg.verifyTimeoutMs,
    });
  const loginLimiter =
    limiter ??
    new LoginLimiter({
      maxFailures: cfg.login.maxFailures,
      windowMs: cfg.login.windowMs,
      lockoutMs: cfg.login.lockoutMs,
    });

  await userStore.init();
  await sessionStore.init();
  const bootstrap = await userStore.ensureBootstrap({
    username: cfg.adminUsername,
    password: cfg.adminPassword,
  });
  if (bootstrap.created) {
    log.info('Created initial dashboard user from UI_ADMIN_USERNAME', { username: cfg.adminUsername });
  }

  const startedAt = Date.now();

  /**
   * Resolves the session cookie to a live session, or null.
   *
   * Shared by requireSession and /auth/status so both agree: a session whose
   * user was removed/disabled (including by the CLI in another process) or
   * whose password changed is not authenticated.
   */
  const resolveSession = async (req) => {
    const cookies = parseCookies(req.headers.cookie);
    const token = cookies[SESSION_COOKIE];
    if (!token) return null;
    const session = await sessionStore.verify(token);
    if (!session) return null;
    const account = userStore.findById(session.userId);
    if (!account || account.disabled) return null;
    const changedAt = Date.parse(account.passwordChangedAt || '') || 0;
    if (changedAt > session.createdAt) return null;
    return { session, token };
  };

  const requireSession = async (req) => {
    const resolved = await resolveSession(req);
    if (!resolved) {
      const cookies = parseCookies(req.headers.cookie);
      throw unauthorized(cookies[SESSION_COOKIE] ? 'Session expired, sign in again' : 'Sign in to continue');
    }
    const { session, token } = resolved;
    // Slide the session expiry on any authenticated activity. Previously only
    // GET /auth/session touched it, which the dashboard never calls, so the
    // documented sliding TTL behaved like an absolute one.
    await sessionStore.touch(token).catch(() => {});
    req._pcbUiSession = session;
    return session;
  };

  const route = async (req, res, url) => {
    const pathname = url.pathname;
    const method = req.method || 'GET';
    // `/api/read/...` is the public read surface and `/api/write/...` the
    // authenticated write surface. Both are aliases of the canonical paths, so
    // callers can make the read/write split explicit in their integrations.
    const routePath = canonicalPath(pathname);

    // ---------------------------------------------------------------- reads
    // When UI_PUBLIC_READ=false the read surface requires a signed-in session.
    // The default stays unauthenticated for loopback-only deployments; see
    // ui/README.md and the compose file for the exposure this implies.
    const readGuarded = !cfg.publicRead;
    if (readGuarded && routePath.startsWith('/api/') && method === 'GET') {
      await requireSession(req);
    }
    if (routePath === '/api/overview' && method === 'GET') {
      const [health, info, backups, folders] = await Promise.allSettled([
        bridgeClient.health(),
        bridgeClient.info(),
        bridgeClient.listBackups({ recursive: true, metadata: true }),
        bridgeClient.listFolders(),
      ]);
      const payload = {
        generatedAt: new Date().toISOString(),
        health: settlement(health),
        info: settlement(info),
        backups: settlement(backups),
        folders: settlement(folders),
      };
      return payload;
    }

    if (routePath === '/api/health' && method === 'GET') {
      const [health, info] = await Promise.allSettled([bridgeClient.health(), bridgeClient.info()]);
      return {
        generatedAt: new Date().toISOString(),
        uptimeSeconds: Math.round((Date.now() - startedAt) / 1000),
        health: settlement(health),
        info: settlement(info),
      };
    }

    if (routePath === '/api/backups' && method === 'GET') {
      const q = parseQuery(url);
      return bridgeClient.listBackups({
        prefix: q.prefix,
        recursive: q.recursive === undefined ? undefined : queryBool(q.recursive, true),
        metadata: q.metadata === undefined ? undefined : queryBool(q.metadata, true),
      });
    }

    const metaMatch = /^\/api\/backups\/(\d+)\/meta$/.exec(routePath);
    if (metaMatch && method === 'GET') {
      return bridgeClient.meta(parseFileId(metaMatch[1]));
    }
    const revisionsMatch = /^\/api\/backups\/(\d+)\/revisions$/.exec(routePath);
    if (revisionsMatch && method === 'GET') {
      return bridgeClient.revisions(parseFileId(revisionsMatch[1]));
    }
    if (routePath === '/api/folders' && method === 'GET') {
      return bridgeClient.listFolders();
    }

    // ----------------------------------------------------------------- auth
    if (pathname === '/auth/status' && method === 'GET') {
      const resolved = await resolveSession(req);
      return {
        authenticated: Boolean(resolved),
        user: resolved ? { username: resolved.session.username } : null,
        usersConfigured: userStore.count() > 0,
      };
    }

    if (pathname === '/auth/login' && method === 'POST') {
      const body = await readJson(req, { limit: 16 * 1024 });
      const username = String(body.username ?? '').trim();
      const password = String(body.password ?? '');
      if (!username || !password) throw badRequest('Username and password are required');
      const ip = clientIp(req, { trustProxy: cfg.trustProxy });
      const blocked = loginLimiter.blockedFor(ip, username);
      if (blocked > 0) {
        res.setHeader('Retry-After', String(blocked));
        throw new AppError(`Too many failed sign-in attempts. Try again in ${blocked}s.`, {
          status: 429,
          code: 'rate_limited',
        });
      }
      // Keep the account's own identifier; a different user must not be able
      // to trigger an action with someone else's credentials.
      const user = await userStore.authenticate(username, password);
      if (!user) {
        loginLimiter.recordFailure(ip, username);
        log.warn('Dashboard login failed', { username: username.slice(0, 64), ip });
        throw unauthorized('Invalid username or password');
      }
      loginLimiter.reset(ip, username);
      const { token, session } = await sessionStore.create(user, { userAgent: req.headers['user-agent'] });
      res.setHeader(
        'Set-Cookie',
        serializeCookie(SESSION_COOKIE, token, {
          maxAge: Math.floor(cfg.sessionTtlMs / 1000),
          secure: cfg.cookieSecure || isHttpsRequest(req, cfg.trustProxy),
        }),
      );
      log.info('Dashboard login', { username: user.username, ip });
      return { authenticated: true, user: { username: user.username }, expiresAt: session.expiresAt };
    }

    if (pathname === '/auth/logout' && method === 'POST') {
      const cookies = parseCookies(req.headers.cookie);
      const token = cookies[SESSION_COOKIE];
      if (token) await sessionStore.revokeByToken(token).catch(() => {});
      res.setHeader(
        'Set-Cookie',
        clearCookie(SESSION_COOKIE, { secure: cfg.cookieSecure || isHttpsRequest(req, cfg.trustProxy) }),
      );
      return { authenticated: false };
    }

    if (pathname === '/auth/session' && method === 'GET') {
      const session = await requireSession(req);
      return {
        user: { username: session.username },
        expiresAt: new Date(session.expiresAt).toISOString(),
        sessions: sessionStore.listForUser(session.userId),
      };
    }

    // --------------------------------------------------------------- writes
    const verifyMatch = /^\/api\/backups\/(\d+)\/verify$/.exec(routePath);
    if (verifyMatch && method === 'POST') {
      const session = await requireSession(req);
      const fileid = parseFileId(verifyMatch[1]);
      const body = await readJson(req, { limit: 16 * 1024 });
      await confirmIdentity(req, res, userStore, loginLimiter, cfg, session, body, 'verify a backup');
      const controller = new AbortController();
      const onClose = () => {
        if (!res.writableFinished) controller.abort(new Error('client disconnected'));
      };
      res.once('close', onClose);
      try {
        const result = await bridgeClient.verify(fileid, { signal: controller.signal });
        log.info('Backup verified via UI', { id: fileid, username: session.username, ok: Boolean(result.ok) });
        return result;
      } finally {
        res.off('close', onClose);
      }
    }

    const deleteMatch = /^\/api\/backups\/(\d+)$/.exec(routePath);
    if (deleteMatch && method === 'DELETE') {
      const session = await requireSession(req);
      const fileid = parseFileId(deleteMatch[1]);
      const body = await readJson(req, { limit: 16 * 1024 });
      await confirmIdentity(req, res, userStore, loginLimiter, cfg, session, body, 'delete a backup');
      const result = await bridgeClient.remove(fileid);
      log.info('Backup deleted via UI', { id: fileid, username: session.username });
      return result;
    }

    const downloadMatch = /^\/api\/backups\/(\d+)\/download$/.exec(routePath);
    if (downloadMatch && method === 'POST') {
      const session = await requireSession(req);
      const fileid = parseFileId(downloadMatch[1]);
      const body = await readJson(req, { limit: 16 * 1024 });
      await confirmIdentity(req, res, userStore, loginLimiter, cfg, session, body, 'download a backup');

      // A metadata probe gives the friendly filename; a failure here must not
      // block the download — the bridge stream still carries the bytes.
      let filename = `backup-${fileid}.bin`;
      try {
        const meta = await bridgeClient.meta(fileid);
        if (meta?.name) filename = safeFilename(meta.name);
      } catch {
        // fall back to the id-based name
      }

      const controller = new AbortController();
      const onClientClose = () => {
        if (!res.writableFinished) controller.abort(new Error('client disconnected'));
      };
      res.once('close', onClientClose);

      let upstream;
      try {
        upstream = await bridgeClient.download(fileid, { signal: controller.signal });
      } catch (err) {
        res.off('close', onClientClose);
        throw err;
      }
      const { res: bridgeRes, cleanup } = upstream;
      const headers = {
        'Content-Type': 'application/octet-stream',
        'Cache-Control': 'no-store',
        'Content-Disposition': encodeContentDisposition(filename),
        'X-Content-Type-Options': 'nosniff',
      };
      if (bridgeRes.headers.get('content-length')) {
        headers['Content-Length'] = bridgeRes.headers.get('content-length');
      }
      res.writeHead(200, headers);
      let ok = false;
      try {
        const reader = bridgeRes.body?.getReader?.();
        if (!reader) throw new Error('bridge returned no body');
        for (;;) {
          const { done, value } = await reader.read();
          if (done) break;
          if (res.destroyed || res.writableEnded) throw new Error('client disconnected');
          // `value` is already a Uint8Array; res.write accepts it directly.
          // Wrapping it in Buffer.from() copied every chunk (1 GiB per GiB).
          if (!res.write(value)) {
            await new Promise((resolve, reject) => {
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
        ok = true;
        log.info('Backup downloaded via UI', { id: fileid, username: session.username });
      } catch (err) {
        const reason = safeMessage(err, 'download failed');
        log.warn('Backup download via UI failed', { id: fileid, message: reason });
        res.destroy();
      } finally {
        cleanup?.();
        res.off('close', onClientClose);
        if (!ok) {
          controller.abort(new Error('download failed'));
          bridgeRes.body?.cancel?.().catch?.(() => {});
        }
      }
      return null;
    }

    // ------------------------------------------------------------ static UI
    if (method === 'GET' || method === 'HEAD') {
      const served = serveStatic(req, res, pathname, cfg.staticDir);
      if (served) return null;
    }

    throw notFound(`No route for ${method} ${pathname}`);
  };

  const server = createServer(async (req, res) => {
    let url;
    try {
      if (/^[a-z][a-z0-9+.-]*:\/\//i.test(req.url) || req.url.startsWith('//')) {
        closeIfBodyUnread(req, res);
        sendJson(res, 400, { error: { code: 'bad_request', message: 'Malformed request URL' } });
        return;
      }
      url = new URL(req.url, 'http://localhost');
    } catch {
      closeIfBodyUnread(req, res);
      sendJson(res, 400, { error: { code: 'bad_request', message: 'Malformed request URL' } });
      return;
    }

    for (const [name, value] of Object.entries(SECURITY_HEADERS)) {
      res.setHeader(name, value);
    }

    try {
      // A state-changing request carrying a foreign Origin is a CSRF attempt.
      // SameSite=Strict already stops the cookie from riding along, but the
      // /auth/login endpoint needs no cookie and an Origin check is cheap.
      if (req.method !== 'GET' && req.method !== 'HEAD') assertSameOrigin(req);
      const result = await route(req, res, url);
      if (result === null) return;
      if (result && typeof result === 'object' && 'status' in result && 'body' in result) {
        sendJson(res, result.status, result.body);
        return;
      }
      sendJson(res, 200, result);
    } catch (err) {
      if (err instanceof AppError && (err.status === 401 || err.status === 403) && !res.headersSent) {
        closeIfBodyUnread(req, res);
      }
      if (err instanceof AppError && err.code === 'client_disconnected') {
        log.debug('Dashboard client disconnected', { path: url.pathname });
        if (!res.headersSent) sendJson(res, 499, { error: { code: err.code, message: err.message } });
        else res.destroy();
        return;
      }
      sendError(res, err, log);
    }
  });

  server.requestTimeout = 0;
  server.headersTimeout = 60_000;
  server.keepAliveTimeout = 65_000;

  return {
    server,
    config: cfg,
    logger: log,
    users: userStore,
    sessions: sessionStore,
    bridge: bridgeClient,
    limiter: loginLimiter,
    async close() {
      server.closeAllConnections?.();
      await new Promise((resolve) => server.close(resolve));
    },
  };
}

/**
 * Re-checks username + password for a destructive or data-releasing action.
 * The session alone is not enough: verifying, downloading or deleting requires
 * the operator to re-enter their credentials, and the credentials must belong
 * to the signed-in user.
 */
async function confirmIdentity(req, res, userStore, limiter, cfg, session, body, actionLabel) {
  const username = String(body.username ?? '').trim();
  const password = String(body.password ?? '');
  if (!username || !password) {
    throw badRequest(`Username and password are required to ${actionLabel}`);
  }
  const ip = clientIp(req, { trustProxy: cfg.trustProxy });
  const blocked = limiter.blockedFor(ip, username);
  if (blocked > 0) {
    res.setHeader('Retry-After', String(blocked));
    throw new AppError(`Too many failed verification attempts. Try again in ${blocked}s.`, {
      status: 429,
      code: 'rate_limited',
    });
  }
  const verified = await userStore.authenticate(username, password);
  if (!verified || verified.id !== session.userId) {
    limiter.recordFailure(ip, username);
    throw unauthorized('Invalid username or password');
  }
  limiter.reset(ip, username);
}

function settlement(result) {
  if (result.status === 'fulfilled') return { ok: true, data: result.value };
  const err = result.reason;
  return {
    ok: false,
    error: {
      code: err?.code ?? 'upstream_error',
      message: safeMessage(err?.message ?? err, 'The bridge is unavailable'),
    },
  };
}

function isHttpsRequest(req, trustProxy) {
  if (req.socket?.encrypted) return true;
  if (!trustProxy) return false;
  // Same right-most rule as clientIp: a proxy appends its own observation.
  return (
    String(req.headers['x-forwarded-proto'] || '')
      .split(',')
      .map((part) => part.trim())
      .filter(Boolean)
      .pop()?.toLowerCase() === 'https'
  );
}

function serveStatic(req, res, pathname, staticDir) {
  const decoded = (() => {
    try {
      return decodeURIComponent(pathname);
    } catch {
      return pathname;
    }
  })();
  let relative = decoded === '/' ? '/index.html' : decoded;
  // SPA fallback only for extension-less paths.
  if (!extname(relative)) relative = '/index.html';
  const root = resolve(staticDir);
  const target = resolve(root, `.${relative}`);
  if (target !== root && !target.startsWith(`${root}${sep}`)) return false;
  if (!existsSync(target)) return false;
  let info;
  try {
    info = statSync(target);
  } catch {
    return false;
  }
  if (!info.isFile()) return false;
  const type = MIME_TYPES[extname(target).toLowerCase()] || 'application/octet-stream';
  res.writeHead(200, {
    'Content-Type': type,
    'Content-Length': String(info.size),
    'Cache-Control': relative === '/index.html' ? 'no-cache' : 'public, max-age=31536000, immutable',
  });
  if (req.method === 'HEAD') {
    res.end();
    return true;
  }
  // Stream instead of readFileSync: the built JS bundle is a few hundred KB
  // and reading it synchronously on every page load blocked the event loop
  // while backups were streaming.
  const stream = createReadStream(target);
  stream.on('error', () => res.destroy());
  stream.pipe(res);
  return true;
}
