import { createServer } from 'node:http';
import { AppError, notFound } from '../util/errors.js';
import { isLocalOrPrivateAddress } from '../util/net.js';
import { createAuth } from './auth.js';
import { buildRouter } from './router.js';
import { closeIfBodyUnread, sendError, sendJson } from './respond.js';

/**
 * Creates the bridge HTTP server.
 *
 * @param {object} options
 * @param {import('../store/backup-store.js').BackupStore} options.store
 * @param {object} options.config
 * @param {object} options.logger
 */
export function createBridgeServer({ store, config, logger, health, getApiToken }) {
  const resolveToken = typeof getApiToken === 'function' ? getApiToken : () => config.server.apiToken;
  if (!resolveToken()) {
    throw new AppError(
      'BRIDGE_API_TOKEN must be set: the bridge exposes your backups and must not run unauthenticated.',
      { status: 500, code: 'invalid_config' },
    );
  }

  const startedAt = Date.now();
  const router = buildRouter({ store, config, logger, startedAt, health });
  const authenticate = createAuth({ token: resolveToken, logger });

  // Bound the number of requests in flight. Each upload/download holds stream
  // buffers, so an unbounded queue would let a burst of clients exhaust RAM.
  // Read from config per request so a live .env reload applies the new cap.
  const maxConcurrentLimit = () => config.server.maxConcurrentRequests || 32;
  let active = 0;

  const server = createServer(async (req, res) => {
    const started = process.hrtime.bigint();
    let url;
    try {
      // Parse against a fixed base and ignore the Host header: an
      // absolute-form target (`GET http://evil/api/v1/backups`) or a hostile
      // Host must not influence which path the router matches. Requests with
      // an authority are refused outright rather than re-interpreted.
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

    res.on('finish', () => {
      const ms = Number(process.hrtime.bigint() - started) / 1e6;
      // Docker HEALTHCHECK and local reverse proxies probe /health every few
      // seconds from loopback or a private container network. Those lines are
      // noise at info level, so only /health from such an address is demoted
      // to debug; every other request keeps its info log.
      const quietHealth =
        url.pathname === '/health' && isLocalOrPrivateAddress(req.socket?.remoteAddress);
      (quietHealth ? logger.debug : logger.info)('request', {
        method: req.method,
        path: url.pathname,
        status: res.statusCode,
        ms: Math.round(ms),
      });
    });

    // /health is a liveness probe: it must answer even when the concurrency
    // cap is full, otherwise unauthenticated traffic can make the container
    // appear unhealthy. It only reads in-memory counters and does not need a
    // slot. Restrict it to GET/HEAD as well.
    if (url.pathname === '/health' && (req.method === 'GET' || req.method === 'HEAD')) {
      const match = router.match('GET', '/health');
      const body = await match.route.handler({ req, res, url, params: {} });
      // Map the reported status onto an HTTP code so Docker HEALTHCHECK and
      // systemd watchdogs actually notice a broken bridge. A hardcoded 200
      // would report healthy while the token is expired.
      const code = body.status === 'ok' ? 200 : body.status === 'degraded' ? 200 : 503;
      sendJson(res, code, body);
      return;
    }

    const maxConcurrent = maxConcurrentLimit();
    if (active >= maxConcurrent) {
      res.setHeader('Retry-After', '1');
      closeIfBodyUnread(req, res);
      sendJson(res, 503, {
        error: { code: 'busy', message: `Too many concurrent requests (limit ${maxConcurrent})` },
      });
      return;
    }

    active += 1;
    try {
      authenticate(req);

      const match = router.match(req.method, url.pathname);
      if (!match) throw notFound(`No route for ${req.method} ${url.pathname}`);

      const result = await match.route.handler({ req, res, url, params: match.params });
      if (result === null) return; // handler wrote the response itself

      if (result && typeof result === 'object' && 'status' in result && 'body' in result) {
        sendJson(res, result.status, result.body);
        return;
      }
      sendJson(res, 200, result);
    } catch (err) {
      // An unauthenticated or failed request never reads its body. Closing
      // the idle keep-alive socket bounds an unauthenticated header-only POST
      // to one round-trip instead of keepAliveTimeout.
      if (!res.headersSent) {
        const status = err instanceof AppError ? err.status : 500;
        if (status === 401 || status === 403) closeIfBodyUnread(req, res);
      }
      sendError(res, err, logger);
    } finally {
      active -= 1;
    }
  });

  // requestTimeout bounds the whole request *including the body*, so it must
  // stay 0 (disabled): a multi-GB upload legitimately takes far longer than any
  // fixed limit. The header phase is covered by headersTimeout, which is what
  // a slow-loris attack needs. An operator who wants a hard body deadline can
  // set BRIDGE_REQUEST_TIMEOUT_MS, accepting that slow uploads then fail.
  server.requestTimeout = config.server.requestTimeoutMs || 0;
  server.headersTimeout = 60_000;
  server.keepAliveTimeout = 65_000;

  return server;
}
