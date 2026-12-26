import { AppError, badRequest, payloadTooLarge } from '../util/errors.js';
/**
 * Reads a request body into a Buffer with a size cap.
 * The default cap keeps a stray large body from being buffered into memory.
 */
export async function readBody(req, { limit = 1024 * 1024, stallTimeoutMs = 120_000 } = {}) {
  const chunks = [];
  let total = 0;
  let timer = null;
  let stalled = null;
  const clear = () => {
    if (timer) clearTimeout(timer);
    timer = null;
  };
  const arm = () => {
    if (!stallTimeoutMs || stallTimeoutMs <= 0) return;
    // Reuse one Timeout via refresh() instead of allocating a new timer per
    // chunk: a multi-GB upload arrives in tens of thousands of chunks.
    if (timer) {
      timer.refresh();
      return;
    }
    timer = setTimeout(() => {
      stalled = new Error(`request body stalled: no data for ${stallTimeoutMs}ms`);
      req.destroy(stalled);
    }, stallTimeoutMs);
    timer.unref?.();
  };
  arm();
  try {
    for await (const chunk of req) {
      arm();
      total += chunk.length;
      if (limit > 0 && total > limit) {
        // Stop reading but do not destroy the socket yet: the caller still has
        // to write the 413 JSON response on it. `sendError` sends
        // `Connection: close` for 413, so the server closes the connection
        // once the response is flushed and a client that keeps sending cannot
        // hold the socket open.
        req.pause();
        throw payloadTooLarge(`Request body exceeds ${limit} bytes`);
      }
      chunks.push(chunk);
    }
  } catch (err) {
    throw stalled ?? err;
  } finally {
    clear();
  }
  const body = Buffer.concat(chunks);
  chunks.length = 0;
  return body;
}

/** Reads and parses a JSON body. Returns {} for empty bodies. */
export async function readJson(req, { limit = 1024 * 1024, stallTimeoutMs } = {}) {
  const buf = await readBody(req, { limit, ...(stallTimeoutMs !== undefined ? { stallTimeoutMs } : {}) });
  if (buf.length === 0) return {};
  try {
    const parsed = JSON.parse(buf.toString('utf8'));
    if (parsed === null || typeof parsed !== 'object' || Array.isArray(parsed)) {
      throw badRequest('Request body must be a JSON object');
    }
    return parsed;
  } catch (err) {
    if (err instanceof AppError) throw err;
    throw badRequest(`Invalid JSON body: ${err.message}`);
  }
}

const PRETTY_LIMIT = 64 * 1024;

/** Sends a JSON response. */
export function sendJson(res, status, payload, headers = {}) {
  // Pretty printing is only cosmetic; skip it for large payloads so a big
  // listing does not allocate a second full copy of the serialised text.
  const compact = JSON.stringify(payload);
  const text = `${compact.length <= PRETTY_LIMIT ? JSON.stringify(payload, null, 2) : compact}\n`;
  // Write the string directly and send the byte length in Content-Length.
  // Wrapping it in Buffer.from() as well kept two full copies of a large
  // listing in memory at once; res.end(text) encodes once.
  res.writeHead(status, {
    'Content-Type': 'application/json; charset=utf-8',
    'Content-Length': String(Buffer.byteLength(text, 'utf8')),
    'Cache-Control': 'no-store',
    ...headers,
  });
  res.end(text);
}

/**
 * Closes the connection when a response is sent before the request body was
 * fully read (401/503/4xx on a POST/PUT, a malformed URL, a body limit).
 *
 * Node keeps an unread request body's socket alive until keepAliveTimeout
 * (65 s), and a client that never sends the body it promised can hold a
 * socket (and fd) for that long without ever entering the concurrency cap.
 * Setting Connection: close after the response flushes bounds that to one
 * round-trip. A request whose body was fully consumed keeps keep-alive.
 */
export function closeIfBodyUnread(req, res) {
  if (!req || req.complete || res.headersSent) return;
  res.setHeader('Connection', 'close');
  // Drain whatever the client is still sending so the FIN is not raced by an
  // incoming packet; Node closes the socket once the response is flushed.
  req.resume();
}

/** Sends an error response derived from an AppError (or a generic 500). */
export function sendError(res, err, logger) {
  // Non-AppError messages routinely contain filesystem paths or upstream URLs.
  // Return a generic message to the caller and log the detail instead.
  const appErr =
    err instanceof AppError
      ? err
      : new AppError('Internal error', { status: 500, code: 'internal_error' });

  if (appErr.status >= 500) {
    logger?.error('Request failed', {
      code: appErr.code,
      message: appErr.message,
      cause: err instanceof AppError ? undefined : err?.message,
      stack: err?.stack,
    });
  } else {
    logger?.debug('Request rejected', { code: appErr.code, message: appErr.message });
  }

  if (res.headersSent) {
    res.destroy();
    return;
  }
  sendJson(res, appErr.status, appErr.toJSON(), appErr.status === 413 ? { Connection: 'close' } : {});
}

/** Parses a query string into a plain object (last value wins). */
export function parseQuery(url) {
  const out = {};
  for (const [k, v] of url.searchParams) out[k] = v;
  return out;
}

export function queryBool(value, fallback = false) {
  if (value === undefined || value === null || value === '') return fallback;
  return ['1', 'true', 'yes', 'on'].includes(String(value).toLowerCase());
}
