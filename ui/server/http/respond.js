import { AppError, badRequest, payloadTooLarge } from '../util/errors.js';

/** Reads a request body into a Buffer with a size cap. */
export async function readBody(req, { limit = 1024 * 1024, stallTimeoutMs = 120_000 } = {}) {
  const chunks = [];
  let total = 0;
  let timer = null;
  let stalled = null;
  const arm = () => {
    if (!stallTimeoutMs || stallTimeoutMs <= 0) return;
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
        req.pause();
        throw payloadTooLarge(`Request body exceeds ${limit} bytes`);
      }
      chunks.push(chunk);
    }
  } catch (err) {
    throw stalled ?? err;
  } finally {
    if (timer) clearTimeout(timer);
  }
  const body = Buffer.concat(chunks);
  chunks.length = 0;
  return body;
}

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
    throw badRequest('Invalid JSON body');
  }
}

export function sendJson(res, status, payload, headers = {}) {
  const text = `${JSON.stringify(payload)}\n`;
  res.writeHead(status, {
    'Content-Type': 'application/json; charset=utf-8',
    'Content-Length': String(Buffer.byteLength(text, 'utf8')),
    'Cache-Control': 'no-store',
    'X-Content-Type-Options': 'nosniff',
    ...headers,
  });
  res.end(text);
}

export function sendText(res, status, text, { type = 'text/plain; charset=utf-8', headers = {} } = {}) {
  const buf = Buffer.from(text, 'utf8');
  res.writeHead(status, {
    'Content-Type': type,
    'Content-Length': String(buf.length),
    'Cache-Control': 'no-store',
    'X-Content-Type-Options': 'nosniff',
    ...headers,
  });
  res.end(buf);
}

export function sendError(res, err, logger) {
  const appErr =
    err instanceof AppError
      ? err
      : new AppError('Internal error', { status: 500, code: 'internal_error' });
  if (appErr.status >= 500) {
    logger?.error?.('Request failed', { code: appErr.code, message: appErr.message });
  } else {
    logger?.debug?.('Request rejected', { code: appErr.code, message: appErr.message });
  }
  if (res.headersSent) {
    res.destroy();
    return;
  }
  sendJson(res, appErr.status, appErr.toJSON(), appErr.status === 413 ? { Connection: 'close' } : {});
}

export function closeIfBodyUnread(req, res) {
  if (!req || req.complete || res.headersSent) return;
  res.setHeader('Connection', 'close');
  req.resume();
}

export function parseQuery(url) {
  const out = {};
  for (const [k, v] of url.searchParams) out[k] = v;
  return out;
}

export function queryBool(value, fallback = false) {
  if (value === undefined || value === null || value === '') return fallback;
  return ['1', 'true', 'yes', 'on'].includes(String(value).toLowerCase());
}
