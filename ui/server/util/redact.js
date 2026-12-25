/**
 * Strips query strings and credential-shaped key=value pairs from a message.
 *
 * Bridge and pCloud requests carry credentials in URLs or form bodies, and
 * fetch echoes the URL in transport errors. Anything derived from an upstream
 * error is passed through here before it is logged or returned, because the
 * read API is unauthenticated.
 */
export function redact(value) {
  const seen = new Set();
  const parts = [];
  const walk = (item, depth) => {
    if (item === undefined || item === null || depth > 5) return;
    if (typeof item === 'object') {
      if (seen.has(item)) return;
      seen.add(item);
      if (item.message !== undefined) walk(item.message, depth + 1);
      if (item.cause !== undefined) walk(item.cause, depth + 1);
      return;
    }
    parts.push(String(item));
  };
  walk(value, 0);
  return parts
    .join(': ')
    .replace(/\?[^\s]*/g, '?<redacted>')
    .replace(
      /\b(password|passwd|username|access_token|client_secret|auth|token|code)=([^\s&]+)/gi,
      '$1=<redacted>',
    );
}

/** Removes control characters so an upstream message cannot forge log lines. */
export function safeMessage(value, fallback = 'Request failed') {
  const text = redact(value).replace(/[\u0000-\u001f\u007f]/g, ' ').trim();
  return text || fallback;
}
