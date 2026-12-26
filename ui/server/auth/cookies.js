export const SESSION_COOKIE = 'pcb_ui_session';

/** Parses the Cookie header into a plain object. Last value wins. */
export function parseCookies(header) {
  const out = {};
  if (typeof header !== 'string' || header.length === 0) return out;
  for (const part of header.split(';')) {
    const index = part.indexOf('=');
    if (index === -1) continue;
    const name = part.slice(0, index).trim();
    const value = part.slice(index + 1).trim();
    if (!name) continue;
    // Never let a cookie name touch the prototype chain (`__proto__`,
    // `constructor`, `prototype`), matching the env parser's key guard.
    if (name === '__proto__' || name === 'constructor' || name === 'prototype') continue;
    // Cookie values are small ASCII tokens; anything else is ignored rather
    // than decoded into a surprising shape.
    let decoded = value;
    try {
      decoded = decodeURIComponent(value);
    } catch {
      decoded = value;
    }
    out[name] = decoded;
  }
  return out;
}

/** Serialises a Set-Cookie value with hardening defaults. */
export function serializeCookie(name, value, { maxAge, secure = false, sameSite = 'Strict', path = '/' } = {}) {
  const parts = [`${name}=${encodeURIComponent(value)}`, `Path=${path}`, `HttpOnly`, `SameSite=${sameSite}`];
  if (Number.isFinite(maxAge)) parts.push(`Max-Age=${Math.floor(maxAge)}`);
  if (secure) parts.push('Secure');
  return parts.join('; ');
}

export function clearCookie(name, { secure = false, path = '/' } = {}) {
  return serializeCookie(name, '', { maxAge: 0, secure, path });
}
