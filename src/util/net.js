/**
 * Address classification used only to quiet periodic health probes.
 *
 * Docker's HEALTHCHECK and a reverse proxy on the same host reach `/health`
 * from loopback or a private container network every few seconds. Logging
 * those at info level floods the log with no operator value, so the request
 * logger drops `/health` lines from these addresses to debug level.
 *
 * This is NOT an access-control check: an unauthenticated `/health` stays
 * reachable from anywhere, and the address must never be used to authorise
 * anything.
 */

/** True for loopback/private/link-local addresses (IPv4 and IPv6 forms). */
export function isLocalOrPrivateAddress(address) {
  if (typeof address !== 'string' || address === '') return false;
  let addr = address.trim().toLowerCase();
  const zone = addr.indexOf('%');
  if (zone !== -1) addr = addr.slice(0, zone);
  if (addr.startsWith('[') && addr.endsWith(']')) addr = addr.slice(1, -1);
  // IPv4-mapped / IPv4-compatible IPv6, e.g. ::ffff:172.18.0.2.
  const mapped = /^(?:::ffff:|::)(\d{1,3}(?:\.\d{1,3}){3})$/.exec(addr);
  if (mapped) addr = mapped[1];

  if (addr === '::1' || addr === '0:0:0:0:0:0:0:1') return true;
  if (addr.includes(':')) {
    const first = parseInt(addr.split(':')[0] || '0', 16);
    if (!Number.isFinite(first)) return false;
    if ((first & 0xfe00) === 0xfc00) return true; // fc00::/7 unique local
    if ((first & 0xffc0) === 0xfe80) return true; // fe80::/10 link-local
    return false;
  }

  const parts = addr.split('.').map(Number);
  if (parts.length !== 4 || parts.some((n) => !Number.isInteger(n) || n < 0 || n > 255)) return false;
  const [a, b] = parts;
  if (a === 127) return true; // 127.0.0.0/8 loopback
  if (a === 10) return true; // 10.0.0.0/8
  if (a === 172 && b >= 16 && b <= 31) return true; // 172.16.0.0/12 (Docker bridge networks)
  if (a === 192 && b === 168) return true; // 192.168.0.0/16
  if (a === 169 && b === 254) return true; // 169.254.0.0/16 link-local
  if (a === 100 && b >= 64 && b <= 127) return true; // 100.64.0.0/10 CGNAT
  return false;
}
