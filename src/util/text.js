/**
 * Small linear-time string trimming helpers.
 *
 * These were `/\/+$/`, `/[. ]+$/` and `/=+$/` regexes. On a long run of the
 * repeated character that has no trailing match (a name ending in `a`) the
 * regex engine backtracks over every suffix, which is quadratic in the input
 * length. Inputs here reach the bridge from HTTP clients, so a scan (CodeQL
 * js/polynomial-redos) flags it and a large request could stall the event
 * loop. A reverse loop is O(n) and cannot be made to backtrack.
 */

/** Drops every trailing `/`. */
export function trimTrailingSlashes(value) {
  const text = String(value ?? '');
  let end = text.length;
  while (end > 0 && text.charCodeAt(end - 1) === 0x2f) end -= 1;
  return text.slice(0, end);
}

/** Drops every trailing `.` or space. */
export function trimTrailingDotsAndSpaces(value) {
  const text = String(value ?? '');
  let end = text.length;
  while (end > 0) {
    const ch = text.charCodeAt(end - 1);
    if (ch !== 0x2e && ch !== 0x20) break;
    end -= 1;
  }
  return text.slice(0, end);
}

/** Drops every trailing `=`. */
export function trimTrailingEquals(value) {
  const text = String(value ?? '');
  let end = text.length;
  while (end > 0 && text.charCodeAt(end - 1) === 0x3d) end -= 1;
  return text.slice(0, end);
}
