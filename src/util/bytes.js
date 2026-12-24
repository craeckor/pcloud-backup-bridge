import { badRequest } from './errors.js';
import { trimTrailingDotsAndSpaces } from './text.js';

export function formatBytes(n) {
  // A missing pCloud quota field, or an undefined size on an entry, would
  // otherwise print the literal strings "NaN"/"undefined" into CLI output.
  if (typeof n !== 'number' || !Number.isFinite(n) || n < 0) return '--';
  const units = ['B', 'KiB', 'MiB', 'GiB', 'TiB', 'PiB'];
  let value = n;
  let i = 0;
  while (value >= 1024 && i < units.length - 1) {
    value /= 1024;
    i += 1;
  }
  return `${i === 0 ? value : value.toFixed(2)} ${units[i]}`;
}

// Rejected outright: a name that Windows cannot create, or that would let a
// log line be forged by embedding a newline.
const WINDOWS_RESERVED = /^(con|prn|aux|nul|com[1-9]|lpt[1-9])(\..*)?$/i;
// Characters Windows forbids in a filename. A backup must restore under the
// same name on every OS, so a name containing one of these is refused at
// upload rather than failing (or becoming an alternate data stream) on restore.
const WINDOWS_INVALID_CHARS = /[:*?"<>|]/;

// pCloud tolerates ~900 bytes of path; Windows MAX_PATH (260 chars) is the
// tighter practical constraint on the other side. These are named so the
// reasoning survives a future reader.
const MAX_NAME_BYTES = 900;
// Every mainstream filesystem limits a single component to 255 bytes.
const MAX_SEGMENT_BYTES = 255;

/** Normalises a logical backup name: no leading slash, no traversal, no NUL. */
export function normaliseName(name) {
  if (typeof name !== 'string') throw badRequest('Backup name must be a string');
  let out = name.replace(/\\/g, '/').trim();
  out = out.replace(/^\/+/, '');
  const parts = [];
  for (const rawPart of out.split('/')) {
    // Control characters (including newline) would be injected verbatim into
    // text logs and are not valid in a pCloud or Windows filename.
    if (/[\u0000-\u001f\u007f]/.test(rawPart)) {
      throw badRequest('Backup name must not contain control characters');
    }
    // Traversal is checked BEFORE stripping trailing dots, otherwise ".."
    // collapses to "" and slips through. ".. " (or "...") must be rejected too:
    // Windows drops trailing dots/spaces, so it is the same traversal segment.
    if (rawPart === '..') throw badRequest('Backup name must not contain ".." segments');
    // Windows silently drops a trailing dot or space, so "x." and "x " become
    // "x" on restore — a different file than the one that was backed up.
    const part = trimTrailingDotsAndSpaces(rawPart);
    if (part === '..') throw badRequest('Backup name must not contain ".." segments');
    if (part === '' || part === '.') continue;
    if (WINDOWS_RESERVED.test(part)) {
      throw badRequest(`Backup name segment "${part}" is reserved on Windows`);
    }
    if (WINDOWS_INVALID_CHARS.test(part)) {
      throw badRequest(`Backup name segment "${part}" contains a character Windows cannot store (: * ? " < > |)`);
    }
    parts.push(part);
  }
  if (parts.length === 0) throw badRequest('Backup name must not be empty');
  const joined = parts.join('/');
  if (Buffer.byteLength(joined, 'utf8') > MAX_NAME_BYTES) throw badRequest('Backup name is too long');
  for (const part of parts) {
    if (Buffer.byteLength(part, 'utf8') > MAX_SEGMENT_BYTES) throw badRequest('A backup name segment is too long');
  }
  return joined;
}
