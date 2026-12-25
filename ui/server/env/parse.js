/**
 * .env parsing that can also round-trip a file.
 *
 * `parseDotEnv` is the historical key/value parser (used by config loading).
 * The document helpers below parse each line into enough structure to rewrite
 * one value while keeping comments, blank lines, `export ` prefixes, quoting
 * style decisions and line endings intact. That is what lets the env encryptor
 * convert a file in place without destroying an operator's annotations.
 */

const isWhitespace = (ch) => /\s/.test(ch);
const isKeyStart = (ch) => (ch >= 'A' && ch <= 'Z') || (ch >= 'a' && ch <= 'z') || ch === '_';
const isKeyChar = (ch) => isKeyStart(ch) || (ch >= '0' && ch <= '9');

/**
 * Parses `  export KEY = value` without a regex.
 *
 * The equivalent regex (`^(\s*)(export\s+)?([A-Za-z_][A-Za-z0-9_]*)(\s*)=(\s*)(.*)$`)
 * has nested whitespace quantifiers and backtracks polynomially on a long run
 * of spaces (CodeQL js/polynomial-redos). Env files come from disk, but a
 * line is still external input once the CLI reads a file it did not write.
 *
 * Returns `{ lead, exportPrefix, key, beforeEq, afterEq, rest }` or null.
 */
function parseAssignment(raw) {
  let i = 0;
  const leadStart = i;
  while (i < raw.length && isWhitespace(raw[i])) i += 1;
  const lead = raw.slice(leadStart, i);

  let exportPrefix = '';
  if (raw.startsWith('export', i)) {
    let j = i + 'export'.length;
    let sawSpace = false;
    while (j < raw.length && isWhitespace(raw[j])) {
      sawSpace = true;
      j += 1;
    }
    // Only treat `export ` as a prefix when a key follows. Otherwise fall
    // through so `export =x` parses as a key literally named `export`,
    // matching what the old regex did on its backtracking path.
    if (sawSpace && j < raw.length && isKeyStart(raw[j])) {
      exportPrefix = raw.slice(i, j);
      i = j;
    }
  }

  if (i >= raw.length || !isKeyStart(raw[i])) return null;
  const keyStart = i;
  i += 1;
  while (i < raw.length && isKeyChar(raw[i])) i += 1;
  const key = raw.slice(keyStart, i);

  const beforeEqStart = i;
  while (i < raw.length && isWhitespace(raw[i])) i += 1;
  if (raw[i] !== '=') return null;
  const beforeEq = raw.slice(beforeEqStart, i);
  i += 1;

  const afterEqStart = i;
  while (i < raw.length && isWhitespace(raw[i])) i += 1;
  const afterEq = raw.slice(afterEqStart, i);

  return { lead, exportPrefix, key, beforeEq, afterEq, rest: raw.slice(i) };
}

/**
 * Splits trailing commentary from the part after `=`.
 * Only whitespace+`#` is commentary; trailing junk after a closing quote is
 * discarded, matching what parseDotEnv has always done.
 *
 * The returned suffix is normalised to start with whitespace. `B="q v"#note`
 * used to keep `#note` verbatim, and rewriting that line produced
 * `B=enc:v1:<token>#note` — where `#` is no longer a comment (it must be
 * preceded by whitespace) and the whole token becomes malformed.
 */
function suffixAfterQuote(rest) {
  if (!rest) return '';
  const trimmed = rest.trim();
  if (trimmed === '') return rest;
  if (trimmed.startsWith('#')) return ` ${trimmed}`;
  return '';
}

/**
 * Parses the raw text after `=` the same way `parseDotEnv` always has.
 * Returns `{ value, suffix, wellFormed }`.
 * `wellFormed` is false for an unclosed quote, so the encryptor leaves such a
 * line alone instead of encrypting a malformed fragment.
 */
export function parseEnvValue(raw) {
  const text = String(raw ?? '');

  if (text.startsWith('"')) {
    // Decode escapes left-to-right in one pass. Replacing `\\n` before `\\\\`
    // turned a literal Windows path like "c:\\new\\pass" into a newline, and
    // lastIndexOf('"') picked the quote from a trailing `# "comment"` instead
    // of the closing quote.
    let out = '';
    let closed = false;
    let end = text.length;
    for (let i = 1; i < text.length; i += 1) {
      const ch = text[i];
      if (ch === '\\' && i + 1 < text.length) {
        const next = text[i + 1];
        if (next === 'n') out += '\n';
        else if (next === 'r') out += '\r';
        else if (next === 't') out += '\t';
        else if (next === '\\') out += '\\';
        else if (next === '"') out += '"';
        // Preserve the backslash for an unknown escape: dropping it turned a
        // Windows path like "c:\data\pass" into "c:datapass" and silently
        // corrupted a secret that happened to contain `\`.
        else out += `\\${next}`;
        i += 1;
        continue;
      }
      if (ch === '"') {
        closed = true;
        end = i;
        break;
      }
      out += ch;
    }
    if (closed) return { value: out, suffix: suffixAfterQuote(text.slice(end + 1)), wellFormed: true };
    return { value: text, suffix: '', wellFormed: false };
  }

  if (text.startsWith("'")) {
    const end = text.indexOf("'", 1);
    if (end > 0) {
      return { value: text.slice(1, end), suffix: suffixAfterQuote(text.slice(end + 1)), wellFormed: true };
    }
    return { value: text, suffix: '', wellFormed: false };
  }

  // `#` starts a trailing comment only when preceded by whitespace, so
  // `KEY=abc#def` keeps the hash. (Matches /\s#/ in the original parser.)
  let hash = -1;
  for (let i = 0; i < text.length - 1; i += 1) {
    const ch = text[i];
    if ((ch === ' ' || ch === '\t') && text[i + 1] === '#') {
      hash = i;
      break;
    }
  }
  if (hash !== -1) {
    return { value: text.slice(0, hash).trim(), suffix: text.slice(hash), wellFormed: true };
  }
  return { value: text.trim(), suffix: '', wellFormed: true };
}

/**
 * Parses a .env document preserving structure.
 * @returns {{eol:string, trailingNewline:boolean, lines:Array<object>}}
 */
export function parseEnvDocument(text) {
  const source = String(text ?? '');
  const eol = source.includes('\r\n') ? '\r\n' : '\n';
  const trailingNewline = source.endsWith('\n');
  const rawLines = source.split(/\r?\n/);
  if (trailingNewline) rawLines.pop();

  const lines = rawLines.map((raw) => {
    const trimmed = raw.trim();
    if (trimmed === '') return { kind: 'blank', raw };
    if (trimmed.startsWith('#')) return { kind: 'comment', raw };

    const parsedLine = parseAssignment(raw);
    if (!parsedLine) return { kind: 'other', raw };
    const { lead, exportPrefix, key, beforeEq, afterEq, rest } = parsedLine;
    const parsed = parseEnvValue(rest);
    if (!parsed.wellFormed) return { kind: 'other', raw };
    // `KEY= # comment`: the whitespace after `=` was stripped into `afterEq`,
    // so parseEnvValue saw `#` at position 0 without the preceding space and
    // treated the comment text as the value. A rest that starts with `#` after
    // whitespace is a comment and the value is empty.
    let value = parsed.value;
    let suffix = parsed.suffix;
    let effectiveAfterEq = afterEq;
    if (afterEq !== '' && rest.startsWith('#')) {
      value = '';
      suffix = ` ${rest}`;
      effectiveAfterEq = '';
    }
    return {
      kind: 'assignment',
      raw,
      lead,
      exportPrefix,
      key,
      beforeEq,
      afterEq: effectiveAfterEq,
      suffix,
      value,
    };
  });

  return { eol, trailingNewline, lines };
}

export function serializeEnvDocument(doc) {
  const body = doc.lines.map((line) => line.raw).join(doc.eol);
  return doc.trailingNewline ? `${body}${doc.eol}` : body;
}

/**
 * Rewrites assignment values with `transform(line)`.
 * Returning undefined/null or the same value leaves that line byte-identical.
 */
export function rewriteEnvText(text, transform) {
  const doc = parseEnvDocument(text);
  let changed = false;
  for (const line of doc.lines) {
    if (line.kind !== 'assignment') continue;
    const next = transform(line);
    if (next === undefined || next === null) continue;
    if (next === line.value) continue;
    line.value = next;
    line.raw =
      `${line.lead}${line.exportPrefix}${line.key}${line.beforeEq ?? ''}=${line.afterEq ?? ''}` +
      `${next}${line.suffix}`;
    changed = true;
  }
  return { text: serializeEnvDocument(doc), changed };
}

/**
 * Parses a .env file into a plain object.
 *
 * Supports `KEY=value`, `export KEY=value`, `#` comments, blank lines, and
 * single/double quoted values. Double-quoted values understand \n, \r, \t and
 * \\ escapes. A `#` inside an unquoted value starts a trailing comment only
 * when preceded by whitespace, so `KEY=abc#def` keeps the hash.
 */
/**
 * Keys that must never reach an environment object from a file.
 *
 * `__proto__` / `constructor` / `prototype` are valid identifiers to the
 * parser, and assigning them onto a plain object mutates its prototype. A .env
 * file is external input the watcher re-reads while running, so they are
 * dropped at the parse boundary rather than at every consumer.
 */
const FORBIDDEN_ENV_KEYS = new Set(['__proto__', 'constructor', 'prototype']);

export function isSafeEnvKey(name) {
  return typeof name === 'string' && name.length > 0 && !FORBIDDEN_ENV_KEYS.has(name);
}

export function parseDotEnv(text) {
  const out = {};
  for (const line of parseEnvDocument(text).lines) {
    if (line.kind === 'assignment') {
      if (!isSafeEnvKey(line.key)) continue;
      out[line.key] = line.value;
    } else if (line.kind === 'other') {
      // A malformed line (unclosed quote) is still a value as far as the
      // historical parser was concerned: it kept the raw text. Dropping the
      // key silently would unset a setting the operator wrote. The document
      // still refuses to rewrite such a line.
      const malformed = parseAssignment(line.raw);
      if (!malformed || !isSafeEnvKey(malformed.key)) continue;
      out[malformed.key] = parseEnvValue(malformed.rest).value;
    }
  }
  return out;
}

/**
 * Formats a plaintext value so writing it back to a decrypted .env file
 * round-trips through parseDotEnv. Safe bare tokens stay unquoted; anything
 * with whitespace, quotes, control characters, or `#` is double-quoted with
 * escapes.
 */
export function formatEnvValue(value) {
  const text = String(value ?? '');
  if (text === '') return '';
  let safe = text.length > 0;
  for (let i = 0; i < text.length; i += 1) {
    const code = text.charCodeAt(i);
    const ch = text[i];
    const allowed =
      (code >= 48 && code <= 57) ||
      (code >= 65 && code <= 90) ||
      (code >= 97 && code <= 122) ||
      ch === '_' ||
      ch === '.' ||
      ch === '/' ||
      ch === ':' ||
      ch === '@' ||
      ch === '%' ||
      ch === '+' ||
      ch === '-' ||
      ch === '=';
    if (!allowed) {
      safe = false;
      break;
    }
  }
  if (safe) return text;
  // Docker Compose expands `$VAR` / `$$` inside unquoted and double-quoted
  // env_file values but leaves single-quoted values alone. A password
  // containing `$` written as "..." loses those characters when the file is
  // consumed by Compose (and emits "variable is not set" warnings). Our own
  // parser and Node's --env-file also treat single quotes literally.
  //
  // A value containing both `$` and `'` cannot be represented portably:
  // Compose only protects `$` with `\$` inside double quotes, while Node's
  // --env-file and this parser keep the backslash. Such a value falls through
  // to the double-quoted form; the bridge itself reads `.env` directly (Docker
  // mounts the file), so this only affects an external Compose `env_file:`.
  if (text.includes('$') && !/['\r\n\x00-\x1f\x7f]/.test(text)) {
    return `'${text}'`;
  }
  const escaped = text
    .split('\\')
    .join('\\\\')
    .split('\n')
    .join('\\n')
    .split('\r')
    .join('\\r')
    .split('\t')
    .join('\\t')
    .split('"')
    .join('\\"');
  return `"${escaped}"`;
}
