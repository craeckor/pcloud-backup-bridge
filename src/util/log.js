const LEVELS = { error: 0, warn: 1, info: 2, debug: 3 };

function timestamp() {
  return new Date().toISOString();
}

/**
 * Minimal structured logger. Writes JSON lines when PCB_LOG_FORMAT=json,
 * otherwise a compact human readable line.
 *
 * Field values can originate from user input (a backup name, a note), so text
 * output escapes control characters. Otherwise `?name=a%0A...` forges a whole
 * fake log line.
 */
export function createLogger({ level = 'info', format = 'text', stream = process.stderr } = {}) {
  let threshold = LEVELS[level] ?? LEVELS.info;
  let json = format === 'json';

  // Escape every C0 control character (and DEL), not just newlines: an upstream
  // error or backup name containing ESC can otherwise rewrite the operator's
  // terminal or forge control sequences in a log viewer.
  // eslint-disable-next-line no-control-regex
  const escapeText = (value) =>
    String(value).replace(/[\u0000-\u001f\u007f]/g, (ch) => {
      if (ch === '\n') return '\\n';
      if (ch === '\r') return '\\r';
      if (ch === '\t') return '\\t';
      return `\\x${ch.charCodeAt(0).toString(16).padStart(2, '0')}`;
    });

  // Logging must never throw into its caller. A field can hold a circular
  // structure or a BigInt, both of which JSON.stringify rejects; a diagnostic
  // path that throws would turn a handled upstream failure into an unhandled
  // one in a process that is supposed to run for months unattended.
  const stringify = (value) => {
    try {
      const text = JSON.stringify(value);
      return text === undefined ? 'undefined' : text;
    } catch {
      return '"<unserialisable>"';
    }
  };

  const emit = (lvl, msg, fields) => {
    if ((LEVELS[lvl] ?? 99) > threshold) return;
    try {
      if (json) {
        // Reserved keys come last so a caller-supplied field named `level` or
        // `msg` cannot rewrite the record it is attached to.
        stream.write(`${stringify({ ...fields, ts: timestamp(), level: lvl, msg })}\n`);
        return;
      }
      const extra =
        fields && Object.keys(fields).length
          ? ` ${Object.entries(fields)
              // The key is escaped too, not just the value: a field name that
              // contains a newline would otherwise break out of the field and
              // forge a log line, defeating the escaping of the value next to
              // it.
              .map(([k, v]) => `${escapeText(k)}=${typeof v === 'string' ? escapeText(v) : stringify(v)}`)
              .join(' ')}`
          : '';
      stream.write(`${timestamp()} ${lvl.toUpperCase().padEnd(5)} ${escapeText(msg)}${extra}\n`);
    } catch {
      // A closed or broken stderr (EPIPE when the log consumer died) must not
      // propagate into the request or transfer that happened to be logging.
    }
  };

  const updateConfig = ({ level: nextLevel, format: nextFormat } = {}) => {
    if (nextLevel !== undefined) threshold = LEVELS[nextLevel] ?? LEVELS.info;
    if (nextFormat !== undefined) json = nextFormat === 'json';
  };

  return {
    level,
    /** Applies a reloaded log configuration without rebuilding the logger. */
    updateConfig,
    error: (msg, fields) => emit('error', msg, fields),
    warn: (msg, fields) => emit('warn', msg, fields),
    info: (msg, fields) => emit('info', msg, fields),
    debug: (msg, fields) => emit('debug', msg, fields),
    child: (base) => ({
      updateConfig: (options) => updateConfig(options),
      error: (msg, f) => emit('error', msg, { ...base, ...f }),
      warn: (msg, f) => emit('warn', msg, { ...base, ...f }),
      info: (msg, f) => emit('info', msg, { ...base, ...f }),
      debug: (msg, f) => emit('debug', msg, { ...base, ...f }),
    }),
  };
}

export const silentLogger = {
  updateConfig() {},
  error() {},
  warn() {},
  info() {},
  debug() {},
  child() {
    return silentLogger;
  },
};
