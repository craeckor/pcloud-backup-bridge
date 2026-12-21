import { formatBytes } from './bytes.js';

/**
 * Renders transfer progress to a stream as a single updating line.
 *
 * Only draws when the stream is a TTY, so cron jobs, log files and piped output
 * stay clean. Throttled so a fast transfer does not spend its time writing.
 *
 * @param {object} [options]
 * @param {NodeJS.WriteStream} [options.stream]
 * @param {number} [options.intervalMs] minimum time between redraws
 * @returns {{onProgress:(p:object)=>void, done:()=>void, enabled:boolean}}
 */
export function createProgressReporter({ stream = process.stderr, intervalMs = 200 } = {}) {
  const enabled = Boolean(stream.isTTY);
  let lastDraw = 0;
  let width = 0;

  const draw = (text) => {
    // Pad to overwrite the previous, possibly longer, line. Clamped to the
    // terminal width: on a narrow terminal a line longer than the window wraps
    // and the \r overwrite lands on the wrong row, leaving visual garbage.
    const columns = Number(stream.columns) > 0 ? stream.columns : 80;
    const fitted = text.length > columns ? text.slice(0, Math.max(0, columns - 1)) : text;
    const padded = fitted.padEnd(width);
    width = Math.max(width, fitted.length);
    stream.write(`\r${padded}`);
  };

  const onProgress = (p) => {
    if (!enabled) return;
    const now = Date.now();
    if (now - lastDraw < intervalMs) return;
    lastDraw = now;

    const elapsed = Math.max(1, p.elapsedMs);
    const rate = p.bytes / (elapsed / 1000);
    const parts = [];

    if (p.phase === 'spool') {
      parts.push('buffering', formatBytes(p.bytes));
    } else if (p.total && p.total > 0) {
      const pct = Math.min(100, (p.bytes / p.total) * 100);
      const filled = Math.round((pct / 100) * 24);
      const bar = `${'#'.repeat(filled)}${'-'.repeat(24 - filled)}`;
      parts.push(`[${bar}]`, `${pct.toFixed(1)}%`, `${formatBytes(p.bytes)} / ${formatBytes(p.total)}`);
    } else {
      parts.push(formatBytes(p.bytes));
    }

    parts.push(`@ ${formatBytes(rate)}/s`);

    if (p.total && p.total > 0 && rate > 0) {
      const remaining = Math.max(0, (p.total - p.bytes) / rate);
      parts.push(`ETA ${formatDuration(remaining)}`);
    }

    draw(parts.join('  '));
  };

  const done = () => {
    if (!enabled || width === 0) return;
    stream.write(`\r${' '.repeat(width)}\r`);
    width = 0;
  };

  return { onProgress, done, enabled };
}

/** Formats a duration in seconds as a short human string. */
export function formatDuration(seconds) {
  if (!Number.isFinite(seconds) || seconds < 0) return '--';
  if (seconds < 60) return `${Math.ceil(seconds)}s`;
  const m = Math.floor(seconds / 60);
  const s = Math.round(seconds % 60);
  if (m < 60) return `${m}m${String(s).padStart(2, '0')}s`;
  const h = Math.floor(m / 60);
  return `${h}h${String(m % 60).padStart(2, '0')}m`;
}
