import test from 'node:test';
import assert from 'node:assert/strict';
import { createLogger } from '../src/util/log.js';

/**
 * A backup name reaches the log verbatim: `?name=` and `?note=` are URL-decoded
 * and passed to the store, which logs them. So the logger is a trust boundary.
 */

function capture({ format = 'text' } = {}) {
  const lines = [];
  const logger = createLogger({ level: 'debug', format, stream: { write: (s) => lines.push(s) } });
  return { logger, lines };
}

test('text logs escape a newline in a field value', () => {
  const { logger, lines } = capture();
  logger.info('Backup uploaded', { name: 'db/a\n2026-01-01T00:00:00.000Z INFO forged msg' });
  const output = lines.join('');
  // Exactly one physical record, and the injected text is inert.
  assert.equal(output.split('\n').filter(Boolean).length, 1, 'a newline must not create a second log line');
  assert.match(output, /\\n/);
  assert.doesNotMatch(output, /^2026-01-01T00:00:00\.000Z INFO forged msg$/m);
});

test('text logs escape a newline in the message itself', () => {
  const { logger, lines } = capture();
  logger.error('failed\nINFO fake');
  assert.equal(lines.join('').split('\n').filter(Boolean).length, 1);
});

test('json logs stay one record per line and cannot be overridden by a field', () => {
  const { logger, lines } = capture({ format: 'json' });
  logger.info('real message', { name: 'a\nb', msg: 'FORGED', level: 'error' });
  const output = lines.join('');
  assert.equal(output.trimEnd().split('\n').length, 1, 'JSON output must stay one record per line');

  const record = JSON.parse(output);
  // Reserved keys win, so a caller-supplied field cannot rewrite the record.
  assert.equal(record.msg, 'real message');
  assert.equal(record.level, 'info');
  assert.equal(record.name, 'a\nb');
});

test('json logs remain parseable when a field contains a quote or brace', () => {
  const { logger, lines } = capture({ format: 'json' });
  logger.info('x', { name: 'weird"}{"level":"error"' });
  const record = JSON.parse(lines.join(''));
  assert.equal(record.level, 'info');
  assert.equal(record.name, 'weird"}{"level":"error"');
});
