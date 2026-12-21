import test from 'node:test';
import assert from 'node:assert/strict';
import { createProgressReporter, formatDuration } from '../src/util/progress.js';

function fakeStream(isTTY) {
  const writes = [];
  return { isTTY, writes, write(s) { writes.push(s); return true; } };
}

test('progress renders a bar, percentage, rate and ETA', () => {
  const stream = fakeStream(true);
  const r = createProgressReporter({ stream, intervalMs: 0 });
  r.onProgress({ phase: 'upload', bytes: 50, total: 100, elapsedMs: 1000 });
  const line = stream.writes.at(-1);
  assert.match(line, /^\r\[#{12}-{12}\]/);
  assert.match(line, /50\.0%/);
  assert.match(line, /ETA/);
  assert.match(line, /\/s/);
});

test('progress reaches 100% on the final chunk', () => {
  const stream = fakeStream(true);
  const r = createProgressReporter({ stream, intervalMs: 0 });
  r.onProgress({ phase: 'upload', bytes: 100, total: 100, elapsedMs: 1000 });
  assert.match(stream.writes.at(-1), /100\.0%/);
  assert.match(stream.writes.at(-1), /\[#{24}\]/);
});

test('progress reports buffering when the total is unknown', () => {
  const stream = fakeStream(true);
  const r = createProgressReporter({ stream, intervalMs: 0 });
  r.onProgress({ phase: 'spool', bytes: 2048, total: undefined, elapsedMs: 500 });
  assert.match(stream.writes.at(-1), /buffering/);
  assert.doesNotMatch(stream.writes.at(-1), /ETA/);
});

test('progress writes nothing when the stream is not a TTY', () => {
  const stream = fakeStream(false);
  const r = createProgressReporter({ stream, intervalMs: 0 });
  assert.equal(r.enabled, false);
  r.onProgress({ phase: 'upload', bytes: 10, total: 100, elapsedMs: 100 });
  r.done();
  assert.equal(stream.writes.length, 0);
});

test('progress throttles redraws', () => {
  const stream = fakeStream(true);
  const r = createProgressReporter({ stream, intervalMs: 10_000 });
  r.onProgress({ phase: 'upload', bytes: 10, total: 100, elapsedMs: 100 });
  const afterFirst = stream.writes.length;
  r.onProgress({ phase: 'upload', bytes: 20, total: 100, elapsedMs: 200 });
  assert.equal(stream.writes.length, afterFirst, 'second call should be throttled');
});

test('done clears the line', () => {
  const stream = fakeStream(true);
  const r = createProgressReporter({ stream, intervalMs: 0 });
  r.onProgress({ phase: 'upload', bytes: 10, total: 100, elapsedMs: 100 });
  r.done();
  const last = stream.writes.at(-1);
  assert.match(last, /^\r\s+\r$/);
});

test('done is a no-op when nothing was drawn', () => {
  const stream = fakeStream(true);
  const r = createProgressReporter({ stream, intervalMs: 0 });
  r.done();
  assert.equal(stream.writes.length, 0);
});

test('formatDuration formats seconds, minutes and hours', () => {
  assert.equal(formatDuration(0), '0s');
  assert.equal(formatDuration(5), '5s');
  assert.equal(formatDuration(59), '59s');
  assert.equal(formatDuration(60), '1m00s');
  assert.equal(formatDuration(90), '1m30s');
  assert.equal(formatDuration(3600), '1h00m');
  assert.equal(formatDuration(7325), '2h02m');
  assert.equal(formatDuration(Infinity), '--');
  assert.equal(formatDuration(-1), '--');
});
