import test from 'node:test';
import assert from 'node:assert/strict';
import { HealthMonitor } from '../src/util/health.js';
import { AppError } from '../src/util/errors.js';

const authError = () =>
  new AppError('pCloud rejected the configured credential', {
    status: 502,
    code: 'pcloud_auth_failed',
    details: { upstream: true },
  });

const networkError = () =>
  new AppError('pCloud request failed: fetch failed', { status: 502, code: 'upstream_error' });

test('a fresh monitor reports ok', () => {
  const h = new HealthMonitor();
  const s = h.snapshot();
  assert.equal(s.status, 'ok');
  assert.deepEqual(s.reasons, []);
  assert.equal(s.upstream.totalCalls, 0);
});

test('a successful call keeps the status ok', () => {
  const h = new HealthMonitor();
  h.recordSuccess('userinfo');
  const s = h.snapshot();
  assert.equal(s.status, 'ok');
  assert.equal(s.upstream.lastSuccessMethod, 'userinfo');
  assert.ok(s.upstream.lastSuccessAt);
});

test('an auth failure flips the status to error', () => {
  const h = new HealthMonitor();
  h.recordFailure(authError(), 'userinfo');
  const s = h.snapshot();
  assert.equal(s.status, 'error');
  assert.equal(s.upstream.authFailed, true);
  assert.match(s.reasons[0], /credential/);
  assert.equal(s.upstream.lastError.code, 'pcloud_auth_failed');
});

test('a network failure flips the status to degraded, not error', () => {
  const h = new HealthMonitor();
  h.recordFailure(networkError(), 'listfolder');
  const s = h.snapshot();
  assert.equal(s.status, 'degraded');
  assert.equal(s.upstream.authFailed, false);
  assert.match(s.reasons[0], /consecutive upstream failure/);
});

test('a success clears a degraded state', () => {
  const h = new HealthMonitor();
  h.recordFailure(networkError(), 'listfolder');
  assert.equal(h.snapshot().status, 'degraded');
  h.recordSuccess('listfolder');
  const s = h.snapshot();
  assert.equal(s.status, 'ok');
  assert.equal(s.upstream.consecutiveFailures, 0);
});

test('a success clears an auth failure', () => {
  const h = new HealthMonitor();
  h.recordFailure(authError(), 'userinfo');
  assert.equal(h.snapshot().status, 'error');
  h.recordSuccess('userinfo');
  assert.equal(h.snapshot().status, 'ok');
});

test('auth failure outranks a concurrent network failure', () => {
  const h = new HealthMonitor();
  h.recordFailure(networkError(), 'listfolder');
  h.recordFailure(authError(), 'userinfo');
  assert.equal(h.snapshot().status, 'error');
});

test('stale upstream marks the bridge degraded', () => {
  const h = new HealthMonitor({ staleAfterMs: 1000 });
  h.recordSuccess('userinfo');
  // Rewind the success timestamp past the staleness window.
  h.lastSuccessAt = Date.now() - 5000;
  const s = h.snapshot();
  assert.equal(s.status, 'degraded');
  assert.match(s.reasons[0], /no successful pCloud call/);
});

test('a rejected credential stays error even after the stale window elapses', () => {
  // Regression: the staleness branch ran unconditionally after the authFailed
  // branch, so once staleAfterMs passed it overwrote 'error' with 'degraded'
  // and /health answered 200 instead of 503 with a dead token.
  const h = new HealthMonitor({ staleAfterMs: 1000 });
  h.recordSuccess('userinfo');
  h.lastSuccessAt = Date.now() - 5000;
  h.recordFailure(authError(), 'userinfo');
  h.lastSuccessAt = Date.now() - 5000;
  const s = h.snapshot();
  assert.equal(s.status, 'error');
  assert.equal(s.upstream.authFailed, true);
});

test('no successful call since startup becomes degraded once stale', () => {
  const h = new HealthMonitor({ staleAfterMs: 1000, degradedAfterFailures: 99 });
  h.startedAt = Date.now() - 5000;
  // A call was attempted and failed, so "never succeeded" is meaningful.
  h.recordFailure(new Error('boom'), 'userinfo');
  h.startedAt = Date.now() - 5000;
  const s = h.snapshot();
  assert.equal(s.status, 'degraded');
  assert.match(s.reasons.join(' '), /since startup/);
});

test('an idle bridge that was never called stays ok', () => {
  // Regression: the stale check used to fire on a bridge that had simply
  // received no traffic, so every quiet night reported "degraded" and the
  // signal became useless for detecting a genuinely wedged process.
  const h = new HealthMonitor({ staleAfterMs: 1000 });
  h.startedAt = Date.now() - 3_600_000;
  assert.equal(h.evaluate().status, 'ok');
});

test('a bridge that goes silent after successful activity becomes degraded', () => {
  const h = new HealthMonitor({ staleAfterMs: 200 });
  h.recordSuccess('listfolder');
  // The last success is old, and a call has been attempted since without
  // succeeding — the upstream has gone quiet, which is what stale means.
  h.lastSuccessAt = Date.now() - 10_000;
  h.lastActivityAt = Date.now() - 100;
  const e = h.evaluate();
  assert.equal(e.status, 'degraded');
  assert.match(e.reasons[0], /no successful pCloud call in \d+s/);
});

test('a quiet period after a success is idle, not degraded', () => {
  const h = new HealthMonitor({ staleAfterMs: 200 });
  h.recordSuccess('listfolder');
  h.lastSuccessAt = Date.now() - 10_000;
  // No activity since: nothing has failed, the bridge is just unused.
  h.lastActivityAt = h.lastSuccessAt;
  assert.equal(h.evaluate().status, 'ok');
});

test('transfer counters track active and failed transfers', () => {
  const h = new HealthMonitor();
  h.beginTransfer('upload');
  h.beginTransfer('download');
  let s = h.snapshot();
  assert.equal(s.transfers.uploadsActive, 1);
  assert.equal(s.transfers.downloadsActive, 1);

  h.endTransfer('upload', false);
  h.endTransfer('download', true);
  s = h.snapshot();
  assert.equal(s.transfers.uploadsActive, 0);
  assert.equal(s.transfers.downloadsActive, 0);
  assert.equal(s.transfers.uploadsFailed, 1);
  assert.equal(s.transfers.downloadsFailed, 0);
});

test('transfer counters never go negative', () => {
  const h = new HealthMonitor();
  h.endTransfer('upload', true);
  assert.equal(h.snapshot().transfers.uploadsActive, 0);
});

test('totals accumulate across calls', () => {
  const h = new HealthMonitor();
  h.recordSuccess('a');
  h.recordSuccess('b');
  h.recordFailure(networkError(), 'c');
  const s = h.snapshot();
  assert.equal(s.upstream.totalCalls, 3);
  assert.equal(s.upstream.totalFailures, 1);
});

test('a query string never reaches the stored error message', () => {
  // pCloud credentials travel in the request URL and fetch echoes the whole URL
  // in its errors. /health is unauthenticated, so a token must never appear in
  // the snapshot it returns.
  const monitor = new HealthMonitor();
  monitor.recordFailure(
    new Error('Failed to parse URL from http://api.pcloud.com/userinfo?access_token=SUPERSECRET'),
    'userinfo',
  );
  const snap = monitor.snapshot();
  assert.doesNotMatch(JSON.stringify(snap), /SUPERSECRET/);
  assert.match(snap.upstream.lastError.message, /redacted/);
});

test('a credential in an error message without a query string is redacted too', () => {
  // Login credentials travel in a form body, so an upstream or fetch error
  // echoing them has no '?'. /health is unauthenticated and must not leak them.
  const monitor = new HealthMonitor();
  monitor.recordFailure(new Error('login failed password=SUPERSECRET user=me'), 'login');
  const snap = monitor.snapshot();
  assert.doesNotMatch(JSON.stringify(snap), /SUPERSECRET/);
});

test('redact leaves text without a query string untouched', () => {
  const monitor = new HealthMonitor();
  monitor.recordFailure(new Error('connection refused'), 'getfilelink');
  assert.equal(monitor.snapshot().upstream.lastError.message, 'connection refused');
});
