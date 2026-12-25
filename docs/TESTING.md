# Testing

How the suite is built, why it is shaped this way, and how to add a test that
actually catches a regression.

```bash
npm test                              # everything (~8 s, no network)
node --test test/store.test.js        # one file
node --test test/cli.test.js --test-name-pattern="prune"
```

## Do not call `node --test <dir>` directly

`npm test` runs `tools/run-tests.mjs`, which resolves the test files and passes
them as explicit paths. Use that, or name the file yourself as in the two
examples above.

**`node --test test` is not portable.** Node 21 changed a `--test` positional
argument from "a directory to search" into a glob pattern. On 21+ the positional
`test` matches the *directory* `test`, which Node then tries to execute as a
script:

```
Error: Cannot find module '/app/test'
    code: 'MODULE_NOT_FOUND'
```

Node 18 and 20 treat it as a directory and 26 restored that behaviour, so the
breakage appears on exactly 22 and 24 — easy to miss locally and guaranteed to
fail in a version matrix. Explicit file paths are unambiguous on every version
and on Windows.

## Close the server before awaiting `close()`

When a test tears down an HTTP server it has to drop idle keep-alive sockets
first:

```js
app.server.closeAllConnections?.();
await new Promise((resolve) => app.server.close(resolve));
```

Node 19 made `server.close()` close idle keep-alive connections itself. **Node 18
does not** — it waits for them to time out, and the bridge sets
`keepAliveTimeout = 65_000`. One `fetch()` left that socket open and the test
blocked for the full 65 seconds, which is why the suite took minutes on 18.17
while taking 8 s everywhere else. `test/mock-pcloud.js` already did this;
`test/http.test.js` did not.

---

## The one rule

**No test touches the real pCloud.** The suite is hermetic and must stay that
way: it runs in CI, on a laptop on a plane, and in a container with no egress.

Everything goes through `test/mock-pcloud.js`, an in-process HTTP server that
implements the subset of the pCloud API the bridge uses. If your change needs a
pCloud method the mock lacks, **add it to the mock first** — that is the design,
not a workaround.

Real-API behaviour is verified manually, out of band, and the findings are
recorded in [ARCHITECTURE.md](ARCHITECTURE.md#pcloud-methods-used) and the README
pCloud-quirks table. When you learn a new quirk, write it down there and encode it
in the mock so the suite protects it.

---

## Test files

| File | Covers |
| --- | --- |
| `container.test.js` | container format, `containerSize` exactness, tamper detection, footer, KDF bounds |
| `config.test.js` | env parsing, validation, `.env`, `normaliseName`, retention helpers, app wiring |
| `env.test.js` | `enc:v1:` value encryption, key files, line-preserving rewrite, `EnvManager` load/reload/watch, live layer precedence |
| `totp.test.js` | RFC 6238 vectors and `otpauth://` URI validation |
| `store.test.js` | upload/list/open/verify/remove, caches, spooling, client retries/auth, concurrency |
| `http.test.js` | every route, auth, limits, concurrency cap, health codes |
| `cli.test.js` | every CLI command via a spawned child process |
| `health.test.js` | state machine: ok / degraded / error, staleness, counters |
| `oauth.test.js` | `parseRedirectInput` across pasted input shapes, redirect-host validation |
| `progress.test.js` | bar rendering, TTY gating, throttling, `formatDuration` |
| `backpressure.test.js` | `ReadableStreamFrom` is `pull`-based (the RAM bug) |
| `client.test.js` | download timeouts bound headers only; SSRF-safe download URLs; credentialed requests refuse redirects |
| `packaging.test.js` | `.dockerignore`/`Dockerfile`/`package.json` never ship a nested `.env` |
| `serve.test.js` | real `serve` lifecycle over HTTP; SIGTERM shutdown |
| `integration/real-pcloud.test.js` | **real pCloud**, opt-in: 10.11 GiB round trip |

Per-file counts drift as tests are added; run `npm test` for the current total
rather than trusting a number here.

**2 tests are skipped** on Windows/full runs: the integration test unless
`PCLOUD_INTEGRATION=1`, and `serve: graceful shutdown on SIGTERM` because Windows
has no real `SIGTERM` for child processes — `child.kill()` force-terminates, so
the graceful path is unobservable from a parent. Do not "fix" this by removing
the skip; fix it by testing the handler directly if you need coverage there.

---

## The integration test (real pCloud)

`test/integration/real-pcloud.test.js` is the only test that talks to the real
service. It is skipped by default because `node --test test` recurses into
`test/integration/`.

```bash
PCLOUD_INTEGRATION=1 PCLOUD_AUTH=<token> npm run test:integration
```

What it does, in order:

1. Generates 10 × 1 MiB, 10 × 10 MiB and 10 × 1 GiB of `crypto.randomBytes` data
   to a temp dir, hashing each piece as it is written (1 MiB blocks, so a 1 GiB
   piece never materialises in RAM).
2. Uploads **all 30 concurrently** — no concurrency limiter — encrypting on the
   way out, and asserts the hash the store computed matches the file on disk.
3. Lists them back and asserts every plaintext size and sha256 matches.
4. Downloads **all 30 concurrently**, decrypts, and hashes the plaintext stream
   (nothing is written to disk).
5. **Tests the test**: proves the comparison can fail (wrong hash, wrong length,
   and a 1-bit digest flip are each rejected), then cross-checks the independent
   `store.verify()` path agrees.
6. Deletes everything it created, in a `finally`, even on failure.

Tuning knobs: `PCLOUD_IT_COUNT`, `PCLOUD_IT_SMALL`, `PCLOUD_IT_MEDIUM`,
`PCLOUD_IT_LARGE`, `PCLOUD_IT_PREFIX`, `PCLOUD_IT_KEEP=1` (leave objects behind
for inspection).

**Expect it to be slow.** pCloud throttles per connection, so ten parallel 1 GiB
uploads take ~25 minutes and each 1 GiB download ~6.5 minutes (~10 MiB/s per
stream). A full run is roughly 40 minutes. That is a property of the account's
throttling, not of the code — but it is exactly the condition that exposed the
download-timeout bug below, so it is worth running before changing anything in
the transfer path.

### What this test found

The first real run uploaded all 30 objects and verified every 1 MiB and 10 MiB
piece, then failed on the 1 GiB downloads with:

```
TimeoutError: The operation was aborted due to timeout
```

`downloadFile` had applied `AbortSignal.timeout(120_000)` to the whole response.
That signal stays attached to the response body, so **any download slower than
120 s was aborted mid-stream** — with pCloud's throttling, every object above
roughly 1.2 GiB. Uploads were unaffected, which is why the 10 GiB upload phase
looked healthy: large backups could be written but never read back.

Both download paths now bound only the wait for response headers, then clear the
timer so the body streams for as long as bandwidth requires:

- `PCloudClient.downloadFile` — `headersTimeoutMs`
- `BackupStore._fetchRange` — `headersTimeoutMs` (the fallback path reads forward
  when pCloud ignores `Range`, so the body can be large)

`test/client.test.js` pins it: a 256 KiB body consumed 20 ms per chunk is not
aborted by a 50 ms headers budget. Verified to fail with
`TimeoutError: The operation was aborted due to timeout` when the old code is
restored.

---

## The mock

`test/mock-pcloud.js` — `MockPCloud`.

```js
import { MockPCloud } from './mock-pcloud.js';

const mock = await new MockPCloud().listen();
// mock.host === '127.0.0.1:<port>'
// ...
await mock.close();
```

In-memory `files` and `folders` maps, a `calls[]` log, and:

| Feature | Use |
| --- | --- |
| `failNext = { method, result, times }` | inject a pCloud error. **`times` defaults to 1** — see below |
| `delayMs` + `delayMethods` | hold a request open (concurrency-cap tests) |
| `handleDownload` at `/download/:id` | serves links on the same server, including `Range` |
| `closeAllConnections?.()` in `close()` | **required** — see the flakiness note |
| both `auth` and `access_token` accepted | the mock accepts either, so tests must assert which parameter `PCloudClient` actually sends (`store.test.js` does) |
| `/login` takes `username`/`password` in the POST body | mirrors pCloud; credentials never travel in a query string |
| `MockPCloud({ tfaSecret })` answers `/login` with `2297` | mirrors a 2FA account; the client must then POST `/tfa_login` with the TOTP code |
| `listenOnFetchablePort` | retries `listen(0)` if the OS picks a port `fetch` refuses ("bad port") |

### `times` and retries

`PCloudClient` retries transient failures 3 times, so **one logical call can
produce 4 HTTP requests**. To make a call fail you must exhaust the retries:

```js
mock.failNext = { method: 'listfolder', result: 5000, times: 4 }; // 1 + 3 retries
```

With `times: 1` the client silently retries and succeeds, and your "failure" test
asserts the happy path. This has caused real confusion — if a failure-injection
test passes unexpectedly, check `times`.

### Flakiness: keep-alive sockets

Always `await mock.close()`. It calls `server.closeAllConnections()` before
closing, because Node's keep-alive sockets otherwise keep the listener alive and
a later test's ephemeral port can collide with a stale connection, producing
intermittent `fetch failed`. If you add a new server helper, copy that pattern.

A second cause of intermittent `fetch failed` is in the error's cause:
`bad port`. The Fetch spec forbids a fixed list of ports (6000, 6665–6669,
10080, …), and Windows' default dynamic range starts at 1024, so `listen(0)`
occasionally returns one and undici refuses to connect. Both the mock and
`http.test.js` bind through `listenOnFetchablePort()` to avoid it.

### Deterministic retries

`new PCloudClient({ retryBaseDelayMs: 1 })` collapses the exponential backoff so
retry tests do not take seconds of wall clock.

---

## Test helpers

### `test/cli-harness.js` — `startCliHarness({ encryption?, env? })`

Spawns the real CLI as a child process with a clean environment pointed at a
fresh mock, plus a temp directory for files.

```js
const h = await startCliHarness({ env: { BACKUP_KEEP_LAST: '2' } });
try {
  const src = await h.write('a.bin', Buffer.from('payload'));
  const res = await h.run(['upload', src, '--name', 'db/a.bin', '--json']);
  assert.equal(res.code, 0, res.stderr);   // always pass stderr as the message
  const json = JSON.parse(res.stdout);
} finally {
  await h.close();
}
```

`env` lets you test configuration fallbacks (e.g. `BACKUP_KEEP_LAST`) that are
invisible when every flag is passed explicitly. The environment is deliberately
minimal — it inherits only `PATH`, `SystemRoot`, `TEMP`, `TMP` — so a stray
variable from your shell cannot make a test pass.

### `http.test.js` — `setup({ encryption?, maxUploadBytes?, maxConcurrentRequests?, retention? })`

Boots the real app on an ephemeral port against a mock and returns
`{ mock, app, base, api, close }`. `api(path, {method, body, headers, auth})`
returns `{ status, json, text, headers }`. The `retention` option seeds
`config.retention` so the config-fallback path is covered.

**Pattern:** always `try { … } finally { await ctx.close(); }`. A leaked server
turns into a later port collision.

---

## What to test, and what not to

**Add a test when** the change introduces or fixes behaviour: a new endpoint, a
new branch with consequences, a bug you just fixed (the test must fail before the
fix), or an invariant someone could plausibly break.

**Do not add a test that** restates the implementation, checks a constant, or
exercises language/framework behaviour (`assert(1 + 1 === 2)`,
`assert.deepEqual(config.retention, {…})` with no transform in between).

Prefer a **few focused cases covering the edge cases** over broad coverage
padding. A test named as a sentence — `upload with prune=true and no keep policy
is rejected` — is worth ten named `test upload 3`.

### Tests that pin a bug

Four files exist almost entirely to stop a specific bug from returning. Each opens
with a comment saying why. Read them before "simplifying" the code they cover:

- `backpressure.test.js` — a `start`-based stream buffered the whole upload
  (236 MiB for a 201 MiB file).
- `health.test.js` — `/health` was a hardcoded `{status:'ok'}`.
- `oauth.test.js` — pasted redirect URLs come in many shapes; `--code` never
  worked because state was always validated.
- `store.test.js` — the cache-bounds, spool-cleanup and decrypt-result-settles
  cases each encode a leak or a hang.

### Conventions

- `node:test` + `node:assert/strict`. No test framework dependency.
- One `test()` per behaviour, named as a sentence in the present tense.
- Always assert the exit code / status **with the captured stderr as the message**:
  `assert.equal(res.code, 0, res.stderr)`. When it fails you get the actual
  reason instead of `0 !== 1`.
- Use `t.skip('reason')` for platform gaps, with the reason spelled out.

---

## Manual verification against real pCloud

Not part of `npm test`. Do this only when changing anything that talks to the
live API (token handling, upload framing, download URLs), and never in an
automated run.

```bash
export PCLOUD_APP_KEY=… PCLOUD_APP_SECRET=…      # from the pCloud console
node bin/pcloud-backup.js login-manual           # paste the redirect URL
export PCLOUD_AUTH=<printed token>
export PCLOUD_ENCRYPTION_KEY=$(node bin/pcloud-backup.js keygen --json | jq -r .key)

node bin/pcloud-backup.js check
node bin/pcloud-backup.js upload ./sample.bin --name probe/sample.bin
node bin/pcloud-backup.js list --prefix probe
node bin/pcloud-backup.js verify <id>
node bin/pcloud-backup.js delete <id>
```

Checklist for an encryption/upload change: bytes round-trip **byte-identically**,
`verify` reports the same sha256 as the upload, and peak RSS does not scale with
the file. Upload something large (>200 MiB) and watch RSS — that is how the
backpressure regression was found.

---

## Known platform differences

| Behaviour | Windows | Linux |
| --- | --- | --- |
| `SIGTERM` to a child process | not deliverable → test skipped | works |
| Deleting a temp dir with an open read stream | fails → cleanup destroys the stream and waits for `close` | usually works anyway |
| Ephemeral port reuse | more collisions → `closeAllConnections()` in the mock | less likely |

Anything touching temp-file cleanup should be tested on Windows or reasoned
about explicitly; `store.test.js` has an "unknown-size upload spools to a temp
file and cleans it up" case for exactly this.
