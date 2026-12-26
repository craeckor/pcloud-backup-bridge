# Contributing and conventions

Read [../AGENTS.md](../AGENTS.md) first for orientation. This file covers how to
change things without breaking them.

- [Invariants](#invariants)
- [Adding an HTTP endpoint](#adding-an-http-endpoint)
- [Adding a CLI command](#adding-a-cli-command)
- [Adding a config variable](#adding-a-config-variable)
- [Changing the container format](#changing-the-container-format)
- [Error handling](#error-handling)
- [Logging](#logging)
- [Code style](#code-style)
- [Dependencies](#dependencies)
- [Documentation duties](#documentation-duties)
- [Review checklist](#review-checklist)

---

## Invariants

Each of these has a documented reason and most have a test. Breaking one is a
regression even if the suite is green — the suite may simply not cover your new
path yet.

### 1. Encryption happens before upload, always

`BackupStore.upload` wraps the plaintext stream in `encryptStream` when
`encryption.enabled`. Nothing in `src/http/` or `bin/` may pass a plaintext body
to `client.uploadFile`.

*Why:* the entire value proposition is that pCloud stores ciphertext. A code path
that skips the cipher leaks a backup to the provider silently.

### 2. `uploadFile` requires an exact `Content-Length`

The client throws rather than sending a chunked body.

*Why:* the live pCloud upload endpoint answers chunked uploads with HTTP 501
(observed against the API; the public `uploadfile` page does not specify `Content-Length` on a
multipart POST, so this is an endpoint quirk, not a documented requirement).
Hence `containerSize()` and `spoolToTemp()` for unknown sizes.

### 3. OAuth tokens use `access_token=`, legacy tokens use `auth=`

`PCloudClient._tokenParam` tracks which one applies. `PCLOUD_AUTH_PARAM` (`auth`
or `access_token`) overrides the guess when an operator pastes a session token
into `PCLOUD_AUTH`.

*Why:* sending an OAuth token as `auth` returns result `2000 Log in failed`,
which looks like an auth problem but is a parameter problem. Both present → `auth`
wins and fails.

### 4. Upload bodies are `pull`-based streams

`ReadableStreamFrom` uses `pull()`/`cancel()`, never `start()`.

*Why:* `start()` drains the source into the stream's queue immediately, buffering
the whole backup in RAM — measured 236 MiB for a 201 MiB upload versus 118 MiB
with `pull()`. It is invisible against a fast local server and catastrophic
against a slow one. `test/backpressure.test.js` pins it.

### 5. Caches are bounded

`MetadataCache` and `BackupStore._folderIds` are LRU with configurable caps.

*Why:* the service runs for months. An unbounded `Map` keyed by folder path is a
slow leak that only shows up after millions of operations.

### 6. Every decryption result promise settles

Including on stream error, consumer early-return, and client disconnect.

*Why:* `open()` hands back a stream plus a `result` promise. If a caller's
`for await` breaks early and the promise never settles, that code path hangs with
nothing in the logs. `stream.on('close')` is the backstop.

### 7. The OAuth listener closes on every terminal path

Success, error, timeout, state mismatch, listen failure.

*Why:* a leaked listener keeps the port bound and retains the server object; a
second `login` on the same machine then fails with `EADDRINUSE`.

### 8. Temp spool files are removed on failure, not just success

Cleanup destroys the read stream and waits for `close` before `rm`.

*Why:* Windows cannot delete a directory while a handle is open inside it. The
`finally` block in `upload` calls `spooled.cleanup(spooled.stream)` regardless of
outcome.

### 9. `BRIDGE_API_TOKEN` is required for `serve`, never for CLI commands

The server is created lazily behind a getter in `createApp`.

*Why:* `list`/`upload`/`verify` are local operations. Requiring a bridge token for
them made the CLI unusable and produced a confusing error.

### 10. `normaliseName` rejects `..` and NUL

Names are joined under `PCLOUD_BACKUP_FOLDER`; traversal would escape it.

### 11. Auth failures are not retried

`pcloud_auth_failed` short-circuits the retry loop. Retries in general back off
exponentially (capped at 8 s) with *jitter*, so concurrent requests do not retry
in lockstep.

*Why:* retrying an expired token burns rate limit and delays the actionable error
by the whole backoff window.

### 12. `/health` maps status to HTTP code

`ok`/`degraded` → 200, `error` → 503.

*Why:* Docker `HEALTHCHECK` and systemd watchdogs only see the code. A hardcoded
200 reports a healthy container with a dead token.

### 13. Download timeouts bound headers, not bodies

`downloadFile` and `_fetchRange` abort only the wait for response headers, then
clear the timer.

*Why:* the abort signal stays attached to the response body, so a timeout over
the whole response kills any transfer slower than itself. pCloud throttles per
connection — a 1 GiB object takes ~6.5 minutes — so a 120 s signal made every
large object downloadable-but-never-readable. Found by the real-pCloud
integration test; `test/client.test.js` pins it. Uploads already had no body
timeout; downloads must match.

### 14. Retention can never empty an archive

`selectByPolicy` always keeps the newest object in a group, `keepDays` is
measured from the newest backup rather than the wall clock, and
`applyRetention` refuses a policy with no rules.

*Why:* each of those was a data-loss path. `keepDays` alone used to delete the
entire set when the newest backup was older than the window (an old server, a
paused cron), and a rule-less policy selected nothing to keep — so
`POST /retention/apply` with an empty policy wiped everything. Retention deletes
data that may be the only copy; it must fail closed.

Unreadable objects (bad header, wrong key) are reported in `plan.unreadable[]`
and only deleted with `includeUnreadable: true`, because they have no usable
timestamp to order or age-check.

### 15. Every spooled temp copy is released

`upload` opens the `try/finally` that calls `spooled.cleanup` *before* the first
thing that can throw (`containerSize`, `encryptStream`), and the spooled read
stream carries an `error` listener.

*Why:* previously a setup failure left a full plaintext copy in the temp dir,
and the orphaned stream's `'error'` event — emitted when cleanup deleted the file
underneath it — was unhandled and killed the process.

### 16. The logger is a trust boundary

Text-mode output escapes `\r`/`\n`/`\t` in the message and string fields; JSON
mode writes reserved keys (`ts`, `level`, `msg`) last so a caller-supplied field
cannot rewrite the record.

*Why:* backup names come from `?name=`, are URL-decoded, and reach the log
verbatim. An unescaped `\n` forges a whole fake log line.

### 17. Backup names are filesystem-safe

`normaliseName` rejects control characters, Windows reserved device names
(`CON`, `NUL`, `COM1`, …), trailing dots/spaces per segment, and segments over
255 bytes.

*Why:* pCloud accepts names that Windows silently rewrites or refuses, so a
backup would restore under a different name — or fail — on a Windows host.

### 18. No credential may reach an error message

`PCloudClient.call` and `HealthMonitor.recordFailure` both drop everything from
the first `?` in an error message. pCloud carries the token as a query
parameter, and undici echoes the full URL in `Failed to parse URL from …`.

*Why:* that message is logged, returned in the HTTP error body, and stored in
the `/health` snapshot — and `/health` is deliberately unauthenticated so
container healthchecks can reach it. `redact()` is applied in both layers, since
either could be called directly.

### 19. A mis-stream source error must never kill the process

The upload body is built with `pipeline()`, not `src.pipe(dest)`. `pipe()` does
not forward the source's `error` to the destination, so an `ECONNRESET` on the
request stream was emitted unhandled and terminated the process.

*Why:* a backup client that gives up mid-upload is ordinary traffic, not a
crash condition. The final `pipeline` stage is an identity generator so the call
returns a stream (not a promise) that the existing `try/finally` handles.

### 20. Uploads are serialised per logical name

`BackupStore.upload` takes a keyed lock (`_withNameLock`) for the logical name.

*Why:* two concurrent uploads both read "no such backup", both wrote the same
object with `overwrite=false`, and **both reported success with the same
fileid** — one caller's bytes were silently discarded. The lock map deletes its
entry as soon as no caller is queued, so it cannot grow across months.

### 21. A file header may not choose its own scrypt cost

`N` and `r` are read from the container header, so they are attacker-controlled.
`deriveKey` refuses any parameters whose derivation would exceed 1 GiB, and it
checks *before* calling `scrypt`. `N` must also be a power of two.

*Why:* the header bounds previously allowed `N=2^22, r=32` — 16 GiB — and
`list()` derives a key for every header it reads, so one corrupted object could
exhaust the machine. 1 GiB is the same ceiling `validate()` puts on the
configured values, so no container this bridge produced is rejected.

### 22. The nonce counter may never reach a reserved value

The nonce is `baseNonce(8) ‖ counter(4)`. `END_COUNTER` (0xfffffffe) belongs to
the terminator and `META_COUNTER` (0xffffffff) to the metadata; a 32-bit counter
also wraps to 0, which reuses chunk 0. `assertCounterAvailable` is called before
every seal and before every open, and `containerSize` refuses a plaintext that
would require more chunks than exist.

*Why:* AES-GCM nonce reuse is catastrophic — it leaks the GHASH authentication
key and lets an attacker forge arbitrary ciphertext. Unreachable at realistic
sizes (0xfffffffe chunks is ~16 PiB at 4 MiB chunks), but it is silent and
unrecoverable, so it is checked rather than assumed.

### 23. `containerSize` and `encryptStream` share one metadata serialiser

Both call `serializeMetadata(metadata, encryptedAt)`.

*Why:* they used to build the JSON independently with a defaulted timestamp. A
caller who passed `encryptedAt` to one but not the other got a stale size —
harmless only while ISO-8601 strings stayed exactly 24 characters. pCloud
rejects a wrong `Content-Length`, so the failure would have been an intermittent
upload error with no obvious cause.

### 24. A boundary must be agreed by the writer, the reader, and the sizer

Two such disagreements existed and both are now closed:

- `MAX_META_LENGTH` bounds the *plaintext* metadata, but the header stores the
  *ciphertext* length. The reader bounded the header field by the plaintext
  maximum, so metadata of exactly 1 MiB produced a container its own reader
  rejected. The read paths now allow `MAX_META_LENGTH + TAG_LENGTH`.
- Data chunks use counters `0 .. END_COUNTER-1`, so exactly `END_COUNTER` chunks
  are legal, but `containerSize` rejected that many. `maxPlaintextSize()` was
  therefore a trap: sizing up with it and passing the result to
  `containerSize()` threw.

*Why it matters:* a container the writer can produce but the reader refuses is
indistinguishable from data loss, and these are exactly the boundaries a unit
test eventually walks into.

---

### 25. A boolean config value is trimmed and validated, never guessed

`bool()` trims, accepts only `1/true/yes/on` and `0/false/no/off`, and throws
`invalid_config` for anything else.

*Why:* `PCLOUD_ENCRYPTION_ENABLED="TRUE "` (a trailing space from systemd or a
hand-edited `.env`) evaluated to false while a valid key was configured, so the
bridge wrote **plaintext backups the operator believed were encrypted**.

### 26. Silence is bounded, duration is not

`server.requestTimeout` stays 0: it bounds the whole request including the body,
so any fixed value kills legitimately slow multi-GB uploads.
`withStallDetection` wraps the upload body and aborts it when no bytes arrive for
`BRIDGE_UPLOAD_STALL_TIMEOUT_MS`.

*Why:* the thing that needs bounding is progress, not elapsed time. Without it,
one slow-loris client held a concurrency slot forever, so every later request —
including `/health` — got 503.

### 27. Spool directories are swept at start-up

`sweepOrphanedSpools()` runs in `serve` before listening. It removes
`pcb-upload-*` directories older than six hours and leaves newer ones alone.

*Why:* `spoolToTemp` cleans up in a `finally`, but `SIGKILL`, a power cut or a
container stop leaves a full **plaintext** copy of a backup behind with nothing
to remove it.

### 28. A download URL is built only from a validated host and path

`PCloudClient.downloadUrl()` is the single place a `getfilelink` response is
turned into a URL, and both `downloadFile()` and `_fetchRange()` use it.

*Why:* the host and path come from pCloud's JSON — a trusted-response boundary.
Naive concatenation of `path: "@evil.com/x"` yields
`https://cdn.pcloud.com@evil.com/x`, whose authority is `evil.com`; `//evil.com`
does the same via protocol-relative syntax. The host must be `pcloud.com` or a
subdomain of `pcloud.com`/`pcloudcdn.com` (or loopback **only** when the API
host itself is loopback, and only the *same* `host:port` — accepting any IPv4
there turned a hostile `getfilelink` reply into SSRF against `169.254.169.254`
and friends, and accepting any loopback port let it probe another local
service), and the path must be a plain absolute path.

Every other credentialed request (`call`, `_postLogin`, `uploadFile`,
`exchangeCode`'s `retryFetch`) uses `redirect: 'manual'` and treats a 3xx as an
error: `fetch` would otherwise replay a token (query), password (body), backup
(upload body) or client secret (query) to whatever host answered.

### 29. `maxUploadBytes = 0` is a Content-Length ceiling, not a disk budget

When the configured limit is 0 (unlimited), `spoolToTemp` still enforces
`DEFAULT_MAX_SPOOL_BYTES` (16 GiB).

*Why:* an upload with no `Content-Length` cannot be checked up front, so before
this a single client could write to the temp filesystem until it filled. An
operator who sets an explicit limit keeps exactly their value.

### 30. Listing and retention fan out with a bounded pool

`mapLimit` caps in-flight metadata reads and deletes at `metadataConcurrency`
(`PCLOUD_METADATA_CONCURRENCY`, default 8, max 64).

*Why:* reading a container header is two sequential round-trips, so listing 1,000
backups sequentially cost 2,000 round-trips — minutes of wall time on a cold
cache. The bound hides latency without hammering pCloud or growing peak memory,
and input order is preserved so results do not depend on completion order.

### 31. A prune failure never fails an upload

`?prune=true` runs retention after the object is already stored. If it throws,
the response is still `201`, with `pruneError` describing the problem.

*Why:* the upload is the durable effect. Returning an error would tell the
caller the backup failed, and their retry would upload a duplicate.

---

### 32. A failing write stream rejects the upload; it never kills the process

The spool write stream always has an `'error'` listener, and every `await` on it
(`'drain'`, `end()`) races that error.

*Why:* a write stream that fails asynchronously — `ENOSPC` on a full temp
filesystem, `EACCES`, `ENFILE` — emits `'error'` and never invokes `end()`'s
callback. An unhandled `'error'` event terminates the process, so one full disk
would kill the bridge and every transfer in flight, not just the upload that hit
it. The failure must reject that one request.

Test: `test/store.test.js` — *a spool write failure rejects instead of crashing
the process*. The write stream is injected so the failure is deterministic on
Windows, where permissions cannot be used to force one.

---

### 33. A container's integrity is anchored in its terminator, not its header

The terminator frame is sealed with the metadata ciphertext as AAD, so it
authenticates the whole container. A terminator lifted from another object fails
that tag, and a truncated upload has no readable terminator.

*Why this is written down:* it looks like an obvious hardening step to add
"reject the object when `footer.size !== metadata.size`". That check is
unreachable — any splice that would make the sizes disagree is already rejected
by the GCM tag — so it reads as protection while testing nothing. The real
guarantee comes from the AAD construction, which is why `readContainerFooter`
requires the header from `readContainerMetadata` (it needs `rawHeader`, the
authenticated metadata ciphertext).

---

### 34. The OAuth redirect `hostname` is validated, never trusted

`normaliseApiHost` accepts only `api.pcloud.com` and `eapi.pcloud.com`; anything
else becomes the US host.

*Why:* the authorize page documents exactly those two values for the `hostname`
redirect parameter. That value builds the URL that `exchangeCode` posts to, and
that request carries `client_secret` and the one-time authorization code. In the
manual flow the value comes from a URL the operator pastes out of their address
bar, which an attacker can craft: accepting an arbitrary host would exfiltrate
the app secret. Falling back rather than throwing keeps a future pCloud host
from breaking login outright — the operator can still set `PCLOUD_API_HOST`.

---

### 35. The spool must not live on a `tmpfs`

An upload of unknown size is spooled to a temp file (up to
`DEFAULT_MAX_SPOOL_BYTES`, 16 GiB) because pCloud rejects chunked uploads.
`docker-compose.yml` points `TMPDIR` at a disk-backed volume and keeps only a
64 MiB `tmpfs` at `/tmp`.

*Why:* a `tmpfs` is RAM. Spooling a multi-gigabyte plaintext backup into it does
not just fail — it consumes memory the kernel cannot reclaim to disk, so the
container is OOM-killed and the backup it was carrying is lost, possibly after
the upload had already started.

---

### 36. Fileids are scoped to the backup folder

`open`/`remove`/`verify`/`statBackup`/`listRevisions` call
`_assertInBackupFolder` before acting. The HTTP API accepts raw fileids, so
without this a token holder (or a guessed sequential id) could read, stat, list
revisions of, or delete any file anywhere in the pCloud account.

---

### 37. A client disconnect never wedges a request

The download handler registers its `close` observer before `store.open()`
(several round-trips), an upload derives an `AbortSignal` from `res.close`,
`decryptStream` returns its source iterator in `finally`, and a container with
bytes after its terminator is rejected. Otherwise a disconnected peer could hold
a concurrency slot or an upstream socket indefinitely.

---

### 38. Header reads adapt to metadata size

The writer allows up to 1 MiB of metadata, while the probe is 64 KiB. When the
header's metadata length exceeds the probe, `readMetadata` re-fetches the exact
header length rather than reporting `Container header is truncated` for a valid
object.

---

### 39. scrypt derivations are serialised process-wide

The per-derivation ceiling stays 1 GiB (so existing containers remain readable),
but parallel derivations are serialised so a listing cannot multiply that
ceiling by `metadataConcurrency`. No format or key-derivation change.

---

### 40. `/health` exposes liveness, not configuration

The endpoint is unauthenticated. It omits the backup folder, API host, and
internal error detail (`upstream.lastError` carries only its timestamp and
code, never the free-form message), answers only `GET`/`HEAD`, and does not
consume a concurrency slot (so traffic cannot make the container look
unhealthy).

---

### 41. `.env` encryption is per value and versioned

`enc:v1:` values use X25519 ECIES + HKDF-SHA256 + AES-256-GCM with a fresh
ephemeral key and nonce per value. Tokens are printable ASCII. Existing `enc:v1:`
tokens must stay decryptable forever; a layout change needs a new prefix.
`PCB_ENV_*` key variables and empty values are never encrypted.

*Why:* each value is self-contained, so a single credential can be rotated
without re-encrypting the rest, and a leaked value reveals nothing about the
others. The key stays separate from the file, so a committed `.env` alone is
useless without `.env.key` or `PCB_ENV_PRIVATE_KEY`.

### 42. A live `.env` reload never loses a working configuration

`serve` re-reads the env file on change, decrypts it, re-encrypts plaintext
values written into an already-encrypted file, and applies the result through
`createApp().applyConfig(loadConfig(process.env))`. A reload that fails
validation **rolls back**: the listener throws, and `EnvManager.reload()`
restores `process.env`, the watcher snapshots and the managed-key set, so the
previous configuration stays active in fact and not just in the log. Real
environment variables still win (whitespace-only counts as unset); keys removed
from the file are unset; `__proto__`/`constructor`/`prototype` never reach the
environment. Rotating a credential drops cached tokens/logins and cached
decrypted headers, and a login that was in flight when the credential changed
is discarded rather than published.

*Why:* editing `.env` on a server should not require restarting a bridge that
may be mid-upload, and a typo must not take a working service down.

### 43. The container reads `.env` from a mounted directory, never `env_file:`

`docker-compose.yml` does not use Compose `env_file:`. It mounts `./config` at
`/config`, sets `PCB_ENV_FILE=/config/.env`, and lets the bridge read, watch
and rewrite the file like any other deployment. The directory (not the file)
is the mount unit: value rewrites are atomic temp + rename, which replaces the
inode a single-file bind mount would pin.

*Why:* `env_file:` is a one-time injection into the container environment at
create time — Compose never re-reads the file afterwards, so the live-reload
and in-place encryption of invariant 42 silently could not work in the shipped
Docker setup. Compose also interpolates `$VAR` inside `env_file:` values, which
truncated a `$`-containing password and emitted "variable is not set"
warnings. Values arriving through `env_file:` are also "fixed" overrides in
`EnvManager`, so editing the file could never replace them. In a container the
host directory must be owned by uid 100 / gid 101, or the non-root bridge user
cannot read `.env` (a mode-600 root file) or write the re-encrypted result.

---

## Adding an HTTP endpoint

1. Add the route in `buildRouter` ([src/http/router.js](../src/http/router.js)).
2. Handler signature is `({ req, res, url, params })`.
3. Return a plain object → sent as `200`.
   Return `{ status, body }` → that status code.
   Return `null` → you wrote the response yourself (only for streaming).
4. Throw `AppError` helpers for failures — never `res.writeHead` an error.
5. Validate params: `parseFileId(params.id)` for ids, `normaliseName(q.name)` for
   names, `queryBool(q.flag, default)` for booleans.
6. Document it in [../README.md](../README.md) under "HTTP API".
7. Test it in [../test/http.test.js](../test/http.test.js) — status, body shape,
   and at least one rejection case.

**Do not** call `store.client.*` from a handler. Go through `store`, or you
bypass encryption and caching.

---

## Adding a CLI command

1. Add a line to `USAGE` ([bin/pcloud-backup.js](../bin/pcloud-backup.js)) — the
   help text is the only discoverability the CLI has.
2. Add a `case` to the `switch` in `main()`.
3. Use `out(flags, payload, humanText)` so `--json` keeps working uniformly.
4. Use `num(flags['x'], config.default)` for numeric flags: a bare `--flag` parses
   as `true` and `num` treats that as "not supplied", falling back to config.
5. Return `0` for success, `null` to keep running (only `serve`), non-zero for
   failure. Throw `AppError` for anything user-facing — `main()`'s catch prints
   `error: <message>` and sets exit code 1.
6. Document it in [../README.md](../README.md) and in
   [API.md#binpcloud-backupjs](API.md#binpcloud-backupjs).
7. Test it in [../test/cli.test.js](../test/cli.test.js) via `startCliHarness`.

**Note:** `keygen` and `help` must keep returning **before** `.env` loading and
config validation. A user with no configuration at all still needs `keygen`.

---

## Adding a config variable

1. Read it in `loadConfig` ([src/config.js](../src/config.js)) using `int()` or
   `bool()` so bad input produces `invalid_config` rather than `NaN`.
2. Add a bounds check in `validate()`. Every numeric setting gets one.
3. Add it to [.env.example](../.env.example) with a comment explaining the
   default and why you would change it.
4. Document it in the README configuration table.
5. If it changes memory behaviour, say so in the README "Memory behaviour"
   section — that section is an argument, not decoration.
6. Test defaults and the rejection case in
   [../test/config.test.js](../test/config.test.js).

---

## Changing the container format

**Prefer not to.** `VERSION` is checked on read; a breaking change makes every
existing backup unreadable, including the user's 10 TB.

- **Safe:** adding a field inside the metadata JSON. Older readers ignore unknown
  keys, newer readers handle missing ones.
- **Unsafe:** changing the fixed header layout, frame layout, nonce derivation,
  AAD composition, or the terminator length.

If you must break compatibility: bump `VERSION`, keep the old decrypt path
branched on the version byte, and add a migration note to the README. Update
`containerSize()` in the same commit or encrypted uploads will send a wrong
`Content-Length` and fail with HTTP 501 / a truncated object.

Whatever you do, keep `containerSize()` **exact** and extend
[../test/container.test.js](../test/container.test.js) — including a
chunk-boundary case, which is where off-by-one errors live.

---

## Error handling

- Throw `AppError` from [src/util/errors.js](../src/util/errors.js). Never
  `throw new Error` for something a user or client can cause.
- Pick the helper by intent, not by HTTP code: `badRequest`, `unauthorized`,
  `forbidden`, `notFound`, `conflict`, `payloadTooLarge`, `upstreamError`.
- Upstream pCloud failures go through `fromPCloud(payload, method)` so the code
  space stays consistent (`pcloud_<result>`).
- Include `details` when there is structured context — it lands in the JSON body
  and in the CLI's stderr.
- A progress callback that throws must not fail the operation. Wrap user-supplied
  callbacks in `try/catch` (`upload` and `spoolToTemp` both do).

---

## Logging

- `logger.info` for state changes worth seeing in production: upload, delete,
  retention applied, listening, shutdown.
- `logger.debug` for per-request chatter and expected rejections (4xx).
- `logger.error` for 5xx and internal failures.
- Never log credentials, tokens, keys, or plaintext. The logger only receives what
  you pass it, so this is entirely on you.
- Use `log.child({ component: '…' })` in `createApp` wiring; do not pass component
  tags at each call site.
- `PCB_LOG_FORMAT=json` must stay line-delimited JSON — log aggregators depend on
  it.

---

## Code style

- **ES modules only.** `import`/`export`. No CommonJS, no `require`.
- **No dependencies.** `node:` prefixed builtins only. See
  [Dependencies](#dependencies).
- 2-space indent, semicolons, single quotes, trailing commas in multiline
  literals, ~110 column lines.
- `camelCase` functions/variables, `PascalCase` classes, `SCREAMING_SNAKE` module
  constants.
- Prefer `for await` and `pipeline` over manual `data`/`end` handling.
- Name things after the domain: a "backup" is the object, a "backup name" is its
  logical path, a "container" is the encrypted bytes.
- `npm run check` before committing — it syntax-checks the entry points.

### Comments

Comment **why**, not what. This codebase has an unusual density of deliberate
workarounds; where a line looks redundant, it is usually compensating for a
pCloud quirk or a leak. Say which. Examples worth imitating:

```js
// pCloud rejects chunked uploads (HTTP 501), so the exact byte length must
// be known before the first byte is sent.
```

```js
// `start` would enqueue the entire body immediately and ignore backpressure.
```

Do not narrate obvious code. Do not leave commented-out code.

---

## Dependencies

There are none, and that is a feature: no `npm install`, no supply chain, no
native builds on Alpine/ARM, no lockfile drift. A single-file deploy works
because of it.

Adding a dependency requires justifying it against that. Standard library
coverage here is complete: `node:crypto` for AES/scrypt, `node:http` for both
servers, `fetch` (Node 18+) for the client, `node:stream` for everything else.

If you truly need one, add it to `package.json`, vendor nothing, and update the
Dockerfile (which currently does not run `npm install` at all).

---

## Documentation duties

Four documents, four audiences. Keep them consistent in the same change:

| File | Audience | Contains |
| --- | --- | --- |
| [README.md](../README.md) | operators | behaviour, configuration, API, deployment |
| [AGENTS.md](../AGENTS.md) | AI agents | orientation, invariants, quick tasks |
| [docs/ARCHITECTURE.md](ARCHITECTURE.md) | maintainers | design and why |
| [docs/API.md](API.md) | callers | per-function contracts |
| [docs/TESTING.md](TESTING.md) | contributors | how to test, incl. the real-pCloud round trip |

If behaviour changes, the README changes. If a function signature changes, API.md
changes. If a design decision changes, ARCHITECTURE.md changes. If they disagree,
the code is right and both docs are wrong.

---

## Review checklist

Before you consider a change done:

- [ ] `npm test` passes (root bridge suite) and `cd ui && npm test` passes
      (dashboard suite; 1 integration test is skipped on Windows).
- [ ] `npm run check` passes.
- [ ] New behaviour has a test that fails without the change.
- [ ] No new dependency.
- [ ] No unbounded cache, listener, timer, or temp file introduced.
- [ ] Any new stream path is `pull`-based or otherwise backpressure-aware.
- [ ] Errors are `AppError` with a sensible `code` and status.
- [ ] No credential, key, or plaintext in logs.
- [ ] `.env.example` and README updated for new config.
- [ ] Comments explain the non-obvious parts.
- [ ] The invariants above still hold.

