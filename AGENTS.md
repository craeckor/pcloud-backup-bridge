# AGENTS.md

Orientation for AI agents (and humans) working on this repository. Read this
first, then follow the links. The goal is that you can make a correct change
without reading every file.

---

## What this project is

A **HTTP/JSON bridge between backup servers and pCloud**. pCloud is a consumer
cloud storage provider; this service gives it a sane backup API.

Three things to internalise:

1. **It is a credential holder, not a backup tool.** It does not know what a
   database is. It stores opaque blobs under a single pCloud folder and hands
   them back.
2. **It encrypts client-side.** pCloud only ever sees `PCBK` containers. If you
   change the container format you break every existing backup.
3. **It has zero runtime dependencies.** No `node_modules`, no build step. Only
   Node 18+ standard library. Adding a dependency is a design decision, not a
   convenience. The one exception is `ui/`, a self-contained dashboard with
   its own `package.json` (React/Tailwind frontend + `@node-rs/argon2`); the
   bridge itself stays dependency-free.

---

## 60-second mental model

```
                 ┌──────────────────────────────────────────────┐
   HTTP client   │  src/http/          plain HTTP + JSON        │
   (backup srv) ─┼─> server.js  →  router.js  →  store methods   │
                 │                                              │
   CLI (cron)  ──┼─> bin/pcloud-backup.js  →  store methods     │
                 │                     │                        │
                 │            ┌────────▼─────────┐              │
                 │            │ backup-store.js  │  semantics   │
                 │            └────────┬─────────┘              │
                 │        ┌────────────┴────────────┐           │
                 │   crypto/container.js       pcloud/client.js │
                 │   (AES-256-GCM frames)      (HTTP to pCloud) │
                 └──────────────────────────────────────────────┘
                                      │
                                  pCloud API
```

Every code path goes **CLI or HTTP → `BackupStore` → (`container` and/or
`PCloudClient`)**. There is no second route to pCloud. If you find yourself
calling `client.*` from a route handler, you are probably bypassing
encryption — see [Invariants](#invariants-do-not-break-these).

---

## Where to look

| I need to… | Read |
| --- | --- |
| Get the map of all documentation | [docs/README.md](docs/README.md) |
| Understand the design and data flow | [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) |
| Call or modify an internal function | [docs/API.md](docs/API.md) |
| Add, fix, or debug a test | [docs/TESTING.md](docs/TESTING.md) |
| Follow conventions / avoid breaking things | [docs/CONTRIBUTING.md](docs/CONTRIBUTING.md) |
| Configure or operate the bridge | [README.md](README.md) |
| Know which pCloud methods are used | [docs/ARCHITECTURE.md#pcloud-methods-used](docs/ARCHITECTURE.md#pcloud-methods-used) |

---

## File map

```
bin/pcloud-backup.js         CLI: arg parsing, every command, .env loading
src/index.js                 createApp() — the single wiring point
src/config.js                env → validated config object
src/crypto/container.js      the PCBK encrypted container format
src/pcloud/client.js         thin pCloud HTTP/JSON client + retries
src/pcloud/oauth.js          OAuth code flows (listener / manual / URL parse)
src/store/backup-store.js    backup semantics: upload, list, open, verify, retention
src/store/metadata-cache.js  bounded LRU for decrypted container headers
src/http/server.js           node:http server, auth gate, concurrency cap
src/http/router.js           route table + handlers
src/http/respond.js          JSON body read/write helpers
src/http/auth.js             constant-time bearer token check
src/env/crypto.js            X25519+HKDF+AES-256-GCM for enc:v1: .env values
src/env/parse.js             .env parser + line-preserving document rewriter
src/env/vault.js             env key files, encrypt/decrypt text and values
src/env/manager.js           EnvManager: layered load, live watch, reload
src/util/errors.js           AppError + pCloud result-code mapping
src/util/health.js           HealthMonitor feeding /health
src/util/net.js              isLocalOrPrivateAddress (quiets local /health logs)
src/util/progress.js         TTY progress line for upload/download
src/util/bytes.js            formatBytes, normaliseName
src/util/text.js             O(n) trailing-trim helpers (no backtracking regexes)
src/util/log.js              tiny structured logger
test/                        node:test suites + mock-pcloud.js
test/integration/            real-pCloud round trip (opt-in, skipped by default)
deploy/                      systemd, OpenRC, NSSM installer
test/scripts/                mock pCloud server for the local shell-script acceptance suite
                             (acceptance.sh and scripts/ are gitignored operator-local)
ui/                          self-contained dashboard: server/ (bridge client, Argon2id
                             users/sessions, copied env enc:v1: crypto), src/ (React +
                             Tailwind/shadcn UI), bin/pcloud-ui.js, Dockerfile, own tests
```

One file, one job. `bin/pcloud-backup.js` is the only place that parses argv;
`src/index.js` is the only place that constructs the object graph.

---

## Invariants (do not break these)

These are load-bearing. Each one has a test or a documented reason; changing one
requires understanding why it exists.

[docs/CONTRIBUTING.md#invariants](docs/CONTRIBUTING.md#invariants) holds the long
form with rationale for each. This list is the quick orientation; when they
disagree, CONTRIBUTING.md is authoritative and this list is stale.

1. **Encryption is applied before upload, always.** `BackupStore.upload` wraps
   the stream in `encryptStream` when `encryption.enabled`. Nothing in
   `src/http/` may stream a plaintext body straight to `client.uploadFile`.
2. **`uploadFile` requires an exact `Content-Length`.** The live endpoint
   answers chunked uploads with HTTP 501 (the public `uploadfile` page does not
   specify `Content-Length`; this is an observed endpoint quirk). Hence
   `containerSize()` and, for unknown-size uploads, `spoolToTemp()`.
3. **OAuth tokens go in `access_token=`, legacy tokens in `auth=`.** Sending an
   OAuth token as `auth` returns result `2000`. See
   `PCloudClient._tokenParam`.
4. **Upload bodies must be `pull`-based streams, not `start`-based.** A
   `start`-based `ReadableStream` enqueues the whole body and buffers the entire
   backup in RAM. See `ReadableStreamFrom` and `test/backpressure.test.js`.
5. **Caches are bounded.** `MetadataCache` and `_folderIds` are LRU. This
   service runs for months; unbounded maps are a leak.
6. **Every decryption result promise settles.** Including on client disconnect
   or stream destroy, or callers awaiting it hang forever.
7. **The OAuth listener closes on every terminal path** — success, error,
   timeout, state mismatch.
8. **Temp spool files are removed on failure**, not just success (Windows cannot
   delete a directory while a read stream is open, so cleanup takes the stream).
9. **`BRIDGE_API_TOKEN` is required for `serve` and never for CLI commands.**
   The server is built lazily so `list`/`upload` work without it.
10. **`normaliseName` rejects `..` and NUL.** A backup name must never escape
    `PCLOUD_BACKUP_FOLDER`. It also rejects control characters and Windows
    reserved names, so a backup restores under the same name on any OS.
11. **Retention must never be able to empty an archive.** The newest object in a
    group is always kept, `keepDays` is measured from the newest backup (not the
    wall clock), and a rule-less policy is refused. See
    [docs/CONTRIBUTING.md#invariants](docs/CONTRIBUTING.md#invariants).
12. **A spooled temp copy is always released**, including when encryption setup
    throws before the upload starts.
13. **The logger is a trust boundary** — it escapes newlines in both the message
    and field *keys* (text mode), and JSON mode cannot have its `level`/`msg`
    overwritten by a field. It also never throws: an unserialisable field or a
    dead stderr must not fail a transfer.
14. **No credential may reach an error message.** pCloud carries the token in
    the request URL, and `fetch` echoes the whole URL on failure. Every error is
    redacted from the first `?` onwards before it is logged, returned, or stored
    in `/health` — which is unauthenticated.
15. **A mis-stream source error must never kill the process.** `src.pipe(dest)`
    does not forward the source's `error`, so an upload source is always piped
    with `pipeline()`. A client that disconnects mid-upload is normal traffic.
16. **Uploads are serialised per logical name.** Two concurrent uploads under
    the same name both observed "no such backup" and both reported success for
    the same fileid, silently discarding one payload.
17. **A file header may not choose its own scrypt cost.** `N`/`r` come from the
    container, so they are attacker-controlled; `deriveKey` rejects any
    derivation above 1 GiB *before* allocating, because `list()` derives a key
    for every header it reads. `N` must also be a power of two.
18. **The nonce counter may never reach a reserved value.** The nonce is
    `baseNonce(8) ‖ counter(4)`; `END_COUNTER` (0xfffffffe) and `META_COUNTER`
    (0xffffffff) are reserved, and 32-bit wrap reuses chunk 0. GCM nonce reuse
    leaks the authentication key, so `assertCounterAvailable` runs before every
    seal and before every open, and `containerSize` refuses a plaintext that
    would need more counters than exist.
19. **`containerSize` and `encryptStream` share one metadata serialiser.**
    Both call `serializeMetadata`, so they cannot disagree on the metadata
    length — which would send pCloud a wrong `Content-Length`.
20. **A boundary must be agreed by the writer, the reader, and the sizer.**
    `MAX_META_LENGTH` bounds the *plaintext* metadata, so the reader allows
    `MAX_META_LENGTH + TAG_LENGTH` in the header (which stores ciphertext
    length). `containerSize` accepts exactly `maxPlaintextSize()` bytes, because
    data chunks use counters `0 .. END_COUNTER-1`. A container the writer can
    produce but the reader refuses is indistinguishable from data loss.
21. **A download URL is built only from a validated host and path.**
    `client.downloadUrl()` is the single place that turns a `getfilelink`
    response into a URL, and it rejects any host containing `@ / \ ? #` and any
    path that is not a plain absolute path. Concatenating `@evil.com/x` onto the
    pCloud host produces a URL whose authority is `evil.com`. All other
    credentialed requests (`call`, `_postLogin`, `uploadFile`, OAuth
    `retryFetch`) send `redirect: 'manual'` and refuse a 3xx.
22. **`maxUploadBytes = 0` is a Content-Length ceiling, not a disk budget.**
    An unknown-size upload still spools through `DEFAULT_MAX_SPOOL_BYTES`
    (16 GiB) so one client cannot fill the temp filesystem before the first byte
    reaches pCloud.
23. **Listing and retention fan out with a bounded pool.** `mapLimit` caps
    in-flight metadata reads and deletes at `metadataConcurrency`
    (`PCLOUD_METADATA_CONCURRENCY`, default 8). Reading N headers sequentially
    was 2N round-trips; the bound keeps pCloud from being hammered while hiding
    latency.
24. **A prune failure never fails an upload.** `?prune=true` runs retention
    after the object is durable; if it throws, the response is still `201` with
    `pruneError`, because a retry would upload a duplicate.
25. **A boolean config value is trimmed and validated, never guessed.** A
    trailing space once evaluated `PCLOUD_ENCRYPTION_ENABLED` to false while a
    valid key was configured, writing plaintext backups.
26. **Silence is bounded, duration is not.** `requestTimeout` stays 0 so slow
    multi-GB uploads survive; `withStallDetection` aborts a body that sends no
    bytes, so a dead socket cannot hold a concurrency slot forever.
27. **Spool directories are swept at start-up.** A `SIGKILL` leaves a full
    plaintext copy of a backup in the temp directory; `sweepOrphanedSpools`
    removes stale ones and leaves live ones alone.
28. **A failing write stream rejects the upload; it never kills the process.**
    A write stream that fails asynchronously (`ENOSPC`, `EACCES`, `ENFILE`)
    emits `'error'` and never calls `end()`'s callback. The spool write stream
    therefore always has an `'error'` listener, and every wait on it races that
    error, so a full temp filesystem fails one upload instead of taking down
    every request in flight.
29. **A container's integrity is anchored in its terminator, not its header.**
    The terminator frame is sealed with the metadata ciphertext as AAD, so it
    authenticates the whole container. A terminator lifted from another object
    fails that tag, and a truncated upload has no readable terminator; neither
    can make a listing report a size the writer did not produce. Do not add a
    "header and footer sizes agree" check as a substitute — it is unreachable,
    because the tag rejects the splice first.
30. **The OAuth redirect `hostname` is validated, never trusted.** pCloud
    documents exactly two values (`api.pcloud.com`, `eapi.pcloud.com`). That
    value builds the URL that receives `client_secret`, and in the manual flow
    it comes from a URL the operator pastes in. Anything else collapses to the
    US host.
31. **The spool must not live on a `tmpfs`.** An upload of unknown size is
    spooled to disk (up to `DEFAULT_MAX_SPOOL_BYTES`, 16 GiB) because pCloud
    rejects chunked uploads. `docker-compose.yml`, the systemd unit and the
    OpenRC script all point `TMPDIR` at a disk-backed directory for exactly this
    reason.
32. **Auth failures are never retried, and every retry carries jitter.** An
    expired token only burns rate limit; un-jittered retries from several
    replicas arrive as a single burst and earn the rate limit they are backing
    off from.
33. **Fileids are scoped to `PCLOUD_BACKUP_FOLDER`.** `open`/`remove`/`verify`/
    `statBackup`/`listRevisions` call `_assertInBackupFolder` first, so a token
    holder cannot reach arbitrary objects elsewhere in the account.
34. **A client disconnect never wedges a request.** The download handler observes
    `res` `close` before its first await; an upload passes an `AbortSignal`
    derived from the same event into `uploadFile`; `decryptStream` returns its
    source iterator in a `finally` and rejects trailing bytes after the
    terminator. A disconnected peer must not hold a concurrency slot or an
    upstream socket.
35. **Header reads adapt to metadata size.** The writer allows up to 1 MiB of
    metadata; `readMetadata` probes 64 KiB and re-fetches the exact header
    length when the header says it is larger, instead of misreporting a valid
    object as truncated.
36. **pCloud login sends `username`/`password` in the `/login` POST body, and
    only there.** Login parameters are global; omitting them fails with result
    1000, and echoing them into an error would leak the password. A 2FA account
    is answered with `2297` and a challenge `token`, exchanged at `/tfa_login`
    for a session token; `userinfo?getauth=1` answers `1022` and takes no code.
37. **`/health` exposes liveness, not configuration.** It is unauthenticated, so
    it omits the backup folder, API host, and internal error detail, answers only
    `GET`/`HEAD`, and does not consume a concurrency slot.
38. **scrypt derivations are serialised process-wide.** The per-derivation
    memory cap is 1 GiB, so parallel derivations in a listing would multiply it
    by `metadataConcurrency`. The format and key derivation are unchanged.
39. **`.env` encryption (enc:v1:) is per value and versioned.** X25519 ECIES +
    HKDF-SHA256 + AES-256-GCM, fresh ephemeral key and nonce per value, ASCII
    token. `enc:v1:` tokens must stay decryptable forever. `PCB_ENV_*` key
    variables and empty values are never encrypted.
40. **A live `.env` reload never loses a working config.** Invalid reloads are
    rolled back (environment, snapshots, managed keys) after being logged; a
    real environment variable wins over the file; a plaintext value written to
    an encrypted file is re-encrypted in place. Rotating a credential drops
    cached tokens/logins, discards a login that was already in flight, and
    drops cached decrypted headers so the next request uses the new value.
41. **Docker mounts the config directory; it never uses `env_file:`.** Compose
    `env_file:` is a one-time injection that it never re-reads and that it
    interpolates `$VAR` in, so live reload and in-place encryption cannot work
    through it. `docker-compose.yml` mounts `./config:/config` read-write and
    sets `PCB_ENV_FILE=/config/.env`; the host directory must be owned by the
    container uid/gid (100:101) because the image runs as non-root.

Full rationale: [docs/CONTRIBUTING.md#invariants](docs/CONTRIBUTING.md#invariants).

---

## Fast feedback loop

```bash
npm test                                  # full suite (~8 s, no network)
bash test/scripts/acceptance.sh           # shell scripts end to end (local checkout only;
                                          # scripts/ and acceptance.sh are gitignored)
node --test test/store.test.js            # one file
node --test test/store.test.js --test-name-pattern="retention"
npm run check                             # syntax check only
```

The suite is hermetic: `test/mock-pcloud.js` is an in-process fake of the pCloud
API. **No test touches the real pCloud.** If your change needs a new pCloud
method, add it to the mock first.

`test/integration/real-pcloud.test.js` is the one exception and is skipped unless
`PCLOUD_INTEGRATION=1`. It round-trips 10.11 GiB through the real service and
takes ~40 minutes because pCloud throttles per connection. Run it before
changing anything in the transfer path — it is what caught the download timeout
that made every 1 GiB backup unreadable.

---

## Common tasks

**Add an HTTP endpoint**
`src/http/router.js` → add a route in `buildRouter`. Return a plain object (sent
as `200`) or `{ status, body }`. Return `null` if you wrote to `res` yourself.
Throw `AppError` helpers from `src/util/errors.js` — never `res.writeHead`
for errors.

**Add a CLI command**
`bin/pcloud-backup.js` → add to `USAGE`, add a `case` in the `switch`. Use
`out(flags, payload, humanText)` so `--json` keeps working.

**Add a config variable**
`src/config.js` → read it in `loadConfig`, add a bounds check in `validate`, add
it to `.env.example`, document it in `README.md`. Config bugs surface as
`invalid_config` errors.

**Change the container format**
Do not, unless you handle versioning. `VERSION` is checked on read and existing
backups are unreadable after a breaking change. Adding fields inside the
*metadata* JSON is safe; changing the fixed header is not.

**Understand why a test exists**
Tests are named as sentences. `test/backpressure.test.js`, `test/health.test.js`
and `test/oauth.test.js` each open with a comment block explaining the bug they
pin down. Read those before "simplifying" the code they cover.

**Run the tests with `npm test`, never `node --test test`**
`npm test` runs `tools/run-tests.mjs`, which passes explicit file paths. The
positional form is not portable: Node 21+ treats it as a glob, matches the
directory itself, and tries to execute it (`Cannot find module .../test` on 22
and 24; 18, 20 and 26 happen to work). See [docs/TESTING.md](docs/TESTING.md).

**Tearing down a test HTTP server needs `closeAllConnections()` first**
Node 18's `server.close()` waits for idle keep-alive sockets to time out, and
`keepAliveTimeout` is 65 s, so a forgotten socket makes one test take a minute
and the suite crawl on 18 while it flies on 20+. See
[docs/TESTING.md#close-the-server-before-awaiting-close](docs/TESTING.md#close-the-server-before-awaiting-close).

---

## pCloud quirks that bite

Verified against the live API. Each caused a real bug at some point.

| Symptom | Cause |
| --- | --- |
| `result: 2094` "Invalid 'access_token'" | OAuth token expired or revoked — **not** 1000/2000 |
| `result: 2000` "Log in failed" | OAuth token sent as `auth` instead of `access_token` |
| HTTP 501 on upload | Body was chunked; `Content-Length` is mandatory |
| `logout` returns `auth_deleted: false` | OAuth tokens **cannot be revoked via API** |
| `listtokens` returns `1000` | It only accepts legacy `auth` tokens, not OAuth |
| Download URL 404s | Build it as `https://{hosts[0]}{path}` from `getfilelink` |
| Redirect URI rejected | The `redirect_uri` must match the one registered in the app console; for `login-manual` only `http://localhost` is verified to be accepted (not `http://localhost/` or a port) |
| Large downloads abort with "aborted due to timeout" | A body-level timeout; pCloud throttles per connection (~10 MiB/s), so a 1 GiB object needs ~6.5 min |

There are **no refresh tokens** in the pCloud API. A token lives 365 days
(default) and dies after 31 days of disuse; every API call resets the inactivity
timer. Re-login is manual. See `pcloud-backup token` and the README section
"Token lifetime and renewal".

---

## Style

- ES modules, `import`/`export`, no CommonJS.
- No dependencies. `node:` prefixed builtins only.
- 2-space indent, semicolons, single quotes, ~110 column lines.
- Comments explain **why**, not what. Where a line looks odd, it is usually
  working around one of the pCloud quirks above — say so.
- Errors carry a `code`. Use `badRequest`, `notFound`, `upstreamError`, … from
  `src/util/errors.js`.

---

## When in doubt

The README documents *behaviour* (what an operator sees). `docs/` documents
*implementation* (why the code is shaped this way). If they disagree, the code
is right and both are wrong — fix the docs.
