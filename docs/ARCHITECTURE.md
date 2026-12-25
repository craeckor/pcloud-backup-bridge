# Architecture

Deep dive into how the bridge is built and why. For the user-facing view see
[../README.md](../README.md).

- [Layers](#layers)
- [Data flow: upload](#data-flow-upload)
- [Data flow: download](#data-flow-download)
- [The encrypted container format](#the-encrypted-container-format)
- [Authentication model](#authentication-model)
- [Retention model](#retention-model)
- [Health model](#health-model)
- [Memory model](#memory-model)
- [Error model](#error-model)
- [pCloud methods used](#pcloud-methods-used)

---

## Layers

```
┌────────────────────────────────────────────────────────────┐
│ Entry points                                               │
│   bin/pcloud-backup.js   CLI, argv parsing, .env loading    │
│   src/http/server.js     node:http listener, auth, limits   │
└───────────────────────────┬────────────────────────────────┘
                            │  both call the same store methods
┌───────────────────────────▼────────────────────────────────┐
│ Semantics                                                  │
│   src/store/backup-store.js                                │
│     upload, list, open, verify, remove, retention          │
│   Owns: naming, folder resolution, encryption decisions    │
└──────┬──────────────────────────────────────────┬──────────┘
       │                                          │
┌──────▼───────────────────┐      ┌───────────────▼─────────┐
│ Crypto                   │      │ Transport               │
│ src/crypto/container.js  │      │ src/pcloud/client.js    │
│ AES-256-GCM, chunked,    │      │ HTTP/JSON, retries,     │
│ authenticated            │      │ token params, health    │
└──────────────────────────┘      └─────────────────────────┘
```

**The rule that keeps this maintainable:** only `BackupStore` decides whether to
encrypt. Only `PCloudClient` talks to pCloud. Only `bin/` parses argv. Only
`src/index.js` wires objects together. A change that respects these boundaries
stays local.

### Why `createApp` exists

`src/index.js` exports a single `createApp({ config, logger, fetchImpl })` used by
both the CLI and every integration test. The object graph is assembled in exactly
one place, so a test cannot accidentally exercise a differently-wired app. The
HTTP server is built **lazily** behind a getter — CLI commands like `list` never
listen, and must not require `BRIDGE_API_TOKEN`.

---

## Data flow: upload

```
caller (HTTP body or CLI file)
  │
  ├─ normaliseName()            reject .., NUL, empty; strip leading /
  ├─ folderForName()            ensureFolder() every path segment (cached)
  ├─ _findFile()                detect existing name → conflict or replace
  │
  ├─ size known? ─── no ──> spoolToTemp()      buffer plaintext to disk to learn size
  │
  ├─ meter (Transform)          counts bytes, sha256, maxBytes, onProgress
  │
  ├─ encryption enabled? ──> containerSize()   compute exact ciphertext length
  │                          encryptStream()   header + N data frames + terminator
  │
  └─ client.uploadFile({ body, size })         multipart, mandatory Content-Length
       │
       └─ result: { id, size, sha256, replaced, durationMs }
```

Two ordering details matter:

1. **`containerSize()` runs before the first byte is sent.** pCloud rejects
   chunked uploads, so the `Content-Length` must be known up front. The container
   layout is deterministic given plaintext size, chunk size and metadata, so it
   can be computed without buffering.
2. **The meter sits *before* the cipher**, so progress and `sha256` describe the
   **plaintext**, which is what an operator cares about and what `verify`
   compares against.

If the caller cannot declare a size, `spoolToTemp` writes the plaintext to a temp
file first. That is correct but needs disk equal to the backup; it also emits
`phase: 'spool'` progress so a long pre-buffer is not a silent wait.

**Timeouts bound headers, never bodies.** Both downloads and uploads must be able
to run for as long as bandwidth requires: `downloadFile` and `_fetchRange` abort
only the wait for response headers, then clear the timer, and `uploadFile`
defaults to no timeout at all. An abort signal on a `fetch` stays attached to the
response body, so a wall-clock timeout over a transfer kills it mid-stream. With
pCloud throttling per connection, that is the difference between a 1 GiB backup
being readable and not.

---

## Data flow: download

```
caller
  │
  ├─ client.stat(id)                 confirm it is a file
  ├─ client.getFileLink(id)         → { hosts[0], path }
  ├─ GET https://{host}{path}       web stream
  │
  ├─ encryption enabled? ──> decryptStream(web stream)
  │                            reads fixed header + metadata
  │                            per frame: verify GCM tag, decrypt, emit plaintext
  │                            terminator: compare size + sha256, settle result
  │
  └─ plaintext stream + metadata { size, encryptedSize, encrypted }
```

The plaintext size lives in the **terminator**, not the header. `readMetadata`
reads both the head (`HEADER_PROBE_BYTES`) and the tail (`FOOTER_PROBE_BYTES`)
with HTTP `Range` requests, so the HTTP layer can send an accurate
`Content-Length` without downloading the object.

`decryptStream` returns the stream with a `.result` promise attached. The promise
resolves with `{ metadata, size, sha256 }` only after the terminator
authenticates, and **always settles** — including on stream error or early
destroy — so `for await` callers never hang.

---

## The encrypted container format

Format name: **PCBK**, version 1. Implemented in `src/crypto/container.js`.

```
┌─ fixed header (50 bytes) ────────────────────────────────┐
│ magic "PCBK"        4   version 1   flags 1               │
│ chunkSize           4   salt  16                          │
│ scrypt N/r/p       12   baseNonce  8   metaLen  4         │
└───────────────────────────────────────────────────────────┘
┌─ metadata (metaLen bytes) ────────────────────────────────┐
│ AES-256-GCM(JSON metadata) + tag 16                       │
└───────────────────────────────────────────────────────────┘
┌─ data frame × N ──────────────────────────────────────────┐
│ type=0 (1)  len (4)  ciphertext+tag (len)                 │
└───────────────────────────────────────────────────────────┘
┌─ terminator (61 bytes, fixed) ────────────────────────────┐
│ type=1 (1)  len=48 (4)                                    │
│ size (8)  sha256 (32)  tag (16)                           │
└───────────────────────────────────────────────────────────┘
```

Design decisions and the reasoning behind each:

**Chunked, not one big GCM blob.** A single AEAD over a multi-GB file cannot be
streamed: GCM requires the whole ciphertext before the tag validates. Per-chunk
tags let a download stream decrypt-as-it-goes and fail fast on corruption.

**Nonce = baseNonce(8) ‖ counter(4).** Counters are monotonic per file, with
`0xffffffff` for metadata and `0xfffffffe` for the terminator, so counters can
never collide with data frames. `baseNonce` is random per file, so keys are
reused safely across files.

**AAD = the header bytes.** Each frame authenticates the header, so an attacker
cannot swap chunk sizes, salts or metadata between containers.

**Metadata AAD zeroes the `metaLen` field.** The reader must reproduce the same
AAD *before* it knows `metaLen`; the writer patches `metaLen` after sealing. This
is subtle and is the one place to be careful if you touch the header.

**The terminator is fixed-length**, so `readContainerFooter` can locate it from
the last 61 bytes without knowing the chunk count. That is what makes the cheap
head-and-tail metadata read possible.

**Metadata is inside the ciphertext**, so `name`, `source`, `note`, `createdAt`
and the plaintext sha256 are not visible to pCloud. `list()` decrypts headers to
recover them.

**`containerSize()` must stay exact.** It is a formula, not a measurement, and
`test/container.test.js` asserts it matches the real output across chunk
boundaries. Drift here breaks every encrypted upload.

Key derivation: a raw 32-byte key is used as-is. A passphrase goes through
scrypt with the **per-file** salt and the N/r/p stored in the header, so old
containers stay readable if defaults change.

---

## Authentication model

There are **four distinct credentials**. Conflating them is the most common
source of confusion:

| Credential | Env var | Used by | Notes |
| --- | --- | --- | --- |
| pCloud OAuth token | `PCLOUD_AUTH` | `PCloudClient` | sent as `access_token=` (`auth=` when `PCLOUD_AUTH_PARAM=auth`) |
| pCloud session token | (from `/login`) | `PCloudClient` | sent as `auth=` |
| pCloud user/password | `PCLOUD_USERNAME`/`_PASSWORD`/`_TFA_SECRET` | `PCloudClient` | lazily POSTs `/login` (then `/tfa_login` if 2FA) |
| Bridge API token | `BRIDGE_API_TOKEN` | `src/http/auth.js` | clients → bridge only |

`PCloudClient` resolves its token once (memoised promise, so concurrent first
calls do not each log in) and records the correct query parameter for the token
type. `/login` returns a session token, which is why the parameter is per
instance rather than a constant.

The bridge token is compared in constant time with `timingSafeEqual` on
equal-length padded buffers, accepting either `Authorization: Bearer <t>` or
`X-API-Token: <t>`. `serve` refuses to start without it — an unauthenticated
bridge would expose every backup.

**pCloud has no refresh tokens.** Per the official OAuth 2.0 docs, OAuth
`access_token`s do not expire (though pCloud can still reject/revoke one, e.g.
result `2094`/`2095`). Session tokens from `/login` are live-observed to expire
after 365 days (730 max) or 31 days unused; every API call resets the
inactivity timer, so a running bridge keeps its own token alive. Renewal is a
manual `pcloud-backup login`. See `pcloud-backup token`.

### Configuration and encrypted `.env`

`EnvManager` (`src/env/manager.js`) owns dotenv state during `serve`. Values in
`.env` (and encrypted values already present in the process environment) are
decrypted with the X25519 private key from `PCB_ENV_PRIVATE_KEY`, `--key-file`,
`PCB_ENV_KEY_FILE`, or `.env.key` next to the env file.

- `enc:v1:` values are X25519 ECIES + HKDF-SHA256 + AES-256-GCM, fresh ephemeral
  key and nonce per value, ASCII-only token.
- `serve` watches the env file. On change it re-reads, decrypts, re-encrypts any
  plaintext value written into an encrypted file (in place), re-applies the
  values, and calls `createApp().applyConfig(loadConfig(process.env))`.
- `PCloudClient.updateConfig` drops a cached token/login when credential
  material changed; `BackupStore.updateConfig` drops cached decrypted headers
  when the encryption key or backup folder changed; `createAuth` reads
  `BRIDGE_API_TOKEN` per request.
- An invalid edit is logged and the previous configuration stays in effect.
- In Docker, `PCB_ENV_FILE=/config/.env` and `./config` is mounted read-write.
  Compose `env_file:` is deliberately not used: it injects values once at create
  time, never re-reads the file, and interpolates `$VAR` in the values.

---

## Retention model

Retention is **explicit** — `upload` never deletes. Three things funnel into
`applyRetention`:

- `pcloud-backup retention [--dry-run]`
- `POST /api/v1/retention/apply` (and `/plan`)
- `upload --prune` and `?prune=true`, which call it for the uploaded file's own
  directory after a successful upload

**Grouping is per directory.** `db/` and `web/` are evaluated independently, so a
chatty backup set cannot evict a quiet one. `planRetention` builds
`dir → items[]`, sorts newest-first by `createdAt ?? modified`, and applies
`selectByPolicy` to each group.

**Policies are a union, not an intersection.** An object is kept if *any* rule
matches. `selectByPolicy` handles:

- `keepLast` — the N newest, unconditionally
- `keepDays` — anything newer than the **newest backup** minus N days (not the
  wall clock, so a stalled schedule cannot evict the whole archive)
- `keepDaily` / `keepWeekly` / `keepMonthly` — the newest object in each of the N
  most recent day/week/month buckets, via `isoWeekKey` for weeks

`planRetention` returns the plan without mutating; `applyRetention` deletes in a
bounded parallel pool and collects `deleted[]` and `failed[]` so one failure does
not abort the run.

**Overwrite vs retention.** pCloud identifies files by name within a folder, so
re-uploading `db/nightly.sql.gz` overwrites the single object. There is nothing to
retain. Retention only has history to work with when names differ per run —
hence the dated-name pattern in the README.

---

## Health model

`src/util/health.js` holds a `HealthMonitor` that is **fed by real traffic**
rather than polling. `PCloudClient.call` records success or failure on every
invocation; `BackupStore` brackets transfers with `beginTransfer`/`endTransfer`.
The public `/health` response omits configuration and internal error detail that
an unauthenticated caller should not see; `/api/v1/info` carries the full view.

`evaluate()` produces three states:

| Status | Meaning | HTTP |
| --- | --- | --- |
| `ok` | last upstream call succeeded and was recent | 200 |
| `degraded` | recent failures, or nothing successful within `staleAfterMs` | 200 |
| `error` | the pCloud credential was rejected; nothing works | 503 |

Auth failure outranks other failures: if the token is dead, a concurrent network
blip is noise. The stale check exists to catch a silently wedged process — a
running bridge that has stopped talking to pCloud is not healthy even if nothing
threw.

`server.js` maps the status onto the HTTP code so Docker `HEALTHCHECK` and
systemd watchdogs actually notice. A hardcoded `200` would report healthy with an
expired token.

---

## Memory model

The service is designed to run for months on a small VPS. Memory is bounded by
**configuration**, not by data volume.

- **Streaming end to end.** Nothing buffers a whole backup. Peak heap does not
  scale with file size; a 201 MiB encrypted upload and download both complete
  under `--max-old-space-size=64`.
- **`pull`-based upload streams.** This is the single most important line in the
  codebase. `ReadableStreamFrom` uses `pull()`, so the source is read only as
  fast as the network drains. A `start()` implementation enqueues the entire body
  immediately: measured 236 MiB peak for a 201 MiB upload versus 118 MiB with
  `pull`. `test/backpressure.test.js` pins this.
- **No O(n²) assembly.** Encrypt uses one preallocated staging buffer; decrypt
  uses one growable buffer with a read offset and only compacts when the dead
  prefix is worth reclaiming.
- **Bounded caches.** `MetadataCache` (LRU on `fileid:hash`) and `_folderIds` (LRU
  on path) have configurable caps. Neither grows with objects ever seen.
- **Bounded concurrency.** `BRIDGE_MAX_CONCURRENT_REQUESTS` caps in-flight
  requests; excess gets `503` + `Retry-After` rather than queueing.
- **No leaked handles.** OAuth listener closes on all paths; decryption result
  always settles; spool dirs are removed even on failure.
- **Large JSON is not pretty-printed**, avoiding a second full copy of a big
  listing.

Measured: 400-cycle soak (upload → list → download → verify → delete) left
post-GC heap flat at ~10 MiB. RSS plateaus (~250 MiB in the soak harness, which
also holds the mock server's in-memory files) because V8 does not return pages
eagerly; it does not grow.

---

## Error model

Everything throws `AppError` (`src/util/errors.js`), carrying an HTTP `status`, a
stable machine `code`, and optional `details`.

- **Local failures** use the helpers: `badRequest` 400, `unauthorized` 401,
  `forbidden` 403, `notFound` 404, `conflict` 409, `payloadTooLarge` 413,
  `upstreamError` 502.
- **pCloud failures** are mapped by `fromPCloud(payload, method)` from
  `{ result, error }`. Most become `pcloud_<code>` with a translated status.
- **Credential rejection is special.** Results `1000`, `2000`, `2094` and `2095` all mean
  *the upstream pCloud credential was rejected*, which is a different problem
  from a bad bridge token. They map to `pcloud_auth_failed`, and the client does
  **not** retry them — retrying an expired token only burns rate limit and delays
  the real error.

Retries apply to network errors, HTTP 5xx and result `19xx` (transient sync),
`4xxx` (server unwilling to process / rate limit) and `5xxx` (server) — never
`2xxx`/`3xxx` (bad data / cannot be done) or `6xxx`/`7xxx` (legitimate
non-error replies per docs.pcloud.com/errors), with
exponential backoff capped at 8 s. Each delay is jittered: the client waits a
random time in the upper half of the backoff window rather than the exact
computed delay. Several bridge replicas, or several concurrent requests inside
one replica, that hit the same 5xx or rate limit would otherwise retreat and
retry in lockstep, arriving back at pCloud as one burst — which is what earned
the rate limit in the first place. The jitter spreads them out.

The HTTP layer serialises `AppError.toJSON()` as
`{ error: { code, message, details? } }`.

---

## pCloud methods used

| Method | Called from | Purpose |
| --- | --- | --- |
| `userinfo` | `client.userinfo` | account, quota |
| `login` | `client.loginPassword` | username/password login (result `2297` = 2FA challenge) |
| `tfa_login` | `client.loginPassword` | exchanges the 2FA challenge `token` + TOTP `code` for a session token |
| `getapiserver` | `client.getApiServer` | available, not called automatically (host comes from `PCLOUD_LOCATION`/`PCLOUD_API_HOST`) |
| `listtokens` | `token` command | token expiry dates (legacy `auth` tokens only) |
| `createfolderifnotexists` | `store.ensureFolder` | build the backup tree (idempotent) |
| `listfolder` | `store.list`, `_findFile`, `/api/v1/folders` | listings |
| `uploadfile` | `client.uploadFile` | multipart upload |
| `stat` | `store.open`, `/meta` | object metadata |
| `getfilelink` | `store.open`, `_fetchRange`, `downloadFile` | download URLs |
| `deletefile` | `store.remove` | deletion |
| `listrevisions` | `/revisions`, `revisions` command | revision history |
| `checksumfile` | `client.checksumFile` | available, not on the hot path |
| `oauth2_token` | `oauth.exchangeCode` | code → bearer token |

`login` and `tfa_login` are **not in the public pCloud documentation**
(<https://docs.pcloud.com> documents `userinfo?getauth=1` instead). They were
verified against the live API, including the 2FA challenge (`2297`) → code
exchange, and are the only flow that works for 2FA accounts. Do not "correct"
them to `getauth=1`.

`logout` is only sent as a login parameter (`logout=1`); there is no standalone
revoke command, because it cannot revoke OAuth tokens.

Not used on the hot path, and why it matters: `listtokens` only accepts legacy
`auth` tokens, and `logout` does not actually revoke OAuth tokens
(`auth_deleted: false`). Both are documented in the README so operators are not
surprised.

### Eventual consistency after an upload

`listfolder` is not immediately consistent with a just-completed `uploadfile`.
Listing the backup folder in the same second as an upload has been observed to
omit the new object; re-listing a moment later returns it. This is pCloud's
behaviour, not a caching bug in the bridge (verified: 3/3 clean runs return the
object, and the miss only reproduced on the very first read after upload).

Consequences for anyone writing automation on top of this bridge:

- Do not treat "not in the listing yet" as "the upload failed". The upload
  response already carries the authoritative `fileid`.
- Retention run as a separate command (the normal cron arrangement) is safe,
  because it happens minutes later. `upload?prune=true` runs retention
  immediately after the upload and can therefore miss the object it has just
  written — it also explicitly refuses to delete the newest readable object, so
  the fresh backup is protected, but an older one may be kept a cycle longer.
- `store.upload` primes the metadata cache from the upload response for exactly
  this reason: the header is known without waiting for the listing to catch up.
