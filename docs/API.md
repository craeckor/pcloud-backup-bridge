# Module and function reference

Every exported symbol, its contract, and the gotchas that are not obvious from
the signature. Use this when you need to call something, not when you need to
understand the whole system (see [ARCHITECTURE.md](ARCHITECTURE.md) for that).

All paths are relative to the repository root. Everything is ES modules.

- [src/index.js — wiring](#srcindexjs--wiring)
- [src/config.js](#srcconfigjs)
- [src/crypto/container.js](#srccryptocontainerjs)
- [src/pcloud/client.js](#srcpcloudclientjs)
- [src/pcloud/oauth.js](#srcpcloudoauthjs)
- [src/store/backup-store.js](#srcstorebackup-storejs)
- [src/store/metadata-cache.js](#srcstoremetadata-cachejs)
- [src/http/server.js](#srchttpserverjs)
- [src/http/router.js](#srchttprouterjs)
- [src/http/respond.js](#srchttprespondjs)
- [src/http/auth.js](#srchttpauthjs)
- [src/env/*](#srcenv)
- [src/util/*](#srcutil)
- [bin/pcloud-backup.js](#binpcloud-backupjs)

---

## src/index.js — wiring

### `createApp({ config?, logger?, fetchImpl? })`

Builds the whole object graph. The single place objects are constructed.

```js
import { createApp } from './src/index.js';
const { config, logger, client, store, health, server } = createApp();
```

| Returned | Type | Notes |
| --- | --- | --- |
| `config` | object | from `loadConfig()` unless injected |
| `logger` | Logger | `createLogger(config.log)` unless injected |
| `client` | `PCloudClient` | |
| `store` | `BackupStore` | |
| `health` | `HealthMonitor` | shared by client and store |
| `server` | `http.Server` | **getter**, lazily built |

**Gotcha:** `server` is a getter. Accessing it constructs the HTTP server, which
throws if `BRIDGE_API_TOKEN` is unset. CLI commands that never listen must not
touch it — that is why it is lazy.

Pass `fetchImpl` to redirect every pCloud request (used by tests to point at a
mock).

---

## src/config.js

### `loadConfig(env?, { requireCredentials? })`

Reads configuration from an env object (default `process.env`) and validates it.
Throws `AppError` with `code: 'invalid_config'`.

`requireCredentials: false` skips the "some pCloud credential must exist" check.
Only `login`, `login-manual` and `login-password` use it, because they exist to
*obtain* a credential.

Returns a frozen-shape object:

```
{
  apiHost, scheme, location, authParam,
  auth, username, password, appKey, appSecret,
  backupFolder,
  encryption: { enabled, key, passphrase, scrypt: { N, r, p } },
  server:  { host, port, apiToken, maxUploadBytes, requestTimeoutMs,
             maxConcurrentRequests, uploadStallTimeoutMs },
  cache:   { metadataEntries, folderEntries },
  health:  { staleAfterMs },
  retention:{ keepLast, keepDays, keepDaily, keepWeekly, keepMonthly },
  log:     { level, format },
  metadataConcurrency,
  upload:  { chunkSize, retries }
}
```

`apiHostExplicit` is also set: true when `PCLOUD_API_HOST` or `PCLOUD_LOCATION`
chose the host, false when the US host is only the fallback (the OAuth flows use
that to prefer the redirect's `hostname`/`locationid`).

**`scheme`** exists because `PCLOUD_API_HOST` may carry `http://` (local proxies,
tests). `apiHost` is stored without the scheme and re-prefixed where needed.

### `loadDotEnv({ path?, required? })`

Loads a `.env` file into `process.env` **without overwriting existing
variables**, so a real environment variable always wins over the file.

Returns `{ loaded, path, keys }` where `keys` lists what was actually applied.
The CLI resolves `path` from `--env`, else `PCB_ENV_FILE`, else `./.env`. In
Docker that is `PCB_ENV_FILE=/config/.env`; the compose file deliberately does
not use `env_file:` because it is a one-time injection that is never re-read.

### `parseDotEnv(text)`

Pure parser. Supports `KEY=value`, `export KEY=value`, `#` comments, blank lines,
single and double quotes, and `\n \r \t \\` escapes inside double quotes. A `#`
in an unquoted value starts a comment only when preceded by whitespace, so
`KEY=abc#def` keeps the hash.

### `LOCATION_HOSTS`

`{ us: 'api.pcloud.com', eu: 'eapi.pcloud.com' }`. Used when `PCLOUD_LOCATION` is
set but `PCLOUD_API_HOST` is not.

---

## src/crypto/container.js

Constants exported for tests and for `containerSize`: `MAGIC`, `VERSION`,
`ALGORITHM`, `TAG_LENGTH`, `NONCE_LENGTH`, `SALT_LENGTH`, `BASE_NONCE_LENGTH`,
`DEFAULT_CHUNK_SIZE`, `MIN_CHUNK_SIZE`, `MAX_CHUNK_SIZE`, `END_FRAME_LENGTH`.

### `encryptStream(source, options) → Readable`

Wraps a plaintext stream into a PCBK container stream.

```js
const out = encryptStream(plaintext, {
  rawKey: Buffer.from(keyB64, 'base64'),
  metadata: { name, createdAt, size, source, note },
  chunkSize: 4 << 20,
  encryptedAt: new Date().toISOString(),
});
```

Options: `rawKey` (Buffer or base64 string) **or** `passphrase`; `metadata`
(JSON-serialisable, ends up encrypted); `chunkSize`; `scrypt` (`{N,r,p}`, only for
passphrase mode); `encryptedAt`.

**Gotchas**

- `metadata` must be *byte-identical* in content to what you pass to
  `containerSize`, including `encryptedAt`. Pass the same explicit `encryptedAt`
  to both or the sizes will differ.
- The stream emits `Buffer`s only. A source emitting strings throws
  `CryptoError`.

### `containerSize({ plaintextSize, metadata?, chunkSize?, encryptedAt? }) → number`

Exact ciphertext length for a known plaintext size.

**This must stay exact.** pCloud rejects chunked uploads, so this value becomes
the `Content-Length`. `test/container.test.js` asserts it against real output
across chunk boundaries.

### `decryptStream(source, { rawKey?, passphrase? }) → Readable & { result }`

Returns a plaintext stream. The returned stream carries a `result` promise:

```js
const stream = decryptStream(remote);
for await (const chunk of stream) out.write(chunk);
const { metadata, size, sha256 } = await stream.result; // authenticated
```

**Gotcha:** `result` always settles, including on stream error or early destroy,
so awaiting it never hangs. It only *resolves* after the terminator's size and
sha256 both match.

### `readContainerHeader(buf)` / `readContainerMetadata(buf, opts)` / `readContainerFooter(tail, header, opts)`

Partial reads used to recover plaintext metadata without downloading the body.
`readContainerMetadata` needs at least the full header; `readContainerFooter`
needs at least the last `END_FRAME_LENGTH` bytes.

`readContainerFooter` returns `{ size, sha256 }` — the authoritative plaintext
size and checksum.

### `looksEncrypted(buf) → boolean`

True if `buf` starts with `PCBK`. Used to distinguish encrypted objects from
plaintext in unencrypted mode.

### `deriveKey({ rawKey, passphrase, salt, scrypt }) → Promise<Buffer>`

32-byte AES key. Raw key is used as-is; a passphrase is run through scrypt with
the per-file salt and header N/r/p.

### `encryptBuffer` / `decryptBuffer`

Convenience wrappers for Buffers. `decryptBuffer` returns
`{ plaintext, metadata, size, sha256 }`.

### `CryptoError`

`AppError` subclass with `status: 422`, `code: 'decryption_failed'`.

---

## src/pcloud/client.js

### `new PCloudClient({ apiHost, auth?, authParam?, username?, password?, tfaSecret?, logger?, fetchImpl?, retryBaseDelayMs?, retries?, health? })`

**`_tokenParam`**: if `auth` is given it is an OAuth token → `access_token=`,
unless `authParam` (`PCLOUD_AUTH_PARAM`) says `auth`.
Otherwise the client logs in with user/password via `POST /login` and switches
to `auth=`. Credentials travel in the form-encoded body, never the query
string; they are never sent on later calls and are redacted from any transport
error. This is not cosmetic: sending an OAuth token as `auth` returns result
`2000`.

**Two-factor authentication.** A 2FA-enabled account answers `/login` with
result `2297` and a short-lived challenge `token`. `loginPassword()` then POSTs
`/tfa_login` with `token` and the 6-digit code, computed from `tfaSecret`
(`PCLOUD_TFA_SECRET`, base32 or `otpauth://` URI) via `src/pcloud/totp.js`. Without
a secret and without an explicit `code` it throws `pcloud_tfa_required`; a code
pCloud rejects is `pcloud_tfa_invalid` (result `2012`). The legacy
`userinfo?getauth=1` form answers a 2FA account with `1022` and accepts no code
— do not "fix" the login by going back to it.

`tfaSecret` is validated at startup (`loadConfig`) so a typo fails as
`invalid_config` rather than as a rejected code during the first upload.

`apiHost` may include a scheme (`http://…`), which is how tests point it at a
mock. `scheme` defaults to `https`. A non-loopback `http://` host is refused
unless `PCLOUD_ALLOW_INSECURE_HTTP` is set, because the pCloud token travels in
the query string. The download host returned by `getfilelink` must be a
`pcloud.com`/`pcloudcdn.com` host (or loopback against a loopback API host).

`retryBaseDelayMs` (default 500) makes retry tests deterministic.

### `call(method, params?, { auth?, retries?, timeoutMs?, redactParams? }) → Promise<payload>`

GETs `/{method}?{params}` and returns the parsed JSON when `result === 0`.

- Retries transport errors and the transient pCloud result classes: `4xxx`
  (server unwilling to process / rate limit), `5xxx` (server) and `19xx`
  (transient sync), backing off
  `min(base * 2^(n-1), 8000)` with equal jitter.
- **Never retries** `pcloud_auth_failed` or a `2xxx`/`3xxx` result — a rejected
  credential or an invalid operation only gets slower by retrying.
- Sends `redirect: 'manual'` and refuses any 3xx: the URL carries the token, so
  following a redirect would replay it to the redirect target. The same holds
  for `_postLogin` (password / 2FA code in the body), `uploadFile` (backup
  bytes in the body) and the OAuth `retryFetch` (client secret + code).
- Records success/failure on `health`.

### Thin wrappers

`userinfo()`, `getApiServer()`, `listFolder(folderid, {recursive, nofiles})`,
`createFolder`, `createFolderIfNotExists`, `deleteFolderRecursive`,
`deleteFile`, `stat`, `checksumFile`, `getFileLink`,
`listRevisions`.

### `uploadFile({ folderid, filename, body, size, mtime?, renameIfExists?, noPartial?, progressHash?, timeoutMs?, signal? })`

Multipart upload.

**`size` is mandatory.** Without it the method throws rather than sending a
chunked body, because the live endpoint answers those with HTTP 501 (the public
`uploadfile` page does not specify `Content-Length`; this is an observed
endpoint quirk). The computed `Content-Length` includes the multipart preamble,
file header and epilogue. `ctime` (unix seconds, requires `mtime`) is forwarded
when the caller passes it.

`noPartial` defaults to `true` and sends `nopartial=1`, so a connection that
drops mid-upload does not leave a truncated object under the backup name
(docs.pcloud.com/methods/file/uploadfile.html).

`timeoutMs` defaults to `0` (no timeout) — uploads may legitimately take a long
time. `signal` aborts an upload when the requesting client disconnects.

A rejected upload that is an upstream credential failure (`pcloud_auth_failed`)
also drops the cached token, so username/password can re-authenticate on the
next request — same as `call()`.

### `downloadFile(fileid, { headersTimeoutMs? }) → { stream, contentLength, url }`

Resolves a link, then GETs it. Returns a **web** `ReadableStream`; callers wrap it
with `Readable.fromWeb`.

`headersTimeoutMs` (default 120 s) aborts only the wait for response headers. It
deliberately does **not** bound the body: pCloud throttles per connection
(~10 MiB/s), so a 1 GiB object legitimately takes minutes to download and a
body-level deadline would abort a transfer that is working correctly.

### `ReadableStreamFrom(iterable) → ReadableStream` *(exported for tests)*

**The most important implementation detail in the repository.** Uses `pull()`,
not `start()`.

`start()` runs the generator to completion, enqueueing the entire body into the
stream's internal queue and ignoring backpressure — that buffers the whole upload
in RAM. `pull()` is only called when the consumer wants more data, so the source
is read at the rate the network absorbs it. Measured: 236 MiB vs 118 MiB peak for
a 201 MiB upload. `test/backpressure.test.js` exists solely to pin this.

`cancel()` calls `iterator.return()` so sources release file handles and temp
files.

---

## src/pcloud/oauth.js

### `authorizeUrl({ clientId, redirectUri?, responseType?, state? })`

Builds `https://my.pcloud.com/oauth2/authorize?...`. `responseType` defaults to
`'code'`.

### `runCodeFlow({ clientId, clientSecret, port?, host?, state?, timeoutMs?, apiHost?, onUrl? })`

Starts a temporary listener, prints the URL, waits for the redirect, exchanges
the code. Convenient on a workstation; useless on a remote server.

Returns `{ accessToken, uid, hostname, locationId }`. The listener closes on
**every** terminal path (success, error, timeout, state mismatch) and the timeout
timer is `unref()`'d.

### `runManualCodeFlow({ clientId, clientSecret, redirectUri?, state?, code?, prompt?, apiHost?, onUrl? })`

No listener at all. The user registers `http://localhost` as the app's redirect
URI, approves in their own browser, and pastes the resulting URL back.

`redirectUri` defaults to `'http://localhost'` — **exactly** that. The pCloud
authorize docs only require it to match the app registration; live pCloud
rejects `http://localhost/` (trailing slash) and `http://localhost:8080` (port)
for `login-manual`, so those are observed constraints, not documented ones.

**State handling:** state is only validated when *this invocation* produced the
URL. Passing `code` up front means there is no prior state to compare against, so
validation is skipped — otherwise `--code` could never work.

### `parseRedirectInput(input) → { code, state, hostname, locationId }`

Extremely forgiving, because the browser cannot load `http://localhost` on a
remote box and the user is left with whatever is in the address bar. Accepts:

- a full URL `http://localhost/?code=…&state=…`
- a bare query string `code=…&state=…`
- a bare code `AbC123`
- anything wrapped in quotes or whitespace

Surfaces `error=` responses and explains a missing `code` rather than failing
opaquely.

### `exchangeCode({ clientId, clientSecret, code, apiHost? })`

Calls `https://{apiHost}/oauth2_token` with `client_id`, `client_secret` and
`code` in the query string (a GET, matching what the live endpoint accepts).
`apiHost` is a *trusted*,
caller-supplied value (normally `config.apiHost`, from `PCLOUD_API_HOST`); it is
honoured verbatim apart from stripping a scheme. Anything that originates from
the OAuth redirect must be passed through `normaliseApiHost()` first, which
allows only `api.pcloud.com` and `eapi.pcloud.com` — that request carries
`client_secret`, so an unvalidated redirect host is an exfiltration path.

Returns the raw `oauth2_token` payload: `access_token`, `token_type`, `uid`
(per docs.pcloud.com/methods/oauth_2.0/oauth2_token.html). `hostname` and
`locationid` come from the authorize *redirect*, not from this response.

### `normaliseApiHost(hostname)` *(exported)*

Maps the redirect's `hostname` parameter onto the allowlist, falling back to
`api.pcloud.com`. Applied inside both flow functions when no `apiHost` was
supplied. Do not apply it to a trusted operator-configured host.

---

## src/store/backup-store.js

### `new BackupStore({ client, backupFolder, encryption, logger?, cache?, chunkSize?, folderCacheSize?, health? })`

`encryption` is `{ enabled, key, passphrase, scrypt }`. `key` is base64; when
present it wins over `passphrase`.

`_folderIds` is a bounded LRU (`folderCacheSize`, default 2048). A long-running
bridge must not keep one entry per folder it has ever touched.

### `upload({ name, body, size?, source?, note?, createdAt?, overwrite?, maxBytes?, onProgress? })`

The core write path.

- `name` is normalised; `/` creates folders.
- `size` is the **plaintext** size. Omit it and the store spools to a temp file
  first to learn it (correct, but needs disk equal to the backup).
- `overwrite: false` throws `conflict` when the name exists.
- `onProgress({ phase, bytes, total, elapsedMs })` is called as bytes are
  consumed. A **throwing** callback is swallowed — a broken progress reporter must
  never fail an upload.
- `maxBytes` aborts mid-stream with `payloadTooLarge`.

Returns `{ id, name, size, sha256, createdAt, encrypted, uploadedBytes, durationMs, replaced }`
where `sha256` is the **plaintext** digest.

### `list({ prefix?, recursive?, withMetadata? })`

Lists backups under the backup folder. With encryption enabled and
`withMetadata`, each entry is enriched from the decrypted container header
(`plaintextSize`, `sha256`, `createdAt`, `source`, `note`, `encryptedAt`). A
header that cannot be read yields `metadataError` on that entry instead of failing
the whole listing.

`recursive: false` with a nested `prefix` resolves that prefix folder and lists
its direct children. Sorted by name. Single-pass tree walk — the listing is not
duplicated in memory.

### `open(fileid, { signal? }?) → { stream, result?, metadata }`

Opens a backup for reading. In encrypted mode `stream` is already plaintext and
`result` is the settling promise. `metadata.size` is the plaintext size, resolved
via `readMetadata` (cached), so the HTTP layer can send `Content-Length`.
`signal` aborts the header wait and the response body (client disconnect).

`open`/`remove`/`verify`/`statBackup`/`listRevisions` first prove the fileid is
inside `backupFolder` (`_assertInBackupFolder`), so a token holder cannot reach
objects elsewhere in the pCloud account. Files outside the folder 404.

`readMetadata` fetches a 64 KiB header probe; when the header's metadata length
exceeds the probe (up to the 1 MiB writer limit) it fetches the exact remaining
header length.

### `verify(fileid, { signal? }?) → { id, ok, size, sha256, encrypted }`

Reads and decrypts the whole object. Success means every GCM tag validated and
the terminator's size and sha256 matched. For unencrypted objects it reports the
byte count and `sha256: null`. `signal` aborts a verification whose client has
disconnected; `open(fileid, { signal })` is used the same way by the download
handler.

### `remove(fileid)` / `ensureFolder(path)` / `rootFolderId()` / `folderForName(name)`

`ensureFolder` creates missing path segments via the idempotent
`createfolderifnotexists` and caches each resolved segment.

### `planRetention(policy, { prefix?, includeUnreadable?, directory? })` / `applyRetention(policy, { prefix?, dryRun?, includeUnreadable?, directory? })`

See [ARCHITECTURE.md#retention-model](ARCHITECTURE.md#retention-model).

`prefix` means "that directory and every subdirectory". `directory` (used by
post-upload pruning) narrows the policy to **one exact directory group**,
including the archive root (`''`). Without it a root-level prune used `prefix:
''` and applied the policy across every directory in the archive.

`includeUnreadable` also considers objects whose metadata could not be decrypted
(a corrupt or foreign object in the folder). Without it those are left in place,
because a backup that cannot be read is not automatically a backup that should
be deleted — it may be the only surviving copy, and the operator should decide
deliberately. The retention plan reports them separately as `unreadable[]`.

`planRetention` groups by directory, sorts newest-first, applies
`selectByPolicy`, and returns `{ policy, total, keep, remove[], unreadable[] }`
**without mutating anything**. Both `planRetention` and `applyRetention` refuse
a rule-less policy. `applyRetention` deletes in a bounded parallel
pool (`metadataConcurrency`), collecting `deleted[]` and `failed[]` so one
failure does not abort the run.

### `selectByPolicy(sortedNewestFirst, policy)` *(exported)*

Returns a `Set` of items to keep. Rules are a **union** — kept if any matches.
`keepDays` is measured from the newest backup, not from `Date.now()`: a schedule
that silently stopped producing backups for longer than the window would
otherwise make every remaining object look expired. The day/week/month buckets
take the newest item in each of the N most recent buckets.

### `itemTimestampMs(item)` *(exported)*

Parses the timestamp retention orders by. Handles ISO `createdAt`, pCloud HTTP-date
`modified` strings, and numeric unix seconds (some regions return numbers, for
which `Date.parse` is `NaN`; `0` is also no longer treated as 1970).

### `isoWeekKey(date)` *(exported)*

ISO-8601 week, e.g. `"2026-W48"`. Stable across year boundaries; there is a test
for exactly that.

---

## src/store/metadata-cache.js

### `new MetadataCache({ max? })`

LRU keyed by `fileid:hash`. Prevents re-downloading container headers on every
listing. `get`/`set`/`delete`/`clear`, plus a `size` getter for assertions.

`delete(fileid)` removes **all** hashes for that file. `max` defaults to 5000.

---

## src/http/server.js

### `createBridgeServer({ store, config, logger, health }) → http.Server`

Throws if `config.server.apiToken` is empty — an unauthenticated bridge would
expose every backup.

Behaviour worth knowing:

- **`/health` is public** and bypasses auth, so health checks work without a
  token. It answers `GET`/`HEAD` only, does not consume a concurrency slot, and
  omits the backup folder, API host, and internal error detail (use the
  authenticated `/api/v1/info`). A `/health` request from loopback or a private
  address (Docker `HEALTHCHECK`, local proxy, compose network) is logged at
  `debug` instead of `info`; a remote `/health` and every other route keep the
  `info` request log. See `isLocalOrPrivateAddress` in `src/util/net.js`.
- **Request logging** happens on response `finish`: `logger.info('request',
  { method, path, status, ms })`, except the local `/health` case above.
- **Concurrency cap**: over `BRIDGE_MAX_CONCURRENT_REQUESTS` returns `503` with
  `Retry-After: 1` rather than queueing.
- **Health status → HTTP code**: `ok`/`degraded` → 200, `error` → 503.
- A handler returning `null` means "I wrote the response myself".
- A handler returning `{ status, body }` sets the status code; any other object
  is sent as `200`.

`headersTimeout` 60 s, `keepAliveTimeout` 65 s. `requestTimeout` is `0` by
default (large uploads must not be cut off).

---

## src/http/router.js

### `Router` — `add/get/post/put/delete/match(method, pathname)`

Minimal path router with `:param` segments. `match` returns
`{ route, params }`, `null` when nothing matches the path, and throws a `405`
`AppError` when the path matches but the method does not.

### `buildRouter({ store, config, logger, startedAt, health })`

Registers every route. Handlers receive `{ req, res, url, params }`.

**Upload handler (`PUT`/`POST /api/v1/backups`)** reads `Content-Length` to size
the upload; when absent the store spools to a temp file. Supports `prune=true`
plus `keep*` query values, which run retention on the uploaded file's directory
and add a `pruned` block to the response.

**Download handler (`GET /api/v1/backups/:id`)** streams the plaintext itself and
returns `null`. It honours `drain` and aborts if the client disconnects, so a
vanished client cannot leak the reader.

### `mergePolicy(defaults, override)` *(exported)*

Merges a request policy over configured defaults, per field, validating each is a
non-negative integer. Defaults supply any field the request omits, which is why
`prune=true` works with only `BACKUP_KEEP_LAST` set.

---

## src/http/respond.js

### `readBody(req, { limit? })` / `readJson(req, { limit? })`

Buffered body read with a size cap (default 1 MiB). `readJson` returns `{}` for
an empty body, and rejects non-object JSON and arrays.

### `sendJson(res, status, payload, headers?)`

Serialises and sends. **Pretty-prints only under 64 KiB** so a large listing is
not serialised twice.

### `sendError(res, err, logger)`

Logs 5xx at error and 4xx at debug, then sends `AppError.toJSON()`. If headers
were already sent it destroys the response instead of writing a second body.

### `parseQuery(url)` / `queryBool(value, fallback?)`

Query parsing. `queryBool` accepts `1/true/yes/on`.

---

## src/http/auth.js

### `createAuth({ token, logger }) → (req) => void`

Constant-time bearer check using `timingSafeEqual` on equal-length padded
buffers. Accepts `Authorization: Bearer <t>` or `X-API-Token: <t>`. Throws
`unauthorized` (401). `token` may be a getter; the bridge re-reads it so a
rotated `BRIDGE_API_TOKEN` takes effect without a restart.

---

## src/env/

- **`src/env/crypto.js`** — `generateEnvKey()` → `{ privateKey, publicKey }`
  (X25519, base64url); `encryptEnvValue(plain, publicKey)` → `enc:v1:<b64url>`;
  `decryptEnvValue(token, privateKey)`; `deriveEnvPublicKey(privateKey)`;
  `isEncryptedEnvValue(value)`; `normaliseEnvPrivateKey/PublicKey`.
  Scheme is X25519 ECIES + HKDF-SHA256 + AES-256-GCM with a fresh ephemeral key
  and random nonce per value; the payload is `ephemeralPublic(32) ‖ nonce(12) ‖
  tag(16) ‖ ciphertext`, versioned by the `enc:v1:` prefix.
- **`src/env/parse.js`** — `parseDotEnv(text)` (unchanged contract, minus
  `__proto__`/`constructor`/`prototype`, which are dropped at the parse boundary;
  a malformed unclosed-quote line still yields its raw value),
  `parseEnvDocument(text)` / `serializeEnvDocument(doc)` / `rewriteEnvText(text,
  transform)` (line-preserving rewrite of assignment values), `parseEnvValue`,
  `formatEnvValue`, `isSafeEnvKey(name)`.
- **`src/env/vault.js`** — key resolution and file conversion:
  `resolveEnvKey({ envFile, env, keyFile })` (env vars → `--key-file` →
  `PCB_ENV_KEY_FILE` → `.env.key` → an inline `PCB_ENV_*` pair in the file),
  `createEnvKeyFile`, `readEnvKeyFile`,
  `writeEnvKeyFile`, `encryptEnvText`, `decryptEnvText`, `decryptEnvValues`,
  `listPlaintextKeys`, `hasEncryptedValues`. `PCB_ENV_*` key variables are never
  encrypted. A mismatched key pair throws `env_key_mismatch`.
- **`src/env/manager.js`** — `EnvManager({ path, env, watch, autoEncrypt,
  encryptPlaintext, keyFile, logger })`: `load()`, `reload()`, `onChange(fn)`,
  `startWatching()`, `setValue(key, value)`, `close()`. `applyEnvValues(merged,
  { env, managed, fixed })` implements the layering rules: real env vars win
  (a whitespace-only value counts as unset); managed values update on reload;
  keys removed from the file are unset. If a change listener throws, `reload()`
  restores the environment and its snapshots and rethrows — a rejected reload
  never leaves `process.env` half-applied.
  Encrypted values in the process environment are decrypted before the snapshot.
  Plaintext values are re-encrypted in place only when the file already contains
  encrypted values (or `encryptPlaintext` is set, as `serve`/`env watch` do) and
  both halves of the key are available, so a public-key-only setup never makes
  a file unreadable.
  Errors: `env_key_missing`, `env_key_invalid`, `env_key_mismatch`,
  `env_value_invalid`, `env_decrypt_failed`.

---

## src/util/

### `src/util/errors.js`

`AppError(message, { status, code, details, cause })` with a `toJSON()` that emits
`{ error: { code, message, details? } }`.

Helpers: `badRequest`, `unauthorized`, `forbidden`, `notFound`, `conflict`,
`payloadTooLarge`, `upstreamError`, `notImplemented`.

`fromPCloud(payload, method)` maps pCloud result codes. **`1000`, `2000`, `2094`
and `2095` all mean the upstream credential was rejected** → `pcloud_auth_failed`,
status 502, not retried (`1000` carries a "no credential accepted" hint rather
than claiming the token expired). Others: `2003`→403, `2005`/`2009`→404,
`2004`→409, `2008`→507, `4xxx`→429, `6xxx`/`7xxx`→400 (legitimate non-error /
user-condition answers per docs.pcloud.com/errors, never retried),
`1xxx`/`2xxx`→400, `3xxx`→502.

### `src/util/health.js`

`HealthMonitor` — see [ARCHITECTURE.md#health-model](ARCHITECTURE.md#health-model).
Feed it with `recordSuccess(method)` / `recordFailure(err, method)`; bracket
transfers with `beginTransfer(kind)` / `endTransfer(kind, ok)`. Read with
`evaluate() → { status, reasons }` or `snapshot()` for the full payload.

`transfer` counters never go negative (`Math.max(0, …)`) because a failure and a
cleanup can both fire.

### `src/util/progress.js`

`createProgressReporter({ stream?, intervalMs? }) → { onProgress, done, enabled }`.
TTY-only, throttled (200 ms default), redraws one line on stderr and clears it in
`done()`. `formatDuration(seconds)` renders `45s`, `2m05s`, `1h30m`, or `--`.

### `src/util/bytes.js`

`formatBytes(n)` → `1.50 MiB`. `normaliseName(name)` → rejects `..` segments, NUL
bytes, empty names and names over 900 bytes; strips leading slashes, trims
trailing dots/spaces per segment and collapses `//`.

`src/util/text.js` — `trimTrailingSlashes`, `trimTrailingDotsAndSpaces`,
`trimTrailingEquals`: O(n) reverse scans used instead of anchored `/+$`-style
regexes, which backtrack quadratically on long unmatched inputs.

---

## Runtime configuration reload

`createApp()` now returns `applyConfig(nextConfig)`. `serve` installs an
`EnvManager` change listener that calls `loadConfig(process.env)`, then
`applyConfig()`; that pushes the new values into `PCloudClient.updateConfig`,
`BackupStore.updateConfig`, `HealthMonitor.updateConfig`, `Logger.updateConfig`,
and the auth getter (`BRIDGE_API_TOKEN` is read per request), and the server
reads the concurrency cap per request. A reload that fails validation throws;
`EnvManager.reload()` rolls the environment back and the previous configuration
stays active.

`BackupStore.updateConfig` drops the metadata cache and parent-folder map when
the backup folder or encryption key changes, so cached headers from the previous
key are not reused.

### `src/util/log.js`

`createLogger({ level, format, stream? })` — `text` or `json` lines, with
`child(base)` for component tags. `silentLogger` for tests.

---

## bin/pcloud-backup.js

Not importable — it is a script. Documented here so agents know what exists.

Commands: `serve`, `info`, `check`, `list`, `upload`, `download`, `delete`,
`verify`, `revisions`, `retention`, `keygen`, `login`, `login-manual`,
`login-password`, `token`, `env <subcommand>`, `help`.

`env` subcommands: `keygen`, `encrypt [--in-place]`, `decrypt [--in-place]`,
`show`, `status`, `export-key [--out PATH] [--public]`, `import-key`,
`export [--decrypted]`, `watch`.

Global flags: `--json`, `--env <path>`, `--key-file <path>`, `--no-progress`,
`--verbose`.

**Order of operations in `main()`** matters:

1. `keygen` and `help` return **before** `.env` loading and config validation, so
   they work on a bare machine.
2. `.env` is loaded (real env vars win).
3. `loadConfig(..., { requireCredentials: !(login|login-manual|login-password) })`.
4. `serve` starts listening and installs SIGINT/SIGTERM handlers.
5. Everything else builds the app and switches on the command.

`out(flags, payload, humanText)` is the `--json` switch — use it for every
command so machine-readable output stays consistent.

`num(value, fallback)` parses a numeric flag, treating a bare `--flag` (parsed as
`true`) as "not supplied" and falling back to the config default.
