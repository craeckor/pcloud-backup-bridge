# pCloud Backup Bridge

A small, dependency-free Node.js service that sits between your backup servers and
[pCloud](https://www.pcloud.com). It speaks plain HTTP + JSON, stores backups in a
single pCloud folder, and encrypts everything client-side before it leaves your
machine.

- **HTTP/JSON API** — upload, list, download, verify, delete, retention.
- **Client-side encryption** — AES-256-GCM, chunked, authenticated, with a
  Cryptomator-style container format. pCloud only ever sees ciphertext.
- **Runs anywhere** — Linux (Debian, Ubuntu, Alpine, …), Windows, macOS, Docker.
  No native modules, no build step, Node 18+ only.
- **Retention policies** — keep last N, keep N days, daily/weekly/monthly buckets.
- **CLI included** — the same operations from a shell or a cron job.

> **Contributing or working on this with an AI agent?** Start with
> [AGENTS.md](AGENTS.md), then [docs/](docs/README.md). This README documents
> behaviour for operators; `docs/` documents implementation and rationale.

---

## Quick start

```bash
# 1. Install (no dependencies to fetch)
git clone <this repo> pcloud-backup && cd pcloud-backup

# 2. Generate an encryption key
node bin/pcloud-backup.js keygen
# PCLOUD_ENCRYPTION_KEY=Q2xhdWRl...

# 3. Configure
cp .env.example .env
$EDITOR .env

# 4. Verify connectivity
node bin/pcloud-backup.js check

# 5. Run the bridge
node bin/pcloud-backup.js serve
```

### Configuration sources

The CLI reads a **`.env` file from the working directory** automatically, so you
do not need to `export` anything or use `dotenv`. Precedence, highest first:

1. Real environment variables (`PCLOUD_AUTH=... node bin/pcloud-backup.js ...`)
2. The file passed with `--env <path>` (or `PCB_ENV_FILE`, when `--env` is not given)
3. `./.env` in the working directory
4. Built-in defaults

A missing `.env` is not an error. The parser handles `KEY=value`,
`export KEY=value`, `#` comments, blank lines, and single- or double-quoted
values (double quotes understand `\n`, `\r`, `\t`, `\\`).

> **Values containing `$` must be single-quoted** when the file is consumed by
> Docker Compose (`env_file:`) or a shell. Compose expands `$VAR` / `$$` inside
> unquoted and double-quoted values, so `PCLOUD_PASSWORD=ab$cd` silently loses
> `$cd` and prints `WARN The "cd" variable is not set`. Single quotes are
> literal everywhere (Compose, Node's `--env-file`, and this parser);
> `env decrypt` emits them automatically.

> **Run commands from the project root.** `.env` is resolved relative to the
> current working directory, not to the script. If you run
> `node /opt/pcloud-backup/bin/pcloud-backup.js` from `/root`, the file at
> `/opt/pcloud-backup/.env` will not be found. Either `cd` into the project
> first, or pass `--env /opt/pcloud-backup/.env`.

### Encrypted `.env` values

The `.env` file holds every credential, so it can itself be encrypted
(dotenvx-style, no dependency). Values are encrypted individually and look like
`PCLOUD_AUTH=enc:v1:…` — printable ASCII, readable in any editor, but useless
without the key. The scheme is X25519 + HKDF-SHA256 + AES-256-GCM with a fresh
ephemeral key and random nonce per value.

```bash
pcloud-backup env keygen                # creates .env.key (private + public key)
pcloud-backup env encrypt --in-place    # encrypts every plaintext value in .env
pcloud-backup env status                # which values are encrypted, which are not
pcloud-backup env show                  # print decrypted KEY=value pairs (key vars redacted)
pcloud-backup env decrypt               # print a decrypted copy to stdout
pcloud-backup env export-key --out key.txt        # export the private key (back it up!)
pcloud-backup env export-key --public             # only the public key
pcloud-backup env import-key --private-key '...'  # install a key on another machine (needs --force to replace)
pcloud-backup env export --decrypted              # print the decrypted env file
```

`env encrypt --in-place` refuses to mint a new key when the file already holds
`enc:v1:` values and the matching key is missing — that would leave the old
values undecryptable. Restore the key, or pass `--force` to accept it.

> **Concurrent editors.** The bridge (`serve` watcher, `env encrypt`/`decrypt
> --in-place`) and the dashboard CLI (`ui/bin/pcloud-ui.js env ...`) can write
> the same `.env` file. Every read-modify-write takes a shared advisory lock
> (`<envfile>.lock`, atomic create) so the two processes serialise instead of
> overwriting each other's encryption or edits. A lock left by a crashed
> process is reclaimed (immediate when the hostname and dead pid match, after
> 30 s for another container).

- The **private key** lives in `.env.key` next to the `.env` (or in
  `PCB_ENV_PRIVATE_KEY`, or at `PCB_ENV_KEY_FILE`, or in `--key-file`). Keep it
  out of git — it is already ignored — and back it up separately. Without it the
  encrypted values cannot be recovered.
- On startup, values are decrypted automatically; encrypted values passed in the
  real environment (for example by systemd `EnvironmentFile=`) are decrypted
  too. Docker does not use `env_file:` — it mounts the config directory instead,
  see [Docker](#docker).
- `serve` **watches** the env file and converts plaintext entries to encrypted
  ones automatically, both on startup and when the file changes, as long as a
  key is available (from `env keygen`, `PCB_ENV_PRIVATE_KEY` or `--key-file`).
  With no key configured the file is left untouched and a warning is logged.
  An edited value takes effect immediately without a restart. Invalid edits are
  logged and rolled back completely — the environment, the previous
  configuration and the watcher state all stay as they were.
- Real environment variables still win over the file, at startup and on reload.
- `pcloud-backup env watch` watches a file without running the bridge; `serve`
  does this automatically.

---

## Getting a pCloud token

You need a bearer token (or username/password). The token is the recommended
option because it is separate from your password (and pCloud can revoke a token
independently in the web UI; note OAuth tokens cannot be revoked via the API, see
[Revoking a token](#revoking-a-token)).

### Option A — OAuth code flow with a local listener (default)

Register an app at <https://docs.pcloud.com/my_apps/>, then put the app
credentials in `.env`:

```bash
PCLOUD_APP_KEY=your_client_id
PCLOUD_APP_SECRET=your_client_secret
```

and run:

```bash
node bin/pcloud-backup.js login
```

`login` is the one command that does **not** require `PCLOUD_AUTH` — it exists to
obtain it. It starts a local redirect listener on `127.0.0.1:53682`, prints an
authorization URL, and prints the resulting `PCLOUD_AUTH`, `PCLOUD_API_HOST` and
`PCLOUD_LOCATION` values when you approve the app.

The redirect URI in the app console must match the one this command sends
(`http://127.0.0.1:53682/callback` for the default host/port; pCloud rejects a
`redirect_uri` that is not registered). It only works when the browser and the
CLI are on the same machine. If pCloud's console refuses a port/path, use
Option A2 (`login-manual`) instead — `http://localhost` is the URI verified to
be accepted there.

### Option A2 — OAuth code flow without a listener (remote servers)

Use this over SSH, in a container, or on any headless box. **Nothing is bound
locally** — no port is allocated and no server is started.

1. In the pCloud app console, set the redirect URI to exactly:

   ```
   http://localhost
   ```

   (no trailing slash, no port — live-verified; the pCloud docs only require
   the URI to match the app registration)

2. Run:

   ```bash
   node bin/pcloud-backup.js login-manual
   ```

3. Open the printed URL in **your own** browser and approve the app.

4. The browser will try to open `http://localhost` and fail to load it. That is
   expected. Copy the **full URL from the address bar** — it looks like:

   ```
   http://localhost/?code=gSFDZ...&locationid=2&hostname=eapi.pcloud.com&state=...
   ```

5. Paste it at the `Redirect URL or code:` prompt.

The CLI extracts the code, verifies the `state` matches the URL it printed,
exchanges the code for a token, and prints your `PCLOUD_AUTH`.

You can also skip the prompt entirely:

```bash
node bin/pcloud-backup.js login-manual --code 'http://localhost/?code=...&state=...'
```

The parser is forgiving — it accepts a full URL, a bare query string
(`code=...&state=...`), or just the code itself. Surrounding quotes and
whitespace are stripped, so a sloppy terminal paste still works.

> **Why the state check matters.** `login-manual` generates a random `state` and
> embeds it in the URL it prints. When you paste the redirect URL back, the
> state must match, which proves the code came from *this* login attempt and not
> from a stale tab or a different session. When you pass `--code` directly there
> is no prior state to compare against, so the check is skipped — the code is
> short-lived and exchanged exactly once.

> **Which method should I use?** `login` on a workstation, `login-manual` on a
> server. They are separate commands; `login` remains the default.

> **No redirect URI registered?** The pCloud docs say `redirect_uri` is optional
> for the code flow (the code is then displayed to the user) and mandatory for
> the token flow; the CLI commands always send a `redirect_uri`, so register
> one for them. If you would rather not register one, use the pCloud web flow
> manually: open
> `https://my.pcloud.com/oauth2/authorize?client_id=YOUR_CLIENT_ID&response_type=code`,
> approve the app, then exchange the displayed code:
>
> ```bash
> curl "https://eapi.pcloud.com/oauth2_token?client_id=$PCLOUD_APP_KEY&client_secret=$PCLOUD_APP_SECRET&code=THE_CODE"
> ```
>
> The response contains `access_token`, which is your `PCLOUD_AUTH`.

### Option B — token from the pCloud web UI

Open the authorize URL manually with `response_type=token`. The docs make
`redirect_uri` mandatory for the token flow, so register one (for example
`http://localhost`) and include it:

```
https://my.pcloud.com/oauth2/authorize?client_id=YOUR_CLIENT_ID&response_type=token&redirect_uri=http://localhost
```

After approving, the token is in the URL fragment (`#access_token=...`).

> **Token parameter.** OAuth2 tokens must be sent as `access_token=`, not
> `auth=`. The bridge handles this automatically: a token supplied via
> `PCLOUD_AUTH` is sent as `access_token`, while a session token obtained from
> `/login` (username/password login, with or without 2FA) is sent as `auth`.
> Sending an OAuth token as `auth` fails with `2000 Log in failed`.
>
> If you pasted a session token (from `login-password` or the web UI) into
> `PCLOUD_AUTH`, set `PCLOUD_AUTH_PARAM=auth` so it is sent in the parameter it
> was issued for. `login-password` prints that line for you. Without the
> setting the default is unchanged: `access_token` when `PCLOUD_AUTH` is set,
> `auth` when the bridge logs in with username/password.

---

## Token lifetime and renewal

**pCloud has no refresh tokens.** There is no `refresh_token`, no
`grant_type=refresh_token`, and no `offline_access` scope anywhere in the API —
verified against the docs for `authorize`, `oauth2_token`, `authentication`,
`global_parameters`, `listtokens` and `logout`. If a token stops working, run
the authorization flow again.

### How long a token lasts

pCloud documents two token kinds with different lifetimes:

- **OAuth `access_token`** (from `login` / `login-manual`): the official OAuth
  2.0 page says "With the current implementation the access tokens given from
  pCloud API **do not expire**." In practice an access token can still be
  revoked or rejected by pCloud (for example result `2094`/`2095`), in which
  case re-authorize.
- **Session `auth` token** (from `login-password`, i.e. `/login` + `/tfa_login`):
  the `authexpire` / `authinactiveexpire` parameters apply.

| Clock (session tokens) | Default | Maximum | Reset by |
| --- | --- | --- | --- |
| Absolute lifetime | **365 days** | 730 days | never |
| Inactive expiry | **31 days** | 62 days | **every API call** |

These expiry values are live-verified behaviour for session tokens, not a
documented guarantee. The inactive clock is the one that matters in practice: a
bridge that calls pCloud regularly resets it on every request, so it never
fires. A bridge that sits completely idle for 31 days will find its token dead.

### What this means for you

- **A permanently running bridge does not need re-login.** As long as it makes
  at least one API call every 31 days, only the absolute limit applies.
- **Plan for one re-authorization per year** if you use a session token. Put a
  calendar reminder in, or watch for the error below.
- **You cannot extend the lifetime of an existing token.** `authexpire` only
  applies when a token is *created*; the OAuth `oauth2_token` response does not
  accept it and returns no `expires_in`.
- **Expiry dates are not readable for OAuth tokens.** `listtokens` returns
  `created`, `expires` and `expires_inactive` for legacy `auth` tokens; an
  OAuth bearer token has been observed to get `1000 Log in required`.
  `pcloud-backup token` reports the actual result rather than guessing.

### When the token expires

The bridge fails fast with a distinct, actionable error instead of a generic
401 that looks like a bad `BRIDGE_API_TOKEN`:

```
error: pCloud rejected the configured credential (Invalid 'access_token' provided.).
The PCLOUD_AUTH token has expired or been revoked; obtain a new one with
`pcloud-backup login` and restart the bridge.
{ "method": "userinfo", "result": 2094, "upstream": true }
```

Auth failures are never retried — retrying an expired token only burns rate
limit and delays the error.

### Revoking a token

**You cannot revoke an OAuth bearer token through the API.** `logout` returns
`result: 0` but `auth_deleted: false`, and the token keeps working — verified
against the live API with both `access_token=` and `auth=`. `logout` only
invalidates legacy `getauth` tokens.

To actually revoke access, use the pCloud web UI: **Settings → Security →
Authorized apps** (or delete the app in the app console, which invalidates every
token it ever issued). If a token leaks, that is the only remedy — rotating
`PCLOUD_APP_SECRET` does **not** invalidate already-issued tokens.

### Renewing

```bash
node bin/pcloud-backup.js login          # workstation, local listener
node bin/pcloud-backup.js login-manual   # remote server, paste the URL
# update your env / .env, then restart the service
```

Because the token is read from the environment at startup, renewal requires a
restart. On systemd: `systemctl restart pcloud-backup`. On Docker:
`docker compose up -d --force-recreate`.

### Checking token status

```bash
node bin/pcloud-backup.js token
```

Prints the account, token type, the two expiry clocks, and any token metadata
pCloud is willing to disclose.

### Option C — username and password

```bash
PCLOUD_USERNAME=you@example.com
PCLOUD_PASSWORD=...
```

The bridge logs in once and caches the token in memory. Only use this over TLS.
The login parameters are POSTed in a form-encoded body (never the query string).
A returned token is a session token and is sent as `auth=`.

> **About `/login` and `/tfa_login`.** Neither method appears in the public
> documentation at <https://docs.pcloud.com> (the documented way to get an
> `auth` token is `userinfo?getauth=1` with the global `username`/`password`
> parameters). Both endpoints in the flow below are *live-verified* against the
> real API, including on 2FA accounts, where the documented `getauth=1` form
> does not work. Treat them as stable-in-practice private endpoints rather than
> documented contract.

#### Accounts with two-factor authentication

pCloud answers a 2FA-enabled account with result `2297` and a short-lived
challenge `token`; the password-only `userinfo?getauth=1` form answers `1022
Please provide 'code'` and does **not** accept a code. The working exchange is:

```
POST /login    username=...&password=...        -> { result: 2297, tfatype: 2, token: ... }
POST /tfa_login token=...&code=123456           -> { result: 0, auth: ... }
```

Set `PCLOUD_TFA_SECRET` to the account's TOTP secret — either the bare base32
secret or the whole `otpauth://totp/...?secret=...` URI from the authenticator
QR code. The bridge computes the 6-digit code (RFC 6238, HMAC-SHA1, 30 s) for
each login; the secret is validated at startup so a typo fails immediately.
Without the secret, a 2FA account fails with `pcloud_tfa_required` explaining
exactly what to set — it does not hang.

```bash
PCLOUD_TFA_SECRET=otpauth://totp/you@example.com?secret=BASE32SECRET&issuer=pCloud
# or just the secret:
PCLOUD_TFA_SECRET=BASE32SECRET
```

To mint a token once without leaving the secret in the environment:

```bash
node bin/pcloud-backup.js login-password --code 123456 --trust-device
# prints PCLOUD_AUTH=..., PCLOUD_AUTH_PARAM=auth, PCLOUD_API_HOST=..., PCLOUD_LOCATION=...
```

`--code` overrides `PCLOUD_TFA_SECRET`; `--trust-device` asks pCloud to remember
the device and skip the code next time. The printed `PCLOUD_AUTH` is a session
token: it is sent as `auth=` and, unlike an OAuth bearer token, `pcloud-backup
token` can list its expiry dates through `listtokens`.

> **Data centre matters.** US accounts use `api.pcloud.com`, EU accounts use
> `eapi.pcloud.com`. Set `PCLOUD_LOCATION=us|eu` or `PCLOUD_API_HOST` explicitly.
> Using the wrong host returns `2000 Log in failed`.

---

## Configuration

Everything is environment variables. See [`.env.example`](.env.example) for the
full list.

| Variable | Default | Purpose |
| --- | --- | --- |
| `PCLOUD_AUTH` | — | Bearer or session token (recommended) |
| `PCLOUD_AUTH_PARAM` | derived | `access_token` or `auth`; default `access_token` when `PCLOUD_AUTH` is set, else `auth` |
| `PCB_ENV_PRIVATE_KEY` / `PCB_ENV_PUBLIC_KEY` | — | Key pair for decrypting/encrypting `enc:v1:` env values (otherwise `.env.key`) |
| `PCB_ENV_KEY_FILE` | `.env.key` | Path to the env encryption key file |
| `PCB_ENV_FILE` | — | Env file to load when `--env` is not given (`--env` wins) |
| `PCLOUD_USERNAME` / `PCLOUD_PASSWORD` | — | Alternative login |
| `PCLOUD_TFA_SECRET` | — | TOTP secret (base32 or `otpauth://` URI) for 2FA accounts |
| `PCLOUD_LOCATION` | `us` | `us` or `eu` |
| `PCLOUD_API_HOST` | derived | Explicit API host |
| `PCLOUD_BACKUP_FOLDER` | `/Backups` | Root folder for all backups (whitespace-only is treated as unset) |
| `PCLOUD_ENCRYPTION_KEY` | — | Base64 32-byte AES key |
| `PCLOUD_ENCRYPTION_PASSPHRASE` | — | Alternative to a raw key |
| `PCLOUD_ENCRYPTION_ENABLED` | auto | `false` disables encryption |
| `BRIDGE_HOST` | `127.0.0.1` | Listen address |
| `BRIDGE_PORT` | `8787` | Listen port |
| `BRIDGE_API_TOKEN` | **required for `serve`** | Bearer token clients must present |
| `BRIDGE_MAX_CONCURRENT_REQUESTS` | `32` | In-flight request cap (excess gets `503`), max `4096` |
| `BRIDGE_UPLOAD_STALL_TIMEOUT_MS` | `120000` | Abort an upload that sends no bytes for this long; `0` disables |
| `BRIDGE_REQUEST_TIMEOUT_MS` | `0` | Whole-request deadline *including the body*; leave `0` for large uploads |
| `BRIDGE_MAX_UPLOAD_BYTES` | `0` | Upload size ceiling; `0` is unlimited (see below) |
| `BRIDGE_HEALTH_STALE_MS` | `900000` | Calls failing for this long ⇒ `degraded` (an idle bridge stays `ok`), max 24 h |
| `PCLOUD_METADATA_CACHE_ENTRIES` | `5000` | Decrypted header cache size, max `1000000` |
| `PCLOUD_FOLDER_CACHE_ENTRIES` | `2048` | Folder-id cache size, max `1000000` |
| `PCLOUD_UPLOAD_CHUNK_SIZE` | `8388608` | Cipher chunk size, 64 KiB–64 MiB |
| `PCLOUD_METADATA_CONCURRENCY` | `8` | Parallel pCloud calls during listing and retention, 1–64 |
| `PCLOUD_UPLOAD_RETRIES` | `3` | Retries for a transient pCloud API-call failure (listing, stat, delete, …), 0–20; a backup upload is not retried automatically because a replay would need the whole body again |
| `BACKUP_KEEP_LAST` | `0` | Retention default |
| `BACKUP_KEEP_DAYS` | `0` | Retention default |
| `BACKUP_KEEP_DAILY` | `0` | Retention default |
| `BACKUP_KEEP_WEEKLY` | `0` | Retention default |
| `BACKUP_KEEP_MONTHLY` | `0` | Retention default |

Out-of-range values are rejected at startup with an `invalid_config` error rather
than being clamped, because several of them (scrypt cost, chunk size, cache
sizes, concurrency) directly determine peak memory.

Encryption turns on automatically when a key or passphrase is present. The
`serve` command refuses to start without `BRIDGE_API_TOKEN`, because it exposes
your backups. Local CLI commands (`list`, `upload`, `download`, ...) do not
require it.

### Uploads that stall, and upload size

A large upload is bounded by *progress*, not by a clock. `BRIDGE_REQUEST_TIMEOUT_MS`
stays `0` because it covers the whole request including the body, so any fixed
value would kill a legitimately slow multi-GB transfer. Instead
`BRIDGE_UPLOAD_STALL_TIMEOUT_MS` (default 2 minutes) aborts an upload whose client
stops sending bytes. A slow but moving upload is never killed; a dead socket
cannot occupy a concurrency slot forever.

`BRIDGE_MAX_UPLOAD_BYTES=0` means no ceiling on a *declared* size. An unrecognised
size is spooled to a temp file (never buffered in RAM) and is still bounded by
the default spool ceiling of 16 GiB, so one client cannot fill the temp
filesystem before the first byte reaches pCloud. If the bridge is reachable by
anything you do not fully trust, set an explicit `BRIDGE_MAX_UPLOAD_BYTES`
ceiling.

Spool directories left behind by a `SIGKILL` or a power cut are removed
automatically the next time `serve` starts (any `pcb-upload-*` directory older
than six hours).

---

## HTTP API

All endpoints except `/health` require:

```
Authorization: Bearer <BRIDGE_API_TOKEN>
```

`X-API-Token: <token>` is accepted as well. Responses are JSON; errors look like:

```json
{ "error": { "code": "not_found", "message": "Backup 123 not found" } }
```

### `GET /health`

Public liveness **and readiness** probe. It reflects real upstream state rather
than returning a hardcoded `ok`. Only `GET`/`HEAD` are answered, and it does
not consume a concurrency slot, so it stays reachable when the bridge is busy.

`/health` probes from loopback or a private network (Docker's `HEALTHCHECK`,
a local reverse proxy, another container on the compose network) are logged at
`debug` level instead of `info`, so they do not flood the request log. Every
other request — and `/health` from a public address — still logs at `info`.

```json
{
  "status": "ok",
  "reasons": [],
  "uptimeSeconds": 42,
  "upstream": {
    "lastSuccessAt": "2026-11-28T18:37:53.918Z",
    "consecutiveFailures": 0,
    "totalCalls": 128,
    "totalFailures": 0,
    "authFailed": false,
    "lastError": null
  },
  "transfers": {
    "uploadsActive": 0,
    "downloadsActive": 0,
    "uploadsFailed": 0,
    "downloadsFailed": 0
  },
  "encryption": true
}
```

Because this endpoint is unauthenticated, it does not expose the configured
backup folder, API host, or internal error details; `upstream.lastError` carries
only its timestamp and code, never the free-form message. Use the authenticated
`GET /api/v1/info` for the configuration.

| `status` | HTTP | Meaning |
| --- | --- | --- |
| `ok` | `200` | Last upstream call succeeded and was recent |
| `degraded` | `200` | Recent failures, or no successful call within `BRIDGE_HEALTH_STALE_MS` |
| `error` | `503` | pCloud rejected the credential — nothing works until it is fixed |

`reasons` is a human-readable list explaining a non-`ok` status.

**Why `degraded` is still 200:** a transient network blip should not make Docker
restart-loop the container. Only a rejected credential — which no amount of
restarting will fix — returns `503`.

The status is derived from real traffic, not from polling pCloud on every probe:
every API call records success or failure, so the endpoint is free to call and
reflects what the bridge is actually experiencing. A bridge that has made no
successful call for `BRIDGE_HEALTH_STALE_MS` (default 15 minutes) reports
`degraded`, which catches a silently wedged process.

Example failure:

```json
{
  "status": "error",
  "reasons": ["pCloud rejected the configured credential (token expired or revoked)"],
  "upstream": {
    "authFailed": true,
    "lastError": {
      "at": "2026-11-28T18:37:53.918Z",
      "code": "pcloud_auth_failed"
    }
  }
}
```

The bundled `Dockerfile` `HEALTHCHECK` and the compose `healthcheck` both probe
this endpoint, so an expired token surfaces as an unhealthy container instead of
a service that looks fine while every backup silently fails. A `/health` response
with `status: "degraded"` still returns HTTP `200`; a hard failure returns `503`.

### `GET /api/v1/info`

Account quota plus the bridge's effective configuration.

### `GET /api/v1/backups`

| Query | Default | Meaning |
| --- | --- | --- |
| `prefix` | — | Only backups under this logical path |
| `recursive` | `true` | Walk sub folders (`false` with a nested `prefix` lists that folder's direct children) |
| `metadata` | `true` | Decrypt container headers |

```json
{
  "count": 1,
  "backups": [
    {
      "id": 1729212,
      "name": "db/nightly.sql.gz",
      "size": 10550,
      "encryptedSize": 10550,
      "plaintextSize": 8192,
      "sha256": "9f2c…",
      "createdAt": "2026-11-28T02:00:00.000Z",
      "source": "db-01",
      "note": "nightly",
      "encrypted": true
    }
  ]
}
```

### `PUT /api/v1/backups?name=db/nightly.sql.gz`

Upload a backup. The request body is the raw file (streamed, never buffered).

| Query / header | Meaning |
| --- | --- |
| `name` / `X-Backup-Name` | Logical name; `/` creates sub folders |
| `source` / `X-Backup-Source` | Free-form origin label |
| `note` / `X-Backup-Note` | Free-form note |
| `createdAt` / `X-Backup-Created-At` | ISO timestamp used for retention |
| `overwrite` | `false` rejects an existing name (default `true`) |
| `prune` | `true` runs retention on the uploaded file's directory after upload |
| `keepLast` `keepDays` `keepDaily` `keepWeekly` `keepMonthly` | Policy for `prune`; falls back to the configured defaults |

```bash
curl -X PUT \
  -H "Authorization: Bearer $BRIDGE_API_TOKEN" \
  --data-binary @nightly.sql.gz \
  "http://127.0.0.1:8787/api/v1/backups?name=db/nightly-2026-11-28.sql.gz&source=db-01"
```

Returns `201` with `{ id, name, size, sha256, createdAt, encrypted, replaced }`.

With `prune=true` the response also carries what was removed:

```json
{
  "id": 114165575163,
  "name": "db/nightly-2026-11-28.sql.gz",
  "pruned": {
    "directory": "db",
    "deleted": [{ "id": 114165575101, "name": "db/nightly-2026-11-21.sql.gz" }],
    "failed": [],
    "keep": 7
  }
}
```

`prune=true` without any `keep*` value (query or configured default) is a `400`
— it would otherwise delete every other backup in the directory.

> **Send a `Content-Length`.** The live upload endpoint answers chunked uploads
> with HTTP 501 (the public `uploadfile` page does not specify
> `Content-Length`; the live endpoint requires an exact one — observed), so the
> exact body size is needed before streaming starts. `curl --data-binary @file`
> and any client that sets `Content-Length` work. If the size is unknown
> (chunked request body), the bridge spools the plaintext to a temp file first
> to learn the size, then uploads — correct, but it needs disk space equal to
> the backup.

### `GET /api/v1/backups/:id`

Download and decrypt. The response is the original bytes with
`Content-Type: application/octet-stream`.

```bash
curl -H "Authorization: Bearer $BRIDGE_API_TOKEN" \
  -o restored.sql.gz http://127.0.0.1:8787/api/v1/backups/1729212
```

### `GET /api/v1/backups/:id/meta`

Metadata only, including the decrypted container header.

### `DELETE /api/v1/backups/:id`

Deletes the object (pCloud keeps a revision for a while).

### `POST /api/v1/backups/:id/verify`

Streams the object, decrypts it, and compares the stored SHA-256.

```json
{ "id": 1729212, "ok": true, "size": 8192, "sha256": "9f2c…" }
```

### `GET /api/v1/backups/:id/revisions`

Lists pCloud's own revisions for the object.

### `GET /api/v1/folders`

The folder tree under `PCLOUD_BACKUP_FOLDER`.

### `POST /api/v1/retention/plan` and `/apply`

```json
{
  "policy": { "keepLast": 7, "keepDaily": 14, "keepWeekly": 8, "keepMonthly": 12 },
  "prefix": "db",
  "dryRun": true
}
```

`plan` never deletes. `apply` deletes unless `dryRun` is `true`. Retention is
evaluated **per directory**, so `db/` and `web/` never evict each other.

---

## Retention

Retention is a **separate step**. Uploading a file never deletes anything — the
8th upload leaves 8 objects on pCloud until you run retention. This is
deliberate: an upload that silently deletes data is a footgun, and it would make
`--dry-run` meaningless.

### Names must differ for retention to do anything

pCloud identifies files by name within a folder. Uploading to the same name
**overwrites** the existing object (pCloud keeps a revision, not a second file):

```
upload --name db/nightly.sql.gz   → 1 object
upload --name db/nightly.sql.gz   → still 1 object (overwritten)
upload --name db/nightly.sql.gz   → still 1 object (overwritten)
```

There is nothing to retain. To build a history, put the date in the name:

```
upload --name db/nightly-2026-11-28.sql.gz
upload --name db/nightly-2026-11-29.sql.gz
```

### Applying a policy

```bash
# what would happen?
node bin/pcloud-backup.js retention --keep-last 7 --dry-run

# do it
node bin/pcloud-backup.js retention --keep-last 7
```

With 9 dated objects and `--keep-last 7`, the two oldest are deleted and 7
remain. `keepLast`, `keepDays`, `keepDaily`, `keepWeekly` and `keepMonthly` are
a **union** — an object is kept if *any* rule matches it, so
`--keep-last 7 --keep-monthly 12` keeps the 7 newest plus the newest of each of
the last 12 months.

### Prune right after uploading

`upload --prune` runs retention on the uploaded file's own directory as part of
the same command, which is what most cron jobs want:

```bash
node bin/pcloud-backup.js upload /var/backups/nightly.sql.gz \
  --name "db/nightly-$(date +%F).sql.gz" --prune --keep-last 7
```

`--prune` requires at least one `--keep-*` value (otherwise it would delete
everything) and only ever touches the directory of the file just uploaded.

### Where the policy comes from

`--prune` and `prune=true` both resolve the policy the same way, so you can set
it once in `.env` and never repeat it on the command line:

| Priority | Source |
| --- | --- |
| 1 | `--keep-last` / `--keep-days` / … on the command line |
| 2 | `keepLast` / `keepDays` / … in the request body or query |
| 3 | `BACKUP_KEEP_LAST` / `BACKUP_KEEP_DAYS` / … in the environment |

Each field falls back independently, so `BACKUP_KEEP_LAST=7` plus
`--keep-monthly 12` gives you both. With `BACKUP_KEEP_LAST=7` in `.env`, this is
enough:

```bash
node bin/pcloud-backup.js upload /var/backups/nightly.sql.gz \
  --name "db/nightly-$(date +%F).sql.gz" --prune
```

If no source supplies a value, `--prune` fails with a `400` rather than
deleting everything.

### Per-directory grouping

Policies are evaluated independently per directory. With `--keep-last 2`:

| directory | objects | kept | deleted |
| --- | --- | --- | --- |
| `db/` | 7 | 2 | 5 |
| `web/` | 2 | 2 | 0 |

`db/` and `web/` never evict each other, so a chatty backup set cannot push out
a quiet one. Use `--prefix` to restrict a run to a subtree.

### Safety rules

Retention deletes data that may be your only copy, so it fails closed:

- **The newest backup in a group is always kept**, whatever the policy says. No
  policy can empty an archive.
- **`keepDays` is measured from the newest backup, not from today.** A set whose
  newest object is older than the window (a decommissioned server, a paused cron)
  is *not* wiped — it keeps its most recent N days of history.
- **A policy with no rules is refused** with a `400`. Applying an all-zero policy
  used to delete everything in scope.
- **Unreadable objects are reported, not silently kept or deleted.** An object
  whose header cannot be decrypted has no usable timestamp, so it cannot be
  ordered or age-checked. It appears in `unreadable[]` in the plan and is only
  deleted when you ask: `--include-unreadable` on the CLI, or
  `"includeUnreadable": true` over HTTP. This stops a corrupt upload from
  occupying quota forever without a retention run silently destroying something
  it could not read.

Always `--dry-run` first:

```bash
node bin/pcloud-backup.js retention --keep-last 7 --dry-run
```

---

## Web dashboard (`ui/`)

The `ui/` folder contains a self-contained web dashboard and a small read/write
API on top of this bridge: a Tailwind CSS + shadcn-style React frontend and a
Node server. It talks only to the bridge's HTTP API, so pCloud is never reached
without the bridge and backups are still encrypted client-side.

- **Overview** — bridge health, uptime, upstream counts, pCloud quota, folder
  tree, encryption state and every backup (name, size, date, source).
- **Verify / download / delete** — each requires the signed-in user to re-enter
  their username and password; the credentials must belong to that session user.
- **Read API without authentication** (default; set `UI_PUBLIC_READ=false` to
  require a session — the compose file does) — `GET /api/overview`,
  `GET /api/health`, `GET /api/backups`, `GET /api/backups/:id/meta`,
  `GET /api/backups/:id/revisions`, `GET /api/folders` (`/api/read/...` is an
  explicit alias). The read surface exposes the pCloud account email, quota,
  backup folder, backup names/sizes/hashes and folder tree, so only leave it
  unauthenticated when port 8788 is reachable from loopback/trusted networks.
- **Write API with authentication** — `POST /api/backups/:id/verify`,
  `POST /api/backups/:id/download`, `DELETE /api/backups/:id`
  (`/api/write/...` is an explicit alias). A session cookie plus the re-entered
  username/password are required.
- **Accounts** — passwords and session tokens are stored as **Argon2id** hashes.
  Manage users with `pcloud-ui user add|list|passwd|remove`; set
  `UI_ADMIN_USERNAME`/`UI_ADMIN_PASSWORD` to create the first user on start.
- **Encrypted UI env** — the same `enc:v1:` scheme as the bridge (X25519 + HKDF +
  AES-256-GCM): `pcloud-ui env keygen`, `pcloud-ui env encrypt --in-place`.

```bash
cd ui
npm install
cp .env.example .env        # set BRIDGE_API_TOKEN; optionally UI_ADMIN_*
node bin/pcloud-ui.js user add admin
npm run build
npm start                   # http://127.0.0.1:8788
```

`docker-compose.yml` includes a `ui` service that builds `ui/`, binds
`127.0.0.1:8788`, mounts the same `./config` directory (for the bridge's `.env`
and key) and `./ui-data` for users and sessions. Inside Compose it reaches the
bridge at `http://pcloud-backup:8787`. See [ui/README.md](ui/README.md) for the
full API and configuration reference.

---

## CLI

```bash
node bin/pcloud-backup.js serve
node bin/pcloud-backup.js info
node bin/pcloud-backup.js check
node bin/pcloud-backup.js list [--prefix db] [--json]
node bin/pcloud-backup.js upload ./nightly.sql.gz --name db/nightly-2026-11-28.sql.gz --source db-01
node bin/pcloud-backup.js upload ./nightly.sql.gz --name "db/nightly-$(date +%F).sql.gz" --prune --keep-last 7
node bin/pcloud-backup.js download 1729212 ./restored.sql.gz
node bin/pcloud-backup.js verify 1729212
node bin/pcloud-backup.js delete 1729212
node bin/pcloud-backup.js revisions 1729212
node bin/pcloud-backup.js retention --keep-last 7 --keep-daily 14 --dry-run
node bin/pcloud-backup.js keygen
node bin/pcloud-backup.js login          # local listener (workstation)
node bin/pcloud-backup.js login-manual   # no listener (remote server)
node bin/pcloud-backup.js token

# Encrypted .env values
node bin/pcloud-backup.js env keygen
node bin/pcloud-backup.js env encrypt --in-place
node bin/pcloud-backup.js env decrypt --in-place
node bin/pcloud-backup.js env status
node bin/pcloud-backup.js env export-key --out key.txt
```

### Progress

`upload` and `download` draw a live progress line on **stderr**:

```
[############------------]  51.6%  104.13 MiB / 201.63 MiB  @ 8.00 MiB/s  ETA 13s
```

It shows a bar, percentage, transferred/total, instantaneous rate and ETA. The
line is redrawn in place and cleared when the transfer finishes.

- **Only on a TTY.** When stderr is a pipe or a file (cron, systemd, Docker
  logs) nothing is drawn, so logs stay clean and free of escape codes.
- **Throttled** to one redraw per 200 ms, so a fast transfer does not spend its
  time writing.
- **`--no-progress`** disables it explicitly.
- **`--json` is unaffected** — progress goes to stderr, JSON to stdout, so you
  can pipe the result into `jq` while still seeing the bar.

The rate is measured from bytes actually handed to the network, not from bytes
read off disk, so it reflects real throughput.

A typical cron entry:

```cron
0 2 * * * cd /opt/pcloud-backup && /usr/bin/node bin/pcloud-backup.js upload \
  /var/backups/nightly.sql.gz --name db/nightly-$(date +\%F).sql.gz --source db-01 \
  --prune --keep-last 7 >> /var/log/pcloud-backup.log 2>&1
```

`cd` (or `--env /opt/pcloud-backup/.env`) matters: `.env` is resolved from the
working directory, which for cron is `$HOME`.

Note the **dated name** and `--prune`. See [Retention](#retention) for why both
matter.

---

## Encryption

Encryption is applied **before** the bytes reach pCloud, so the provider only
stores opaque containers. The format is a chunked, authenticated stream:

```
┌──────────────────────────────────────────────────────────────┐
│ magic "PCBK" (4) │ version (1) │ flags (1) │ chunkSize (4)    │
│ salt (16)        │ scrypt N/r/p (12)       │ baseNonce (8)    │
│ metaLen (4)      │ encrypted metadata (metaLen)               │
├──────────────────────────────────────────────────────────────┤
│ frame: type=0 (1) │ length (4) │ AES-256-GCM ciphertext+tag   │  × N
├──────────────────────────────────────────────────────────────┤
│ frame: type=1 (1) │ length (4) │ size (8) │ sha256 (32) │ tag │
└──────────────────────────────────────────────────────────────┘
```

- **AES-256-GCM** per chunk, 8 MiB plaintext chunks by default
  (`PCLOUD_UPLOAD_CHUNK_SIZE`; the library default is 4 MiB).
- **Unique nonce per chunk** — 8 random bytes plus a 32-bit counter.
- **Header is authenticated** — every chunk uses the header as AAD, so the
  metadata cannot be swapped between files.
- **Terminator frame** carries the plaintext size and SHA-256, so a truncated
  upload is detected on download and metadata can be read from the tail with a
  single range request.
- **Key derivation** — a raw 32-byte key is used directly; a passphrase goes
  through scrypt (N=32768, r=8, p=1 by default, stored per file so parameters
  can be raised later without breaking old backups).

The metadata stored in the header includes the logical name, creation time,
source, note, plaintext size and checksum. That is what makes `list` fast: the
bridge fetches only the header and the tail of each object.

> **Losing the key means losing the data.** There is no recovery path. Back up
> `PCLOUD_ENCRYPTION_KEY` (or the passphrase) somewhere safe and separate.

---

## Deployment

### systemd (Debian, Ubuntu, …)

```bash
sudo useradd --system --home /opt/pcloud-backup --shell /usr/sbin/nologin pcloud-backup
sudo mkdir -p /opt/pcloud-backup /etc/pcloud-backup
sudo cp -r src bin package.json /opt/pcloud-backup/
sudo install -m 600 .env /etc/pcloud-backup/env
sudo cp deploy/pcloud-backup.service /etc/systemd/system/
sudo systemctl daemon-reload
sudo systemctl enable --now pcloud-backup
```

### OpenRC (Alpine)

```bash
adduser -S -H -s /sbin/nologin pcloud-backup
mkdir -p /opt/pcloud-backup /etc/pcloud-backup
cp -r src bin package.json /opt/pcloud-backup/
install -m 600 .env /etc/pcloud-backup/env
cp deploy/pcloud-backup.openrc /etc/init.d/pcloud-backup
chmod +x /etc/init.d/pcloud-backup
rc-update add pcloud-backup default
rc-service pcloud-backup start
```

### Docker

```bash
mkdir -p config spool
cp .env.example config/.env
$EDITOR config/.env
# The image runs as uid 100 / gid 101 (`bridge`). It needs to read config/.env
# and, when env encryption is enabled, rewrite it in place. It also writes
# upload spools into ./spool.
sudo chown -R 100:101 config spool
docker compose up -d --build
```

The compose file binds to `127.0.0.1` only. Put a TLS-terminating reverse proxy
in front if you need remote access.

**The config directory is mounted read-write, not injected with `env_file:`.**
`env_file:` is a one-time snapshot copied into the container environment at
create time: Compose does not re-read the file afterwards, and it also expands
`$VAR` inside those values. Instead the bridge mounts `./config` at `/config`,
`PCB_ENV_FILE=/config/.env` points it at the file, and the running process
watches it:

- edit `config/.env` and the new value takes effect immediately (no restart);
- if a key file (`config/.env.key`, or `PCB_ENV_PRIVATE_KEY` in `.env`) is
  present, `serve` encrypts plaintext values in place, so a manually written
  plaintext secret becomes `enc:v1:` as soon as the file is saved;
- rotate `config/.env.key` and the change is picked up too.

Mount the **directory**, not `.env` itself. Writes are atomic (temp file +
rename), which replaces the inode; a single-file bind mount keeps showing the
old inode and the container would never see the update.

To enable env encryption:

```bash
docker compose run --rm pcloud-backup env keygen          # writes config/.env.key
docker compose run --rm pcloud-backup env encrypt --in-place
```

Back up `config/.env.key` somewhere safe: without it the encrypted values
cannot be recovered.

The `./spool` bind mount is the disk-backed temp space for uploads whose size
the client does not declare (up to 16 GiB of plaintext). Docker creates a
missing bind-mount directory as `root:root`, which the non-root container user
cannot write to — create and chown it first, or use a named volume with the
same ownership.

### Windows

```cmd
deploy\install-windows-service.cmd
```

Uses [NSSM](https://nssm.cc) to register a service that reads `.env`.

---

## Memory behaviour

The bridge is designed to run permanently on a small VPS. Memory is bounded by
configuration, not by how much data flows through it.

- **Streaming everywhere.** Uploads and downloads are piped through the cipher
  in fixed-size chunks. Peak heap does not scale with backup size: a 201 MiB
  encrypted upload and download both complete with `--max-old-space-size=64`.
- **Real backpressure on upload.** The multipart body is a `pull`-based
  `ReadableStream`, so the source is read only as fast as the network drains it.
  An earlier `start`-based version enqueued the entire body up front, which
  buffered the whole upload in RAM — measured at 236 MiB peak for a 201 MiB
  file. With `pull` the same upload peaks at 118 MiB, and the progress rate
  matches actual throughput instead of racing ahead.
- **No O(n²) buffering.** Chunk assembly uses a single preallocated staging
  buffer (encrypt) and a read-offset buffer (decrypt) instead of re-concatenating
  on every source chunk.
- **Bounded caches.** The decrypted-header cache and the folder-id cache are both
  LRU with configurable caps (`PCLOUD_METADATA_CACHE_ENTRIES`,
  `PCLOUD_FOLDER_CACHE_ENTRIES`). Neither grows with the number of backups or
  folders ever touched.
- **Bounded concurrency.** `BRIDGE_MAX_CONCURRENT_REQUESTS` caps in-flight
  requests; excess requests get `503` with `Retry-After` instead of queueing and
  consuming memory.
- **No leaked handles.** The OAuth listener closes on every terminal path, the
  decryption result promise always settles (including on client disconnect), and
  temp spool files are removed even when an upload fails.
- **Large JSON responses skip pretty-printing** so a big listing is not
  serialised twice.

Verified with a 400-cycle soak (upload → list → download → verify → delete):
post-GC heap stayed flat at ~10 MiB, and a 32 MiB payload did not raise it.
RSS settles at a fixed working set (~250 MiB in the soak harness, which also
holds the mock server and its in-memory files); it plateaus rather than growing,
because V8 does not return pages to the OS eagerly. If you want a hard ceiling,
run with `node --max-old-space-size=128` — a 201 MiB encrypted upload and
download both complete under that cap.

---

## Security notes

- The bridge is a **credential holder**: anyone with `BRIDGE_API_TOKEN` can read
  and delete your backups. Treat it like a password, bind to loopback, and put
  TLS in front for remote access.
- Tokens are compared in constant time.
- Backup names are normalised; `..` segments and NUL bytes are rejected, so a
  name can never escape `PCLOUD_BACKUP_FOLDER`.
- Uploads whose size the client can declare are streamed end to end. An upload
  of unknown size is first spooled to a temp file, because pCloud rejects
  chunked uploads and the exact `Content-Length` must be known before the body
  is sent; that spool is swept on start-up and points at a disk-backed volume in
  the shipped compose file.
- `PCLOUD_ENCRYPTION_KEY` and `BRIDGE_API_TOKEN` are never logged.
- `.env` can be stored encrypted (`enc:v1:` values). The key (`.env.key`) is a
  separate secret: keep it out of the same backup or repository. `env show` and
  `env decrypt` print plaintext to stdout by design — run them interactively.

---

## Development

```bash
npm test                # full suite, no network access required
npm run check           # syntax check
npm run test:integration # real pCloud round trip, needs PCLOUD_INTEGRATION=1
```

The test suite runs against an in-memory pCloud double
([`test/mock-pcloud.js`](test/mock-pcloud.js)) that implements the subset of the
API the bridge uses, including multipart uploads and range requests.

### Real pCloud round trip

`test/integration/real-pcloud.test.js` uploads 10 × 1 MiB, 10 × 10 MiB and
10 × 1 GiB of random data **concurrently**, lists it back, downloads and decrypts
all of it, and verifies every byte against a recorded hash. It also proves the
verification can fail, and deletes what it created. Skipped by default.

```bash
export PCLOUD_INTEGRATION=1 PCLOUD_AUTH=<token>
npm run test:integration
```

pCloud throttles per connection, so expect roughly 40 minutes for a full run
(~25 min up, ~13 min down). Tune it down with `PCLOUD_IT_COUNT`,
`PCLOUD_IT_SMALL`, `PCLOUD_IT_MEDIUM`, `PCLOUD_IT_LARGE`; keep objects for
inspection with `PCLOUD_IT_KEEP=1`. This test is what found the download-timeout
bug — see [docs/TESTING.md](docs/TESTING.md#what-this-test-found).

### Documentation

| Document | Audience | Contents |
| --- | --- | --- |
| [docs/README.md](docs/README.md) | everyone | map of all documentation and reading paths |
| [AGENTS.md](AGENTS.md) | AI agents, new contributors | orientation, invariants, common tasks |
| [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) | maintainers | design, data flow, container format, why |
| [docs/API.md](docs/API.md) | anyone calling internals | per-module function reference |
| [docs/TESTING.md](docs/TESTING.md) | contributors | test layout, the mock, how to add tests |
| [docs/CONTRIBUTING.md](docs/CONTRIBUTING.md) | contributors | conventions, invariants, review checklist |
| [SECURITY.md](SECURITY.md) | everyone | threat model, how to report a vulnerability |

### Project layout

```
bin/pcloud-backup.js        CLI entry point
src/index.js                createApp() wiring
src/config.js               environment parsing and validation
src/crypto/container.js     encrypted container format
src/pcloud/client.js        pCloud HTTP/JSON client
src/pcloud/oauth.js         OAuth code flow
src/store/backup-store.js   backup semantics on top of pCloud
src/store/metadata-cache.js bounded LRU for decrypted headers
src/http/                   HTTP server, router, auth, responses
src/util/                   errors, health, progress, bytes, logger
test/                       unit and integration tests
docs/                       architecture, API, testing, contributing
deploy/                     systemd, OpenRC, NSSM installer
ui/                         self-contained web dashboard (React/Tailwind + Node server)
```

---

## pCloud API reference

Implemented against <https://docs.pcloud.com>:

| Method | Used for |
| --- | --- |
| `userinfo` | login, quota |
| `createfolderifnotexists` | creating the backup tree |
| `listfolder` | listing backups |
| `uploadfile` | multipart upload |
| `stat` | object metadata |
| `getfilelink` | download URLs |
| `deletefile` | deletion |
| `listrevisions` | revision listing |
| `oauth2_token` | code flow token exchange |
| `login`, `tfa_login` | username/password login and 2FA (live-verified, not in the public docs) |
| `checksumfile` | available (`checksumFile`), not on the hot path |
| `listtokens` | `token` command (expiry dates; legacy `auth` tokens only) |
| `getapiserver` | available (`getApiServer`), not called automatically |
| `logout` | sent as a login parameter (`logout=1`); no standalone revoke command (OAuth tokens cannot be revoked via API) |

## License

MIT
