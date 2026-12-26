# pCloud Backup Dashboard (`ui/`)

A small web dashboard and read/write API on top of the pCloud Backup Bridge.
It talks to the bridge over its HTTP API — it never calls pCloud directly, so
client-side encryption, retention and folder scoping stay in one place.

The folder is self-contained: its own `package.json`, server, tests and built
frontend. The root bridge remains dependency-free; the UI is the only part with
dependencies (`@node-rs/argon2`, React, Tailwind CSS, shadcn-style components).

## What it does

- **Overview** — bridge health, uptime, upstream call/failure counts, pCloud
  account quota, encryption mode, backup folder and folder tree.
- **Backups** — every backup under `PCLOUD_BACKUP_FOLDER` with size, creation
  time, source, encryption state, search and folder filtering.
- **Verify / download / delete** — each action asks for the signed-in user's
  username and password again before it runs.
- **Read API** — list backups, folders and server health (unauthenticated by
  default; `UI_PUBLIC_READ=false` requires a session).
- **Write API (authenticated)** — verify a backup, download it or delete it.

## Requirements

- Node 20.19+ (Vite 8) to build/run the dashboard. The bridge itself remains
  Node 18+.
- The bridge reachable at `UI_BRIDGE_URL` with a `BRIDGE_API_TOKEN`.

## Quick start

```bash
cd ui
npm install
cp .env.example .env
$EDITOR .env            # set BRIDGE_API_TOKEN and UI_ADMIN_USERNAME/PASSWORD

# one-time: create the first dashboard user
node bin/pcloud-ui.js user add admin

npm run dev             # Vite dev server on http://127.0.0.1:5173 (proxies API)
# or build + serve production assets:
npm run build
npm start               # http://127.0.0.1:8788
```

The bridge must be running (`node bin/pcloud-backup.js serve` in the repository
root). The dashboard server reads `BRIDGE_API_TOKEN` (or `UI_BRIDGE_TOKEN`) from
its environment or env file; it never exposes that token to the browser.

### Users and passwords

- Passwords and session tokens are hashed with **Argon2id** (`@node-rs/argon2`)
  and stored as PHC strings in `UI_DATA_DIR/users.json` /
  `UI_DATA_DIR/sessions.json`. Plaintext passwords are never written to disk.
- `UI_ADMIN_USERNAME` + `UI_ADMIN_PASSWORD` create the first user only while the
  store is empty. After that use the CLI:

```bash
node bin/pcloud-ui.js user add alice          # prompts (hidden) for the password
node bin/pcloud-ui.js user list
node bin/pcloud-ui.js user passwd alice
node bin/pcloud-ui.js user remove alice
```

- Sessions live in an `HttpOnly`, `SameSite=Strict` cookie (`Secure` when the
  request is HTTPS). Changing a password or removing a user invalidates existing
  sessions on the next request. The running server re-reads `users.json` and
  `sessions.json` when they change on disk, so `user add|passwd|remove` from the
  CLI (or another container) takes effect without a restart; writes are
  serialised with the same `<file>.lock` protocol as the env file.
- Failed logins and failed action confirmations are rate limited per
  IP + username (`UI_LOGIN_MAX_FAILURES`, `UI_LOGIN_WINDOW_MS`,
  `UI_LOGIN_LOCKOUT_MS`).

### Encrypted env values

The dashboard copies the bridge's `enc:v1:` scheme verbatim (X25519 ECIES +
HKDF-SHA256 + AES-256-GCM, fresh ephemeral key and nonce per value):

```bash
node bin/pcloud-ui.js env keygen                # writes .env.key next to the env file
node bin/pcloud-ui.js env encrypt --in-place
node bin/pcloud-ui.js env status
node bin/pcloud-ui.js env show
node bin/pcloud-ui.js env decrypt               # print a decrypted copy
```

`UI_ENV_FILE` (or `PCB_ENV_FILE`) selects the file; `--env <path>` overrides it.
`UI_ENV_KEY_FILE` (or `PCB_ENV_KEY_FILE`, or `--key-file`) selects the key
file. Real environment variables still win over file values. `PCB_ENV_*` key
variables and empty values are never encrypted.

Because the bridge and the dashboard share `/config/.env` and may both rewrite
it (the bridge re-encrypts plaintext values in place on reload; either CLI can
`env encrypt --in-place`), every read-modify-write takes the shared advisory
lock `<envfile>.lock`. The two processes serialise instead of overwriting each
other, and a lock left by a crashed process is reclaimed automatically. The
dashboard `serve` process itself only reads the env file at startup; live
reload is the bridge's job.

## HTTP API

All endpoints are same-origin. JSON errors are `{ "error": { "code", "message" } }`.

### Read surface — no authentication by default

The read surface exposes the pCloud account email, quota, backup folder,
backup names/sizes/hashes and the folder tree. It is unauthenticated by
default for the documented loopback-only deployment; **set
`UI_PUBLIC_READ=false` to require a session** (the shipped
`docker-compose.yml` does). If you put the dashboard behind a reverse proxy,
also set `UI_COOKIE_SECURE=true` / `UI_TRUST_PROXY=true`, and note that when
`UI_TRUST_PROXY` is on the rate limiter uses the right-most
`X-Forwarded-For` entry — your proxy must overwrite/append that header.

| Endpoint | Returns |
| --- | --- |
| `GET /api/overview` | `{ health, info, backups, folders }`, each `{ ok, data }` or `{ ok:false, error }` |
| `GET /api/health` | bridge `/health` + `/api/v1/info` (the "is everything running fine" view) |
| `GET /api/backups[?prefix=&recursive=&metadata=]` | list of backups |
| `GET /api/backups/:id/meta` | metadata for one backup |
| `GET /api/backups/:id/revisions` | pCloud revisions |
| `GET /api/folders` | folder tree under the backup folder |

`/api/read/...` is an explicit alias of the same paths
(`GET /api/read/health`, `GET /api/read/backups`, …).

### Write surface — session + re-entered username/password

| Endpoint | Body | Action |
| --- | --- | --- |
| `POST /api/backups/:id/verify` | `{ "username", "password" }` | stream + decrypt + compare SHA-256 |
| `POST /api/backups/:id/download` | `{ "username", "password" }` | stream plaintext as an attachment |
| `DELETE /api/backups/:id` | `{ "username", "password" }` | delete the object on pCloud |

`/api/write/...` is an explicit alias of the same paths. The request must carry a
valid session cookie, and the supplied credentials must belong to that session's
user — a valid password for a different user is rejected.

### Auth endpoints

| Endpoint | Purpose |
| --- | --- |
| `GET /auth/status` | `{ authenticated, user, usersConfigured }` |
| `POST /auth/login` | `{ username, password }` → sets the session cookie |
| `POST /auth/logout` | revokes the session and clears the cookie |
| `GET /auth/session` | current user and active sessions (requires a session) |

## Configuration

See [`.env.example`](.env.example) for the full list. The important ones:

| Variable | Default | Purpose |
| --- | --- | --- |
| `UI_HOST` / `UI_PORT` | `127.0.0.1` / `8788` | Listen address |
| `UI_BRIDGE_URL` | `http://127.0.0.1:8787` | Bridge base URL |
| `UI_BRIDGE_TOKEN` / `BRIDGE_API_TOKEN` | — | Bridge bearer token (required) |
| `UI_DATA_DIR` | `./data` | `users.json`, `sessions.json` |
| `UI_ENV_FILE` | `PCB_ENV_FILE` or `./.env` | Env file to load |
| `UI_ADMIN_USERNAME` / `UI_ADMIN_PASSWORD` | — | First user (empty store only) |
| `UI_SESSION_TTL_MS` | `43200000` (12 h) | Sliding session lifetime |
| `UI_COOKIE_SECURE` / `UI_TRUST_PROXY` | `false` | HTTPS cookie / reverse proxy |
| `UI_PUBLIC_READ` | `true` (compose: `false`) | Allow the read API without a session |
| `UI_ARGON2_*` | `19456` / `2` / `1` | Argon2id memory (KiB), passes, parallelism |
| `UI_LOGIN_*` | `10` / `900000` / `900000` | Failure limit, window, lockout |

## Development and tests

```bash
npm run typecheck       # tsc --noEmit
npm run build           # Vite production build into dist/
npm test                # node:test: auth store, env loader, dashboard server
npm run check           # node --check on the server entry points
```

The tests are hermetic: an in-process fake bridge stands in for the real API,
and a temporary directory holds `users.json` / `sessions.json`.

## Docker Compose

The root `docker-compose.yml` includes a `ui` service that builds this folder,
binds `127.0.0.1:8788`, mounts the same `./config` read-only (for the encrypted
`.env` and `.env.key`) and a `./ui-data` directory for users and sessions:

```bash
sudo mkdir -p ui-data
sudo chown -R 100:101 config ui-data
docker compose up -d --build
```

Inside Compose the dashboard reaches the bridge at `http://pcloud-backup:8787`.
Put a TLS-terminating reverse proxy in front for remote access and set
`UI_COOKIE_SECURE=true` (and `UI_TRUST_PROXY=true` if the proxy forwards
`X-Forwarded-*` — the rate limiter then keys on the right-most
`X-Forwarded-For` entry, so the proxy must overwrite or append that header).
