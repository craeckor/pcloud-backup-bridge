# Security policy

## Reporting a vulnerability

Please do **not** open a public issue for a security problem. Report it
privately through GitHub's "Report a vulnerability" advisory flow on this
repository, or by email to the maintainer listed in `package.json`.

Include what you can: the affected version or commit, the configuration you were
running (redact `PCLOUD_AUTH`, `BRIDGE_API_TOKEN`, `PCLOUD_ENCRYPTION_KEY` and
`PCLOUD_APP_SECRET`), and the smallest reproduction you have.

Expect an acknowledgement within a few days. This is a small project maintained
in spare time; there is no paid support and no guaranteed fix window.

## Scope

In scope:

- The encrypted container format (`src/crypto/container.js`): authentication
  bypasses, nonce reuse, key-derivation weaknesses, a container the writer can
  produce that the reader rejects (or that the sizer mis-measures).
- The HTTP layer (`src/http/`): authentication bypasses, request smuggling,
  denial of service from an untrusted client, path traversal through a backup
  name.
- Credential handling: any path where `PCLOUD_AUTH`, `BRIDGE_API_TOKEN`,
  `PCLOUD_ENCRYPTION_KEY` or `PCLOUD_APP_SECRET` can reach a log line, an error
  message, an HTTP response or `/health`.
- The operator scripts (`scripts/`): a way to delete data that the operator did
  not ask to delete, or to silently skip a backup while reporting success.

Out of scope:

- pCloud's own service. Report problems with pCloud to pCloud.
- A deployment that binds the bridge to a public interface without TLS. The
  bridge speaks plain HTTP and expects a reverse proxy in front; see the
  [security notes](README.md#security-notes) in the README.
- An operator who sets `PCLOUD_ENCRYPTION_ENABLED=false`, or who runs with no
  `BRIDGE_API_TOKEN` on a reachable interface.
- Losing `PCLOUD_ENCRYPTION_KEY`. There is no recovery path by design; the key
  never leaves your machine.

## What the threat model does and does not cover

pCloud is treated as **honest but curious, and possibly compromised at rest**.
The client encrypts before upload, so pCloud stores only `PCBK` containers. What
this design does *not* hide:

- **Object count, object sizes and upload timing.** pCloud sees that a file of a
  given ciphertext size appears at a given time. Roughly, that reveals the
  plaintext size (plus a small constant per chunk).
- **Backup names, if you put them in the object name.** The name of the object is
  not encrypted — only its contents are. If the name is sensitive, keep it
  generic and put the detail in the encrypted metadata instead.
- **The fact that you use this tool**, via the app and the OAuth grant.

If the encryption key leaks, every backup it ever protected is readable. Treat
`PCLOUD_ENCRYPTION_KEY` as the most valuable secret in the deployment.
