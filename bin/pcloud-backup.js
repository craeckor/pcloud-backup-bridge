#!/usr/bin/env node
import { createReadStream, createWriteStream, existsSync, readFileSync, statSync } from 'node:fs';
import { mkdir, rename, rm } from 'node:fs/promises';
import { dirname, resolve } from 'node:path';
import { pipeline } from 'node:stream/promises';
import { Transform } from 'node:stream';
import { randomBytes } from 'node:crypto';
import process from 'node:process';

import { createApp, loadConfig } from '../src/index.js';
import { loadDotEnv } from '../src/config.js';
import { sweepOrphanedSpools } from '../src/store/backup-store.js';
import { AppError } from '../src/util/errors.js';
import { formatBytes, normaliseName } from '../src/util/bytes.js';
import { createProgressReporter } from '../src/util/progress.js';
import { createLogger } from '../src/util/log.js';
import { EnvManager } from '../src/env/manager.js';
import {
  createEnvKeyFile,
  decryptEnvText,
  defaultEnvKeyPath,
  encryptEnvText,
  hasEncryptedValues,
  isEncryptedEnvValue,
  listPlaintextKeys,
  resolveEnvKey,
  withEnvFileLockSync,
  writeEnvKeyFile,
  writeFileAtomicSync,
} from '../src/env/vault.js';
import { parseDotEnv } from '../src/env/parse.js';

const USAGE = `pcloud-backup — bridge between your servers and pCloud

Usage:
  pcloud-backup serve                     Start the HTTP/JSON bridge
  pcloud-backup info                      Show account and bridge configuration
  pcloud-backup list [--prefix P] [--json]
  pcloud-backup upload <local-file> [--name NAME] [--source S] [--note N] [--prune]
                          [--created-at ISO] [--overwrite true|false]
                          [--keep-last N] [--keep-days N] [--keep-daily N]
                          [--keep-weekly N] [--keep-monthly N]
  pcloud-backup download <id> <local-file>
  pcloud-backup delete <id>
  pcloud-backup verify <id>
  pcloud-backup revisions <id>
  pcloud-backup retention [--dry-run] [--prefix P] [--keep-last N] [--keep-days N]
                          [--keep-daily N] [--keep-weekly N] [--keep-monthly N]
                          [--include-unreadable]
  pcloud-backup keygen                    Generate a base64 AES-256 key
  pcloud-backup login [--port 53682] [--host 127.0.0.1]
                                          OAuth code flow with a local redirect listener
  pcloud-backup login-manual [--redirect-uri URI] [--code URL-OR-CODE]
                                          OAuth code flow without a listener (paste the URL)
  pcloud-backup login-password [--code CODE] [--trust-device]
                                          Log in with PCLOUD_USERNAME/PASSWORD (+ 2FA)
  pcloud-backup token                     Show token status and expiry
  pcloud-backup check                     Validate configuration and connectivity

  pcloud-backup env keygen                Create a key pair for encrypted .env values
  pcloud-backup env encrypt [--in-place] [--key-file PATH] [FILE]
                                          Encrypt plaintext values in a .env file
  pcloud-backup env decrypt [--in-place] [--key-file PATH] [FILE]
                                          Write a decrypted copy (or rewrite in place)
  pcloud-backup env show [--key-file PATH] [FILE]
                                          Print decrypted values (never values of keys)
  pcloud-backup env status [--key-file PATH] [FILE]
                                          Show which values are encrypted / plaintext
  pcloud-backup env export-key [--out PATH] [--public]
                                          Export the private (or public) key
  pcloud-backup env import-key [--key-file PATH] [--public-key VALUE | --private-key VALUE]
                                          Import a key into the key file
  pcloud-backup env export [--decrypted] [FILE]
                                          Print the env file (encrypted, or decrypted)
  pcloud-backup env watch [FILE]          Encrypt plaintext values as they appear
                                          (serve watches automatically)

Global options:
  --json          Machine readable output
  --env <path>    Read configuration from this file (in addition to ./.env;
                  defaults to $PCB_ENV_FILE when set)
  --key-file PATH Key file holding the env encryption key (default .env.key)
  --no-progress   Disable the upload/download progress line
  --verbose       Debug logging

Configuration is read from environment variables, and from a .env file in the
working directory (real environment variables take precedence). Values prefixed
with enc:v1: are decrypted automatically using PCB_ENV_PRIVATE_KEY or the
key file next to the .env. serve watches the file, applies changes without a
restart, and encrypts plaintext values in place when a key is configured.`;

// Flags that never take a value. Any `--flag` not followed by `--` used to
// consume the next token, so `upload --json file` / `download --json 123 out`
// swallowed the positional argument.
const BOOLEAN_FLAGS = new Set([
  'json',
  'verbose',
  'help',
  'no-progress',
  'prune',
  'dry-run',
  'include-unreadable',
  'trust-device',
  'in-place',
  'decrypted',
  'public',
  'force',
]);

function parseArgs(argv) {
  const args = [...argv];
  const flags = {};
  const positional = [];
  // Global options may appear before the command (`pcloud-backup --json list`,
  // `pcloud-backup --env /etc/x list`), so parse all flags first and take the
  // first positional token as the command.
  for (let i = 0; i < args.length; i += 1) {
    const arg = args[i];
    if (arg === '--help' || arg === '-h') {
      flags.help = true;
    } else if (arg.startsWith('--')) {
      const eq = arg.indexOf('=');
      if (eq > 2) {
        const key = arg.slice(2, eq);
        const value = arg.slice(eq + 1);
        // `--prune=false` used to store the string 'false', which is truthy and
        // enabled the flag. Parse explicit boolean values for BOOLEAN_FLAGS.
        if (BOOLEAN_FLAGS.has(key)) {
          const lower = value.trim().toLowerCase();
          flags[key] = ['1', 'true', 'yes', 'on'].includes(lower);
        } else {
          flags[key] = value;
        }
      } else {
        const key = arg.slice(2);
        if (BOOLEAN_FLAGS.has(key)) {
          flags[key] = true;
          continue;
        }
        const next = args[i + 1];
        if (next === undefined || next.startsWith('--')) {
          flags[key] = true;
        } else {
          flags[key] = next;
          i += 1;
        }
      }
    } else {
      positional.push(arg);
    }
  }
  let command = positional.shift();
  if (!command && flags.help) command = 'help';
  return { command, flags, positional };
}

function out(flags, payload, text) {
  if (flags.json) {
    process.stdout.write(`${JSON.stringify(payload, null, 2)}\n`);
  } else {
    process.stdout.write(`${text}\n`);
  }
}

function table(rows, columns) {
  const widths = columns.map((c) =>
    Math.max(c.header.length, ...rows.map((r) => String(c.value(r) ?? '').length)),
  );
  const line = (cells) => cells.map((cell, i) => String(cell ?? '').padEnd(widths[i])).join('  ');
  const out2 = [line(columns.map((c) => c.header)), line(widths.map((w) => '-'.repeat(w)))];
  for (const row of rows) out2.push(line(columns.map((c) => c.value(row))));
  return out2.join('\n');
}

function envFileFor(flags, positional) {
  // An explicit `--env=` (empty) must select ./.env rather than fall through
  // to PCB_ENV_FILE, otherwise a caller cannot override the env var.
  const explicit = Object.prototype.hasOwnProperty.call(flags, 'env');
  return resolve(positional[0] || (explicit ? flags.env || '.env' : process.env.PCB_ENV_FILE || '.env'));
}

function readTextFile(file) {
  try {
    return readFileSync(file, 'utf8');
  } catch (err) {
    throw new AppError(`Cannot read env file ${file}: ${err.message}`, {
      status: 400,
      code: 'bad_request',
    });
  }
}

function writeTextFile(file, text) {
  let mode;
  try {
    mode = statSync(file).mode & 0o777;
  } catch {
    mode = undefined;
  }
  // Credential-bearing file: default to 0600 when the existing mode is unknown
  // rather than inheriting the default umask.
  writeFileAtomicSync(file, text, { mode: mode ?? 0o600 });
}

function isEnvKeyVar(name) {
  return name === 'PCB_ENV_PRIVATE_KEY' || name === 'PCB_ENV_PUBLIC_KEY' || name.startsWith('PCB_ENV_');
}

function keyContext(flags, file) {
  return resolveEnvKey({
    envFile: file,
    env: process.env,
    keyFile: flags['key-file'],
  });
}

/** Returns key material, creating a key file when the caller is converting a file. */
function ensureKeyForFile(flags, file, { create = false } = {}) {
  let key = keyContext(flags, file);
  if ((!key.privateKey && !key.publicKey) && create) {
    // A file that already carries ciphertext must keep being encrypted with the
    // key that produced it. Minting a new key here left the old tokens
    // undecryptable while the command still exited 0.
    if (hasEncryptedValues(readTextFile(file)) && !flags.force) {
      throw new AppError(
        `${file} already contains encrypted values but no key was found. ` +
          'Restore the key (PCB_ENV_PRIVATE_KEY / .env.key / --key-file) and retry, ' +
          'or pass --force to encrypt the remaining plaintext with a new key ' +
          '(existing values would stay tied to the lost key).',
        { status: 400, code: 'env_key_missing' },
      );
    }
    const created = createEnvKeyFile({
      envFile: file,
      keyFile: flags['key-file'],
      force: Boolean(flags.force),
    });
    key = { privateKey: created.privateKey, publicKey: created.publicKey, keyFile: created.path };
  }
  return key;
}

async function runEnvCommand({ flags, positional }) {
  const sub = positional.shift();
  if (!sub || flags.help) {
    process.stdout.write(
      [
        'Usage: pcloud-backup env <command> [file]',
        '',
        '  keygen                      Create a key pair in .env.key (or --key-file)',
        '  encrypt [FILE] [--in-place] Encrypt plaintext values (stdout unless --in-place)',
        '  decrypt [FILE] [--in-place] Decrypt values (stdout unless --in-place)',
        '  show [FILE]                 Print decrypted KEY=value pairs',
        '  status [FILE]               Show which values are encrypted',
        '  export-key [--out PATH] [--public]',
        '  import-key [--private-key V | --public-key V] [--key-file PATH]',
        '  export [FILE] [--decrypted] Print the env file encrypted or decrypted',
        '  watch [FILE]                Encrypt plaintext entries and watch for changes',
        '',
        'Key precedence: PCB_ENV_PRIVATE_KEY/PCB_ENV_PUBLIC_KEY, --key-file,',
        'PCB_ENV_KEY_FILE, then .env.key next to the env file.',
        '',
      ].join('\n'),
    );
    return 0;
  }

  const file = envFileFor(flags, positional);
  const keyFile = flags['key-file'] || defaultEnvKeyPath(file);

  switch (sub) {
    case 'keygen': {
      const created = createEnvKeyFile({
        envFile: file,
        keyFile: flags['key-file'],
        force: Boolean(flags.force),
      });
      out(
        flags,
        {
          keyFile: created.path,
          publicKey: created.publicKey,
          privateKey: created.privateKey,
        },
        [
          `Env encryption key created: ${created.path}`,
          `PCB_ENV_PUBLIC_KEY=${created.publicKey}`,
          `PCB_ENV_PRIVATE_KEY=${created.privateKey}`,
          'Keep the private key secret; back it up somewhere safe.',
        ].join('\n'),
      );
      return 0;
    }

    case 'encrypt': {
      const key = ensureKeyForFile(flags, file, { create: true });
      let text = readTextFile(file);
      let encrypted = '';
      let changed = false;
      if (flags['in-place']) {
        // Read-modify-write under the shared lock so a concurrent edit from the
        // dashboard/process cannot be overwritten.
        ({ text: encrypted, changed } = withEnvFileLockSync(file, () => {
          text = readTextFile(file);
          const result = encryptEnvText(text, key.publicKey);
          if (result.changed) writeTextFile(file, result.text);
          return result;
        }));
      } else {
        encrypted = encryptEnvText(text, key.publicKey).text;
        changed = encrypted !== text;
        // Without --in-place the encrypted document goes to stdout, like
        // `env decrypt` and the dashboard CLI.
        process.stdout.write(encrypted.endsWith('\n') ? encrypted : `${encrypted}\n`);
      }
      if (flags.verbose || flags.json) {
        const plaintext = listPlaintextKeys(text);
        if (flags['in-place']) {
          out(
            flags,
            { file, changed, keyFile: key.keyFile || keyFile, encryptedKeys: plaintext },
            changed
              ? `Encrypted ${plaintext.length} value(s) in ${file}`
              : `Nothing to encrypt in ${file}`,
          );
        } else if (flags.json) {
          process.stderr.write(
            `${JSON.stringify({ file, changed, keyFile: key.keyFile || keyFile, encryptedKeys: plaintext })}\n`,
          );
        }
      }
      return 0;
    }

    case 'decrypt': {
      const key = keyContext(flags, file);
      if (flags['in-place']) {
        withEnvFileLockSync(file, () => {
          const text = readTextFile(file);
          const decrypted = decryptEnvText(text, key.privateKey);
          writeTextFile(file, decrypted);
        });
        if (flags.verbose || flags.json) {
          out(flags, { file, keyFile: key.keyFile || keyFile }, `Decrypted ${file}`);
        }
      } else {
        const text = readTextFile(file);
        process.stdout.write(decryptEnvText(text, key.privateKey));
      }
      return 0;
    }

    case 'show': {
      const text = readTextFile(file);
      const key = keyContext(flags, file);
      const decrypted = decryptEnvText(text, key.privateKey);
      const values = parseDotEnv(decrypted);
      // The usage text promises "never values of keys". A self-contained .env
      // carries PCB_ENV_PRIVATE_KEY inline; printing it here would dump the
      // master secret to the terminal (or a CI log) during a routine lookup.
      // `env decrypt` / `env export --decrypted` exist for a full recovery copy.
      if (flags.json) {
        const masked = {};
        for (const [name, value] of Object.entries(values)) {
          masked[name] = isEnvKeyVar(name) ? '<redacted>' : value;
        }
        out(flags, { file, values: masked });
      } else {
        for (const [name, value] of Object.entries(values)) {
          process.stdout.write(`${name}=${isEnvKeyVar(name) ? '<redacted>' : value}\n`);
        }
      }
      return 0;
    }

    case 'status': {
      const text = readTextFile(file);
      const values = parseDotEnv(text);
      const keys = Object.entries(values).map(([name, value]) => ({
        key: name,
        encrypted: isEncryptedEnvValue(value),
        empty: value === '',
      }));
      const encryptedCount = keys.filter((k) => k.encrypted).length;
      const plaintext = keys.filter((k) => !k.encrypted && !k.empty).map((k) => k.key);
      out(
        flags,
        {
          file,
          keyFile: existsSync(keyFile) ? keyFile : null,
          encrypted: encryptedCount,
          plaintext,
          keys,
        },
        [
          `File:      ${file}`,
          `Key file:  ${existsSync(keyFile) ? keyFile : '(none)'}`,
          `Encrypted: ${encryptedCount}`,
          `Plaintext: ${plaintext.length}${plaintext.length ? ` (${plaintext.join(', ')})` : ''}`,
        ].join('\n'),
      );
      return 0;
    }

    case 'export-key': {
      const key = keyContext(flags, file);
      if (!key.privateKey && !key.publicKey) {
        throw new AppError(`No env key found (${key.keyFile || keyFile})`, {
          status: 400,
          code: 'env_key_missing',
        });
      }
      const value = flags.public ? key.publicKey : key.privateKey;
      if (!value) {
        throw new AppError('The public key is not available', { status: 400, code: 'env_key_missing' });
      }
      const name = flags.public ? 'PCB_ENV_PUBLIC_KEY' : 'PCB_ENV_PRIVATE_KEY';
      if (flags.out) {
        const target = resolve(flags.out);
        writeFileAtomicSync(target, `${name}=${value}\n`, { mode: 0o600 });
        out(flags, { out: target, key: name, value }, `Exported ${name} to ${target}`);
      } else {
        out(flags, { key: name, value }, `${name}=${value}`);
      }
      return 0;
    }

    case 'import-key': {
      const privateInput = flags['private-key'] || positional[0] || '';
      const publicInput = flags['public-key'] || positional[1] || '';
      if (!privateInput && !publicInput) {
        throw new AppError(
          'import-key needs --private-key <value> or --public-key <value>',
          { status: 400, code: 'bad_request' },
        );
      }
      const keyPath = flags['key-file'] || defaultEnvKeyPath(file);
      // Overwriting an existing key file silently makes every existing
      // enc:v1: token undecryptable. Require --force and say why.
      if (existsSync(keyPath) && !flags.force) {
        throw new AppError(
          `A key file already exists at ${keyPath}. Replacing it makes the current ` +
            'enc:v1: values undecryptable. Pass --force if you are sure.',
          { status: 400, code: 'env_key_exists' },
        );
      }
      const result = writeEnvKeyFile({
        envFile: file,
        keyFile: flags['key-file'],
        privateKey: privateInput || null,
        publicKey: publicInput || null,
        force: Boolean(flags.force),
      });
      out(
        flags,
        { keyFile: result.path, publicKey: result.publicKey },
        `Imported key into ${result.path} (public key ${result.publicKey})`,
      );
      return 0;
    }

    case 'export': {
      const text = readTextFile(file);
      if (flags.decrypted) {
        const key = keyContext(flags, file);
        process.stdout.write(decryptEnvText(text, key.privateKey));
      } else {
        process.stdout.write(text);
      }
      return 0;
    }

    case 'watch': {
      // Create the key if it is missing, then let the manager resolve it on
      // every read so a rotated key is picked up too.
      ensureKeyForFile(flags, file, { create: true });
      const manager = new EnvManager({
        path: file,
        env: process.env,
        keyFile: flags['key-file'],
        watch: true,
        autoEncrypt: true,
        encryptPlaintext: true,
        logger: createLogger({ level: flags.verbose ? 'debug' : 'info', format: 'text' }),
        persistentWatchers: true,
      });
      manager.load();
      manager.onChange(({ applied }) => {
        if (flags.verbose) process.stderr.write(`Env changed (${applied.length} key(s))\n`);
      });
      manager.startWatching();
      if (!flags.verbose) process.stderr.write(`Watching ${file} for changes... (Ctrl+C to stop)\n`);
      await new Promise((resolvePromise) => {
        const stop = () => {
          manager.close();
          resolvePromise();
        };
        process.once('SIGINT', stop);
        process.once('SIGTERM', stop);
        if (process.platform === 'win32') process.once('SIGBREAK', stop);
      });
      return 0;
    }

    default:
      throw new AppError(`Unknown env command: ${sub}`, { status: 400, code: 'bad_request' });
  }
}

async function main() {
  const { command, flags, positional } = parseArgs(process.argv.slice(2));

  if (!command || flags.help || command === 'help') {
    process.stdout.write(`${USAGE}\n`);
    return 0;
  }

  if (command === 'keygen') {
    const key = randomBytes(32).toString('base64');
    out(flags, { key }, `PCLOUD_ENCRYPTION_KEY=${key}`);
    return 0;
  }

  // `env` subcommands are file/key operations and must work without pCloud
  // credentials or even a valid .env.
  if (command === 'env') {
    return runEnvCommand({ flags, positional });
  }

  // Load .env before reading configuration. Real environment variables win, so
  // `PCLOUD_AUTH=... node bin/pcloud-backup.js ...` still overrides the file.
  // `serve` keeps the manager so it can watch for changes and re-apply them
  // without a restart.
  const explicitEnv = Object.prototype.hasOwnProperty.call(flags, 'env');
  const dotenv = loadDotEnv({
    path: explicitEnv ? flags.env || undefined : process.env.PCB_ENV_FILE,
    // An explicitly passed `--env <path>` that does not exist is an error, not
    // a silent fallback to ./.env (the dashboard CLI already behaves this way).
    required: explicitEnv && Boolean(flags.env || process.env.PCB_ENV_FILE),
    keyFile: flags['key-file'],
    watch: command === 'serve',
    encryptPlaintext: command === 'serve',
  });
  if (dotenv.loaded && flags.verbose) {
    process.stderr.write(`Loaded ${dotenv.keys.length} variable(s) from ${dotenv.path}\n`);
  }

  // `login` exists to obtain a credential, so it must not require one.
  const needsNoCredentials =
    command === 'login' || command === 'login-manual' || command === 'login-password';
  const config = loadConfig(process.env, { requireCredentials: !needsNoCredentials });
  const logger = createLogger({ ...config.log, level: flags.verbose ? 'debug' : config.log.level });

  if (command === 'serve') {
    const app = createApp({ config, logger });
    const { server } = app;
    // Remove plaintext spool copies left behind by a SIGKILL or power loss.
    // Runs before accepting traffic so a restart reclaims the disk.
    const swept = await sweepOrphanedSpools();
    if (swept.swept > 0) {
      logger.warn('Removed orphaned upload spools', { dirs: swept.swept, bytes: swept.bytes });
    }
    await new Promise((resolvePromise, reject) => {
      server.once('error', reject);
      server.listen(config.server.port, config.server.host, () => {
        logger.info('Bridge listening', {
          url: `http://${config.server.host}:${config.server.port}`,
          backupFolder: config.backupFolder,
          encryption: config.encryption.enabled,
          apiHost: config.apiHost,
          envFile: dotenv.path,
          envEncryptedKeys: dotenv.encryptedKeys?.length ?? 0,
        });
        resolvePromise();
      });
    });

    // Live reload: when the .env file changes, re-read and decrypt it, then
    // push the new values into the running client/store/server. Validation
    // failure throws so EnvManager rolls the environment back: a bad edit must
    // leave the previous configuration fully in effect.
    if (dotenv.manager) {
      dotenv.manager.onChange(() => {
        let nextConfig;
        try {
          nextConfig = loadConfig(process.env, { requireCredentials: !needsNoCredentials });
        } catch (err) {
          logger.error('Reloaded env file did not validate; keeping previous configuration', {
            error: err?.message ?? String(err),
            code: err?.code,
          });
          throw err;
        }
        app.applyConfig(nextConfig);
        logger.info('Configuration reloaded from env file', {
          backupFolder: nextConfig.backupFolder,
          encryption: nextConfig.encryption.enabled,
          apiHost: nextConfig.apiHost,
        });
      });
      dotenv.manager.startWatching();
    }

    const shutdown = (signal) => {
      logger.info('Shutting down', { signal });
      dotenv.manager?.close();
      // Stop accepting new connections, but let in-flight transfers finish so
      // an upload is not truncated mid-object (which would also skip the
      // finally that deletes its spooled plaintext copy).
      server.close(() => process.exit(0));
      server.closeIdleConnections?.();
      // A transfer that will not finish in time is cut, rather than hanging the
      // service stop forever.
      setTimeout(() => {
        logger.warn('Shutdown timed out with transfers still running');
        server.closeAllConnections?.();
        process.exit(1);
      }, 120_000).unref();
    };
    process.on('SIGINT', () => shutdown('SIGINT'));
    process.on('SIGTERM', () => shutdown('SIGTERM'));
    // Windows does not deliver SIGTERM to a console process; SIGBREAK is the
    // closest equivalent (Ctrl+Break / services). Without it, a Windows service
    // stop terminates the process abruptly mid-transfer.
    if (process.platform === 'win32') process.on('SIGBREAK', () => shutdown('SIGBREAK'));
    return null; // keep running
  }

  const { store, client } = createApp({ config, logger });

  switch (command) {
    case 'info': {
      const user = await client.userinfo();
      const payload = {
        account: {
          email: user.email,
          userId: user.userid,
          premium: user.premium,
          quota: user.quota,
          usedQuota: user.usedquota,
          freeQuota: user.quota - user.usedquota,
        },
        bridge: {
          apiHost: config.apiHost,
          backupFolder: config.backupFolder,
          encryption: config.encryption.enabled,
          encryptionMode: config.encryption.enabled
            ? config.encryption.key
              ? 'raw-key'
              : 'passphrase'
            : 'disabled',
        },
      };
      out(
        flags,
        payload,
        [
          `Account:      ${user.email} (id ${user.userid})`,
          `Premium:      ${user.premium ? 'yes' : 'no'}`,
          `Quota:        ${formatBytes(user.usedquota)} used of ${formatBytes(user.quota)}`,
          `Free:         ${formatBytes(user.quota - user.usedquota)}`,
          `API host:     ${config.apiHost}`,
          `Backup folder:${config.backupFolder}`,
          `Encryption:   ${payload.bridge.encryptionMode}`,
        ].join('\n'),
      );
      return 0;
    }

    case 'check': {
      const user = await client.userinfo();
      const rootId = await store.rootFolderId();
      const payload = {
        ok: true,
        account: user.email,
        apiHost: config.apiHost,
        backupFolder: config.backupFolder,
        backupFolderId: rootId,
        encryption: config.encryption.enabled,
      };
      out(flags, payload, `OK — connected as ${user.email}, backup folder ${config.backupFolder} (id ${rootId})`);
      return 0;
    }

    case 'token': {
      // pCloud has no refresh tokens: an OAuth bearer token is valid until it
      // expires (default 365 days) or goes unused for 31 days. listtokens is
      // the only way to read those dates, and it only accepts legacy `auth`
      // tokens, so report what we can and explain the rest.
      const user = await client.userinfo();
      let tokens = null;
      let note = null;
      try {
        const payload = await client.call('listtokens');
        tokens = (payload.tokens ?? []).map((t) => ({
          tokenId: t.tokenid,
          device: t.device,
          created: t.created,
          expires: t.expires,
          expiresInactive: t.expires_inactive,
        }));
      } catch (err) {
        note =
          'Token expiry dates are not readable for OAuth bearer tokens ' +
          '(listtokens only accepts legacy auth tokens).';
      }

      const payload = {
        account: user.email,
        userId: user.userid,
        apiHost: config.apiHost,
        tokenType: config.auth ? 'oauth2-bearer' : 'session',
        refreshTokensSupported: false,
        defaultLifetimeDays: 365,
        defaultInactiveExpiryDays: 31,
        tokens,
        note,
      };
      if (flags.json) {
        out(flags, payload);
        return 0;
      }
      process.stdout.write(
        [
          `Account:            ${user.email} (id ${user.userid})`,
          `API host:           ${config.apiHost}`,
          `Token type:         ${config.auth ? 'OAuth 2.0 bearer' : 'session (username/password login)'}`,
          `Refresh tokens:     not supported by pCloud`,
          `Default lifetime:   365 days (authexpire)`,
          `Inactive expiry:    31 days (authinactiveexpire, reset on each use)`,
          '',
          tokens
            ? `Active tokens:\n${table(tokens, [
                { header: 'ID', value: (t) => t.tokenId },
                { header: 'DEVICE', value: (t) => t.device },
                { header: 'CREATED', value: (t) => t.created },
                { header: 'EXPIRES', value: (t) => t.expires },
                { header: 'INACTIVE', value: (t) => t.expiresInactive },
              ])}`
            : `Active tokens:      not readable (${note})`,
          '',
          'To renew: run `pcloud-backup login` (OAuth) or `pcloud-backup login-password` ' +
            '(username/password, with 2FA), then update PCLOUD_AUTH and restart.',
        ].join('\n') + '\n',
      );
      return 0;
    }

    case 'login': {
      const { runCodeFlow } = await import('../src/pcloud/oauth.js');
      if (!config.appKey || !config.appSecret) {
        throw new AppError(
          'PCLOUD_APP_KEY and PCLOUD_APP_SECRET are required for `login`.\n' +
            'Set them in .env (or export them) from https://docs.pcloud.com/my_apps/',
          { status: 400, code: 'bad_request' },
        );
      }
      const result = await runCodeFlow({
        clientId: config.appKey,
        clientSecret: config.appSecret,
        port: Number(flags.port ?? 53682),
        host: flags.host ?? '127.0.0.1',
        // An operator-configured host (a proxy, or a data-centre host the
        // redirect did not mention) is trusted. Otherwise leave it unset so
        // the redirect's `hostname`/`locationid` picks the real data centre:
        // config.apiHost is only a US fallback when nothing was configured.
        apiHost: config.apiHostExplicit ? config.apiHost : undefined,
      });
      const payload = {
        accessToken: result.accessToken,
        uid: result.uid,
        apiHost: result.hostname,
        location: result.locationId === 2 ? 'eu' : 'us',
      };
      out(
        flags,
        payload,
        [
          'Authorization complete. Add these to your environment:',
          '',
          `PCLOUD_AUTH=${result.accessToken}`,
          `PCLOUD_API_HOST=${result.hostname}`,
          `PCLOUD_LOCATION=${result.locationId === 2 ? 'eu' : 'us'}`,
        ].join('\n'),
      );
      return 0;
    }

    case 'login-manual': {
      const { runManualCodeFlow } = await import('../src/pcloud/oauth.js');
      if (!config.appKey || !config.appSecret) {
        throw new AppError(
          'PCLOUD_APP_KEY and PCLOUD_APP_SECRET are required for `login-manual`.\n' +
            'Set them in .env (or export them) from https://docs.pcloud.com/my_apps/',
          { status: 400, code: 'bad_request' },
        );
      }
      const result = await runManualCodeFlow({
        clientId: config.appKey,
        clientSecret: config.appSecret,
        redirectUri: flags['redirect-uri'] ?? 'http://localhost',
        code: flags.code,
        prompt: promptLine,
        // Same rule as `login`: only an explicitly configured host overrides
        // the hostname/locationid pCloud reports in the redirect.
        apiHost: config.apiHostExplicit ? config.apiHost : undefined,
      });
      const payload = {
        accessToken: result.accessToken,
        uid: result.uid,
        apiHost: result.hostname,
        location: result.locationId === 2 ? 'eu' : 'us',
      };
      out(
        flags,
        payload,
        [
          '',
          'Authorization complete. Add these to your environment:',
          '',
          `PCLOUD_AUTH=${result.accessToken}`,
          `PCLOUD_API_HOST=${result.hostname}`,
          `PCLOUD_LOCATION=${result.locationId === 2 ? 'eu' : 'us'}`,
        ].join('\n'),
      );
      return 0;
    }

    case 'login-password': {
      if (!config.username || !config.password) {
        throw new AppError(
          'PCLOUD_USERNAME and PCLOUD_PASSWORD are required for `login-password`.',
          { status: 400, code: 'bad_request' },
        );
      }
      const result = await client.loginPassword({
        code: flags.code,
        trustDevice: Boolean(flags['trust-device']),
      });
      const payload = {
        auth: result.auth,
        authParam: 'auth',
        apiHost: config.apiHost,
        location: config.location,
      };
      out(
        flags,
        payload,
        [
          'Authorization complete. Add these to your environment:',
          '',
          `PCLOUD_AUTH=${result.auth}`,
          'PCLOUD_AUTH_PARAM=auth',
          `PCLOUD_API_HOST=${config.apiHost}`,
          `PCLOUD_LOCATION=${config.location}`,
        ].join('\n'),
      );
      return 0;
    }

    case 'list': {
      const backups = await store.list({
        prefix: flags.prefix ? normaliseName(flags.prefix) : '',
        recursive: true,
        withMetadata: true,
      });
      if (flags.json) {
        out(flags, { count: backups.length, backups });
        return 0;
      }
      if (backups.length === 0) {
        process.stdout.write('No backups found.\n');
        return 0;
      }
      process.stdout.write(
        `${table(backups, [
          { header: 'ID', value: (b) => b.id },
          { header: 'NAME', value: (b) => b.name },
          { header: 'SIZE', value: (b) => formatBytes(b.plaintextSize ?? b.size) },
          { header: 'CREATED', value: (b) => b.createdAt ?? b.modified ?? '' },
          { header: 'ENC', value: (b) => (b.encrypted ? 'yes' : 'no') },
        ])}\n`,
      );
      return 0;
    }

    case 'upload': {
      const localPath = positional[0];
      if (!localPath) throw new AppError('upload requires a local file path', { status: 400, code: 'bad_request' });
      const abs = resolve(localPath);
      if (!existsSync(abs)) throw new AppError(`File not found: ${abs}`, { status: 400, code: 'bad_request' });
      const stat = statSync(abs);
      if (!stat.isFile()) throw new AppError(`Not a regular file: ${abs}`, { status: 400, code: 'bad_request' });

      const name = normaliseName(flags.name || abs.split(/[\\/]/).pop());

      // Validate the prune policy before uploading, so a typo cannot leave a
      // file on pCloud that the caller thinks was pruned.
      let prunePolicy = null;
      if (flags.prune) {
        prunePolicy = {
          keepLast: num(flags['keep-last'], config.retention.keepLast),
          keepDays: num(flags['keep-days'], config.retention.keepDays),
          keepDaily: num(flags['keep-daily'], config.retention.keepDaily),
          keepWeekly: num(flags['keep-weekly'], config.retention.keepWeekly),
          keepMonthly: num(flags['keep-monthly'], config.retention.keepMonthly),
        };
        if (!Object.values(prunePolicy).some((v) => v > 0)) {
          throw new AppError('--prune needs at least one --keep-* value', {
            status: 400,
            code: 'bad_request',
          });
        }
      }

      // Progress goes to stderr so `--json` output on stdout stays parseable.
      const progress = flags['no-progress'] ? null : createProgressReporter();
      let result;
      try {
        result = await store.upload({
          name,
          body: createReadStream(abs),
          size: stat.size,
          source: flags.source,
          note: flags.note,
          createdAt: flags['created-at'],
          // Same truthiness as every other CLI boolean: --overwrite=false,
          // --overwrite=0, --overwrite=no, --overwrite=off all disable it.
          overwrite: !['false', '0', 'no', 'off'].includes(
            String(flags.overwrite ?? 'true').trim().toLowerCase(),
          ),
          onProgress: progress?.onProgress,
        });
      } finally {
        progress?.done();
      }

      // Opt-in: prune the uploaded file's directory right after a successful
      // upload, so "upload then keep last N" is a single cron line.
      let pruned = null;
      if (prunePolicy) {
        const dir = name.includes('/') ? name.slice(0, name.lastIndexOf('/')) : '';
        // Exact-directory scope: a root-level upload must not prune subtrees.
        const applied = await store.applyRetention(prunePolicy, { prefix: dir, directory: dir });
        pruned = {
          directory: dir || '/',
          deleted: applied.deleted,
          failed: applied.failed ?? [],
          keep: applied.keep,
        };
      }

      out(
        flags,
        pruned ? { ...result, pruned } : result,
        `Uploaded ${result.name} (id ${result.id}) — ${formatBytes(result.size)} in ${result.durationMs} ms`,
      );
      if (pruned && !flags.json) {
        process.stdout.write(
          `Pruned ${pruned.deleted.length} older backup(s) in ${pruned.directory} (keeping ${pruned.keep})\n`,
        );
        for (const item of pruned.deleted) process.stdout.write(`  - ${item.id}  ${item.name}\n`);
        for (const f of pruned.failed) process.stdout.write(`  ! ${f.id} ${f.name}: ${f.error}\n`);
      }
      return 0;
    }

    case 'download': {
      const id = Number(positional[0]);
      const target = positional[1];
      if (!Number.isSafeInteger(id) || id <= 0) {
        throw new AppError('download requires a numeric backup id', { status: 400, code: 'bad_request' });
      }
      if (!target) throw new AppError('download requires a target file path', { status: 400, code: 'bad_request' });
      const abs = resolve(target);
      await mkdir(dirname(abs), { recursive: true });

      const { stream, result, metadata } = await store.open(id);
      const progress = flags['no-progress'] ? null : createProgressReporter();
      const started = Date.now();
      let written = 0;
      const total = metadata?.size;
      // Write to a temp sibling and rename on success. A failed transfer
      // (disk full, network drop) must never leave a truncated file that looks
      // like a usable backup.
      const temp = `${abs}.part`;
      try {
        const counter = new Transform({
          transform(chunk, _enc, cb) {
            written += chunk.length;
            progress?.onProgress({
              phase: 'download',
              bytes: written,
              total,
              elapsedMs: Date.now() - started,
            });
            cb(null, chunk);
          },
        });
        await pipeline(stream, counter, createWriteStream(temp));
        await rename(temp, abs);
      } catch (err) {
        await rm(temp, { force: true }).catch(() => {});
        throw err;
      } finally {
        progress?.done();
      }
      const info = result ? await result : null;
      const payload = { id, path: abs, size: info?.size ?? statSync(abs).size, sha256: info?.sha256 };
      out(flags, payload, `Downloaded backup ${id} to ${abs} (${formatBytes(payload.size)})`);
      return 0;
    }

    case 'delete': {
      const id = Number(positional[0]);
      if (!Number.isSafeInteger(id) || id <= 0) {
        throw new AppError('delete requires a numeric backup id', { status: 400, code: 'bad_request' });
      }
      const result = await store.remove(id);
      out(flags, result, `Deleted backup ${id}${result.name ? ` (${result.name})` : ''}`);
      return 0;
    }

    case 'verify': {
      const id = Number(positional[0]);
      if (!Number.isSafeInteger(id) || id <= 0) {
        throw new AppError('verify requires a numeric backup id', { status: 400, code: 'bad_request' });
      }
      const result = await store.verify(id);
      out(flags, result, `Backup ${id} verified — ${formatBytes(result.size)}, sha256 ${result.sha256}`);
      return 0;
    }

    case 'revisions': {
      const id = Number(positional[0]);
      if (!Number.isSafeInteger(id) || id <= 0) {
        throw new AppError('revisions requires a numeric backup id', { status: 400, code: 'bad_request' });
      }
      const payload = await store.listRevisions(id);
      const revisions = (payload.revisions ?? []).map((r) => ({
        revisionId: r.revisionid,
        size: r.size,
        created: r.created,
      }));
      out(flags, { id, revisions }, table(revisions, [
        { header: 'REVISION', value: (r) => r.revisionId },
        { header: 'SIZE', value: (r) => formatBytes(r.size) },
        { header: 'CREATED', value: (r) => r.created },
      ]));
      return 0;
    }

    case 'retention': {
      const policy = {
        keepLast: num(flags['keep-last'], config.retention.keepLast),
        keepDays: num(flags['keep-days'], config.retention.keepDays),
        keepDaily: num(flags['keep-daily'], config.retention.keepDaily),
        keepWeekly: num(flags['keep-weekly'], config.retention.keepWeekly),
        keepMonthly: num(flags['keep-monthly'], config.retention.keepMonthly),
      };
      const prefix = flags.prefix ? normaliseName(flags.prefix) : '';
      const dryRun = Boolean(flags['dry-run']);
      const result = await store.applyRetention(policy, {
        prefix,
        dryRun,
        includeUnreadable: Boolean(flags['include-unreadable']),
      });

      if (flags.json) {
        out(flags, result);
        return 0;
      }
      process.stdout.write(
        `${dryRun ? 'Would delete' : 'Deleted'} ${result.remove.length} of ${result.total} backups ` +
          `(keeping ${result.keep})\n`,
      );
      for (const item of result.remove) {
        process.stdout.write(`  - ${item.id}  ${item.name}  ${item.createdAt ?? item.modified ?? ''}\n`);
      }
      if (result.failed?.length) {
        process.stdout.write(`\n${result.failed.length} deletion(s) failed:\n`);
        for (const f of result.failed) process.stdout.write(`  ! ${f.id} ${f.name}: ${f.error}\n`);
      }
      if (result.unreadable?.length) {
        process.stdout.write(
          `\n${result.unreadable.length} object(s) could not be read and were skipped:\n`,
        );
        for (const u of result.unreadable) process.stdout.write(`  ? ${u.id} ${u.name}: ${u.error}\n`);
        process.stdout.write('Re-run with --include-unreadable to delete them.\n');
      }
      return 0;
    }

    default:
      process.stderr.write(`Unknown command: ${command}\n\n${USAGE}\n`);
      return 2;
  }
}

/**
 * Reads one line from stdin. Used by `login-manual` to accept the pasted
 * redirect URL. Resolves to '' on EOF so the caller can fail cleanly.
 */
function promptLine(question) {
  return new Promise((resolve) => {
    const { stdin, stdout } = process;
    stdout.write(question);
    let buffer = '';
    const onData = (chunk) => {
      buffer += chunk.toString('utf8');
      const nl = buffer.indexOf('\n');
      if (nl === -1) return;
      cleanup();
      resolve(buffer.slice(0, nl).replace(/\r$/, ''));
    };
    const onEnd = () => {
      cleanup();
      resolve(buffer.trim());
    };
    const cleanup = () => {
      stdin.off('data', onData);
      stdin.off('end', onEnd);
      stdin.pause();
    };
    stdin.setEncoding('utf8');
    stdin.on('data', onData);
    stdin.on('end', onEnd);
    stdin.resume();
  });
}

function num(value, fallback) {
  if (value === undefined || value === true) return fallback;
  const n = Number(value);
  if (!Number.isInteger(n) || n < 0) {
    throw new AppError(`Expected a non-negative integer, got "${value}"`, {
      status: 400,
      code: 'bad_request',
    });
  }
  return n;
}

main()
  .then((code) => {
    if (code !== null) process.exitCode = code;
  })
  .catch((err) => {
    if (err instanceof AppError) {
      process.stderr.write(`error: ${err.message}\n`);
      if (err.details) process.stderr.write(`${JSON.stringify(err.details, null, 2)}\n`);
    } else {
      process.stderr.write(`error: ${err?.stack || err}\n`);
    }
    process.exitCode = 1;
  });
