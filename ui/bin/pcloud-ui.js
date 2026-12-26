#!/usr/bin/env node
import { existsSync, readFileSync, statSync } from 'node:fs';
import { resolve } from 'node:path';
import process from 'node:process';

import { createLogger } from '../server/util/log.js';
import { AppError } from '../server/util/errors.js';
import { loadUiEnv } from '../server/env/loader.js';
import { loadUiConfig, validatePassword } from '../server/config.js';
import { createUiApp } from '../server/app.js';
import { UserStore } from '../server/auth/users.js';
import {
  createEnvKeyFile,
  decryptEnvText,
  encryptEnvText,
  hasEncryptedValues,
  isEncryptedEnvValue,
  listPlaintextKeys,
  resolveEnvKey,
  withEnvFileLockSync,
  writeFileAtomicSync,
} from '../server/env/vault.js';
import { parseDotEnv } from '../server/env/parse.js';

const USAGE = `pcloud-ui — web dashboard and read/write API for the pCloud Backup Bridge

Usage:
  pcloud-ui serve                         Start the dashboard server
  pcloud-ui user add <username>           Add a dashboard user (Argon2id password hash)
  pcloud-ui user list                     List dashboard users
  pcloud-ui user passwd <username>        Change a user's password
  pcloud-ui user remove <username>        Remove a dashboard user

  pcloud-ui env keygen                    Create an X25519 key pair for enc:v1: env values
  pcloud-ui env encrypt [--in-place] [FILE]
                                          Encrypt plaintext values in the UI env file
  pcloud-ui env decrypt [FILE]            Print a decrypted copy to stdout
  pcloud-ui env status [FILE]             Show which env values are encrypted
  pcloud-ui env show [FILE]               Print decrypted values (key vars omitted)

Global options:
  --env <path>        Env file (default: UI_ENV_FILE, PCB_ENV_FILE, or ./.env)
  --key-file <path>   Env encryption key file (default: .env.key next to the env file)
  --password-stdin    Read the password from stdin (user add / passwd)
  --password <pw>     Supply the password on the command line (avoid: shell history)
  --json              Machine-readable output
  --force             Replace an existing env key file (env keygen)
  --verbose           Debug logging

The env file supports enc:v1: values (X25519 + HKDF-SHA256 + AES-256-GCM), the
same scheme as pcloud-backup. Set UI_ADMIN_USERNAME and UI_ADMIN_PASSWORD to
create the first dashboard user on start; after that users live in
UI_DATA_DIR/users.json with Argon2id password hashes.`;

const BOOLEAN_FLAGS = new Set([
  'json',
  'verbose',
  'help',
  'in-place',
  'force',
  'password-stdin',
]);

function parseArgs(argv) {
  const flags = {};
  const positional = [];
  const args = [...argv];
  for (let i = 0; i < args.length; i += 1) {
    const arg = args[i];
    if (arg === '--help' || arg === '-h') {
      flags.help = true;
    } else if (arg.startsWith('--')) {
      const eq = arg.indexOf('=');
      if (eq !== -1) {
        flags[arg.slice(2, eq)] = arg.slice(eq + 1);
      } else {
        const name = arg.slice(2);
        if (BOOLEAN_FLAGS.has(name)) {
          flags[name] = true;
        } else {
          const next = args[i + 1];
          if (next === undefined || next.startsWith('--')) {
            flags[name] = true;
          } else {
            flags[name] = next;
            i += 1;
          }
        }
      }
    } else {
      positional.push(arg);
    }
  }
  return { command: positional.shift(), subcommand: positional[0], flags, positional };
}

function out(flags, payload, human) {
  if (flags.json) {
    process.stdout.write(`${JSON.stringify(payload, null, 2)}\n`);
    return;
  }
  if (human) process.stdout.write(`${human}\n`);
}

function envFileFor(flags, positional) {
  if (positional[0]) return resolve(positional[0]);
  if (Object.prototype.hasOwnProperty.call(flags, 'env')) {
    return resolve(flags.env || '.env');
  }
  return resolve(process.env.UI_ENV_FILE || process.env.PCB_ENV_FILE || '.env');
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
  const mode = existsSync(file) ? statSync(file).mode & 0o777 : 0o600;
  writeFileAtomicSync(file, text, { mode });
}

function linePrompt(question) {
  return new Promise((resolvePromise) => {
    const { stdin, stdout } = process;
    stdout.write(question);
    let buffer = '';
    const onData = (chunk) => {
      buffer += chunk.toString('utf8');
      const nl = buffer.indexOf('\n');
      if (nl === -1) return;
      cleanup();
      resolvePromise(buffer.slice(0, nl).replace(/\r$/, ''));
    };
    const onEnd = () => {
      cleanup();
      resolvePromise(buffer.trim());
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

function hiddenPrompt(question) {
  if (!process.stdin.isTTY) return linePrompt(question);
  return new Promise((resolvePromise) => {
    const { stdin, stdout } = process;
    stdout.write(question);
    stdin.setRawMode(true);
    stdin.resume();
    stdin.setEncoding('utf8');
    let value = '';
    const finish = (text) => {
      stdin.setRawMode(false);
      stdin.pause();
      stdin.off('data', onData);
      stdout.write('\n');
      resolvePromise(text);
    };
    const onData = (chunk) => {
      for (const ch of chunk) {
        if (ch === '\r' || ch === '\n') {
          finish(value);
          return;
        }
        if (ch === '\u0003') {
          finish('');
          process.exit(130);
        }
        if (ch === '\u007f' || ch === '\b') {
          value = value.slice(0, -1);
          continue;
        }
        if (ch >= ' ') value += ch;
      }
    };
    stdin.on('data', onData);
  });
}

async function readPassword(flags, { confirm = false } = {}) {
  if (typeof flags.password === 'string') return flags.password;
  if (flags['password-stdin']) {
    const chunks = [];
    for await (const chunk of process.stdin) chunks.push(chunk);
    return Buffer.concat(chunks).toString('utf8').replace(/\r?\n$/, '');
  }
  const first = await hiddenPrompt('Password: ');
  const problem = validatePassword(first);
  if (problem) throw new AppError(problem, { status: 400, code: 'bad_request' });
  if (confirm) {
    const second = await hiddenPrompt('Confirm password: ');
    if (first !== second) {
      throw new AppError('Passwords do not match', { status: 400, code: 'bad_request' });
    }
  }
  return first;
}

/**
 * Key file explicitly configured for the dashboard: `--key-file` wins, then
 * UI_ENV_KEY_FILE, then PCB_ENV_KEY_FILE. resolveEnvKey handles the env vars
 * itself, but keygen/create need the path directly.
 */
function keyFileOption(flags) {
  return (
    flags['key-file'] ||
    String(process.env.UI_ENV_KEY_FILE || '').trim() ||
    String(process.env.PCB_ENV_KEY_FILE || '').trim() ||
    undefined
  );
}

function keyContext(flags, file) {
  return resolveEnvKey({ envFile: file, env: process.env, keyFile: keyFileOption(flags) });
}

function ensureKeyForFile(flags, file, { create = false } = {}) {
  let key = keyContext(flags, file);
  if (!key.privateKey && !key.publicKey && create) {
    if (hasEncryptedValues(readTextFile(file)) && !flags.force) {
      throw new AppError(
        'This file already contains enc:v1: values but no matching key is available; ' +
          'restore the key file or pass --force to create a new one',
        { status: 400, code: 'env_key_missing' },
      );
    }
    const created = createEnvKeyFile({ envFile: file, keyFile: keyFileOption(flags), force: Boolean(flags.force) });
    key = { privateKey: created.privateKey, publicKey: created.publicKey, keyFile: created.path };
  }
  return key;
}

async function runEnvCommand({ flags, positional }) {
  const sub = positional[0];
  const rest = positional.slice(1);
  const file = envFileFor(flags, rest);

  if (sub === 'keygen') {
    const created = createEnvKeyFile({ envFile: file, keyFile: keyFileOption(flags), force: Boolean(flags.force) });
    const payload = { path: created.path, publicKey: created.publicKey };
    out(
      flags,
      payload,
      `Created ${created.path}\nPCB_ENV_PUBLIC_KEY=${created.publicKey}\n` +
        '(back up the private key; without it encrypted values cannot be recovered)',
    );
    return 0;
  }

  if (sub === 'status') {
    const text = readTextFile(file);
    const values = parseDotEnv(text);
    const keys = Object.keys(values).filter((k) => !k.startsWith('PCB_ENV_'));
    const payload = {
      file,
      encrypted: keys.filter((k) => isEncryptedEnvValue(values[k])),
      plaintext: listPlaintextKeys(text),
      empty: keys.filter((k) => values[k] === ''),
    };
    const lines = [
      `Encrypted: ${payload.encrypted.length}`,
      `Plaintext: ${payload.plaintext.length}`,
      ...payload.plaintext.map((k) => `  ! ${k}`),
    ];
    out(flags, payload, lines.join('\n'));
    return 0;
  }

  if (sub === 'show') {
    const text = readTextFile(file);
    const key = ensureKeyForFile(flags, file);
    const decrypted = decryptEnvText(text, key.privateKey, { format: false });
    const values = parseDotEnv(decrypted);
    const payload = {};
    for (const [k, v] of Object.entries(values)) {
      payload[k] = k.startsWith('PCB_ENV_') ? '<redacted key>' : v;
    }
    if (flags.json) {
      out(flags, payload);
    } else {
      for (const [k, v] of Object.entries(payload)) process.stdout.write(`${k}=${v}\n`);
    }
    return 0;
  }

  if (sub === 'decrypt') {
    const key = ensureKeyForFile(flags, file);
    if (flags['in-place']) {
      withEnvFileLockSync(file, () => {
        const decrypted = decryptEnvText(readTextFile(file), key.privateKey);
        writeTextFile(file, decrypted);
      });
      out(flags, { file, decrypted: true }, `Wrote decrypted values to ${file}`);
      return 0;
    }
    const decrypted = decryptEnvText(readTextFile(file), key.privateKey);
    process.stdout.write(decrypted.endsWith('\n') ? decrypted : `${decrypted}\n`);
    return 0;
  }

  if (sub === 'encrypt') {
    const key = ensureKeyForFile(flags, file, { create: true });
    if (!key.publicKey) {
      throw new AppError('No env public key available to encrypt values', {
        status: 400,
        code: 'env_key_missing',
      });
    }
    if (flags['in-place']) {
      // Read-modify-write under the shared lock: the bridge container may be
      // encrypting the same file at the same moment.
      const { changed } = withEnvFileLockSync(file, () => {
        const text = readTextFile(file);
        const result = encryptEnvText(text, key.publicKey);
        if (result.changed) writeTextFile(file, result.text);
        return result;
      });
      out(
        flags,
        { file, changed, keyFile: key.keyFile },
        changed ? `Encrypted plaintext values in ${file}` : `Nothing to encrypt in ${file}`,
      );
      return 0;
    }
    const { text: next } = encryptEnvText(readTextFile(file), key.publicKey);
    process.stdout.write(next.endsWith('\n') ? next : `${next}\n`);
    return 0;
  }

  throw new AppError(`Unknown env command: ${sub || '(none)'}`, { status: 400, code: 'bad_request' });
}

async function runUserCommand({ flags, positional }) {
  const sub = positional[0];
  const envResult = loadUiEnv({
    file: envFileFor(flags, positional.slice(2)),
    keyFile: flags['key-file'],
    required: Object.prototype.hasOwnProperty.call(flags, 'env'),
  });
  const config = loadUiConfig(process.env, { requireBridgeToken: false });
  const logger = createLogger({ ...config.log, level: flags.verbose ? 'debug' : config.log.level });
  const users = new UserStore({
    file: config.usersFile,
    logger,
    argon2: config.argon2,
  });
  await users.init();

  if (sub === 'list') {
    const list = users.list();
    out(
      flags,
      { users: list },
      list.length
        ? list.map((u) => `${u.username}${u.disabled ? ' (disabled)' : ''}  created ${u.createdAt}`).join('\n')
        : 'No dashboard users configured.',
    );
    return 0;
  }

  if (sub === 'add') {
    const username = positional[1];
    if (!username) throw new AppError('user add requires a username', { status: 400, code: 'bad_request' });
    const password = await readPassword(flags, { confirm: true });
    const user = await users.createUser({ username, password });
    out(flags, { user }, `Added dashboard user ${user.username}`);
    return 0;
  }

  if (sub === 'passwd') {
    const username = positional[1];
    if (!username) throw new AppError('user passwd requires a username', { status: 400, code: 'bad_request' });
    const password = await readPassword(flags, { confirm: true });
    const user = await users.setPassword(username, password);
    out(flags, { user }, `Changed password for ${user.username}`);
    return 0;
  }

  if (sub === 'remove') {
    const username = positional[1];
    if (!username) throw new AppError('user remove requires a username', { status: 400, code: 'bad_request' });
    const result = await users.removeUser(username);
    out(flags, result, `Removed dashboard user ${result.username}`);
    return 0;
  }

  throw new AppError(`Unknown user command: ${sub || '(none)'}`, { status: 400, code: 'bad_request' });
}

async function main() {
  const { command, flags, positional } = parseArgs(process.argv.slice(2));
  if (!command || flags.help || command === 'help') {
    process.stdout.write(`${USAGE}\n`);
    return 0;
  }

  if (command === 'env') {
    return runEnvCommand({ flags, positional });
  }
  if (command === 'user') {
    return runUserCommand({ flags, positional });
  }
  if (command !== 'serve') {
    process.stderr.write(`Unknown command: ${command}\n\n${USAGE}\n`);
    return 2;
  }

  const envFile = envFileFor(flags, []);
  const explicit = Object.prototype.hasOwnProperty.call(flags, 'env');
  const loaded = loadUiEnv({
    file: envFile,
    keyFile: flags['key-file'],
    required: explicit,
  });
  const config = loadUiConfig(process.env);
  const logger = createLogger({ ...config.log, level: flags.verbose ? 'debug' : config.log.level });
  const app = await createUiApp({ config, logger });

  await new Promise((resolvePromise, reject) => {
    app.server.once('error', reject);
    app.server.listen(config.port, config.host, () => {
      logger.info('Dashboard listening', {
        url: `http://${config.host}:${config.port}`,
        bridge: config.bridgeUrl,
        envFile: loaded.path,
        envLoaded: loaded.loaded,
        users: app.users.count(),
      });
      resolvePromise();
    });
  });

  if (app.users.count() === 0) {
    logger.warn(
      'No dashboard users exist yet. Set UI_ADMIN_USERNAME/UI_ADMIN_PASSWORD or run `pcloud-ui user add <name>`.',
    );
  }

  const shutdown = (signal) => {
    logger.info('Shutting down', { signal });
    app.server.closeIdleConnections?.();
    app.server.close(() => process.exit(0));
    setTimeout(() => {
      app.server.closeAllConnections?.();
      process.exit(1);
    }, 10_000).unref();
  };
  process.on('SIGINT', () => shutdown('SIGINT'));
  process.on('SIGTERM', () => shutdown('SIGTERM'));
  if (process.platform === 'win32') process.on('SIGBREAK', () => shutdown('SIGBREAK'));
  return null;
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
