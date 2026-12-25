import { existsSync, readFileSync } from 'node:fs';
import { resolve } from 'node:path';
import { AppError } from '../util/errors.js';
import { decryptEnvValue, isEncryptedEnvValue } from './crypto.js';
import { decryptEnvValues, resolveEnvKey } from './vault.js';
import { parseDotEnv } from './parse.js';

/**
 * Loads a `.env` file (including `enc:v1:` values encrypted with the same
 * X25519 + HKDF + AES-256-GCM scheme as pcloud-backup) into an environment.
 *
 * Rules mirror the bridge:
 *   - a real environment variable wins over the file; a whitespace-only value
 *     counts as unset
 *   - encrypted values already in the environment are decrypted too
 *   - a missing default file is ignored; a missing explicit file is an error
 */
export function loadUiEnv({
  file,
  keyFile,
  env = process.env,
  required = false,
  logger,
} = {}) {
  const path = resolve(String(file || resolve(process.cwd(), '.env')));
  const exists = existsSync(path);
  if (!exists && required) {
    throw new AppError(`Cannot read env file ${path}: file does not exist`, {
      status: 500,
      code: 'invalid_config',
    });
  }

  // Resolve the key even when the file is missing: encrypted values may have
  // arrived through the real environment.
  let key;
  try {
    key = resolveEnvKey({ envFile: exists ? path : undefined, env, keyFile });
  } catch (err) {
    if (err instanceof AppError) throw err;
    throw new AppError(`Cannot resolve the env encryption key: ${err.message}`, {
      status: 500,
      code: 'env_key_error',
    });
  }

  for (const [name, value] of Object.entries(env)) {
    if (name.startsWith('PCB_ENV_') || !isEncryptedEnvValue(value)) continue;
    if (!key.privateKey) {
      throw new AppError(
        `${name} is an encrypted value but no env key is available ` +
          '(set PCB_ENV_PRIVATE_KEY, UI_ENV_KEY_FILE or provide .env.key next to the env file)',
        { status: 500, code: 'env_key_missing' },
      );
    }
    env[name] = decryptEnvValue(value, key.privateKey);
  }

  if (!exists) {
    return { loaded: false, path, keys: [], files: [] };
  }

  let text;
  try {
    text = readFileSync(path, 'utf8');
  } catch (err) {
    throw new AppError(`Cannot read env file ${path}: ${err.message}`, {
      status: 500,
      code: 'invalid_config',
    });
  }

  const raw = parseDotEnv(text);
  const { values } = decryptEnvValues(raw, { privateKey: key.privateKey, file: path });
  const applied = [];
  for (const [name, value] of Object.entries(values)) {
    if (name.startsWith('PCB_ENV_')) continue;
    const current = env[name];
    const unset = current === undefined || String(current).trim() === '';
    if (!unset) continue;
    env[name] = value;
    applied.push(name);
  }
  logger?.debug?.('Loaded UI env file', { path, keys: applied.length });
  return { loaded: true, path, keys: applied, files: [path] };
}
