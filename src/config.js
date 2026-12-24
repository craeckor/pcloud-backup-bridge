import { AppError } from './util/errors.js';
import { trimTrailingSlashes } from './util/text.js';
import { totpFromConfig } from './pcloud/totp.js';
import { parseDotEnv } from './env/parse.js';
import { EnvManager } from './env/manager.js';

const LOCATION_HOSTS = {
  us: 'api.pcloud.com',
  eu: 'eapi.pcloud.com',
};

export { parseDotEnv };

/**
 * Loads .env file(s) into process.env, decrypting `enc:v1:` values.
 *
 * Kept as the synchronous compatibility entry point. New code that needs live
 * reloads should use `EnvManager` (see `bin/pcloud-backup.js`).
 *
 * Precedence (highest first): real environment variables, the file passed with
 * `--env`, `./.env`.
 *
 * @param {object} [options]
 * @param {string} [options.path] explicit file path
 * @param {boolean} [options.required] throw when the explicit file is missing
 * @param {object} [options.env] target environment (defaults to process.env)
 * @param {string} [options.keyFile] explicit key file path
 * @param {boolean} [options.watch] keep watching the file for changes
 * @returns {{loaded:boolean, path:string, keys:string[], manager?: EnvManager, encryptedKeys:string[]}}
 */
export function loadDotEnv({
  path,
  required = false,
  env = process.env,
  keyFile,
  watch: watchEnabled = false,
  autoEncrypt,
  encryptPlaintext = false,
  logger,
} = {}) {
  const manager = new EnvManager({
    path,
    required,
    env,
    keyFile,
    logger,
    watch: watchEnabled,
    autoEncrypt: autoEncrypt ?? watchEnabled,
    encryptPlaintext,
  });
  const result = manager.load();
  const encryptedKeys = result.loaded ? manager.encryptedKeys : [];
  return { ...result, manager, encryptedKeys };
}

function bool(value, fallback = false) {
  if (value === undefined || value === null) return fallback;
  // Trim first: `Environment=PCLOUD_ENCRYPTION_ENABLED= ` in a systemd unit or
  // a stray space in .env must not silently evaluate to false. Turning
  // encryption off by accident writes plaintext backups while the operator
  // believes they are encrypted, so a whitespace-only value is "unset", never
  // "false".
  const text = String(value).trim();
  if (text === '') return fallback;
  const lower = text.toLowerCase();
  if (['1', 'true', 'yes', 'on'].includes(lower)) return true;
  if (['0', 'false', 'no', 'off'].includes(lower)) return false;
  // Anything else is a typo. Refuse it rather than guessing a security setting.
  // The value is not echoed: it may be a secret pasted into the wrong variable,
  // and this message reaches the HTTP response and the logs.
  throw new AppError('Expected a boolean (true/false) for a yes/no setting', {
    status: 500,
    code: 'invalid_config',
  });
}

function int(value, fallback) {
  if (value === undefined || value === null) return fallback;
  // Number(' ') is 0, so an untrimmed whitespace value would silently become
  // zero — e.g. PCLOUD_METADATA_CACHE_ENTRIES=' ' would disable the cache.
  const text = String(value).trim();
  if (text === '') return fallback;
  // Number(), not parseInt(): parseInt('1e9') is 1 and parseInt('12abc') is 12,
  // both silently wrong. A non-numeric value must fail loudly.
  const n = Number(text);
  // The offending value is deliberately not echoed: a secret pasted into the
  // wrong variable (PCLOUD_ENCRYPTION_ENABLED=<api token>) would otherwise be
  // printed into an invalid_config error, which reaches the HTTP response.
  if (!Number.isInteger(n)) throw new AppError('Expected an integer for a numeric setting', {
    status: 500,
    code: 'invalid_config',
  });
  return n;
}

function normaliseFolder(folder) {
  if (folder === undefined || folder === null) return '/Backups';
  let out = String(folder).trim().replace(/\\/g, '/');
  // Whitespace-only is unset, never the pCloud root. Treating it as '/' made
  // listing and retention operate on the whole account.
  if (!out) return '/Backups';
  if (!out.startsWith('/')) out = `/${out}`;
  out = trimTrailingSlashes(out);
  return out === '' ? '/' : out;
}

/**
 * Reads and validates configuration from the environment.
 * Throws AppError with code "invalid_config" when something is unusable.
 *
 * @param {object} [env] environment to read (defaults to process.env)
 * @param {object} [options]
 * @param {boolean} [options.requireCredentials] when false, a missing pCloud
 *   credential is not an error. Used by `login`, which exists to obtain one.
 */
export function loadConfig(env = process.env, { requireCredentials = true } = {}) {
  const location = String(env.PCLOUD_LOCATION || '').trim().toLowerCase();
  const explicitHost = String(env.PCLOUD_API_HOST || '').trim();
  // Remember whether the operator actually chose a host/location. The US host
  // is only a fallback for API calls; the OAuth redirect names the account's
  // real data centre (`hostname=eapi.pcloud.com`), and the fallback must not
  // override it during `login`/`login-manual`.
  const apiHostExplicit = Boolean(explicitHost || LOCATION_HOSTS[location]);
  let apiHost = explicitHost || LOCATION_HOSTS[location] || '';
  if (!apiHost) {
    // Default to the US host when nothing else is configured.
    apiHost = LOCATION_HOSTS.us;
  }
  // Preserve an explicit scheme (http:// is useful for local proxies and tests).
  const schemeMatch = /^(https?):\/\//i.exec(apiHost);
  const scheme = schemeMatch ? schemeMatch[1].toLowerCase() : 'https';
  apiHost = trimTrailingSlashes(apiHost.replace(/^https?:\/\//i, ''));
  if (!apiHost || /\s/.test(apiHost)) {
    throw new AppError('PCLOUD_API_HOST must be a hostname (without spaces)', {
      status: 500,
      code: 'invalid_config',
    });
  }
  if (scheme === 'http' && !bool(env.PCLOUD_ALLOW_INSECURE_HTTP, false)) {
    // pCloud carries the token in the query string, so plain http exposes it
    // to every intermediary. Loopback is still allowed for local proxies/tests.
    const hostOnly = apiHost.replace(/:\d+$/, '').replace(/^\[|\]$/g, '').toLowerCase();
    const loopback = hostOnly === 'localhost' || hostOnly === '::1' || hostOnly.startsWith('127.');
    if (!loopback) {
      throw new AppError(
        'PCLOUD_API_HOST cannot use http:// for a non-loopback host: the pCloud token travels in the query string',
        { status: 500, code: 'invalid_config' },
      );
    }
  }

  const auth = env.PCLOUD_AUTH || env.PCLOUD_ACCESS_TOKEN || '';
  // pCloud has two token parameters that are not interchangeable: OAuth
  // bearer tokens go in `access_token`, session tokens (from /login,
  // /tfa_login or getauth) go in `auth`. PCLOUD_AUTH is documented as an
  // OAuth token; a session token pasted there needs PCLOUD_AUTH_PARAM=auth
  // (the `login-password` command prints exactly that line).
  const authParamRaw = String(env.PCLOUD_AUTH_PARAM || '').trim().toLowerCase();
  if (authParamRaw && authParamRaw !== 'auth' && authParamRaw !== 'access_token') {
    throw new AppError('PCLOUD_AUTH_PARAM must be "auth" or "access_token"', {
      status: 500,
      code: 'invalid_config',
    });
  }
  const username = env.PCLOUD_USERNAME || '';
  const password = env.PCLOUD_PASSWORD || '';
  // Base32 TOTP secret (or the whole otpauth:// URI) for accounts with 2FA.
  const tfaSecret = String(env.PCLOUD_TFA_SECRET || '').trim();

  const encryptionKey = env.PCLOUD_ENCRYPTION_KEY || '';
  const passphrase = env.PCLOUD_ENCRYPTION_PASSPHRASE || '';

  if (location && location !== 'us' && location !== 'eu') {
    throw new AppError('PCLOUD_LOCATION must be "us" or "eu"', { status: 500, code: 'invalid_config' });
  }
  const config = {
    apiHost,
    apiHostExplicit,
    scheme,
    location: location || (apiHost.startsWith('eapi') ? 'eu' : 'us'),
    auth,
    authParam: authParamRaw || (auth ? 'access_token' : 'auth'),
    username,
    password,
    tfaSecret,
    appKey: env.PCLOUD_APP_KEY || '',
    appSecret: env.PCLOUD_APP_SECRET || '',
    backupFolder: normaliseFolder(env.PCLOUD_BACKUP_FOLDER),
    encryption: {
      enabled: bool(env.PCLOUD_ENCRYPTION_ENABLED, Boolean(encryptionKey || passphrase)),
      key: encryptionKey,
      passphrase,
      // scrypt parameters are stored in each file header, these are the defaults
      // used when deriving a key from a passphrase.
      scrypt: {
        N: int(env.PCLOUD_SCRYPT_N, 1 << 15),
        r: int(env.PCLOUD_SCRYPT_R, 8),
        p: int(env.PCLOUD_SCRYPT_P, 1),
      },
    },
    server: {
      host: env.BRIDGE_HOST || '127.0.0.1',
      port: int(env.BRIDGE_PORT, 8787),
      apiToken: env.BRIDGE_API_TOKEN || '',
      maxUploadBytes: int(env.BRIDGE_MAX_UPLOAD_BYTES, 0),
      requestTimeoutMs: int(env.BRIDGE_REQUEST_TIMEOUT_MS, 0),
      uploadStallTimeoutMs: int(env.BRIDGE_UPLOAD_STALL_TIMEOUT_MS, 120_000),
      maxConcurrentRequests: int(env.BRIDGE_MAX_CONCURRENT_REQUESTS, 32),
    },
    cache: {
      metadataEntries: int(env.PCLOUD_METADATA_CACHE_ENTRIES, 5000),
      folderEntries: int(env.PCLOUD_FOLDER_CACHE_ENTRIES, 2048),
    },
    health: {
      staleAfterMs: int(env.BRIDGE_HEALTH_STALE_MS, 15 * 60_000),
    },
    retention: {
      keepLast: int(env.BACKUP_KEEP_LAST, 0),
      keepDays: int(env.BACKUP_KEEP_DAYS, 0),
      keepDaily: int(env.BACKUP_KEEP_DAILY, 0),
      keepWeekly: int(env.BACKUP_KEEP_WEEKLY, 0),
      keepMonthly: int(env.BACKUP_KEEP_MONTHLY, 0),
    },
    log: {
      level: env.PCB_LOG_LEVEL || 'info',
      format: env.PCB_LOG_FORMAT || 'text',
    },
    upload: {
      chunkSize: int(env.PCLOUD_UPLOAD_CHUNK_SIZE, 8 * 1024 * 1024),
      retries: int(env.PCLOUD_UPLOAD_RETRIES, 3),
    },
    // How many pCloud calls run at once during a listing (one metadata read per
    // object) and during retention (one delete per object). Named for what it
    // does rather than "upload": it does not parallelise a single upload, it
    // fans out the per-object calls around one.
    metadataConcurrency: int(env.PCLOUD_METADATA_CONCURRENCY, 8),
  };

  validate(config, { requireCredentials });
  return config;
}

function validate(config, { requireCredentials = true } = {}) {
  const fail = (message) => {
    throw new AppError(message, { status: 500, code: 'invalid_config' });
  };

  if (config.username && !config.password) fail('PCLOUD_USERNAME is set but PCLOUD_PASSWORD is missing.');
  if (config.password && !config.username) fail('PCLOUD_PASSWORD is set but PCLOUD_USERNAME is missing.');
  if (config.tfaSecret) {
    // Validate now: a typo in the secret should fail at startup with a config
    // error, not as a "code rejected" 502 in the middle of the first upload.
    try {
      totpFromConfig(config.tfaSecret);
    } catch {
      // The offending value is not echoed — it is a credential.
      fail(
        'PCLOUD_TFA_SECRET is not a valid base32 TOTP secret or otpauth:// URI.',
      );
    }
  }
  if (requireCredentials && !config.auth && !(config.username && config.password)) {
    fail(
      'No pCloud credentials configured. Set PCLOUD_AUTH (recommended) or PCLOUD_USERNAME and PCLOUD_PASSWORD.\n' +
        'Put them in a .env file next to package.json, or export them in your shell.',
    );
  }

  if (config.encryption.enabled) {
    if (!config.encryption.key && !config.encryption.passphrase) {
      fail(
        'Encryption is enabled but neither PCLOUD_ENCRYPTION_KEY (base64, 32 bytes) nor PCLOUD_ENCRYPTION_PASSPHRASE is set.',
      );
    }
    if (config.encryption.key) {
      const raw = Buffer.from(config.encryption.key, 'base64');
      if (raw.length !== 32) {
        fail('PCLOUD_ENCRYPTION_KEY must be base64 encoding of exactly 32 bytes (AES-256 key).');
      }
    }
  }

  if (config.server.port < 1 || config.server.port > 65535) fail('BRIDGE_PORT must be between 1 and 65535.');
  if (config.server.maxUploadBytes < 0) fail('BRIDGE_MAX_UPLOAD_BYTES must not be negative.');
  if (config.server.requestTimeoutMs < 0) fail('BRIDGE_REQUEST_TIMEOUT_MS must not be negative.');
  if (config.server.uploadStallTimeoutMs < 0) {
    fail('BRIDGE_UPLOAD_STALL_TIMEOUT_MS must not be negative.');
  }
  if (config.server.uploadStallTimeoutMs > 3_600_000) {
    fail('BRIDGE_UPLOAD_STALL_TIMEOUT_MS must not exceed 3600000 (1 hour).');
  }
  if (config.server.maxConcurrentRequests < 1) fail('BRIDGE_MAX_CONCURRENT_REQUESTS must be at least 1.');
  // Upper bound matters: each in-flight request holds stream buffers, so an
  // unbounded cap defeats the memory guard in server.js.
  if (config.server.maxConcurrentRequests > 4096) {
    fail('BRIDGE_MAX_CONCURRENT_REQUESTS must not exceed 4096.');
  }
  if (config.cache.metadataEntries < 0) fail('PCLOUD_METADATA_CACHE_ENTRIES must not be negative.');
  if (config.cache.metadataEntries > 1_000_000) {
    fail('PCLOUD_METADATA_CACHE_ENTRIES must not exceed 1000000.');
  }
  if (config.cache.folderEntries < 1) fail('PCLOUD_FOLDER_CACHE_ENTRIES must be at least 1.');
  if (config.cache.folderEntries > 1_000_000) {
    fail('PCLOUD_FOLDER_CACHE_ENTRIES must not exceed 1000000.');
  }
  if (config.health.staleAfterMs < 1000) fail('BRIDGE_HEALTH_STALE_MS must be at least 1000.');
  // An absurd value silently disables the staleness watchdog: the bridge keeps
  // reporting "ok" long after it stopped reaching pCloud.
  if (config.health.staleAfterMs > 86_400_000) {
    fail('BRIDGE_HEALTH_STALE_MS must not exceed 86400000 (24 hours).');
  }
  if (config.upload.chunkSize < 64 * 1024) fail('PCLOUD_UPLOAD_CHUNK_SIZE must be at least 65536 bytes.');
  // The cipher refuses anything above MAX_CHUNK_SIZE, and each encrypt holds a
  // staging buffer of this size, so an oversized value breaks every upload
  // with a misleading decryption error and costs RAM per concurrent transfer.
  if (config.upload.chunkSize > 64 * 1024 * 1024) {
    fail('PCLOUD_UPLOAD_CHUNK_SIZE must not exceed 67108864 bytes (64 MiB).');
  }
  if (config.metadataConcurrency < 1) fail('PCLOUD_METADATA_CONCURRENCY must be at least 1.');
  if (config.metadataConcurrency > 64) fail('PCLOUD_METADATA_CONCURRENCY must not exceed 64.');
  if (config.upload.retries < 0) fail('PCLOUD_UPLOAD_RETRIES must not be negative.');
  if (config.upload.retries > 20) fail('PCLOUD_UPLOAD_RETRIES must not exceed 20.');

  // scrypt cost is a RAM multiplier: 128*N*r bytes per derivation. Unbounded
  // N/r let a config typo demand gigabytes per upload (N=2^22,r=32 is 16 GiB),
  // and the chosen values are baked into every file header, so bad ones make
  // backups unreadable elsewhere too.
  const { N, r, p } = config.encryption.scrypt;
  if (N < 1024 || N > 1 << 20 || (N & (N - 1)) !== 0) {
    fail('PCLOUD_SCRYPT_N must be a power of two between 1024 and 1048576.');
  }
  if (r < 1 || r > 32) fail('PCLOUD_SCRYPT_R must be between 1 and 32.');
  if (p < 1 || p > 16) fail('PCLOUD_SCRYPT_P must be between 1 and 16.');
  const scryptBytes = 128 * N * r;
  if (scryptBytes > 1 << 30) {
    fail(
      `scrypt parameters need ~${Math.round(scryptBytes / 1024 ** 3)} GiB of memory per key derivation; ` +
        'reduce PCLOUD_SCRYPT_N or PCLOUD_SCRYPT_R.',
    );
  }

  for (const [name, value] of Object.entries(config.retention)) {
    if (!Number.isInteger(value) || value < 0) {
      fail(`BACKUP_${name.replace(/[A-Z]/g, (c) => `_${c}`).toUpperCase()} must be a non-negative integer.`);
    }
  }
}

export { LOCATION_HOSTS };
