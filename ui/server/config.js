import { dirname, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { AppError } from './util/errors.js';
import { trimTrailingSlashes } from './util/text.js';

const UI_ROOT = dirname(dirname(fileURLToPath(import.meta.url)));

function bool(value, fallback = false) {
  if (value === undefined || value === null) return fallback;
  const text = String(value).trim();
  if (text === '') return fallback;
  const lower = text.toLowerCase();
  if (['1', 'true', 'yes', 'on'].includes(lower)) return true;
  if (['0', 'false', 'no', 'off'].includes(lower)) return false;
  throw new AppError('Expected a boolean (true/false) for a yes/no setting', {
    status: 500,
    code: 'invalid_config',
  });
}

function int(value, fallback) {
  if (value === undefined || value === null) return fallback;
  const text = String(value).trim();
  if (text === '') return fallback;
  const n = Number(text);
  if (!Number.isInteger(n)) {
    throw new AppError('Expected an integer for a numeric setting', {
      status: 500,
      code: 'invalid_config',
    });
  }
  return n;
}

function normaliseUrl(raw) {
  const text = String(raw || 'http://127.0.0.1:8787').trim();
  let url;
  try {
    url = new URL(text);
  } catch {
    throw new AppError('UI_BRIDGE_URL must be a valid http:// or https:// URL', {
      status: 500,
      code: 'invalid_config',
    });
  }
  if (url.protocol !== 'http:' && url.protocol !== 'https:') {
    throw new AppError('UI_BRIDGE_URL must use http:// or https://', {
      status: 500,
      code: 'invalid_config',
    });
  }
  if (url.username || url.password) {
    throw new AppError('UI_BRIDGE_URL must not contain credentials', {
      status: 500,
      code: 'invalid_config',
    });
  }
  if (url.search || url.hash) {
    throw new AppError('UI_BRIDGE_URL must not contain a query string or fragment', {
      status: 500,
      code: 'invalid_config',
    });
  }
  return `${url.origin}${trimTrailingSlashes(url.pathname)}`;
}

/**
 * Reads and validates configuration for the dashboard server.
 *
 * Real environment variables have already been layered over the env file by
 * `loadUiEnv`; this function only interprets them.
 */
export function loadUiConfig(env = process.env, { requireBridgeToken = true } = {}) {
  const uiRoot = UI_ROOT;
  const dataDir = resolve(String(env.UI_DATA_DIR || '').trim() || resolve(uiRoot, 'data'));
  const staticDir = resolve(String(env.UI_STATIC_DIR || '').trim() || resolve(uiRoot, 'dist'));
  const envFileRaw = String(env.UI_ENV_FILE || env.PCB_ENV_FILE || '').trim();
  const envFile = envFileRaw ? resolve(envFileRaw) : resolve(process.cwd(), '.env');

  const config = {
    uiRoot,
    host: String(env.UI_HOST || '127.0.0.1').trim(),
    port: int(env.UI_PORT, 8788),
    bridgeUrl: normaliseUrl(env.UI_BRIDGE_URL || env.BRIDGE_URL || 'http://127.0.0.1:8787'),
    bridgeToken: String(env.UI_BRIDGE_TOKEN || env.BRIDGE_API_TOKEN || '').trim(),
    bridgeTimeoutMs: int(env.UI_BRIDGE_TIMEOUT_MS, 120_000),
    bridgeHeadersTimeoutMs: int(env.UI_BRIDGE_HEADERS_TIMEOUT_MS, 120_000),
    verifyTimeoutMs: int(env.UI_VERIFY_TIMEOUT_MS, 0),
    dataDir,
    usersFile: resolve(String(env.UI_USERS_FILE || '').trim() || resolve(dataDir, 'users.json')),
    sessionsFile: resolve(String(env.UI_SESSIONS_FILE || '').trim() || resolve(dataDir, 'sessions.json')),
    envFile,
    envKeyFile: env.UI_ENV_KEY_FILE ? resolve(String(env.UI_ENV_KEY_FILE).trim()) : undefined,
    sessionTtlMs: int(env.UI_SESSION_TTL_MS, 12 * 60 * 60 * 1000),
    cookieSecure: bool(env.UI_COOKIE_SECURE, false),
    trustProxy: bool(env.UI_TRUST_PROXY, false),
    // The read API (overview, backups, folders, metadata) is unauthenticated
    // by default for a loopback-only deployment, which exposes the account
    // email, quota, backup names/sizes/hashes and folder tree to anyone who
    // can reach the port. Set UI_PUBLIC_READ=false to require a session.
    publicRead: bool(env.UI_PUBLIC_READ, true),
    adminUsername: String(env.UI_ADMIN_USERNAME || '').trim(),
    adminPassword: String(env.UI_ADMIN_PASSWORD || ''),
    staticDir,
    log: {
      level: String(env.UI_LOG_LEVEL || env.PCB_LOG_LEVEL || 'info').trim(),
      format: String(env.UI_LOG_FORMAT || env.PCB_LOG_FORMAT || 'text').trim(),
    },
    argon2: {
      memoryCost: int(env.UI_ARGON2_MEMORY_KIB, 19_456),
      timeCost: int(env.UI_ARGON2_TIME_COST, 2),
      parallelism: int(env.UI_ARGON2_PARALLELISM, 1),
    },
    login: {
      maxFailures: int(env.UI_LOGIN_MAX_FAILURES, 10),
      windowMs: int(env.UI_LOGIN_WINDOW_MS, 15 * 60_000),
      lockoutMs: int(env.UI_LOGIN_LOCKOUT_MS, 15 * 60_000),
    },
  };

  validateConfig(config, { requireBridgeToken });
  return config;
}

/** Password rules shared by the CLI and the bootstrap path. */
export function validatePassword(password) {
  if (typeof password !== 'string') return 'Password must be a string';
  if (password.length < 10) return 'Password must be at least 10 characters long';
  if (password.length > 1024) return 'Password must be at most 1024 characters long';
  return null;
}

export function validateUsername(username) {
  if (typeof username !== 'string') return 'Username must be a string';
  if (!/^[A-Za-z0-9][A-Za-z0-9_.-]{0,63}$/.test(username)) {
    return 'Username must be 1-64 characters: letters, digits, dot, underscore or dash';
  }
  return null;
}

function validateConfig(config, { requireBridgeToken = true } = {}) {
  const fail = (message) => {
    throw new AppError(message, { status: 500, code: 'invalid_config' });
  };

  if (!config.host || /\s/.test(config.host)) fail('UI_HOST must be a hostname or address');
  // 0 asks the OS for an ephemeral port (useful in tests and one-shot runs).
  if (config.port < 0 || config.port > 65535) fail('UI_PORT must be between 0 and 65535');
  if (requireBridgeToken && !config.bridgeToken) {
    fail('BRIDGE_API_TOKEN (or UI_BRIDGE_TOKEN) must be set: the dashboard talks to the bridge on your behalf.');
  }
  if (config.bridgeTimeoutMs < 0) fail('UI_BRIDGE_TIMEOUT_MS must not be negative');
  // publicRead is parsed as a strict boolean by bool(); no range check needed.
  if (config.bridgeHeadersTimeoutMs < 0) fail('UI_BRIDGE_HEADERS_TIMEOUT_MS must not be negative');
  if (config.verifyTimeoutMs < 0) fail('UI_VERIFY_TIMEOUT_MS must not be negative');
  if (config.sessionTtlMs < 60_000) fail('UI_SESSION_TTL_MS must be at least 60000 (1 minute)');
  if (config.sessionTtlMs > 30 * 24 * 60 * 60 * 1000) {
    fail('UI_SESSION_TTL_MS must not exceed 30 days');
  }
  if (config.adminUsername) {
    const problem = validateUsername(config.adminUsername);
    if (problem) fail(`UI_ADMIN_USERNAME: ${problem}`);
  }
  if (config.adminPassword) {
    const problem = validatePassword(config.adminPassword);
    if (problem) fail(`UI_ADMIN_PASSWORD: ${problem}`);
  }
  if (config.adminPassword && !config.adminUsername) {
    fail('UI_ADMIN_PASSWORD is set but UI_ADMIN_USERNAME is missing.');
  }
  if (config.adminUsername && !config.adminPassword) {
    fail('UI_ADMIN_USERNAME is set but UI_ADMIN_PASSWORD is missing.');
  }
  const { memoryCost, timeCost, parallelism } = config.argon2;
  if (memoryCost < 8 * 1024 || memoryCost > 1024 * 1024) {
    fail('UI_ARGON2_MEMORY_KIB must be between 8192 and 1048576');
  }
  if (timeCost < 1 || timeCost > 10) fail('UI_ARGON2_TIME_COST must be between 1 and 10');
  if (parallelism < 1 || parallelism > 8) fail('UI_ARGON2_PARALLELISM must be between 1 and 8');
  if (config.login.maxFailures < 1 || config.login.maxFailures > 1000) {
    fail('UI_LOGIN_MAX_FAILURES must be between 1 and 1000');
  }
  if (config.login.windowMs < 1000 || config.login.windowMs > 24 * 60 * 60 * 1000) {
    fail('UI_LOGIN_WINDOW_MS must be between 1000 and 86400000');
  }
  if (config.login.lockoutMs < 1000 || config.login.lockoutMs > 24 * 60 * 60 * 1000) {
    fail('UI_LOGIN_LOCKOUT_MS must be between 1000 and 86400000');
  }
}
