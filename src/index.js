import { loadConfig } from './config.js';
import { createLogger } from './util/log.js';
import { PCloudClient } from './pcloud/client.js';
import { BackupStore } from './store/backup-store.js';
import { MetadataCache } from './store/metadata-cache.js';
import { createBridgeServer } from './http/server.js';
import { HealthMonitor } from './util/health.js';

/**
 * Builds the full application graph from configuration.
 * Exported so tests and the CLI can share identical wiring.
 */
export function createApp({ config = loadConfig(), logger, fetchImpl } = {}) {
  const log = logger ?? createLogger(config.log);
  const health = new HealthMonitor({
    staleAfterMs: config.health?.staleAfterMs ?? 15 * 60_000,
  });

  const client = new PCloudClient({
    apiHost: config.scheme ? `${config.scheme}://${config.apiHost}` : config.apiHost,
    auth: config.auth,
    authParam: config.authParam,
    username: config.username,
    password: config.password,
    tfaSecret: config.tfaSecret,
    logger: log.child({ component: 'pcloud' }),
    fetchImpl,
    health,
    retries: config.upload?.retries ?? 3,
  });

  const store = new BackupStore({
    client,
    backupFolder: config.backupFolder,
    encryption: config.encryption,
    logger: log.child({ component: 'store' }),
    cache: new MetadataCache({ max: config.cache?.metadataEntries ?? 5000 }),
    chunkSize: config.upload.chunkSize,
    // Bounds how many metadata header reads (listing) and deletes (retention)
    // run at once. Reading N headers sequentially was 2N round-trips to pCloud;
    // this keeps the parallelism that hides that latency while stopping a
    // large archive from opening hundreds of connections at the same time.
    metadataConcurrency: config.metadataConcurrency ?? 8,
    folderCacheSize: config.cache?.folderEntries ?? 2048,
    health,
  });

  // The HTTP server is built lazily: CLI commands such as `list` or `upload`
  // never listen, and must not require BRIDGE_API_TOKEN to be configured.
  let server;
  const getServer = () => {
    server ??= createBridgeServer({
      store,
      config,
      logger: log.child({ component: 'http' }),
      health,
      getApiToken: () => config.server.apiToken,
    });
    return server;
  };

  // Rebuilds config-derived state in place when the .env file changes at
  // runtime. The object identity of `config` is kept (callers and the router
  // hold a reference to it), while its properties are replaced.
  const applyConfig = (nextConfig) => {
    if (!nextConfig) return;
    const previous = config;
    // Anything that changes which credential/endpoint the client uses clears
    // the sticky auth-failure state on /health: changing authParam (a session
    // token moved into PCLOUD_AUTH), the API host/location or the scheme can
    // fix a rejected credential without the token string itself changing.
    const credentialsChanged =
      (nextConfig.auth || '') !== (previous.auth || '') ||
      (nextConfig.username || '') !== (previous.username || '') ||
      (nextConfig.password || '') !== (previous.password || '') ||
      (nextConfig.tfaSecret || '') !== (previous.tfaSecret || '') ||
      (nextConfig.authParam || '') !== (previous.authParam || '') ||
      (nextConfig.apiHost || '') !== (previous.apiHost || '') ||
      (nextConfig.scheme || '') !== (previous.scheme || '');
    Object.assign(previous, nextConfig);
    client.updateConfig({
      apiHost: previous.scheme ? `${previous.scheme}://${previous.apiHost}` : previous.apiHost,
      scheme: previous.scheme,
      auth: previous.auth,
      authParam: previous.authParam,
      username: previous.username,
      password: previous.password,
      tfaSecret: previous.tfaSecret,
      retries: previous.upload?.retries ?? 3,
    });
    store.updateConfig({
      backupFolder: previous.backupFolder,
      encryption: previous.encryption,
      chunkSize: previous.upload.chunkSize,
      metadataConcurrency: previous.metadataConcurrency ?? 8,
      folderCacheSize: previous.cache?.folderEntries ?? 2048,
      metadataCacheEntries: previous.cache?.metadataEntries ?? 5000,
    });
    health.updateConfig({ staleAfterMs: previous.health?.staleAfterMs ?? 15 * 60_000, credentialsChanged });
    log.updateConfig?.({ level: previous.log?.level, format: previous.log?.format });
    return previous;
  };

  return {
    config,
    logger: log,
    client,
    store,
    health,
    applyConfig,
    get server() {
      return getServer();
    },
  };
}

export { loadConfig, loadDotEnv, parseDotEnv } from './config.js';
export { PCloudClient } from './pcloud/client.js';
export { BackupStore, selectByPolicy, isoWeekKey } from './store/backup-store.js';
export { MetadataCache } from './store/metadata-cache.js';
export { createBridgeServer } from './http/server.js';
export { createLogger, silentLogger } from './util/log.js';
export { HealthMonitor } from './util/health.js';
export { AppError } from './util/errors.js';
export * as crypto from './crypto/container.js';
