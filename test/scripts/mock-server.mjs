// Runs a complete bridge (real HTTP/JSON server) backed by the in-process mock
// pCloud API, so the bash scripts can be exercised end to end over HTTP without
// a network or a real credential.
//
//   node test/scripts/mock-server.mjs [port]
//
// Prints "BRIDGE <url>" and "PCLOUD <url>" once listening, then serves until
// SIGINT/SIGTERM. The backup folder is /Backups and encryption is enabled with
// a throwaway key.
import { createApp, loadConfig } from '../../src/index.js';
import { MockPCloud } from '../mock-pcloud.js';
import { createServer } from 'node:net';

// BRIDGE_PORT must be a real port (0 is rejected by config validation), so grab
// a free one from the OS and hand it back.
async function freePort() {
  const srv = createServer();
  await new Promise((resolve) => srv.listen(0, '127.0.0.1', resolve));
  const { port: p } = srv.address();
  await new Promise((resolve) => srv.close(resolve));
  return p;
}

const requested = Number(process.argv[2] ?? 0);
const port = requested > 0 ? requested : await freePort();

const pcloud = await new MockPCloud().listen();

const config = loadConfig(
  {
    PCLOUD_API_HOST: `http://${pcloud.host}`,
    PCLOUD_AUTH: 'test-token',
    PCLOUD_BACKUP_FOLDER: '/Backups',
    // Fixed test key; never used against a real account.
    PCLOUD_ENCRYPTION_KEY: 'Bw4VHCMqMTg/Rk1UW2JpcHd+hYyTmqGor7a9xMvS2eA=',
    BRIDGE_API_TOKEN: 'bridge-test-token',
    BRIDGE_HOST: '127.0.0.1',
    BRIDGE_PORT: String(port),
    PCLOUD_METADATA_CACHE_ENTRIES: '1000',
    PCLOUD_FOLDER_CACHE_ENTRIES: '256',
  },
  { requireCredentials: true },
);

const logger = { info() {}, warn() {}, error() {}, debug() {}, child() { return this; } };
const app = createApp({ config, logger });

await new Promise((resolve, reject) => {
  app.server.once('error', reject);
  app.server.listen(config.server.port, '127.0.0.1', resolve);
});

const bridgePort = app.server.address().port;
process.stdout.write(`BRIDGE http://127.0.0.1:${bridgePort}\n`);
process.stdout.write(`PCLOUD http://${pcloud.host}\n`);

const stop = async () => {
  try {
    app.server.closeAllConnections?.();
    await new Promise((resolve) => app.server.close(resolve));
    await pcloud.close();
  } catch {
    // Best effort: the process is going away either way.
  }
  process.exit(0);
};
process.on('SIGINT', stop);
process.on('SIGTERM', stop);

// Keep the event loop alive.
setInterval(() => {}, 1 << 30);
