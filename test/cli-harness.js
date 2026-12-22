import { spawn } from 'node:child_process';
import { mkdtemp, writeFile, readFile, rm } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { randomBytes } from 'node:crypto';
import { MockPCloud } from './mock-pcloud.js';

/**
 * Polls the mock until it answers, so a child process never races the listener.
 * Bounded to ~2 s; if it never answers the caller fails with the real error.
 */
async function waitForMock(mock, attempts = 40) {
  for (let i = 0; i < attempts; i += 1) {
    try {
      const res = await fetch(`http://${mock.host}/userinfo?access_token=test-token`);
      if (res.ok) {
        await res.arrayBuffer();
        return;
      }
    } catch {
      // not listening yet
    }
    await new Promise((r) => setTimeout(r, 50));
  }
}

/**
 * Starts the mock pCloud server and returns a helper that runs the CLI
 * against it with a clean environment.
 */
export async function startCliHarness({ encryption = true, env: extraEnv = {}, mockOptions = {} } = {}) {
  const mock = await new MockPCloud(mockOptions).listen();
  const dir = await mkdtemp(join(tmpdir(), 'pcb-cli-'));

  // The listener is bound by now, but under load a just-spawned child can still
  // hit ECONNREFUSED on its first request ("fetch failed"), which is a harness
  // race and not a product bug. Prove the port answers before the first run.
  await waitForMock(mock);
  const key = randomBytes(32).toString('base64');

  const env = {
    PATH: process.env.PATH,
    SystemRoot: process.env.SystemRoot,
    TEMP: process.env.TEMP,
    TMP: process.env.TMP,
    PCLOUD_API_HOST: `http://${mock.host}`,
    PCLOUD_AUTH: 'test-token',
    PCLOUD_BACKUP_FOLDER: '/Backups',
    BRIDGE_API_TOKEN: 'bridge-token',
    PCB_LOG_LEVEL: 'error',
    ...(encryption ? { PCLOUD_ENCRYPTION_KEY: key } : {}),
    ...extraEnv,
  };

  const run = (args, { input, env: overrideEnv } = {}) =>
    new Promise((resolve, reject) => {
      const child = spawn(process.execPath, ['bin/pcloud-backup.js', ...args], {
        cwd: new URL('..', import.meta.url).pathname.replace(/^\/([A-Za-z]:)/, '$1'),
        env: overrideEnv ? { ...env, ...overrideEnv } : env,
        stdio: ['pipe', 'pipe', 'pipe'],
      });
      let stdout = '';
      let stderr = '';
      child.stdout.on('data', (d) => {
        stdout += d;
      });
      child.stderr.on('data', (d) => {
        stderr += d;
      });
      child.on('error', reject);
      child.on('close', (code) => resolve({ code, stdout, stderr }));
      if (input) child.stdin.end(input);
      else child.stdin.end();
    });

  return {
    mock,
    dir,
    key,
    env,
    run,
    async write(name, data) {
      const path = join(dir, name);
      await writeFile(path, data);
      return path;
    },
    async read(name) {
      return readFile(join(dir, name));
    },
    async close() {
      await mock.close();
      await rm(dir, { recursive: true, force: true });
    },
  };
}
