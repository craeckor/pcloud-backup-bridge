import { closeSync, openSync, readFileSync, statSync, unlinkSync, writeSync } from 'node:fs';
import { hostname } from 'node:os';

function sleepSync(ms) {
  // users.json / sessions.json are tiny; the lock is held for one read-rename
  // cycle. A short synchronous wait keeps the store API synchronous.
  Atomics.wait(new Int32Array(new SharedArrayBuffer(4)), 0, 0, ms);
}

function parseOwner(text) {
  const lines = String(text ?? '').split('\n');
  const pid = Number(lines[1] ?? lines[0]);
  return { host: lines.length >= 2 ? lines[0].trim() : null, pid: Number.isInteger(pid) && pid > 0 ? pid : null };
}

function pidIsGone(host, pid) {
  if (!host || !pid || host !== hostname()) return false;
  try {
    process.kill(pid, 0);
    return false;
  } catch (err) {
    return err.code === 'ESRCH';
  }
}

function lockIsStale(lockPath, staleMs) {
  try {
    const info = statSync(lockPath);
    const { host, pid } = parseOwner(readFileSync(lockPath, 'utf8'));
    if (pidIsGone(host, pid)) return true;
    return Date.now() - info.mtimeMs > staleMs;
  } catch {
    return false;
  }
}

/**
 * Cross-process advisory lock for the dashboard's JSON stores.
 *
 * The dashboard server and `pcloud-ui user ...` run in different processes (and
 * in Docker, different containers) over the same `UI_DATA_DIR`. Both rewrite
 * the whole file from memory; without a lock, a login writing sessions.json
 * could resurrect a user that the CLI just removed. Same `<file>.lock`
 * protocol as the env-file lock, with a random token in the body so a holder
 * never unlinks a lock that another process reclaimed.
 */
export function withStoreFileLock(file, fn, { timeoutMs = 5000, staleMs = 15_000 } = {}) {
  const lockPath = `${file}.lock`;
  const token = `${process.pid}-${Date.now()}-${Math.random().toString(16).slice(2)}`;
  const started = Date.now();
  for (;;) {
    try {
      const fd = openSync(lockPath, 'wx', 0o600);
      try {
        writeSync(fd, `${hostname()}\n${process.pid}\n${token}\n`);
      } finally {
        closeSync(fd);
      }
      break;
    } catch (err) {
      if (err.code !== 'EEXIST') throw err;
      if (lockIsStale(lockPath, staleMs)) {
        try {
          unlinkSync(lockPath);
        } catch {
          // another waiter removed it first
        }
        continue;
      }
      if (Date.now() - started > timeoutMs) {
        // Proceed unlocked rather than failing a login: the alternative is a
        // wedged dashboard, and the writes are whole-file atomic renames.
        break;
      }
      sleepSync(20);
    }
  }
  try {
    return fn();
  } finally {
    try {
      if (readFileSync(lockPath, 'utf8').includes(token)) unlinkSync(lockPath);
    } catch {
      // best effort
    }
  }
}
