import test from 'node:test';
import assert from 'node:assert/strict';
import { mkdtemp, readFile, rm } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { UserStore } from '../server/auth/users.js';
import { SessionStore } from '../server/auth/sessions.js';
import { silentLogger } from '../server/util/log.js';

const ARGON2 = { memoryCost: 8 * 1024, timeCost: 2, parallelism: 1 };

async function tempDir() {
  return mkdtemp(join(tmpdir(), 'pcb-ui-auth-'));
}

test('a dashboard user is stored with an Argon2id hash, never the password', async () => {
  const dir = await tempDir();
  try {
    const file = join(dir, 'users.json');
    const users = new UserStore({ file, logger: silentLogger, argon2: ARGON2 });
    await users.init();
    const created = await users.createUser({ username: 'alice', password: 'correct horse battery staple' });
    assert.equal(created.username, 'alice');

    const raw = await readFile(file, 'utf8');
    assert.ok(!raw.includes('correct horse battery staple'));
    assert.match(raw, /\$argon2id\$v=19\$/);

    const ok = await users.authenticate('alice', 'correct horse battery staple');
    assert.equal(ok.username, 'alice');
    const bad = await users.authenticate('alice', 'wrong password');
    assert.equal(bad, null);
    const unknown = await users.authenticate('nobody', 'correct horse battery staple');
    assert.equal(unknown, null);
  } finally {
    await rm(dir, { recursive: true, force: true });
  }
});

test('changing a password invalidates the old one and removing a user removes access', async () => {
  const dir = await tempDir();
  try {
    const file = join(dir, 'users.json');
    const users = new UserStore({ file, logger: silentLogger, argon2: ARGON2 });
    await users.init();
    await users.createUser({ username: 'bob', password: 'first-password-123' });
    await users.setPassword('bob', 'second-password-456');
    assert.equal(await users.authenticate('bob', 'first-password-123'), null);
    assert.equal((await users.authenticate('bob', 'second-password-456')).username, 'bob');
    await users.removeUser('bob');
    assert.equal(users.count(), 0);
    assert.equal(await users.authenticate('bob', 'second-password-456'), null);
  } finally {
    await rm(dir, { recursive: true, force: true });
  }
});

test('sessions are stored as Argon2id hashes and expire or can be revoked', async () => {
  const dir = await tempDir();
  try {
    const file = join(dir, 'sessions.json');
    let now = 1_700_000_000_000;
    const sessions = new SessionStore({
      file,
      logger: silentLogger,
      argon2: ARGON2,
      ttlMs: 60_000,
      now: () => now,
    });
    await sessions.init();
    const { token } = await sessions.create({ id: 'user-1', username: 'alice' });
    const raw = await readFile(file, 'utf8');
    assert.ok(!raw.includes(token));
    assert.match(raw, /\$argon2id\$v=19\$/);

    const verified = await sessions.verify(token);
    assert.equal(verified.userId, 'user-1');

    now += 60_001;
    assert.equal(await sessions.verify(token), null);

    const second = await sessions.create({ id: 'user-1', username: 'alice' });
    assert.equal((await sessions.verify(second.token)).userId, 'user-1');
    assert.equal(await sessions.revokeByToken(second.token), true);
    assert.equal(await sessions.verify(second.token), null);
  } finally {
    await rm(dir, { recursive: true, force: true });
  }
});

test('bootstrap creates the configured admin only while the store is empty', async () => {
  const dir = await tempDir();
  try {
    const file = join(dir, 'users.json');
    const first = new UserStore({ file, logger: silentLogger, argon2: ARGON2 });
    await first.init();
    const created = await first.ensureBootstrap({ username: 'admin', password: 'admin-password-123' });
    assert.equal(created.created, true);

    const second = new UserStore({ file, logger: silentLogger, argon2: ARGON2 });
    await second.init();
    const again = await second.ensureBootstrap({ username: 'admin', password: 'different-password-456' });
    assert.equal(again.created, false);
    assert.equal((await second.authenticate('admin', 'admin-password-123')).username, 'admin');
  } finally {
    await rm(dir, { recursive: true, force: true });
  }
});
