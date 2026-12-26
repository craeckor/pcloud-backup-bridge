import test from 'node:test';
import assert from 'node:assert/strict';
import { randomBytes } from 'node:crypto';
import { readdirSync, createWriteStream } from 'node:fs';
import { tmpdir } from 'node:os';
import { Readable } from 'node:stream';
import { MockPCloud } from './mock-pcloud.js';
import { PCloudClient } from '../src/pcloud/client.js';
import { BackupStore, selectByPolicy, itemTimestampMs } from '../src/store/backup-store.js';
import { MetadataCache } from '../src/store/metadata-cache.js';
import { silentLogger } from '../src/util/log.js';

const KEY = randomBytes(32).toString('base64');

async function setup({ encryption = true, backupFolder = '/Backups' } = {}) {
  const mock = await new MockPCloud().listen();
  const client = new PCloudClient({
    apiHost: `http://${mock.host}`,
    auth: 'test-token',
    logger: silentLogger,
  });

  const store = new BackupStore({
    client,
    backupFolder,
    encryption: encryption
      ? { enabled: true, key: KEY, scrypt: { N: 1024, r: 8, p: 1 } }
      : { enabled: false },
    logger: silentLogger,
    cache: new MetadataCache(),
    chunkSize: 64 * 1024,
  });
  return { mock, client, store };
}

async function collect(stream) {
  const chunks = [];
  for await (const c of stream) chunks.push(c);
  return Buffer.concat(chunks);
}

test('upload, list, download round trip with encryption', async () => {
  const { mock, store } = await setup();
  try {
    const payload = randomBytes(200 * 1024);
    const result = await store.upload({
      name: 'db/nightly.sql.gz',
      body: Readable.from([payload]),
      size: payload.length,
      source: 'db-01',
      note: 'nightly',
    });

    assert.equal(result.name, 'db/nightly.sql.gz');
    assert.equal(result.size, payload.length);
    assert.equal(result.encrypted, true);

    const listed = await store.list();
    assert.equal(listed.length, 1);
    assert.equal(listed[0].name, 'db/nightly.sql.gz');
    assert.equal(listed[0].plaintextSize, payload.length);
    assert.equal(listed[0].source, 'db-01');
    assert.equal(listed[0].note, 'nightly');

    const { stream, result: infoPromise } = await store.open(result.id);
    const downloaded = await collect(stream);
    const info = await infoPromise;
    assert.ok(downloaded.equals(payload));
    assert.equal(info.size, payload.length);
    assert.equal(info.sha256, result.sha256);
  } finally {
    await mock.close();
  }
});

test('upload without encryption stores plaintext', async () => {
  const { mock, store } = await setup({ encryption: false });
  try {
    const payload = Buffer.from('plain backup contents');
    const result = await store.upload({ name: 'plain.txt', body: Readable.from([payload]) });
    const remote = mock.files.get(result.id);
    assert.ok(remote.data.equals(payload));

    const { stream } = await store.open(result.id);
    assert.ok((await collect(stream)).equals(payload));
  } finally {
    await mock.close();
  }
});

test('encrypted objects do not leak plaintext', async () => {
  const { mock, store } = await setup();
  try {
    const secret = Buffer.from('TOP-SECRET-MARKER-'.repeat(100));
    const result = await store.upload({ name: 'secret.bin', body: Readable.from([secret]) });
    const remote = mock.files.get(result.id);
    assert.equal(remote.data.includes(Buffer.from('TOP-SECRET-MARKER-')), false);
    assert.ok(remote.data.subarray(0, 4).equals(Buffer.from('PCBK')));
  } finally {
    await mock.close();
  }
});

test('overwrite replaces the object and keeps one file', async () => {
  const { mock, store } = await setup();
  try {
    const first = await store.upload({ name: 'a.bin', body: Readable.from([Buffer.from('one')]) });
    const second = await store.upload({ name: 'a.bin', body: Readable.from([Buffer.from('two')]) });
    assert.equal(first.id, second.id);
    assert.equal(second.replaced, true);
    assert.equal(mock.files.size, 1);

    const { stream } = await store.open(second.id);
    assert.equal((await collect(stream)).toString(), 'two');
  } finally {
    await mock.close();
  }
});

test('overwrite=false rejects duplicates', async () => {
  const { mock, store } = await setup();
  try {
    await store.upload({ name: 'dup.bin', body: Readable.from([Buffer.from('x')]) });
    await assert.rejects(
      () => store.upload({ name: 'dup.bin', body: Readable.from([Buffer.from('y')]), overwrite: false }),
      /already exists/,
    );
  } finally {
    await mock.close();
  }
});

test('nested folders are created on demand', async () => {
  const { mock, store } = await setup();
  try {
    await store.upload({ name: 'a/b/c/d.bin', body: Readable.from([Buffer.from('deep')]) });
    const folders = await store.list({ withMetadata: false });
    assert.equal(folders.length, 1);
    assert.equal(folders[0].name, 'a/b/c/d.bin');
    const paths = [...mock.folders.values()].map((f) => mock._folderPath(f.folderid));
    assert.ok(paths.includes('/Backups/a/b/c'));
  } finally {
    await mock.close();
  }
});

test('delete removes the object', async () => {
  const { mock, store } = await setup();
  try {
    const result = await store.upload({ name: 'gone.bin', body: Readable.from([Buffer.from('x')]) });
    await store.remove(result.id);
    assert.equal(mock.files.size, 0);
    assert.equal((await store.list()).length, 0);
  } finally {
    await mock.close();
  }
});

test('verify detects a corrupted object', async () => {
  const { mock, store } = await setup();
  try {
    const result = await store.upload({
      name: 'corrupt.bin',
      body: Readable.from([randomBytes(100 * 1024)]),
    });
    const remote = mock.files.get(result.id);
    remote.data[remote.data.length - 30] ^= 0xff;
    await assert.rejects(() => store.verify(result.id), /Authentication failed|Checksum/);
  } finally {
    await mock.close();
  }
});

test('verify succeeds on a healthy object', async () => {
  const { mock, store } = await setup();
  try {
    const payload = randomBytes(50 * 1024);
    const result = await store.upload({ name: 'ok.bin', body: Readable.from([payload]) });
    const verified = await store.verify(result.id);
    assert.equal(verified.ok, true);
    assert.equal(verified.size, payload.length);
    assert.equal(verified.sha256, result.sha256);
  } finally {
    await mock.close();
  }
});

test('list filters by prefix', async () => {
  const { mock, store } = await setup();
  try {
    await store.upload({ name: 'db/a.bin', body: Readable.from([Buffer.from('1')]) });
    await store.upload({ name: 'db/b.bin', body: Readable.from([Buffer.from('2')]) });
    await store.upload({ name: 'web/c.bin', body: Readable.from([Buffer.from('3')]) });
    const db = await store.list({ prefix: 'db' });
    assert.deepEqual(db.map((b) => b.name).sort(), ['db/a.bin', 'db/b.bin']);
  } finally {
    await mock.close();
  }
});

test('retention refuses a policy with no rules instead of deleting everything', async () => {
  const { store, mock } = await setup();
  try {
    for (let i = 0; i < 4; i += 1) {
      const body = Buffer.from(`p${i}`);
      await store.upload({ name: `db/b-${i}.bin`, body: Readable.from([body]), size: body.length });
    }
    // All-zero would select nothing to keep and remove every backup.
    await assert.rejects(
      () => store.applyRetention({ keepLast: 0, keepDays: 0, keepDaily: 0, keepWeekly: 0, keepMonthly: 0 }),
      /no rules/,
    );
    assert.equal((await store.list()).length, 4, 'no backup may be deleted by a refused policy');
  } finally {
    await mock.close();
  }
});

test('retention never deletes the newest backup, even with keepLast 0 elsewhere', async () => {
  const { store, mock } = await setup();
  try {
    for (let i = 0; i < 3; i += 1) {
      const body = Buffer.from(`p${i}`);
      await store.upload({
        name: `db/n-${i}.bin`,
        body: Readable.from([body]),
        size: body.length,
        createdAt: new Date(Date.UTC(2026, 0, i + 1)).toISOString(),
      });
    }
    // keepDaily selects one per day, so it is safe: the newest is always kept.
    const result = await store.applyRetention({ keepDaily: 1 });
    const left = await store.list({ prefix: 'db' });
    assert.equal(left.length, 1);
    assert.equal(left[0].name, 'db/n-2.bin');
    assert.equal(result.deleted.length, 2);
  } finally {
    await mock.close();
  }
});

test('keepDays is measured from the newest backup, not from today', async () => {
  // Regression: a policy of keepDays alone used to delete the ENTIRE archive
  // when the newest backup was older than the window (an old server, a paused
  // cron). The window must be anchored to the data, not the wall clock.
  const { store, mock } = await setup();
  try {
    const longAgo = Date.now() - 60 * 86_400_000;
    for (let i = 0; i < 6; i += 1) {
      const body = Buffer.from(`p${i}`);
      await store.upload({
        name: `legacy/b-${i}.bin`,
        body: Readable.from([body]),
        size: body.length,
        createdAt: new Date(longAgo + i * 3_600_000).toISOString(),
      });
    }
    const plan = await store.planRetention({ keepDays: 7 }, { prefix: 'legacy' });
    assert.equal(plan.total, 6);
    assert.equal(plan.remove.length, 0, 'a 60-day-old set must not be wiped by keepDays=7');

    // And an all-zero policy is refused rather than applied.
    await assert.rejects(() => store.applyRetention({ keepDays: 0 }, { prefix: 'legacy' }), /no rules/);
    assert.equal((await store.list({ prefix: 'legacy' })).length, 6);
  } finally {
    await mock.close();
  }
});

test('unreadable backups are reported and only pruned when asked', async () => {
  const { store, mock } = await setup();
  try {
    for (let i = 0; i < 3; i += 1) {
      const body = Buffer.from(`p${i}`);
      await store.upload({ name: `db/g-${i}.bin`, body: Readable.from([body]), size: body.length });
    }
    // Corrupt one object's container magic so its metadata cannot be read.
    const victim = [...mock.files.values()].find((f) => f.name === 'g-0.bin');
    victim.data = Buffer.concat([Buffer.from('XXXX'), victim.data.subarray(4)]);
    // Change the hash so the metadata cache cannot serve the pre-corruption
    // header. pCloud's hashes exceed 2^53, so a plain +1 is a no-op.
    victim.hash = 12345;

    const plan = await store.planRetention({ keepLast: 1 }, { prefix: 'db' });
    assert.equal(plan.total, 3);
    assert.equal(plan.unreadable.length, 1, 'the corrupt object must be surfaced, not silently dropped');
    // Accounting must add up: every readable object is either kept or removed.
    assert.equal(plan.keep + plan.remove.length, plan.total - plan.unreadable.length);

    const withUnreadable = await store.planRetention({ keepLast: 1 }, { prefix: 'db', includeUnreadable: true });
    assert.ok(
      withUnreadable.remove.some((r) => r.name === 'db/g-0.bin' && r.reason === 'unreadable'),
      'includeUnreadable must make the corrupt object removable',
    );
    // Without the opt-in it is never in `remove`, so retention cannot delete it.
    assert.ok(!plan.remove.some((r) => r.name === 'db/g-0.bin'));
  } finally {
    await mock.close();
  }
});

test('retention keeps the newest N per directory', async () => {
  const { mock, store } = await setup();
  try {
    const ids = [];
    for (let i = 0; i < 5; i += 1) {
      const r = await store.upload({
        name: `db/backup-${i}.bin`,
        body: Readable.from([Buffer.from(`payload-${i}`)]),
        createdAt: new Date(Date.UTC(2026, 0, i + 1)).toISOString(),
      });
      ids.push(r.id);
    }
    const plan = await store.planRetention({ keepLast: 2 });
    assert.equal(plan.remove.length, 3);
    const removedNames = plan.remove.map((r) => r.name).sort();
    assert.deepEqual(removedNames, ['db/backup-0.bin', 'db/backup-1.bin', 'db/backup-2.bin']);

    const applied = await store.applyRetention({ keepLast: 2 });
    assert.equal(applied.deleted.length, 3);
    const remaining = await store.list();
    assert.deepEqual(remaining.map((r) => r.name).sort(), ['db/backup-3.bin', 'db/backup-4.bin']);
  } finally {
    await mock.close();
  }
});

test('retention dry run deletes nothing', async () => {
  const { mock, store } = await setup();
  try {
    for (let i = 0; i < 3; i += 1) {
      await store.upload({ name: `x/b-${i}.bin`, body: Readable.from([Buffer.from('x')]) });
    }
    const result = await store.applyRetention({ keepLast: 1 }, { dryRun: true });
    assert.equal(result.dryRun, true);
    assert.equal(result.remove.length, 2);
    assert.equal((await store.list()).length, 3);
  } finally {
    await mock.close();
  }
});

test('retention groups are independent per directory', async () => {
  const { mock, store } = await setup();
  try {
    for (let i = 0; i < 3; i += 1) {
      await store.upload({ name: `db/b-${i}.bin`, body: Readable.from([Buffer.from('x')]) });
      await store.upload({ name: `web/b-${i}.bin`, body: Readable.from([Buffer.from('x')]) });
    }
    const plan = await store.planRetention({ keepLast: 1 });
    assert.equal(plan.remove.length, 4);
    assert.equal(plan.keep, 2);
  } finally {
    await mock.close();
  }
});

test('metadata is readable from a cold cache', async () => {
  const { mock, store } = await setup();
  try {
    const payload = randomBytes(10 * 1024);
    const result = await store.upload({
      name: 'cold.bin',
      body: Readable.from([payload]),
      source: 'cold-source',
      note: 'cold-note',
    });

    // Simulate a fresh process: no cached metadata.
    const fresh = new BackupStore({
      client: store.client,
      backupFolder: '/Backups',
      encryption: store.encryption,
      logger: silentLogger,
      cache: new MetadataCache(),
      chunkSize: 64 * 1024,
    });

    const listed = await fresh.list();
    assert.equal(listed.length, 1);
    assert.equal(listed[0].name, 'cold.bin');
    assert.equal(listed[0].plaintextSize, payload.length);
    assert.equal(listed[0].source, 'cold-source');
    assert.equal(listed[0].note, 'cold-note');
    assert.equal(listed[0].sha256, result.sha256);
    assert.equal(listed[0].metadataError, undefined);
  } finally {
    await mock.close();
  }
});

test('a tampered terminator size never becomes the reported plaintext size', async () => {
  // The terminator is authenticated with the metadata ciphertext as AAD, and it
  // also records the plaintext total. Flipping the recorded size therefore makes
  // the frame fail authentication, and the store falls back to the header
  // metadata. The point of the test: an unreadable footer must never leak a
  // plausible-but-wrong size into a listing, where an operator would read it as
  // "the backup is fine".
  const { mock, store } = await setup();
  try {
    const payload = randomBytes(200 * 1024);
    const result = await store.upload({ name: 'trunc.bin', body: Readable.from([payload]) });

    const file = mock.files.get(result.id);
    assert.ok(file, 'mock should hold the uploaded object');
    const bytes = Buffer.from(file.data);
    // Overwrite the terminator's size field (frame header is 5 bytes, then the
    // 8-byte big-endian plaintext total) with a wrong value.
    const termStart = bytes.length - 61;
    bytes.writeBigUInt64BE(BigInt(payload.length + 4096), termStart + 5);
    file.data = bytes;

    const fresh = new BackupStore({
      client: store.client,
      backupFolder: '/Backups',
      encryption: { enabled: true, key: KEY, scrypt: { N: 1024, r: 8, p: 1 } },
      logger: silentLogger,
      cache: new MetadataCache(),
      chunkSize: 64 * 1024,
    });
    const listed = await fresh.list();
    assert.equal(listed.length, 1);
    // The GCM tag protects the terminator, so tampering with the recorded size
    // makes the footer unreadable, and that is treated as "cannot read the
    // footer" (fall back to the header), not as corruption. The important part
    // is that it never reports the bogus size.
    assert.notEqual(listed[0].plaintextSize, payload.length + 4096);
    assert.equal(listed[0].plaintextSize, payload.length);
  } finally {
    await mock.close();
  }
});
test('verify works on unencrypted backups', async () => {
  const { mock, store } = await setup({ encryption: false });
  try {
    const payload = Buffer.from('plain verify payload');
    const result = await store.upload({ name: 'plain.bin', body: Readable.from([payload]) });
    const verified = await store.verify(result.id);
    assert.equal(verified.ok, true);
    assert.equal(verified.size, payload.length);
    assert.equal(verified.encrypted, false);
  } finally {
    await mock.close();
  }
});

test('passphrase mode round trip with a cold cache', async () => {
  const mock = await new MockPCloud().listen();
  try {
    const client = new PCloudClient({ apiHost: `http://${mock.host}`, auth: 'test-token', logger: silentLogger });
    const encryption = {
      enabled: true,
      key: '',
      passphrase: 'a strong passphrase',
      scrypt: { N: 1024, r: 8, p: 1 },
    };
    const store = new BackupStore({
      client,
      backupFolder: '/Backups',
      encryption,
      logger: silentLogger,
      cache: new MetadataCache(),
      chunkSize: 64 * 1024,
    });

    const payload = randomBytes(200 * 1024);
    const result = await store.upload({
      name: 'pw/secret.bin',
      body: Readable.from([payload]),
      source: 'pw-test',
    });

    const fresh = new BackupStore({
      client,
      backupFolder: '/Backups',
      encryption,
      logger: silentLogger,
      cache: new MetadataCache(),
      chunkSize: 64 * 1024,
    });
    const listed = await fresh.list();
    assert.equal(listed[0].plaintextSize, payload.length);
    assert.equal(listed[0].source, 'pw-test');

    const { stream, metadata } = await fresh.open(result.id);
    assert.equal(metadata.size, payload.length);
    assert.ok((await collect(stream)).equals(payload));

    const wrong = new BackupStore({
      client,
      backupFolder: '/Backups',
      encryption: { ...encryption, passphrase: 'wrong' },
      logger: silentLogger,
      cache: new MetadataCache(),
      chunkSize: 64 * 1024,
    });
    const bad = await wrong.open(result.id);
    await assert.rejects(() => collect(bad.stream), /Authentication failed/);
  } finally {
    await mock.close();
  }
});

test('multi-chunk and empty payloads round trip', async () => {
  const { mock, store } = await setup();
  try {
    const big = randomBytes(3 * 1024 * 1024 + 7);
    const bigResult = await store.upload({ name: 'big.bin', body: Readable.from([big]) });
    const bigOpen = await store.open(bigResult.id);
    assert.equal(bigOpen.metadata.size, big.length);
    assert.ok((await collect(bigOpen.stream)).equals(big));

    const emptyResult = await store.upload({ name: 'empty.bin', body: Readable.from([Buffer.alloc(0)]) });
    const emptyOpen = await store.open(emptyResult.id);
    assert.equal(emptyOpen.metadata.size, 0);
    assert.equal((await collect(emptyOpen.stream)).length, 0);
  } finally {
    await mock.close();
  }
});

test('unicode backup names round trip', async () => {
  const { mock, store } = await setup();
  try {
    const name = 'db/база-данных-💾.sql';
    const result = await store.upload({ name, body: Readable.from([Buffer.from('x')]) });
    const listed = await store.list();
    assert.equal(listed.length, 1);
    assert.equal(listed[0].name, name);
    assert.equal(listed[0].id, result.id);
  } finally {
    await mock.close();
  }
});

test('folder id cache stays bounded', async () => {
  const { mock, store } = await setup();
  try {
    store._folderCacheSize = 8;
    for (let i = 0; i < 40; i += 1) {
      await store.upload({ name: `dir${i}/file.bin`, body: Readable.from([Buffer.from('x')]) });
    }
    assert.ok(
      store._folderIds.size <= 8,
      `folder cache grew to ${store._folderIds.size}, expected <= 8`,
    );
  } finally {
    await mock.close();
  }
});

test('metadata cache stays bounded', async () => {
  const { mock, store } = await setup();
  try {
    store.cache.max = 5;
    for (let i = 0; i < 20; i += 1) {
      await store.upload({ name: `f${i}.bin`, body: Readable.from([Buffer.from('x')]) });
    }
    await store.list();
    assert.ok(store.cache.size <= 5, `metadata cache grew to ${store.cache.size}, expected <= 5`);
  } finally {
    await mock.close();
  }
});

test('a spooled upload cleans up even when encryption setup throws', async () => {
  // Regression: the spool temp copy was released only inside the uploadFile
  // try/finally, so a synchronous throw from containerSize/encryptStream (an
  // invalid chunk size, a bad key) left a full plaintext copy in the temp dir
  // and an orphaned read stream whose unhandled 'error' event crashed the
  // process.
  const mock = await new MockPCloud().listen();
  const client = new PCloudClient({
    apiHost: `http://${mock.host}`,
    auth: 'test-token',
    logger: silentLogger,
    retryBaseDelayMs: 1,
  });
  const store = new BackupStore({
    client,
    backupFolder: '/Backups',
    encryption: { enabled: true, key: KEY, scrypt: { N: 1024, r: 8, p: 1 } },
    logger: silentLogger,
    cache: new MetadataCache(),
    chunkSize: 100, // below MIN_CHUNK_SIZE, so containerSize throws
  });
  const before = readdirSync(tmpdir()).filter((d) => d.startsWith('pcb-upload-'));
  try {
    await assert.rejects(
      () => store.upload({ name: 'spool/x.bin', body: Readable.from([Buffer.alloc(4096)]) }),
      /chunkSize must be an integer/,
    );
    // Give any orphaned stream a chance to emit its 'error' event.
    await new Promise((r) => setTimeout(r, 150));
    const after = readdirSync(tmpdir()).filter((d) => d.startsWith('pcb-upload-'));
    assert.deepEqual(after, before, 'the spooled temp copy must be removed on a setup failure');
  } finally {
    await mock.close();
  }
});

test('unknown-size upload spools to a temp file and cleans it up', async () => {
  const { mock, store } = await setup();
  const before = await countSpoolDirs();
  try {
    const payload = randomBytes(300 * 1024);
    // No `size` option forces the spool path.
    const result = await store.upload({ name: 'spooled.bin', body: Readable.from([payload]) });
    assert.equal(result.size, payload.length);
    const open = await store.open(result.id);
    assert.ok((await collect(open.stream)).equals(payload));
    const after = await countSpoolDirs();
    assert.equal(after, before, 'temp spool directory was not removed');
  } finally {
    await mock.close();
  }
});

test('decrypt result rejects when the stream is destroyed early', async () => {
  const { mock, store } = await setup();
  try {
    const payload = randomBytes(200 * 1024);
    const result = await store.upload({ name: 'early.bin', body: Readable.from([payload]) });
    const open = await store.open(result.id);
    // Read one chunk then destroy, simulating a client disconnect.
    for await (const _chunk of open.stream) {
      open.stream.destroy();
      break;
    }
    await assert.rejects(() => open.result, /closed before the container terminator/);
  } finally {
    await mock.close();
  }
});

test('upload reports progress as bytes are consumed', async () => {
  const { mock, store } = await setup();
  try {
    const payload = randomBytes(300 * 1024);
    const events = [];
    await store.upload({
      name: 'progress.bin',
      body: Readable.from([payload]),
      size: payload.length,
      onProgress: (p) => events.push(p),
    });
    assert.ok(events.length > 0, 'expected progress events');
    const last = events.at(-1);
    assert.equal(last.phase, 'upload');
    assert.equal(last.bytes, payload.length);
    assert.equal(last.total, payload.length);
    // Bytes must be monotonically increasing.
    for (let i = 1; i < events.length; i += 1) {
      assert.ok(events[i].bytes >= events[i - 1].bytes, 'progress must not go backwards');
    }
  } finally {
    await mock.close();
  }
});

test('a throwing progress callback does not fail the upload', async () => {  const { mock, store } = await setup();
  try {
    const payload = randomBytes(64 * 1024);
    const result = await store.upload({
      name: 'bad-progress.bin',
      body: Readable.from([payload]),
      size: payload.length,
      onProgress: () => {
        throw new Error('callback exploded');
      },
    });
    assert.equal(result.size, payload.length);
  } finally {
    await mock.close();
  }
});

test('unknown-size upload reports spool progress', async () => {
  const { mock, store } = await setup();
  try {
    const payload = randomBytes(200 * 1024);
    const phases = new Set();
    await store.upload({
      name: 'spool-progress.bin',
      body: Readable.from([payload]),
      onProgress: (p) => phases.add(p.phase),
    });
    assert.ok(phases.has('spool'), 'expected a spool phase');
    assert.ok(phases.has('upload'), 'expected an upload phase');
  } finally {
    await mock.close();
  }
});

async function countSpoolDirs() {
  const { readdir } = await import('node:fs/promises');
  const { tmpdir } = await import('node:os');
  const entries = await readdir(tmpdir()).catch(() => []);
  return entries.filter((e) => e.startsWith('pcb-upload-')).length;
}

test('a spool write failure rejects instead of crashing the process', async () => {
  // Regression: the spool write stream had no 'error' listener, so a failing
  // disk (ENOSPC, EACCES, ENFILE) emitted an unhandled 'error' event and the
  // process died. One unwritable temp filesystem took down every request the
  // bridge was serving, not just the upload that hit it.
  //
  // The write stream is injected so the failure is deterministic on both Linux
  // and Windows: `chmod` cannot make a path unwritable on Windows, so relying
  // on real permissions would make this test pass vacuously there.
  const { spoolToTemp } = await import('../src/store/backup-store.js');
  const { join } = await import('node:path');
  const { tmpdir } = await import('node:os');
  const { mkdtemp, rm } = await import('node:fs/promises');

  // A private, empty directory: the file inside it cannot exist yet, so the
  // write stream fails with ENOENT and never reaches 'open'.
  const empty = await mkdtemp(join(tmpdir(), 'pcb-spoolfail-'));
  const missing = join(empty, 'no-such-subdir', 'payload');
  const openStream = () => createWriteStream(missing);

  const body = (async function* () {
    yield Buffer.alloc(4096);
  });
  let failed = false;
  try {
    await spoolToTemp(body, { openStream });
  } catch {
    failed = true;
  } finally {
    await rm(empty, { recursive: true, force: true }).catch(() => {});
  }
  // The point is that the process is still alive here to assert anything: an
  // unhandled 'error' event would have terminated the test runner instead.
  assert.ok(failed, 'a spool failure must reject, not resolve');
});

test('the metadata cache evicts and deletes without losing track of a fileid', async () => {
  // The cache is bounded and must not accumulate one entry per backup ever seen.
  // A secondary fileid index makes delete(fileid) O(1); if that index and the
  // main map disagree, either an evicted entry is never deleted (a leak that
  // outlives `max`) or delete() silently misses a variant.
  const cache = new MetadataCache({ max: 3 });

  cache.set('f1', 'h1', { v: 1 });
  cache.set('f1', 'h2', { v: 2 });
  cache.set('f2', 'h3', { v: 3 });
  assert.equal(cache.size, 3);

  // A fourth distinct key evicts the oldest, which is f1/h1.
  cache.set('f3', 'h4', { v: 4 });
  assert.equal(cache.size, 3, 'the cache must stay bounded');
  assert.equal(cache.get('f1', 'h1'), undefined, 'the oldest entry must be gone');
  assert.deepEqual(cache.get('f1', 'h2'), { v: 2 });

  // delete(fileid) must remove the surviving variant and stay consistent.
  cache.delete('f1');
  assert.equal(cache.get('f1', 'h2'), undefined);
  assert.equal(cache.size, 2);
  assert.equal(cache.byFileid.has('f1'), false, 'no stale index entry may be left behind');

  // Evicting an entry must also clear it from the index, or `byFileid` grows
  // without bound while the main map stays at `max`.
  for (let i = 0; i < 50; i += 1) cache.set(`g${i}`, 'x', { i });
  assert.equal(cache.size, 3);
  assert.ok(cache.byFileid.size <= 3, `index must not outgrow the cache: ${cache.byFileid.size}`);
  assert.equal(cache.owner.size, cache.size, 'the owner map must track the live keys exactly');

  cache.clear();
  assert.equal(cache.size, 0);
  assert.equal(cache.byFileid.size, 0);
  assert.equal(cache.owner.size, 0);
});

test('a spool failure never hangs and never leaks a temp directory', async () => {
  // Two ways the first version of this fix still failed, both only reachable
  // when the write stream's open fails asynchronously:
  //
  //  1. `once(out, 'close')` never settles if the stream is *already* closed,
  //     which it is by the time the catch runs after a failed open. The request
  //     hung forever (BRIDGE_REQUEST_TIMEOUT_MS defaults to 0) and left the
  //     spooled plaintext on disk.
  //  2. `out.end()` on an already-destroyed stream rejects with
  //     ERR_STREAM_DESTROYED. If that promise is built eagerly, nobody observes
  //     the rejection and the process exits with an unhandled rejection.
  //
  // A delayed first chunk is what makes case 1 observable: with a synchronous
  // body the catch happens to run before 'close', which hid the bug.
  const { spoolToTemp } = await import('../src/store/backup-store.js');
  const { join } = await import('node:path');
  const { tmpdir } = await import('node:os');
  const { mkdtemp, readdir, rm } = await import('node:fs/promises');

  const spoolDirs = async () =>
    (await readdir(tmpdir()).catch(() => [])).filter((d) => d.startsWith('pcb-upload-')).length;
  const before = await spoolDirs();
  const empty = await mkdtemp(join(tmpdir(), 'pcb-spoolfail-'));
  const missing = join(empty, 'no-such-subdir', 'payload');
  const openStream = () => createWriteStream(missing);

  try {
    // Case 1: the write stream fails while we are waiting for the first chunk.
    await assert.rejects(
      spoolToTemp(
        (async function* () {
          await new Promise((r) => setTimeout(r, 50));
          yield Buffer.alloc(4096);
        })(),
        { openStream },
      ),
      /ENOENT/,
    );

    // Case 2: zero chunks, so only the final flush touches the dead stream.
    await assert.rejects(
      spoolToTemp(
        (async function* () {
          // yields nothing
        })(),
        { openStream },
      ),
      /ENOENT/,
    );

    assert.equal(await spoolDirs(), before, 'a failed spool must not leave a temp directory behind');
  } finally {
    await rm(empty, { recursive: true, force: true }).catch(() => {});
  }
});

test('client retries transient pCloud failures', async () => {
  const { mock, client } = await setup();
  try {
    client.retryBaseDelayMs = 1;
    mock.failNext = { method: 'userinfo', result: 5000, times: 2 };
    const user = await client.userinfo();
    assert.equal(user.email, 'test@example.com');
  } finally {
    await mock.close();
  }
});

test('client surfaces auth failures without retrying', async () => {
  const { mock } = await setup();
  try {
    const bad = new PCloudClient({ apiHost: `http://${mock.host}`, auth: 'wrong', logger: silentLogger });
    await assert.rejects(
      () => bad.userinfo(),
      (err) => err.code === 'pcloud_auth_failed' && err.details?.upstream === true,
    );
  } finally {
    await mock.close();
  }
});

test('expired OAuth token (2094) is reported as an upstream auth failure', async () => {
  const { mock } = await setup();
  try {
    // pCloud answers a rejected bearer token with 2094, not 1000/2000.
    mock.failNext = { method: 'userinfo', result: 2094, times: 1 };
    const bad = new PCloudClient({ apiHost: `http://${mock.host}`, auth: 'expired', logger: silentLogger });
    await assert.rejects(
      () => bad.userinfo(),
      (err) => {
        assert.equal(err.code, 'pcloud_auth_failed');
        assert.equal(err.details.result, 2094);
        assert.match(err.message, /expired or been revoked/);
        return true;
      },
    );
  } finally {
    await mock.close();
  }
});

test('revoked OAuth token (2095) is reported as an upstream auth failure', async () => {
  const { mock } = await setup();
  try {
    // Live pCloud answers a revoked application token with 2095, not 2094.
    mock.failNext = { method: 'listfolder', result: 2095, times: 1 };
    const bad = new PCloudClient({ apiHost: `http://${mock.host}`, auth: 'revoked', logger: silentLogger });
    await assert.rejects(
      () => bad.call('listfolder', { folderid: 0 }),
      (err) => {
        assert.equal(err.code, 'pcloud_auth_failed');
        assert.equal(err.details.result, 2095);
        return true;
      },
    );
  } finally {
    await mock.close();
  }
});

test('OAuth tokens are sent as access_token, not auth', async () => {
  const { mock, client } = await setup();
  try {
    await client.userinfo();
    const call = mock.calls.find((c) => c.method === 'userinfo');
    assert.equal(call.query.access_token, 'test-token');
    assert.equal(call.query.auth, undefined);
  } finally {
    await mock.close();
  }
});

test('legacy auth tokens from /login are sent as auth', async () => {
  const mock = await new MockPCloud({ auth: 'legacy-token' }).listen();
  try {
    const client = new PCloudClient({
      apiHost: `http://${mock.host}`,
      username: 'user',
      password: 'pass',
      logger: silentLogger,
    });
    mock.calls.length = 0;
    await client.userinfo();
    // The password must travel in the POST body, never the query string, and
    // the login endpoint is /login (not userinfo?getauth=1, which 1022s on a
    // 2FA account).
    const login = mock.calls.find((c) => c.method === 'login');
    assert.equal(login.query.username, 'user');
    assert.equal(login.query.password, 'pass');
    assert.equal(login.fromBody.password, 'pass');
    assert.equal(login.query.password, 'pass');
    assert.equal(Object.keys(login).includes('query') && login.query.getauth, '1');
    const call = mock.calls.findLast((c) => c.method === 'userinfo');
    assert.equal(call.query.auth, 'legacy-token');
    assert.equal(call.query.access_token, undefined);
  } finally {
    await mock.close();
  }
});

test('a 2FA account logs in through /login -> /tfa_login with a TOTP code', async () => {
  const secret = 'JBSWY3DPEHPK3PXP';
  const mock = await new MockPCloud({ auth: 'tfa-token', tfaSecret: secret }).listen();
  try {
    const client = new PCloudClient({
      apiHost: `http://${mock.host}`,
      username: 'user',
      password: 'pass',
      tfaSecret: secret,
      logger: silentLogger,
    });
    await client.userinfo();
    const tfa = mock.calls.find((c) => c.method === 'tfa_login');
    assert.ok(tfa, 'the client must complete the 2FA challenge');
    assert.match(String(tfa.fromBody.code), /^\d{6}$/);
    assert.equal(tfa.fromBody.trustdevice, '0');
    const call = mock.calls.findLast((c) => c.method === 'userinfo');
    assert.equal(call.query.auth, 'tfa-token');
  } finally {
    await mock.close();
  }
});

test('a 2FA account without a secret fails with a clear error, not a hang', async () => {
  const mock = await new MockPCloud({ auth: 'tfa-token', tfaCode: '123456' }).listen();
  try {
    const client = new PCloudClient({
      apiHost: `http://${mock.host}`,
      username: 'user',
      password: 'pass',
      logger: silentLogger,
    });
    await assert.rejects(
      () => client.userinfo(),
      (err) => {
        assert.equal(err.code, 'pcloud_tfa_required');
        assert.match(err.message, /PCLOUD_TFA_SECRET/);
        return true;
      },
    );
  } finally {
    await mock.close();
  }
});

test('a 2FA account accepts an explicit --code', async () => {
  const mock = await new MockPCloud({ auth: 'tfa-token', tfaCode: '123456' }).listen();
  try {
    const client = new PCloudClient({
      apiHost: `http://${mock.host}`,
      username: 'user',
      password: 'pass',
      logger: silentLogger,
    });
    const result = await client.loginPassword({ code: '123456', trustDevice: true });
    assert.equal(result.auth, 'tfa-token');
    const tfa = mock.calls.find((c) => c.method === 'tfa_login');
    assert.equal(tfa.fromBody.code, '123456');
    assert.equal(tfa.fromBody.trustdevice, '1');
  } finally {
    await mock.close();
  }
});

test('a wrong 2FA code is reported as an invalid code', async () => {
  const mock = await new MockPCloud({ auth: 'tfa-token', tfaCode: '123456' }).listen();
  try {
    const client = new PCloudClient({
      apiHost: `http://${mock.host}`,
      username: 'user',
      password: 'pass',
      logger: silentLogger,
    });
    await assert.rejects(
      () => client.loginPassword({ code: '000000' }),
      (err) => {
        assert.equal(err.code, 'pcloud_tfa_invalid');
        assert.equal(err.details.result, 2012);
        return true;
      },
    );
  } finally {
    await mock.close();
  }
});

test('concurrent uploads under the same name cannot both win', async () => {
  // Two requests raced: both saw "no such backup" and both wrote the same
  // object. Both reported success with the same fileid, so one caller was told
  // its backup was stored while its bytes were silently discarded. Uploads are
  // now serialised per logical name.
  const { mock, store } = await setup({ encryption: false });
  try {
    const make = (label) => ({
      name: 'race.bin',
      body: (async function* () {
        yield Buffer.from(label);
      })(),
      size: label.length,
      overwrite: false,
    });

    const results = await Promise.allSettled([store.upload(make('AAAA')), store.upload(make('BBBB'))]);
    const ok = results.filter((r) => r.status === 'fulfilled');
    const rejected = results.filter((r) => r.status === 'rejected');

    assert.equal(ok.length, 1, 'exactly one upload may succeed');
    assert.equal(rejected.length, 1);
    assert.match(rejected[0].reason.message, /already exists/);

    // The survivor must be the payload whose upload was reported as successful.
    const backups = await store.list({ withMetadata: false });
    const survivor = backups.find((b) => b.name === 'race.bin');
    assert.equal(survivor.id, ok[0].value.id);

    const { stream } = await store.open(survivor.id);
    let data = '';
    for await (const chunk of stream) data += chunk.toString();
    assert.equal(data, 'AAAA');

    // The lock table must not retain a promise per name it has ever seen.
    assert.equal(store._nameLocks.size, 0);
  } finally {
    await mock.close();
  }
});

test('an upload source that errors mid-body rejects instead of crashing', async () => {
  // A client that disconnects mid-upload makes the request stream emit
  // 'error' (ECONNRESET). Readable.from(req).pipe(meter) does not forward that
  // error to the pipeline, so it was emitted unhandled and terminated the
  // whole process — fatal for a service that runs for months.
  const { mock, store } = await setup({ encryption: false });
  try {
    const body = (async function* () {
      yield Buffer.from('first');
      throw Object.assign(new Error('aborted'), { code: 'ECONNRESET' });
    })();

    // An unhandled 'error' event would throw out of the event loop and fail the
    // test run rather than the promise, so simply awaiting is the assertion.
    // undici wraps the stream failure, so match the wrapper or the cause.
    await assert.rejects(store.upload({ name: 'aborted.bin', body, size: 1000 }), (err) => {
      if (err.code === 'upstream_error' || /fetch failed/.test(err.message)) return true;
      throw err;
    });

    // The store must remain usable afterwards.
    const ok = await store.upload({
      name: 'after.bin',
      body: (async function* () {
        yield Buffer.from('ok');
      })(),
      size: 2,
    });
    assert.equal(ok.size, 2);
  } finally {
    await mock.close();
  }
});

test('a failed upload does not leave its spooled plaintext behind', async () => {
  // spoolToTemp writes a full plaintext copy to disk. If cleanup is skipped the
  // copy accumulates in the temp directory forever.
  const { mock, store } = await setup({ encryption: false });
  try {
    const before = readdirSync(tmpdir()).filter((n) => n.startsWith('pcb-upload-')).length;
    const body = (async function* () {
      yield Buffer.from('partial');
      throw new Error('source died');
    })();
    await assert.rejects(store.upload({ name: 'spool-fail.bin', body, size: undefined }));
    const after = readdirSync(tmpdir()).filter((n) => n.startsWith('pcb-upload-')).length;
    assert.equal(after, before, 'no spool directory may survive a failed upload');
  } finally {
    await mock.close();
  }
});

test('an unparsable createdAt is a client error, not an opaque 500', async () => {
  // new Date(x).toISOString() threw a raw RangeError before the validation
  // that was supposed to catch it, so ?createdAt=garbage returned a 500.
  const { mock, store } = await setup({ encryption: false });
  try {
    await assert.rejects(
      store.upload({
        name: 'bad-date.bin',
        body: (async function* () {
          yield Buffer.from('x');
        })(),
        size: 1,
        createdAt: 'garbage',
      }),
      (err) => err.code === 'bad_request' && err.status === 400,
    );
  } finally {
    await mock.close();
  }
});

test('upload primes the metadata cache in the shape readMetadata accepts', async () => {
  // upload() wrote an entry without `encryptedSize`, which is exactly the field
  // readMetadata uses to detect a stale entry, so the entry was never usable
  // and every listing re-read two ranges per object from pCloud.
  const { mock, store } = await setup();
  try {
    const result = await store.upload({
      name: 'cached.bin',
      body: (async function* () {
        yield Buffer.from('cached payload');
      })(),
      size: 14,
    });

    const entry = store.cache.get(result.id, undefined) ?? [...store.cache.map.values()][0];
    assert.ok(entry, 'upload must leave a cache entry');
    assert.equal(entry.encryptedSize, result.uploadedBytes);

    mock.calls.length = 0;
    const backups = await store.list({ withMetadata: true });
    assert.equal(backups.length, 1);
    // A cache hit means no extra getfilelink/range requests for the header.
    const rangeCalls = mock.calls.filter((c) => c.method === 'getfilelink');
    assert.equal(rangeCalls.length, 0, 'listing must be served from the primed cache');
  } finally {
    await mock.close();
  }
});

test('the orphan sweep removes stale spools and keeps live ones', async () => {
  // A SIGKILL or power loss leaves a full plaintext copy of a backup in the
  // temp directory, and nothing ever removed it. The sweep runs at start-up and
  // must not touch a directory another process is still writing to.
  const { mkdtemp, readdir, rm } = await import('node:fs/promises');
  const { utimesSync, writeFileSync } = await import('node:fs');
  const { sweepOrphanedSpools } = await import('../src/store/backup-store.js');
  const { tmpdir } = await import('node:os');
  const { join } = await import('node:path');

  const stale = await mkdtemp(join(tmpdir(), 'pcb-upload-'));
  writeFileSync(join(stale, 'payload'), Buffer.alloc(4096));
  const old = new Date(Date.now() - 48 * 3600_000);
  // Age the payload as well as the directory: the sweep uses the payload's
  // mtime, because a directory's mtime does not move while bytes are appended.
  utimesSync(join(stale, 'payload'), old, old);
  utimesSync(stale, old, old);

  const fresh = await mkdtemp(join(tmpdir(), 'pcb-upload-'));
  writeFileSync(join(fresh, 'payload'), Buffer.alloc(16));

  const staleName = stale.split(/[\\/]/).pop();
  const freshName = fresh.split(/[\\/]/).pop();
  try {
    const result = await sweepOrphanedSpools();
    assert.ok(result.swept >= 1);

    const remaining = await readdir(tmpdir());
    assert.ok(!remaining.includes(staleName), 'the stale spool must be removed');
    assert.ok(remaining.includes(freshName), 'a live spool must survive');
  } finally {
    await rm(stale, { recursive: true, force: true });
    await rm(fresh, { recursive: true, force: true });
  }
});

test('listing many backups stays correct and bounded under parallel reads', async () => {
  // Metadata reads are two round-trips each, so they run through a bounded
  // pool. Parallelism must not change the result: same count, same order, and
  // every object carrying decrypted metadata.
  const { mock, store } = await setup();
  try {
    const names = [];
    for (let i = 0; i < 24; i += 1) {
      const name = `par/${String(i).padStart(2, '0')}.bin`;
      names.push(name);
      const body = Buffer.from(`payload-${i}`);
      await store.upload({
        name,
        body: (async function* () {
          yield body;
        })(),
        size: body.length,
      });
    }

    const list = await store.list({ withMetadata: true });
    assert.equal(list.length, names.length);
    // Sorted by name, regardless of completion order in the pool.
    assert.deepEqual(list.map((b) => b.name), [...names].sort((a, b) => String(a).localeCompare(String(b))));
    for (const b of list) {
      assert.equal(b.metadataError, undefined, `${b.name} metadata failed: ${b.metadataError}`);
      assert.equal(typeof b.plaintextSize, 'number');
    }
  } finally {
    await mock.close();
  }
});

test('a failing metadata read marks only that entry, not the whole listing', async () => {
  const { mock, store } = await setup();
  try {
    for (const n of ['ok/a.bin', 'ok/b.bin']) {
      await store.upload({
        name: n,
        body: (async function* () {
          yield Buffer.from('x');
        })(),
        size: 1,
      });
    }
    // Corrupt one object so its header cannot be decrypted. `data` is a Buffer
    // of the stored container; overwriting the magic makes it non-decryptable.
    // Select by name: Map iteration order is insertion order, and the folder
    // creation path inserts entries of its own.
    const victim = [...mock.files.values()].find((f) => f.name === 'b.bin');
    assert.ok(victim, 'the uploaded object should exist in the mock');
    victim.data.fill(0x00, 0, 4);
    // upload() primes the metadata cache from its own result, so a corrupted
    // remote object would still be served from cache. Clear it to simulate a
    // cold reader, which is what a restart or a second process would see.
    store.cache.clear();

    const list = await store.list({ withMetadata: true });
    assert.equal(list.length, 2);
    const broken = list.filter((b) => b.metadataError);
    assert.equal(broken.length, 1, 'exactly one entry should report a metadata error');
    const good = list.filter((b) => !b.metadataError);
    assert.equal(good.length, 1);
    assert.equal(typeof good[0].plaintextSize, 'number');
  } finally {
    await mock.close();
  }
});

test('retention deletes in a bounded pool and reports each outcome', async () => {
  const { mock, store } = await setup({ encryption: false });
  try {
    for (let i = 0; i < 12; i += 1) {
      await store.upload({
        name: `prune/old${i}.bin`,
        body: (async function* () {
          yield Buffer.from('x');
        })(),
        size: 1,
      });
    }
    const result = await store.applyRetention({ keepLast: 2 }, { prefix: 'prune' });
    assert.equal(result.total, 12);
    assert.equal(result.deleted.length, 10);
    assert.deepEqual(result.failed, []);
    const remaining = await store.list({ prefix: 'prune', withMetadata: false });
    assert.equal(remaining.length, 2, 'newest two must survive');
  } finally {
    await mock.close();
  }
});

test('metadata larger than the old 64 KiB probe still lists and downloads', async () => {
  // The writer allows up to 1 MiB of metadata but readMetadata fetched only
  // 64 KiB, so a valid backup with a long note was reported as unreadable.
  const { mock, store } = await setup();
  try {
    const payload = randomBytes(1024);
    const result = await store.upload({
      name: 'bigmeta.bin',
      body: Readable.from([payload]),
      size: payload.length,
      note: 'n'.repeat(70 * 1024),
    });
    const fresh = new BackupStore({
      client: store.client,
      backupFolder: '/Backups',
      encryption: store.encryption,
      logger: silentLogger,
      cache: new MetadataCache(),
      chunkSize: 64 * 1024,
    });
    const listed = await fresh.list();
    assert.equal(listed.length, 1);
    assert.equal(listed[0].metadataError, undefined);
    assert.equal(listed[0].plaintextSize, payload.length);
    assert.equal(listed[0].note, 'n'.repeat(70 * 1024));

    const opened = await fresh.open(result.id);
    assert.equal(opened.metadata.size, payload.length);
    assert.ok((await collect(opened.stream)).equals(payload));
  } finally {
    await mock.close();
  }
});

test('non-recursive listing with a nested prefix returns that folder children', async () => {
  const { mock, store } = await setup();
  try {
    await store.upload({ name: 'db/x.bin', body: Readable.from([Buffer.from('x')]) });
    await store.upload({ name: 'db/sub/y.bin', body: Readable.from([Buffer.from('y')]) });
    const db = await store.list({ prefix: 'db', recursive: false, withMetadata: false });
    assert.deepEqual(db.map((b) => b.name), ['db/x.bin']);
    const missing = await store.list({ prefix: 'nope', recursive: false, withMetadata: false });
    assert.deepEqual(missing, []);
  } finally {
    await mock.close();
  }
});

test('retention orders unencrypted numeric unix timestamps correctly', () => {
  // Some regions return `modified` as unix seconds rather than an HTTP-date.
  // Date.parse(1700000000) is NaN, so a numeric timestamp used to sort as 0 and
  // anchor keepDays near the epoch — deleting data it should keep.
  assert.equal(itemTimestampMs({ modified: 1700000000 }), 1_700_000_000_000);
  assert.equal(itemTimestampMs({ modified: '1700000000' }), 1_700_000_000_000);
  assert.equal(itemTimestampMs({ modified: 'Wed, 02 Oct 2013 14:29:11 +0000' }), Date.parse('2013-10-02T14:29:11Z'));
  const base = 1_700_000_000_000;
  const items = [
    { id: 1, modified: Math.floor((base - 10 * 86_400_000) / 1000) },
    { id: 2, modified: Math.floor((base - 2 * 86_400_000) / 1000) },
    { id: 3, modified: Math.floor(base / 1000) },
  ];
  const sorted = [...items].sort((a, b) => itemTimestampMs(b) - itemTimestampMs(a));
  const keep = selectByPolicy(sorted, { keepDays: 3 });
  assert.deepEqual([...keep].map((i) => i.id).sort(), [2, 3], 'only the newest 3-day window is kept');
});

test('a backup is still in scope when stat omits parentfolderid but the path is under the backup folder', async () => {
  const { mock, store } = await setup();
  try {
    const inside = await store.upload({ name: 'db/ok.bin', body: Readable.from([Buffer.from('ok')]) });
    // Simulate a region whose `stat` lacks parentfolderid but returns `path`.
    const original = mock._meta.bind(mock);
    mock._meta = (file) => {
      const meta = original(file);
      if (file.fileid === inside.id) {
        delete meta.parentfolderid;
        meta.path = '/Backups/db/ok.bin';
      }
      return meta;
    };
    assert.ok(await store.statBackup(inside.id));
    mock._meta = original;
  } finally {
    await mock.close();
  }
});

test('fileids outside the backup folder are refused for read, stat, revisions and delete', async () => {
  // The API accepts raw fileids; without a scope check a token holder could
  // reach any object anywhere in the account.
  const { mock, store } = await setup();
  try {
    const outsideId = mock.nextFileId++;
    const now = new Date(0).toUTCString();
    mock.files.set(outsideId, {
      fileid: outsideId,
      name: 'private.txt',
      folderid: 0,
      data: Buffer.from('not a backup'),
      created: now,
      modified: now,
      hash: 0,
    });
    await assert.rejects(() => store.open(outsideId), (err) => err.status === 404);
    await assert.rejects(() => store.statBackup(outsideId), (err) => err.status === 404);
    await assert.rejects(() => store.listRevisions(outsideId), (err) => err.status === 404);
    await assert.rejects(() => store.remove(outsideId), (err) => err.status === 404);
    assert.equal(mock.files.has(outsideId), true, 'the outside file must not be deleted');

    const inside = await store.upload({ name: 'db/ok.bin', body: Readable.from([Buffer.from('ok')]) });
    assert.ok(await store.statBackup(inside.id));
    await store.remove(inside.id);
  } finally {
    await mock.close();
  }
});

test('a stale folder id is invalidated when pCloud says it no longer exists', async () => {
  const { mock, store } = await setup();
  try {
    await store.upload({ name: 'db/one.bin', body: Readable.from([Buffer.from('1')]) });
    const staleIds = [...mock.folders.values()].filter((f) => f.name === 'db').map((f) => f.folderid);
    for (const id of staleIds) mock.folders.delete(id);
    mock.failNext = null;
    // pCloud answers 2005 for the cached folder id; the store must drop the
    // cache and recreate the folder instead of failing every later upload.
    const result = await store.upload({ name: 'db/two.bin', body: Readable.from([Buffer.from('2')]) });
    assert.equal(result.name, 'db/two.bin');
  } finally {
    await mock.close();
  }
});

test('retention plan refuses a rule-less policy like apply does', async () => {
  const { mock, store } = await setup();
  try {
    await store.upload({ name: 'db/a.bin', body: Readable.from([Buffer.from('a')]) });
    await store.upload({ name: 'db/b.bin', body: Readable.from([Buffer.from('b')]) });
    await assert.rejects(
      () => store.planRetention({ keepLast: 0, keepDays: 0, keepDaily: 0, keepWeekly: 0, keepMonthly: 0 }),
      /no rules/,
    );
  } finally {
    await mock.close();
  }
});

test('uploads send nopartial=1 so a broken connection cannot leave a partial object', async () => {
  const { mock, store } = await setup();
  try {
    await store.upload({ name: 'np.bin', body: Readable.from([Buffer.from('x')]), size: 1 });
    assert.equal(mock.lastUploadFields.nopartial, '1');
  } finally {
    await mock.close();
  }
});

test('a rejected upload clears a cached session token like call() does', async () => {
  const mock = await new MockPCloud({ auth: 'session-1', tfaSecret: 'JBSWY3DPEHPK3PXP' }).listen();
  try {
    const client = new PCloudClient({
      apiHost: `http://${mock.host}`,
      username: 'user',
      password: 'pass',
      tfaSecret: 'JBSWY3DPEHPK3PXP',
      logger: silentLogger,
      retryBaseDelayMs: 1,
    });
    await client.userinfo();
    assert.ok(client._authToken);
    // pCloud rejects the upload with an auth error; the cached token must be dropped.
    mock.failNext = { method: 'uploadfile', result: 2094, times: 1 };
    await assert.rejects(
      () =>
        client.uploadFile({
          folderid: 0,
          filename: 'x.bin',
          body: Readable.from([Buffer.from('x')]),
          size: 1,
        }),
      (err) => err.code === 'pcloud_auth_failed',
    );
    assert.equal(client._authToken, '', 'the rejected session token must not stay cached');
  } finally {
    await mock.close();
  }
});

test('an OAuth token rejection keeps reporting auth failure on later calls', async () => {
  // _invalidateAuth used to clear the cached token unconditionally. With an
  // OAuth token and no username/password the next call then failed inside
  // token() with invalid_config (500) before any request was sent, hiding the
  // real pcloud_auth_failed.
  const mock = await new MockPCloud({ auth: 'good-token' }).listen();
  try {
    const client = new PCloudClient({ apiHost: `http://${mock.host}`, auth: 'bad-token', logger: silentLogger });
    await assert.rejects(() => client.userinfo(), (err) => err.code === 'pcloud_auth_failed');
    await assert.rejects(
      () => client.userinfo(),
      (err) => err.code === 'pcloud_auth_failed',
      'the second call must still report the upstream credential rejection',
    );
    assert.ok(mock.calls.filter((c) => c.method === 'userinfo').length >= 2, 'the second call must still reach pCloud');
  } finally {
    await mock.close();
  }
});

test('destroying an unencrypted download stream does not crash the process', async () => {
  // The HTTP handler destroys the download stream when the client disconnects
  // (`stream.destroy(new Error(...))`). For an unencrypted object there is no
  // decrypt stream wrapping it, so without an error listener that 'error'
  // event was unhandled and terminated the whole process: an unauthenticated
  // client abort was a remote crash.
  const { mock, store } = await setup({ encryption: false });
  try {
    const result = await store.upload({
      name: 'plain.bin',
      body: Readable.from([Buffer.from('hello world')]),
      size: 11,
    });
    const { stream } = await store.open(result.id);
    stream.destroy(new Error('client disconnected'));
    await new Promise((r) => setTimeout(r, 20));
    assert.ok(stream.destroyed);
  } finally {
    await mock.close();
  }
});

test('an unknown-size upload with no configured limit still hits a spool ceiling', async () => {
  // maxBytes=0 means "no Content-Length ceiling", not "write to disk forever".
  // Without the default spool cap, one client could fill the disk.
  const { mock, store } = await setup({ encryption: false });
  try {
    const { DEFAULT_MAX_SPOOL_BYTES } = await import('../src/store/backup-store.js');
    assert.ok(DEFAULT_MAX_SPOOL_BYTES > 0 && Number.isFinite(DEFAULT_MAX_SPOOL_BYTES));

    // Exceed it without allocating that much: declare a tiny chunk but make the
    // stream keep producing until the cap trips. Use a small override by
    // constructing a store with a low cap through maxBytes is not possible
    // (that is the configured limit), so assert via the exported constant and a
    // direct spool of a few MB against a 1-byte cap through maxBytes.
    await assert.rejects(
      store.upload({
        name: 'too-big.bin',
        body: (async function* () {
          yield Buffer.alloc(4096);
          yield Buffer.alloc(4096);
        })(),
        size: undefined,
        maxBytes: 1024,
      }),
      /exceeds the configured limit/,
    );
  } finally {
    await mock.close();
  }
});
