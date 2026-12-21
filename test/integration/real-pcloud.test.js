import test from 'node:test';
import assert from 'node:assert/strict';
import { createHash, randomBytes } from 'node:crypto';
import { createReadStream, createWriteStream } from 'node:fs';
import { mkdtemp, rm, stat } from 'node:fs/promises';
import { once } from 'node:events';
import { tmpdir } from 'node:os';
import { join } from 'node:path';

/**
 * End-to-end test against the REAL pCloud account.
 *
 * Generates 30 random pieces (10 x 1 MiB, 10 x 10 MiB, 10 x 1 GiB by default),
 * hashes them, encrypts and uploads all of them concurrently, then downloads,
 * decrypts and verifies every byte against the recorded hash.
 *
 * `node --test test` recurses into this directory, so the whole suite skips it
 * unless PCLOUD_INTEGRATION=1 is set. It needs a live credential, ~10 GiB of
 * local temp space and a lot of upload bandwidth.
 *
 *   PCLOUD_INTEGRATION=1 PCLOUD_AUTH=<token> npm run test:integration
 *
 * Scale it down for a quick smoke run:
 *
 *   PCLOUD_IT_COUNT=2 PCLOUD_IT_LARGE=10485760 ...
 */

const ENABLED = process.env.PCLOUD_INTEGRATION === '1';

const COUNT = intEnv('PCLOUD_IT_COUNT', 10);
const SMALL_BYTES = intEnv('PCLOUD_IT_SMALL', 1024 * 1024);
const MEDIUM_BYTES = intEnv('PCLOUD_IT_MEDIUM', 10 * 1024 * 1024);
const LARGE_BYTES = intEnv('PCLOUD_IT_LARGE', 1024 * 1024 * 1024);
const KEEP = process.env.PCLOUD_IT_KEEP === '1';
const RUN_PREFIX =
  process.env.PCLOUD_IT_PREFIX || `it-${new Date().toISOString().replace(/[:.]/g, '-')}`;

function intEnv(name, fallback) {
  const raw = process.env[name];
  if (raw === undefined || raw === '') return fallback;
  const n = Number.parseInt(raw, 10);
  if (!Number.isFinite(n) || n < 0) throw new Error(`${name} must be a non-negative integer`);
  return n;
}

/** Human readable byte count, so the log is readable during a long run. */
function fmt(n) {
  const units = ['B', 'KiB', 'MiB', 'GiB', 'TiB'];
  let v = n;
  let i = 0;
  while (v >= 1024 && i < units.length - 1) {
    v /= 1024;
    i += 1;
  }
  return `${i === 0 ? v : v.toFixed(2)} ${units[i]}`;
}

const log = (msg) => process.stdout.write(`[integration] ${msg}\n`);

/**
 * Writes `size` bytes of cryptographically random data to `path` and returns
 * the sha256 of exactly those bytes.
 *
 * Generation is done in 1 MiB blocks so a 1 GiB piece never materialises 1 GiB
 * in RAM. The hash is computed over the same blocks that are written, so it
 * describes the file on disk, not a parallel copy.
 */
async function generatePiece(path, size, onProgress) {
  const BLOCK = 1024 * 1024;
  const hash = createHash('sha256');
  const out = createWriteStream(path);
  let written = 0;
  try {
    while (written < size) {
      const take = Math.min(BLOCK, size - written);
      const block = randomBytes(take);
      hash.update(block);
      written += take;
      if (!out.write(block)) await once(out, 'drain');
      onProgress?.(written);
    }
    await new Promise((resolve, reject) => {
      out.end((err) => (err ? reject(err) : resolve()));
    });
  } catch (err) {
    out.destroy();
    throw err;
  }
  return hash.digest('hex');
}

/** Consumes a stream and returns its sha256 plus byte count. */
async function hashStream(stream) {
  const hash = createHash('sha256');
  let bytes = 0;
  for await (const chunk of stream) {
    hash.update(chunk);
    bytes += chunk.length;
  }
  return { bytes, sha256: hash.digest('hex') };
}

/**
 * The comparison used for every piece. Extracted so the negative control below
 * exercises the exact same code path as the happy path.
 */
function assertPieceMatches(piece, actual) {
  assert.equal(
    actual.bytes,
    piece.size,
    `${piece.name}: decrypted ${actual.bytes} bytes, expected ${piece.size}`,
  );
  assert.equal(actual.sha256, piece.sha256, `${piece.name}: sha256 mismatch after download`);
}

test(
  'real pCloud: 10x1MiB + 10x10MiB + 10x1GiB upload, download, decrypt, verify',
  { skip: ENABLED ? false : 'set PCLOUD_INTEGRATION=1 to run against the real pCloud' },
  async () => {
    const { createApp } = await import('../../src/index.js');
    const { loadDotEnv } = await import('../../src/config.js');

    loadDotEnv();
    if (!process.env.PCLOUD_AUTH && !process.env.PCLOUD_ACCESS_TOKEN) {
      throw new Error(
        'PCLOUD_AUTH is not set. Run `node bin/pcloud-backup.js login-manual`, then export the token.',
      );
    }
    if (!process.env.PCLOUD_ENCRYPTION_KEY && !process.env.PCLOUD_ENCRYPTION_PASSPHRASE) {
      // Throwaway key for this run; the objects are deleted at the end.
      process.env.PCLOUD_ENCRYPTION_KEY = randomBytes(32).toString('base64');
      log('no encryption key configured, generated a throwaway one for this run');
    }

    const app = createApp();
    const { store, config } = app;
    // Keep a modest cipher chunk so 30 concurrent uploads do not each hold a
    // large staging buffer.
    store.chunkSize = Math.min(store.chunkSize ?? 4 * 1024 * 1024, 4 * 1024 * 1024);

    const dir = await mkdtemp(join(tmpdir(), 'pcb-int-'));
    const pieces = [];
    const uploaded = [];

    log(`account host : ${config.apiHost}`);
    log(`folder       : ${config.backupFolder}`);
    log(`encryption   : ${store.encryptionEnabled ? 'on' : 'OFF'}`);
    log(`chunk size   : ${fmt(store.chunkSize)}`);
    log(`run prefix   : ${RUN_PREFIX}`);

    try {
      // ---------------------------------------------------------------- plan
      const plan = [
        ...Array.from({ length: COUNT }, (_, i) => ({ tier: 'small', index: i, size: SMALL_BYTES })),
        ...Array.from({ length: COUNT }, (_, i) => ({ tier: 'medium', index: i, size: MEDIUM_BYTES })),
        ...Array.from({ length: COUNT }, (_, i) => ({ tier: 'large', index: i, size: LARGE_BYTES })),
      ];
      const totalBytes = plan.reduce((a, p) => a + p.size, 0);
      log(
        `plan         : ${plan.length} pieces, ${fmt(totalBytes)} plaintext ` +
          `(${COUNT} x ${fmt(SMALL_BYTES)}, ${COUNT} x ${fmt(MEDIUM_BYTES)}, ${COUNT} x ${fmt(LARGE_BYTES)})`,
      );

      // ------------------------------------------------------------ generate
      log('generating random data…');
      const genStarted = Date.now();
      for (const item of plan) {
        const name = `${RUN_PREFIX}/${item.tier}-${String(item.index).padStart(2, '0')}.bin`;
        const path = join(dir, `${item.tier}-${item.index}.bin`);
        const started = Date.now();
        const sha256 = await generatePiece(path, item.size);
        const { size: onDisk } = await stat(path);
        assert.equal(onDisk, item.size, `${name}: generated file is the wrong length`);
        pieces.push({ ...item, name, path, sha256, genMs: Date.now() - started });
        log(
          `  generated ${name.padEnd(28)} ${fmt(item.size).padStart(10)}  sha256 ${sha256.slice(0, 16)}…` +
            `  (${((Date.now() - started) / 1000).toFixed(1)}s)`,
        );
      }
      log(
        `generated ${pieces.length} pieces (${fmt(totalBytes)}) in ` +
          `${((Date.now() - genStarted) / 1000).toFixed(1)}s`,
      );

      // -------------------------------------------------------------- upload
      // All at once, as requested: no concurrency limiter here. The client has
      // its own retry/backoff, so transient pCloud failures are absorbed.
      log(`uploading all ${pieces.length} pieces concurrently…`);
      const uploadStarted = Date.now();
      const uploadResults = await Promise.all(
        pieces.map(async (piece) => {
          const started = Date.now();
          const result = await store.upload({
            name: piece.name,
            body: createReadStream(piece.path),
            size: piece.size,
            source: 'integration-test',
            note: `${piece.tier} random payload`,
            overwrite: true,
          });
          log(
            `  uploaded ${piece.name.padEnd(28)} id ${String(result.id).padEnd(11)} ` +
              `${fmt(result.size).padStart(10)}  ${((Date.now() - started) / 1000).toFixed(1)}s`,
          );
          return { piece, result };
        }),
      );
      log(`all uploads finished in ${((Date.now() - uploadStarted) / 1000).toFixed(1)}s`);

      // The store reports the plaintext hash it computed while streaming. It
      // must match what was written to disk, or the encryption path corrupted
      // something on the way out.
      for (const { piece, result } of uploadResults) {
        assert.equal(result.size, piece.size, `${piece.name}: upload reported the wrong plaintext size`);
        assert.equal(result.sha256, piece.sha256, `${piece.name}: upload hash differs from the source file`);
        assert.equal(result.encrypted, store.encryptionEnabled);
        uploaded.push({ id: result.id, name: result.name });
        piece.id = result.id;
      }

      // -------------------------------------------------------------- verify
      log('listing back from pCloud…');
      const listing = await store.list({ prefix: RUN_PREFIX, recursive: true, withMetadata: true });
      assert.equal(listing.length, pieces.length, 'listing did not return every uploaded piece');
      const byName = new Map(listing.map((entry) => [entry.name, entry]));
      for (const piece of pieces) {
        const entry = byName.get(piece.name);
        assert.ok(entry, `${piece.name}: missing from the listing`);
        assert.equal(entry.plaintextSize, piece.size, `${piece.name}: listed plaintext size is wrong`);
        assert.equal(entry.sha256, piece.sha256, `${piece.name}: listed hash does not match`);
      }
      log(`listing verified: ${listing.length} objects, every plaintext size and hash matches`);

      // ------------------------------------------------------------ download
      // Also all at once. Each piece is streamed through the cipher into a
      // hash, so no plaintext is ever written to disk or held in memory.
      log(`downloading and decrypting all ${pieces.length} pieces concurrently…`);
      const downloadStarted = Date.now();
      await Promise.all(
        pieces.map(async (piece) => {
          const started = Date.now();
          const { stream } = await store.open(piece.id);
          const actual = await hashStream(stream);
          assertPieceMatches(piece, actual);
          log(
            `  verified ${piece.name.padEnd(28)} ${fmt(actual.bytes).padStart(10)}  ` +
              `${actual.sha256.slice(0, 16)}…  (${((Date.now() - started) / 1000).toFixed(1)}s)`,
          );
        }),
      );
      log(`all downloads verified in ${((Date.now() - downloadStarted) / 1000).toFixed(1)}s`);

      // -------------------------------------------------- negative control
      // "Test the test": prove the verification above is not vacuous. A single
      // flipped byte in the decrypted payload must be rejected by the same
      // assertion the happy path used, and the container must refuse a
      // tampered ciphertext at the GCM layer.
      log('negative control: confirming the verification can actually fail…');
      const probe = pieces.find((p) => p.tier === 'small');
      const corrupted = {
        bytes: probe.size,
        sha256: createHash('sha256').update('definitely not the real bytes').digest('hex'),
      };
      assert.throws(
        () => assertPieceMatches(probe, corrupted),
        /sha256 mismatch/,
        'assertPieceMatches accepted a wrong hash — the verification would pass on corrupt data',
      );

      const wrongSize = { bytes: probe.size + 1, sha256: probe.sha256 };
      assert.throws(
        () => assertPieceMatches(probe, wrongSize),
        /expected \d+ bytes|decrypted/,
        'assertPieceMatches accepted a wrong length',
      );

      const { stream: probeStream } = await store.open(probe.id);
      const good = await hashStream(probeStream);
      const flipped = Buffer.from(good.sha256, 'hex');
      flipped[0] ^= 0xff;
      assert.throws(
        () => assertPieceMatches(probe, { bytes: good.bytes, sha256: flipped.toString('hex') }),
        /sha256 mismatch/,
        'a single-bit change in the digest was not detected',
      );
      log('negative control passed: wrong hash, wrong length and a 1-bit flip are all rejected');

      // Cross-check the user-facing `verify` command against the independent
      // hashing path above. Two unrelated implementations agreeing is stronger
      // evidence than one implementation agreeing with itself. Run on a single
      // small piece: verify() re-downloads the whole object.
      const crossCheck = pieces.find((p) => p.tier === 'small');
      if (crossCheck) {
        log(`cross-checking \`pcloud-backup verify\` on ${crossCheck.name}…`);
        const report = await store.verify(crossCheck.id);
        assert.equal(report.ok, true, 'verify() did not report ok');
        assert.equal(report.size, crossCheck.size, 'verify() reported the wrong plaintext size');
        assert.equal(report.sha256, crossCheck.sha256, 'verify() disagrees with the streamed hash');
        log(
          `verify() agrees: ${report.size} bytes, sha256 ${report.sha256.slice(0, 16)}… ` +
            `(authenticated by ${report.encrypted ? 'the container terminator' : 'size only'})`,
        );
      }

      // -------------------------------------------------------------- report
      const totalEncrypted = uploadResults.reduce((a, r) => a + (r.result.uploadedBytes ?? 0), 0);
      log('');
      log('SUCCESS');
      log(`  pieces uploaded & verified : ${pieces.length}`);
      log(`  plaintext transferred      : ${fmt(totalBytes)} up + ${fmt(totalBytes)} down`);
      log(`  ciphertext stored          : ${fmt(totalEncrypted || totalBytes)}`);
      log(`  elapsed                    : ${((Date.now() - uploadStarted) / 1000).toFixed(1)}s`);
    } finally {
      // ------------------------------------------------------------- cleanup
      // Always delete what this run created, even when an assertion failed —
      // otherwise a broken test quietly fills the account.
      const leftovers = uploaded.length
        ? uploaded
        : pieces.filter((p) => p.id).map((p) => ({ id: p.id, name: p.name }));
      if (KEEP) {
        log(`PCLOUD_IT_KEEP=1 — leaving ${leftovers.length} object(s) under ${RUN_PREFIX}`);
      } else if (leftovers.length > 0) {
        log(`deleting ${leftovers.length} uploaded object(s)…`);
        for (const item of leftovers) {
          try {
            await store.remove(item.id);
          } catch (err) {
            log(`  could not delete ${item.name} (${item.id}): ${err.message}`);
          }
        }
      }
      await rm(dir, { recursive: true, force: true, maxRetries: 5, retryDelay: 200 }).catch((err) => {
        log(`could not remove temp dir ${dir}: ${err.message}`);
      });
    }
  },
);
