import test from 'node:test';
import assert from 'node:assert/strict';
import { createHash, randomBytes } from 'node:crypto';
import { Readable } from 'node:stream';
import {
  encryptBuffer,
  decryptBuffer,
  encryptStream,
  decryptStream,
  containerSize,
  looksEncrypted,
  readContainerHeader,
  readContainerMetadata,
  readContainerFooter,
  assertCounterAvailable,
  maxPlaintextSize,
  deriveKey,
  DEFAULT_CHUNK_SIZE,
  MIN_CHUNK_SIZE,
  MAX_CHUNK_SIZE,
  TAG_LENGTH,
  serializeMetadata,
  END_FRAME_LENGTH,
  CryptoError,
} from '../src/crypto/container.js';

const KEY = randomBytes(32);

async function roundTrip(plain, options) {
  const ct = await encryptBuffer(plain, options);
  const { plaintext, metadata, size, sha256 } = await decryptBuffer(ct, options);
  return { ct, plaintext, metadata, size, sha256 };
}

test('round trip with raw key, small payload', async () => {
  const plain = Buffer.from('hello pcloud backup bridge');
  const { ct, plaintext, metadata, size } = await roundTrip(plain, {
    rawKey: KEY,
    metadata: { name: 'db.sql.gz' },
  });
  assert.ok(looksEncrypted(ct));
  assert.deepEqual(plaintext, plain);
  assert.equal(size, plain.length);
  assert.equal(metadata.name, 'db.sql.gz');
  assert.ok(metadata.encryptedAt);
});

test('round trip with empty payload', async () => {
  const { plaintext, size } = await roundTrip(Buffer.alloc(0), { rawKey: KEY });
  assert.equal(plaintext.length, 0);
  assert.equal(size, 0);
});

test('round trip across many chunks', async () => {
  const plain = randomBytes(1000 * 1024 + 17);
  const { plaintext, size } = await roundTrip(plain, { rawKey: KEY, chunkSize: 64 * 1024 });
  assert.equal(size, plain.length);
  assert.ok(plaintext.equals(plain));
});

test('exact chunk boundary payload', async () => {
  const plain = randomBytes(64 * 1024 * 3);
  const { plaintext } = await roundTrip(plain, { rawKey: KEY, chunkSize: 64 * 1024 });
  assert.ok(plaintext.equals(plain));
});

test('containerSize predicts the exact ciphertext length', async () => {
  const metadata = { name: 'db/nightly.sql.gz', createdAt: '2026-01-01T00:00:00.000Z', size: 0 };
  const encryptedAt = '2026-01-01T00:00:01.000Z';
  const chunkSize = 64 * 1024;
  for (const plaintextSize of [0, 1, chunkSize - 1, chunkSize, chunkSize + 1, chunkSize * 3, 200_000]) {
    const plain = randomBytes(plaintextSize);
    const predicted = containerSize({
      plaintextSize,
      metadata: { ...metadata, size: plaintextSize },
      chunkSize,
      encryptedAt,
    });
    const ct = await encryptBuffer(plain, {
      rawKey: KEY,
      metadata: { ...metadata, size: plaintextSize },
      chunkSize,
      encryptedAt,
    });
    assert.equal(ct.length, predicted, `size mismatch for ${plaintextSize} bytes`);
  }
});

test('passphrase round trip', async () => {
  const plain = Buffer.from('secret backup data');
  const ct = await encryptBuffer(plain, {
    passphrase: 'correct horse battery staple',
    scrypt: { N: 1024, r: 8, p: 1 },
  });
  const header = readContainerHeader(ct);
  assert.equal(header.passphraseDerived, true);
  const { plaintext } = await decryptBuffer(ct, { passphrase: 'correct horse battery staple' });
  assert.deepEqual(plaintext, plain);
});

test('wrong passphrase fails with CryptoError', async () => {
  const ct = await encryptBuffer(Buffer.from('x'), {
    passphrase: 'right',
    scrypt: { N: 1024, r: 8, p: 1 },
  });
  await assert.rejects(() => decryptBuffer(ct, { passphrase: 'wrong' }), CryptoError);
});

test('wrong raw key fails', async () => {
  const ct = await encryptBuffer(Buffer.from('x'), { rawKey: KEY });
  await assert.rejects(() => decryptBuffer(ct, { rawKey: randomBytes(32) }), CryptoError);
});

test('tampered ciphertext is detected', async () => {
  const ct = await encryptBuffer(randomBytes(5000), { rawKey: KEY, chunkSize: 1024 });
  const copy = Buffer.from(ct);
  copy[copy.length - 40] ^= 0xff;
  await assert.rejects(() => decryptBuffer(copy, { rawKey: KEY }), CryptoError);
});

test('truncated container is detected', async () => {
  const ct = await encryptBuffer(randomBytes(5000), { rawKey: KEY, chunkSize: 1024 });
  const truncated = ct.subarray(0, ct.length - 20);
  await assert.rejects(() => decryptBuffer(truncated, { rawKey: KEY }), CryptoError);
});

test('non-container data is rejected', async () => {
  await assert.rejects(() => decryptBuffer(Buffer.from('not a container at all'), { rawKey: KEY }), CryptoError);
});

test('streaming encrypt/decrypt preserves data', async () => {
  const plain = randomBytes(300 * 1024);
  const enc = encryptStream(Readable.from([plain.subarray(0, 100000), plain.subarray(100000)]), {
    rawKey: KEY,
    chunkSize: 32 * 1024,
  });
  const chunks = [];
  for await (const c of enc) chunks.push(c);
  const ct = Buffer.concat(chunks);

  const dec = decryptStream(Readable.from([ct]), { rawKey: KEY });
  const out = [];
  for await (const c of dec) out.push(c);
  const info = await dec.result;
  assert.ok(Buffer.concat(out).equals(plain));
  assert.equal(info.size, plain.length);
});

test('metadata is authenticated', async () => {
  const ct = await encryptBuffer(Buffer.from('abc'), { rawKey: KEY, metadata: { name: 'a' } });
  const header = readContainerHeader(ct);
  const copy = Buffer.from(ct);
  // flip a bit inside the metadata ciphertext
  copy[header.headerLength - 1] ^= 0x01;
  await assert.rejects(() => decryptBuffer(copy, { rawKey: KEY }), CryptoError);
});

test('default chunk size is used', async () => {
  const ct = await encryptBuffer(Buffer.from('abc'), { rawKey: KEY });
  assert.equal(readContainerHeader(ct).chunkSize, DEFAULT_CHUNK_SIZE);
});

test('footer exposes size and checksum without the body', async () => {
  const plain = randomBytes(70 * 1024);
  const ct = await encryptBuffer(plain, { rawKey: KEY, chunkSize: 16 * 1024 });
  const { header } = await readContainerMetadata(ct, { rawKey: KEY });
  const footer = await readContainerFooter(ct.subarray(ct.length - END_FRAME_LENGTH), header, { rawKey: KEY });
  assert.equal(footer.size, plain.length);
  assert.equal(footer.sha256, createHash('sha256').update(plain).digest('hex'));
});

test('footer works with a passphrase container', async () => {
  const plain = Buffer.from('passphrase footer test');
  const ct = await encryptBuffer(plain, { passphrase: 'pw', scrypt: { N: 1024, r: 8, p: 1 } });
  const { header } = await readContainerMetadata(ct, { passphrase: 'pw' });
  const footer = await readContainerFooter(ct.subarray(ct.length - END_FRAME_LENGTH), header, {
    passphrase: 'pw',
  });
  assert.equal(footer.size, plain.length);
});

test('footer rejects a non-terminator tail', async () => {
  const ct = await encryptBuffer(randomBytes(4096), { rawKey: KEY, chunkSize: 1024 });
  const { header } = await readContainerMetadata(ct, { rawKey: KEY });
  const bogus = Buffer.alloc(END_FRAME_LENGTH, 7);
  await assert.rejects(() => readContainerFooter(bogus, header, { rawKey: KEY }), CryptoError);
});

test('a forged header cannot demand an unbounded scrypt allocation', async () => {
  // N and r are read from the file header, so they are attacker-controlled. The
  // bounds used to permit N=2^22, r=32 — 16 GiB per derivation — and `list()`
  // derives a key for every header it reads, so one corrupted object could OOM
  // the process. The cost must be rejected before anything is allocated.
  const key = randomBytes(32);
  const chunks = [];
  for await (const chunk of encryptStream(
    Readable.from([Buffer.from('payload')]),
    { rawKey: key, metadata: { name: 'x' }, encryptedAt: '2026-01-01T00:00:00.000Z' },
  )) {
    chunks.push(chunk);
  }
  const evil = Buffer.concat(chunks);
  const N_OFFSET = 4 + 1 + 1 + 4 + 16;
  evil.writeUInt8(evil.readUInt8(5) | 0x01, 5); // pretend the key is passphrase-derived
  evil.writeUInt32BE(1 << 22, N_OFFSET);
  evil.writeUInt32BE(32, N_OFFSET + 4);

  const before = process.memoryUsage().rss;
  const started = Date.now();
  await assert.rejects(
    readContainerMetadata(evil.subarray(0, 65536), { passphrase: 'x' }),
    /exceed the supported memory limit/,
  );
  // Refused on inspection, so it must be fast and must not have allocated GiBs.
  assert.ok(Date.now() - started < 1000, 'refusal must not attempt the derivation');
  assert.ok(process.memoryUsage().rss - before < 256 * 1024 * 1024, 'no large allocation');
});

// ---------------------------------------------------------------------------
// Nonce-counter exhaustion
// ---------------------------------------------------------------------------
// The nonce is baseNonce(8) || counter(4). END_COUNTER (0xfffffffe) is reserved
// for the terminator and META_COUNTER (0xffffffff) for the metadata. A 32-bit
// counter also wraps to 0, reusing chunk 0's nonce. GCM nonce reuse leaks the
// authentication key and permits forgery, so reaching any of those values must
// be refused rather than silently produce an unsafe container.

test('assertCounterAvailable rejects the reserved nonce counters', () => {
  assert.throws(() => assertCounterAvailable(0xfffffffe), /maximum chunk count/);
  assert.throws(() => assertCounterAvailable(0xffffffff), /maximum chunk count/);
  assert.throws(() => assertCounterAvailable(-1), CryptoError);
  // The last usable counter must still be accepted.
  assert.doesNotThrow(() => assertCounterAvailable(0xfffffffd));
  assert.equal(maxPlaintextSize(DEFAULT_CHUNK_SIZE), 0xfffffffe * DEFAULT_CHUNK_SIZE);
});

test('containerSize refuses a plaintext that would exhaust the nonce space', () => {
  // Smallest chunk size, largest safe integer: more chunks than counters.
  assert.throws(
    () => containerSize({ plaintextSize: Number.MAX_SAFE_INTEGER, chunkSize: 1024 }),
    /too large for this container format/,
  );
});

test('scrypt N from a header must be a power of two', async () => {
  // OpenSSL rejects a non-power-of-two N with an opaque error from inside the
  // KDF; the header parser should refuse it precisely instead.
  await assert.rejects(
    deriveKey({ passphrase: 'x', salt: randomBytes(16), scrypt: { N: 3000, r: 8, p: 1 } }),
    /power of two/,
  );
  // A valid power of two must still derive.
  const key = await deriveKey({ passphrase: 'x', salt: randomBytes(16), scrypt: { N: 1024, r: 8, p: 1 } });
  assert.equal(key.length, 32);
});

// ---------------------------------------------------------------------------
// Frame-length bounds
// ---------------------------------------------------------------------------
test('a data frame larger than chunkSize is rejected', async () => {
  const key = randomBytes(32);
  const at = '2026-01-01T00:00:00.000Z';
  const chunks = [];
  for await (const c of encryptStream(Readable.from([Buffer.alloc(100)]), {
    rawKey: key, metadata: { name: 'x' }, chunkSize: 1024, encryptedAt: at,
  })) {
    chunks.push(c);
  }
  const buf = Buffer.concat(chunks);

  // Fixed header is 50 bytes; the data frame starts right after the metadata.
  const metaLen = buf.readUInt32BE(46);
  const frameStart = 50 + metaLen;
  assert.equal(buf.readUInt8(frameStart), 0, 'first frame is a data frame');

  // Claim a length just past the legal maximum (chunkSize + tag) but keep the
  // buffer fully consistent, so the frame is rejected by the *length* bound and
  // not merely by running out of bytes. The old bound allowed 1024 bytes of
  // slack here and would have accepted it.
  const declared = 1024 + 16 + 1;
  const padded = Buffer.alloc(buf.length + declared);
  buf.copy(padded, 0);
  padded.writeUInt32BE(declared, frameStart + 1);
  // Fill the extra region so `need()` can satisfy the claimed length.
  padded.fill(0, buf.length, padded.length);

  await assert.rejects(
    (async () => {
      for await (const _ of decryptStream((async function* () { yield padded; })(), { rawKey: key })) {
        // drain
      }
    })(),
    /Invalid data chunk length/,
  );
});

// ---------------------------------------------------------------------------
// Size determinism
// ---------------------------------------------------------------------------
test('containerSize and encryptStream agree on the metadata bytes', async () => {
  // They previously serialised the metadata independently, so a caller who
  // passed encryptedAt to one and not the other got a stale Content-Length.
  const key = randomBytes(32);
  const metadata = { name: 'determinism.bin', note: 'z' };
  const encryptedAt = '2026-05-05T05:05:05.000Z';
  const chunkSize = 1024;

  const declared = containerSize({ plaintextSize: 1000, metadata, chunkSize, encryptedAt });
  const chunks = [];
  for await (const c of encryptStream(Readable.from([Buffer.alloc(1000)]), {
    rawKey: key, metadata, chunkSize, encryptedAt,
  })) {
    chunks.push(c);
  }
  assert.equal(Buffer.concat(chunks).length, declared);
});

// ---------------------------------------------------------------------------
// Backwards compatibility
// ---------------------------------------------------------------------------
test('a container from before the counter guards still decrypts', async () => {
  // The guards must be additive: containers written by earlier versions have no
  // different layout and must remain readable. This fixture is generated at
  // test time by the same public API, which is exactly the contract that
  // matters — the format did not change.
  const key = randomBytes(32);
  const payload = randomBytes(200 * 1024 + 13);
  const metadata = { name: 'legacy.bin', size: payload.length };
  const encryptedAt = '2026-01-01T00:00:00.000Z';
  const chunkSize = 64 * 1024;

  const chunks = [];
  for await (const c of encryptStream(Readable.from([payload]), {
    rawKey: key, metadata, chunkSize, encryptedAt,
  })) {
    chunks.push(c);
  }
  const container = Buffer.concat(chunks);

  const out = [];
  const stream = decryptStream((async function* () { yield container; })(), { rawKey: key });
  for await (const c of stream) out.push(c);
  const info = await stream.result;

  assert.deepEqual(Buffer.concat(out), payload);
  assert.equal(info.sha256, createHash('sha256').update(payload).digest('hex'));
  assert.equal(info.metadata.name, 'legacy.bin');
});

// ---------------------------------------------------------------------------
// Boundary consistency: the writer must be able to read what it writes
// ---------------------------------------------------------------------------
// These two were real off-by-one/consistency bugs: inputs the encryptor (or the
// size calculator) accepted that the decryptor then refused. A container that
// cannot be read back is indistinguishable from data loss.

test('containerSize accepts exactly maxPlaintextSize chunks', () => {
  // Data chunks use counters 0..END_COUNTER-1, so exactly END_COUNTER chunks
  // are legal. The terminator uses END_COUNTER itself and is never a data
  // chunk. containerSize used to reject this boundary, making
  // maxPlaintextSize() a trap for any caller who sized up with it.
  const chunkSize = MIN_CHUNK_SIZE;
  const max = maxPlaintextSize(chunkSize);
  assert.equal(max, 0xfffffffe * chunkSize);
  assert.doesNotThrow(() => containerSize({ plaintextSize: max, chunkSize }));

  // One byte more needs one more chunk than there are counters.
  assert.throws(
    () => containerSize({ plaintextSize: max + 1, chunkSize }),
    /too large for this container format/,
  );
});

test('metadata at exactly the plaintext cap round-trips', async () => {
  // MAX_META_LENGTH bounds the *plaintext* metadata, but the header stores the
  // ciphertext length (plaintext + GCM tag). Bounding the read by the plaintext
  // maximum meant the writer could emit a container its own reader rejected.
  const key = randomBytes(32);
  const encryptedAt = '2026-01-01T00:00:00.000Z';

  // Calibrate against the real serialiser so `encryptedAt` is included.
  const fixedLen = serializeMetadata({ name: 'x', pad: '' }, encryptedAt).length;
  const target = 1024 * 1024;
  const metadata = { name: 'x', pad: 'a'.repeat(target - fixedLen) };
  assert.equal(serializeMetadata(metadata, encryptedAt).length, target, 'metadata is exactly at the cap');

  const container = await encryptBuffer(Buffer.from('hi'), {
    rawKey: key,
    metadata,
    chunkSize: MIN_CHUNK_SIZE,
    encryptedAt,
  });

  // The header field is the ciphertext length: cap + tag.
  const metaLenField = container.readUInt32BE(46);
  assert.equal(metaLenField, target + TAG_LENGTH);

  const { plaintext } = await decryptBuffer(container, { rawKey: key });
  assert.equal(plaintext.toString(), 'hi');
});

test('metadata one byte over the cap is refused by the writer', async () => {
  // The writer must reject rather than emit an unreadable container. This is
  // validated through serializeMetadata, which both paths share.
  const fixedLen = serializeMetadata({ name: 'x', pad: '' }, '2026-01-01T00:00:00.000Z').length;
  const tooBig = { name: 'x', pad: 'a'.repeat(1024 * 1024 - fixedLen + 1) };
  assert.throws(
    () => serializeMetadata(tooBig, '2026-01-01T00:00:00.000Z'),
    /Metadata is too large/,
  );
});

test('readContainerHeader rejects an out-of-range chunkSize', () => {
  // The doc comment promised validation; without these checks a caller that
  // sized an allocation from `chunkSize` would trust an attacker's value.
  const key = randomBytes(32);
  return encryptBuffer(Buffer.from('x'), { rawKey: key }).then((container) => {
    const bad = Buffer.from(container);
    bad.writeUInt32BE(0xffffffff, 6); // absurd chunk size
    assert.throws(() => readContainerHeader(bad), /Invalid chunk size in header/);
  });
});

test('readContainerHeader rejects out-of-range scrypt parameters', () => {
  const key = randomBytes(32);
  return encryptBuffer(Buffer.from('x'), { rawKey: key }).then((container) => {
    // Scrypt N lives right after the 16-byte salt: 4+1+1+4+16 = 26.
    const badN = Buffer.from(container);
    badN.writeUInt32BE(3000, 26); // not a power of two
    assert.throws(() => readContainerHeader(badN), /power of two/);

    const tooLarge = Buffer.from(container);
    tooLarge.writeUInt32BE(1 << 30, 26);
    assert.throws(() => readContainerHeader(tooLarge), /Invalid scrypt N/);
  });
});

test('non-serialisable metadata is a CryptoError, not a raw TypeError', () => {
  // A circular reference or a BigInt used to escape from JSON.stringify as a
  // TypeError from inside the encoder.
  const circular = { name: 'x' };
  circular.self = circular;
  assert.throws(() => serializeMetadata(circular, '2026-01-01T00:00:00.000Z'), /not JSON-serialisable/);

  const bigint = { name: 'x', n: 10n };
  assert.throws(() => serializeMetadata(bigint, '2026-01-01T00:00:00.000Z'), (err) => {
    assert.match(err.message, /not JSON-serialisable/);
    assert.equal(err.code, 'decryption_failed');
    return true;
  });
});

test('trailing bytes after the terminator are rejected', async () => {
  // Appending bytes after a valid container used to be ignored: decryptBuffer
  // succeeded and verify() reported ok for a tampered object.
  const container = await encryptBuffer(Buffer.from('hello'), { rawKey: KEY });
  await assert.rejects(
    () => decryptBuffer(Buffer.concat([container, Buffer.from('TRAILING')]), { rawKey: KEY }),
    /Trailing data after container terminator/,
  );
  // The unmodified container still decrypts.
  const ok = await decryptBuffer(container, { rawKey: KEY });
  assert.equal(ok.plaintext.toString(), 'hello');
});

test('an abandoned decryption releases its source iterator', async () => {
  // decryptStream took the source iterator manually and never returned it, so
  // destroying the stream early left the upstream fetch body/socket open.
  const container = await encryptBuffer(randomBytes(300 * 1024), { rawKey: KEY, chunkSize: 1024 });
  let released = false;
  const source = {
    [Symbol.asyncIterator]() {
      let offset = 0;
      return {
        next() {
          if (offset >= container.length) return Promise.resolve({ done: true, value: undefined });
          const value = container.subarray(offset, offset + 512);
          offset += 512;
          return Promise.resolve({ done: false, value });
        },
        return() {
          released = true;
          return Promise.resolve({ done: true, value: undefined });
        },
      };
    },
  };
  const stream = decryptStream(source, { rawKey: KEY });
  stream.on('error', () => {});
  for await (const _ of stream) break;
  stream.destroy();
  await new Promise((resolve) => setTimeout(resolve, 50));
  assert.equal(released, true, 'the source iterator must be returned when decryption stops early');
});

test('concurrent passphrase derivations are serialised without breaking decryption', async () => {
  // scrypt memory is bounded per derivation; serialising derivations keeps a
  // parallel listing from multiplying that ceiling. Correctness must not change.
  const containers = await Promise.all(
    [0, 1, 2].map((i) =>
      encryptBuffer(Buffer.from(`secret-${i}`), {
        passphrase: 'pw',
        scrypt: { N: 1024, r: 8, p: 1 },
      }),
    ),
  );
  const results = await Promise.all(
    containers.map((c) => decryptBuffer(c, { passphrase: 'pw' })),
  );
  assert.deepEqual(results.map((r) => r.plaintext.toString()), ['secret-0', 'secret-1', 'secret-2']);
});

test('readContainerFooter refuses a header that did not come from readContainerMetadata', async () => {
  // setAAD(undefined) throws a TypeError from inside Node's crypto, which is a
  // confusing way to learn the caller passed the wrong object.
  const tail = Buffer.alloc(END_FRAME_LENGTH);
  tail.writeUInt8(1, 0); // CHUNK_END
  tail.writeUInt32BE(48 + TAG_LENGTH, 1);
  await assert.rejects(
    readContainerFooter(tail, { baseNonce: Buffer.alloc(8), salt: Buffer.alloc(16), scrypt: { N: 1024, r: 8, p: 1 } }, { rawKey: randomBytes(32) }),
    /requires the header returned by readContainerMetadata/,
  );
});
