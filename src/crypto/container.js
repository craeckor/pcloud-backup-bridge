import {
  createCipheriv,
  createDecipheriv,
  createHash,
  randomBytes,
  scrypt as scryptCb,
} from 'node:crypto';
import { Readable } from 'node:stream';
import { promisify } from 'node:util';
import { AppError } from '../util/errors.js';

const scrypt = promisify(scryptCb);

export const MAGIC = Buffer.from('PCBK', 'ascii');
export const VERSION = 1;
export const ALGORITHM = 'aes-256-gcm';
export const TAG_LENGTH = 16;
export const NONCE_LENGTH = 12;
export const SALT_LENGTH = 16;
export const BASE_NONCE_LENGTH = 8;
export const DEFAULT_CHUNK_SIZE = 4 * 1024 * 1024;
export const MIN_CHUNK_SIZE = 1024;
export const MAX_CHUNK_SIZE = 64 * 1024 * 1024;

const FLAG_PASSPHRASE = 0x01;
const META_COUNTER = 0xffffffff;
// The terminator uses a fixed nonce counter and a fixed payload layout so it
// can be located and decrypted from the tail of the object without knowing
// how many data chunks precede it.
const END_COUNTER = 0xfffffffe;
const CHUNK_DATA = 0;
const CHUNK_END = 1;
// size(8) + sha256(32)
const END_PAYLOAD_LENGTH = 8 + 32;
export const END_FRAME_LENGTH = 5 + END_PAYLOAD_LENGTH + TAG_LENGTH;

// magic(4) version(1) flags(1) chunkSize(4) salt(16) N(4) r(4) p(4) baseNonce(8) metaLen(4)
const FIXED_HEADER_LENGTH = 4 + 1 + 1 + 4 + SALT_LENGTH + 4 + 4 + 4 + BASE_NONCE_LENGTH + 4;
// MAX_META_LENGTH is a bound on the *plaintext* metadata, which is the natural
// contract for a caller. The header stores the ciphertext length, which is
// that plus the GCM tag, so the reader must allow the extra 16 bytes. Bounding
// the ciphertext by the plaintext maximum made the writer able to emit a
// container its own reader rejected.
const MAX_META_LENGTH = 1024 * 1024;
const MAX_META_CIPHERTEXT_LENGTH = MAX_META_LENGTH + TAG_LENGTH;

export class CryptoError extends AppError {
  constructor(message, details) {
    super(message, { status: 422, code: 'decryption_failed', details });
    this.name = 'CryptoError';
  }
}

function scryptMaxmem(N, r) {
  return 128 * N * r * 2 + 1024 * 1024;
}

/**
 * Upper bound on scrypt memory for a single key derivation.
 *
 * The parameters come from the file header, so they are attacker-influenced:
 * a corrupted or malicious container could demand 16 GiB (N=2^22, r=32) and
 * OOM the process on a mere listing, since `list()` decrypts every header.
 * This is the same 1 GiB ceiling `validate()` enforces on the configured
 * values, so any container this bridge legitimately produced is accepted.
 */
const MAX_SCRYPT_BYTES = 1 << 30;

/**
 * Range-checks scrypt parameters without deriving anything.
 *
 * Shared by `deriveKey` and `readContainerHeader` so a header can be rejected
 * on inspection alone, before any allocation. The 1 GiB memory ceiling lives in
 * `deriveKey` because it needs `N` and `r` together with the allocation.
 */
export function validateScryptHeader({ N, r, p }) {
  if (!Number.isInteger(N) || N < 1024 || N > 1 << 22) throw new CryptoError('Invalid scrypt N in header');
  // OpenSSL requires a power of two and would otherwise fail with an opaque
  // error from deep inside the KDF. Every container this bridge writes uses a
  // power of two (config validation enforces it), so this rejects nothing
  // legitimate — it only turns a confusing failure into a precise one.
  if ((N & (N - 1)) !== 0) throw new CryptoError('scrypt N in header must be a power of two');
  if (!Number.isInteger(r) || r < 1 || r > 32) throw new CryptoError('Invalid scrypt r in header');
  if (!Number.isInteger(p) || p < 1 || p > 16) throw new CryptoError('Invalid scrypt p in header');
}

// A single derivation may legitimately use up to MAX_SCRYPT_BYTES, and a
// listing decrypts many headers through a bounded-but-parallel pool. Running
// those derivations concurrently multiplies that per-derivation ceiling by
// metadataConcurrency (up to 64) and can exhaust RAM on one request, so scrypt
// work is serialised process-wide. The format and key derivation are unchanged;
// only how many derivations can allocate at once is bounded.
let scryptTail = Promise.resolve();
function runScryptSerially(task) {
  const result = scryptTail.then(task, task);
  scryptTail = result.then(
    () => {},
    () => {},
  );
  return result;
}

/**
 * Derives the 32 byte AES key for a container.
 * Raw keys are used as-is; passphrases go through scrypt with the per-file salt.
 */
export async function deriveKey({ rawKey, passphrase, salt, scrypt: params }) {
  if (rawKey) {
    const key = Buffer.isBuffer(rawKey) ? rawKey : Buffer.from(rawKey, 'base64');
    if (key.length !== 32) throw new CryptoError('Encryption key must be 32 bytes');
    return key;
  }
  if (!passphrase) throw new CryptoError('No encryption key or passphrase available');
  validateScryptHeader(params);
  const { N, r, p } = params;
  // Check the real cost before allocating anything. Reported before the
  // allocation so a forged header is refused instead of exhausting RAM.
  const needed = 128 * N * r;
  if (needed > MAX_SCRYPT_BYTES) {
    throw new CryptoError('scrypt parameters in header exceed the supported memory limit', {
      neededBytes: needed,
      limitBytes: MAX_SCRYPT_BYTES,
    });
  }
  return runScryptSerially(() =>
    scrypt(passphrase.normalize('NFKC'), salt, 32, {
      N,
      r,
      p,
      maxmem: scryptMaxmem(N, r),
    }),
  );
}

/**
 * Serialises container metadata exactly once.
 *
 * `containerSize()` and `encryptStream()` must agree byte-for-byte on the
 * metadata, because the size calculation depends on its exact length and
 * pCloud rejects an upload whose Content-Length is wrong. Deriving it in two
 * places with a defaulted timestamp meant a caller who passed `encryptedAt` to
 * one but not the other got a stale size that only happened to work while
 * ISO-8601 strings stayed 24 characters long.
 *
 * Both functions now call this. Callers should still pass the same
 * `encryptedAt` to both, but a mismatch can no longer change the length.
 */
export function serializeMetadata(metadata = {}, encryptedAt) {
  const stamp = encryptedAt ?? new Date().toISOString();
  let json;
  try {
    json = JSON.stringify({ ...metadata, encryptedAt: stamp });
  } catch (err) {
    // A circular reference, a BigInt, or a throwing toJSON would otherwise
    // surface as a raw TypeError ("Do not know how to serialize a BigInt")
    // from deep inside the encoder rather than as a container error.
    throw new CryptoError('Metadata is not JSON-serialisable', { reason: err.message });
  }
  const plain = Buffer.from(json, 'utf8');
  if (plain.length > MAX_META_LENGTH) throw new CryptoError('Metadata is too large');
  return plain;
}

/**
 * Rejects a chunk counter that could ever collide with a reserved nonce.
 *
 * The nonce is baseNonce(8) || counter(4). Three counters are reserved:
 * END_COUNTER (0xfffffffe) for the terminator and META_COUNTER (0xffffffff)
 * for the metadata. A 32-bit counter also wraps to 0, which would reuse
 * chunk 0's nonce. GCM nonce reuse is catastrophic — it leaks the
 * authentication key and permits forgery — so a container must never be
 * allowed to reach these values.
 *
 * This is unreachable at any realistic size (0xfffffffe chunks is ~16 PiB at
 * 4 MiB, ~256 PiB at 64 MiB), but it is a silent, unrecoverable failure mode
 * rather than a loud one, so it is checked explicitly.
 */
export function assertCounterAvailable(counter) {
  if (!Number.isInteger(counter) || counter < 0 || counter >= END_COUNTER) {
    throw new CryptoError('Container would exceed the maximum chunk count for this format', {
      counter,
      limit: END_COUNTER,
    });
  }
}

/**
 * The largest plaintext size a container can hold without exhausting the
 * nonce counter space.
 */
export function maxPlaintextSize(chunkSize = DEFAULT_CHUNK_SIZE) {
  return END_COUNTER * chunkSize;
}

function nonceFor(baseNonce, counter) {
  const nonce = Buffer.alloc(NONCE_LENGTH);
  baseNonce.copy(nonce, 0);
  nonce.writeUInt32BE(counter >>> 0, BASE_NONCE_LENGTH);
  return nonce;
}

function seal(key, nonce, aad, plaintext, out) {
  const cipher = createCipheriv(ALGORITHM, key, nonce, { authTagLength: TAG_LENGTH });
  cipher.setAAD(aad);
  // One preallocated output buffer (ciphertext + tag) instead of two concats
  // per chunk. With 64 MiB chunks and 32 concurrent uploads the extra copies
  // were several GiB of transient allocation. When `out` is supplied (a frame
  // buffer with room for the 5-byte header) the sealed bytes are written into
  // it directly, so a data frame costs one allocation, not two.
  const target = out ?? Buffer.allocUnsafe(plaintext.length + TAG_LENGTH);
  const first = cipher.update(plaintext);
  first.copy(target, 0);
  let offset = first.length;
  const rest = cipher.final();
  if (rest.length) {
    rest.copy(target, offset);
    offset += rest.length;
  }
  cipher.getAuthTag().copy(target, offset);
  return target;
}

function open(key, nonce, aad, ciphertext) {
  if (ciphertext.length < TAG_LENGTH) throw new CryptoError('Ciphertext is truncated');
  const body = ciphertext.subarray(0, ciphertext.length - TAG_LENGTH);
  const tag = ciphertext.subarray(ciphertext.length - TAG_LENGTH);
  const decipher = createDecipheriv(ALGORITHM, key, nonce, { authTagLength: TAG_LENGTH });
  decipher.setAAD(aad);
  decipher.setAuthTag(tag);
  try {
    const first = decipher.update(body);
    const rest = decipher.final();
    if (!rest.length) return first;
    return Buffer.concat([first, rest]);
  } catch (err) {
    throw new CryptoError('Authentication failed: wrong key, wrong passphrase, or corrupted data', {
      reason: err.message,
    });
  }
}

function buildFixedHeader({ flags, chunkSize, salt, scryptParams, baseNonce }) {
  const head = Buffer.alloc(FIXED_HEADER_LENGTH);
  let o = 0;
  MAGIC.copy(head, o);
  o += 4;
  head.writeUInt8(VERSION, o);
  o += 1;
  head.writeUInt8(flags, o);
  o += 1;
  head.writeUInt32BE(chunkSize, o);
  o += 4;
  salt.copy(head, o);
  o += SALT_LENGTH;
  head.writeUInt32BE(scryptParams.N, o);
  o += 4;
  head.writeUInt32BE(scryptParams.r, o);
  o += 4;
  head.writeUInt32BE(scryptParams.p, o);
  o += 4;
  baseNonce.copy(head, o);
  o += BASE_NONCE_LENGTH;
  head.writeUInt32BE(0, o); // metaLen placeholder, patched by caller
  return head;
}

function frame(type, payload) {
  const head = Buffer.alloc(5);
  head.writeUInt8(type, 0);
  head.writeUInt32BE(payload.length, 1);
  return Buffer.concat([head, payload]);
}

/** Returns true when the buffer starts with the container magic. */
export function looksEncrypted(buf) {
  return buf.length >= 4 && buf.subarray(0, 4).equals(MAGIC);
}

/**
 * Encrypts a readable stream into a container stream.
 *
 * @param {AsyncIterable<Buffer>|Readable} source
 * @param {object} options
 * @param {Buffer|string} [options.rawKey] 32 byte key (Buffer) or base64 string
 * @param {string} [options.passphrase]
 * @param {object} [options.metadata] arbitrary JSON-serialisable metadata
 * @param {number} [options.chunkSize]
 * @param {{N:number,r:number,p:number}} [options.scrypt]
 * @returns {Readable} container stream
 */
export function encryptStream(source, options = {}) {
  const {
    rawKey,
    passphrase,
    metadata = {},
    chunkSize = DEFAULT_CHUNK_SIZE,
    scrypt: scryptParams = { N: 1 << 15, r: 8, p: 1 },
    encryptedAt,
  } = options;

  if (!rawKey && !passphrase) throw new CryptoError('Encryption requires a key or a passphrase');
  if (!Number.isInteger(chunkSize) || chunkSize < MIN_CHUNK_SIZE || chunkSize > MAX_CHUNK_SIZE) {
    throw new CryptoError(`chunkSize must be an integer between ${MIN_CHUNK_SIZE} and ${MAX_CHUNK_SIZE}`);
  }

  async function* generate() {
    const salt = randomBytes(SALT_LENGTH);
    const baseNonce = randomBytes(BASE_NONCE_LENGTH);
    const flags = rawKey ? 0 : FLAG_PASSPHRASE;
    const key = await deriveKey({ rawKey, passphrase, salt, scrypt: scryptParams });

    const fixed = buildFixedHeader({ flags, chunkSize, salt, scryptParams, baseNonce });
    const metaPlain = serializeMetadata(metadata, encryptedAt);
    // The metadata is authenticated against the fixed header with metaLen zeroed,
    // so the reader can reproduce the same AAD before it knows metaLen.
    const metaCt = seal(key, nonceFor(baseNonce, META_COUNTER), fixed, metaPlain);
    fixed.writeUInt32BE(metaCt.length, FIXED_HEADER_LENGTH - 4);
    const header = Buffer.concat([fixed, metaCt]);

    yield header;

    const hash = createHash('sha256');
    let total = 0;
    let counter = 0;

    // Chunks are accumulated in a fixed-size staging buffer instead of being
    // re-concatenated on every source chunk. Re-concatenating is O(n^2) in the
    // number of source chunks and creates a lot of garbage for large backups.
    const staging = Buffer.allocUnsafe(chunkSize);
    let staged = 0;

    const flush = (length) => {
      // Refuse before sealing: reaching END_COUNTER would reuse the
      // terminator's nonce, and GCM nonce reuse leaks the auth key.
      assertCounterAvailable(counter);
      const block = staging.subarray(0, length);
      // Layout: type(1) + len(4) + ciphertext + tag(16), written into one
      // preallocated frame buffer (same bytes as frame(CHUNK_DATA, seal(...))
      // produced, without the extra full-chunk Buffer.concat copy).
      const sealedLength = length + TAG_LENGTH;
      const out = Buffer.allocUnsafe(5 + sealedLength);
      out.writeUInt8(CHUNK_DATA, 0);
      out.writeUInt32BE(sealedLength, 1);
      seal(key, nonceFor(baseNonce, counter), header, block, out.subarray(5));
      counter += 1;
      return out;
    };

    for await (const chunk of source) {
      if (!Buffer.isBuffer(chunk)) throw new CryptoError('Source stream must emit Buffers');
      hash.update(chunk);
      total += chunk.length;

      let offset = 0;
      while (offset < chunk.length) {
        const room = chunkSize - staged;
        const take = Math.min(room, chunk.length - offset);
        chunk.copy(staging, staged, offset, offset + take);
        staged += take;
        offset += take;
        if (staged === chunkSize) {
          yield flush(chunkSize);
          staged = 0;
        }
      }
    }

    if (staged > 0) yield flush(staged);

    const summary = Buffer.alloc(END_PAYLOAD_LENGTH);
    summary.writeBigUInt64BE(BigInt(total), 0);
    hash.digest().copy(summary, 8);
    yield frame(CHUNK_END, seal(key, nonceFor(baseNonce, END_COUNTER), header, summary));
  }

  return Readable.from(generate(), { objectMode: false });
}

/**
 * Computes the exact container size for a known plaintext size.
 *
 * pCloud rejects chunked uploads (HTTP 501), so the bridge must send a
 * Content-Length. The container layout is fully deterministic given the
 * plaintext size, chunk size and metadata, which lets us compute it up front.
 *
 * @param {object} options
 * @param {number} options.plaintextSize
 * @param {object} [options.metadata] same metadata passed to encryptStream
 * @param {number} [options.chunkSize]
 * @param {string} [options.encryptedAt] same value passed to encryptStream
 * @returns {number} total container bytes
 */
export function containerSize({ plaintextSize, metadata = {}, chunkSize = DEFAULT_CHUNK_SIZE, encryptedAt }) {
  if (!Number.isSafeInteger(plaintextSize) || plaintextSize < 0) {
    throw new CryptoError('plaintextSize must be a non-negative integer');
  }
  if (!Number.isInteger(chunkSize) || chunkSize < MIN_CHUNK_SIZE || chunkSize > MAX_CHUNK_SIZE) {
    throw new CryptoError(`chunkSize must be an integer between ${MIN_CHUNK_SIZE} and ${MAX_CHUNK_SIZE}`);
  }
  // Same serialisation as encryptStream, so the two cannot disagree.
  const metaPlain = serializeMetadata(metadata, encryptedAt).length;
  const headerLength = FIXED_HEADER_LENGTH + metaPlain + TAG_LENGTH;
  const fullChunks = Math.floor(plaintextSize / chunkSize);
  const remainder = plaintextSize % chunkSize;
  const dataChunks = fullChunks + (remainder > 0 ? 1 : 0);
  // Refuse a container that would exhaust the nonce counter space rather than
  // producing one that cannot be decrypted safely.
  //
  // Data chunks use counters 0 .. END_COUNTER-1, so exactly END_COUNTER chunks
  // are legal — the terminator's reserved counter is END_COUNTER itself and is
  // never reached by a data chunk. This boundary must agree with
  // maxPlaintextSize() and with assertCounterAvailable(), or a caller who sizes
  // up with one and encrypts with the other gets a spurious rejection.
  if (dataChunks > END_COUNTER) {
    throw new CryptoError('plaintext is too large for this container format', {
      chunks: dataChunks,
      limit: END_COUNTER,
      chunkSize,
    });
  }
  // Each data frame is type(1) + len(4) + ciphertext + tag(16).
  const dataLength = dataChunks * (5 + TAG_LENGTH) + plaintextSize;
  return headerLength + dataLength + END_FRAME_LENGTH;
}

/**
 * Decrypts a container stream.
 *
 * @param {AsyncIterable<Buffer>|Readable} source
 * @param {object} options
 * @param {Buffer|string} [options.rawKey]
 * @param {string} [options.passphrase]
 * @returns {Readable & { result: Promise<{metadata:object,size:number,sha256:string}> }}
 */
export function decryptStream(source, options = {}) {
  const { rawKey, passphrase } = options;

  let resolveResult;
  let rejectResult;
  const result = new Promise((res, rej) => {
    resolveResult = res;
    rejectResult = rej;
  });
  result.catch(() => {});

  // Shared with the generator so the stream's close handler can tell whether
  // the container was fully authenticated.
  const state = { settled: false };

  async function* generate() {
    // A single growable buffer with a read offset. Concatenating on every
    // source chunk is O(n^2) and churns memory badly on multi-GB backups.
    let buf = Buffer.alloc(0);
    let pos = 0;
    let counter = 0;
    let total = 0;
    let finished = false;
    const hash = createHash('sha256');
    let metadata = null;

    const it = source[Symbol.asyncIterator]();
    let iteratorReleased = false;
    const releaseIterator = async () => {
      if (iteratorReleased) return;
      iteratorReleased = true;
      try {
        await it.return?.();
      } catch {
        // Releasing the source must never mask the real decryption outcome.
      }
    };

    const need = async (n) => {
      if (buf.length - pos >= n) return true;
      // Assemble the missing bytes once instead of re-concatenating the whole
      // partial frame on every source chunk (which was O(n^2): a 8 MiB frame
      // arriving in 64 KiB chunks copied ~500 MiB for one frame, ~4 GiB per
      // 1 GiB download). Keep the current remainder as the first piece and
      // collect the new chunks, concatenating only when enough arrived.
      const pieces = [];
      let have = buf.length - pos;
      if (have > 0) pieces.push(buf.subarray(pos));
      while (have < n) {
        const { value, done } = await it.next();
        if (done) {
          if (pieces.length > 1) buf = Buffer.concat(pieces);
          else if (pieces.length === 1) buf = pieces[0];
          pos = 0;
          return have >= n;
        }
        pieces.push(value);
        have += value.length;
      }
      buf = pieces.length === 1 ? pieces[0] : Buffer.concat(pieces, have);
      pos = 0;
      return true;
    };

    try {
      // --- header ---
      if (!(await need(FIXED_HEADER_LENGTH))) throw new CryptoError('Not an encrypted container (too short)');
      if (!buf.subarray(pos, pos + 4).equals(MAGIC)) throw new CryptoError('Not an encrypted container (bad magic)');
      const version = buf.readUInt8(pos + 4);
      if (version !== VERSION) throw new CryptoError(`Unsupported container version ${version}`);
      const flags = buf.readUInt8(pos + 5);
      const chunkSize = buf.readUInt32BE(pos + 6);
      if (chunkSize < MIN_CHUNK_SIZE || chunkSize > MAX_CHUNK_SIZE) {
        throw new CryptoError('Invalid chunk size in header');
      }
      const salt = Buffer.from(buf.subarray(pos + 10, pos + 10 + SALT_LENGTH));
      let o = pos + 10 + SALT_LENGTH;
      const scryptParams = {
        N: buf.readUInt32BE(o),
        r: buf.readUInt32BE(o + 4),
        p: buf.readUInt32BE(o + 8),
      };
      o += 12;
      const baseNonce = Buffer.from(buf.subarray(o, o + BASE_NONCE_LENGTH));
      o += BASE_NONCE_LENGTH;
      const metaLen = buf.readUInt32BE(o);
      // Bounded as ciphertext: plaintext cap + GCM tag.
      if (metaLen < TAG_LENGTH || metaLen > MAX_META_CIPHERTEXT_LENGTH) {
        throw new CryptoError('Invalid metadata length');
      }

      if (!(await need(FIXED_HEADER_LENGTH + metaLen))) throw new CryptoError('Truncated container header');
      const fixed = Buffer.from(buf.subarray(pos, pos + FIXED_HEADER_LENGTH));
      const metaCt = Buffer.from(buf.subarray(pos + FIXED_HEADER_LENGTH, pos + FIXED_HEADER_LENGTH + metaLen));
      const headerBytes = Buffer.concat([fixed, metaCt]);
      pos += FIXED_HEADER_LENGTH + metaLen;

      // Metadata AAD is the fixed header with metaLen zeroed (see encryptStream).
      const metaAad = Buffer.from(fixed);
      metaAad.writeUInt32BE(0, FIXED_HEADER_LENGTH - 4);

      const passphraseDerived = (flags & FLAG_PASSPHRASE) !== 0;
      const useRaw = Boolean(rawKey) && !passphraseDerived;
      const key = await deriveKey({
        rawKey: useRaw ? rawKey : undefined,
        passphrase: useRaw ? undefined : passphrase,
        salt,
        scrypt: scryptParams,
      });

      const metaPlain = open(key, nonceFor(baseNonce, META_COUNTER), metaAad, metaCt);
      try {
        metadata = JSON.parse(metaPlain.toString('utf8'));
      } catch {
        throw new CryptoError('Container metadata is not valid JSON');
      }

      // --- chunks ---
      for (;;) {
        if (!(await need(5))) throw new CryptoError('Container ended without a terminator (truncated upload)');
        const type = buf.readUInt8(pos);
        const len = buf.readUInt32BE(pos + 1);

        // Bound each frame type by what this format can actually produce. The
        // previous bound allowed 1024 bytes of unexplained slack, which is just
        // extra room for a malformed input to sit in before it is rejected.
        if (type === CHUNK_DATA) {
          // 1..chunkSize bytes of plaintext, plus the GCM tag.
          if (len <= TAG_LENGTH || len > chunkSize + TAG_LENGTH) {
            throw new CryptoError('Invalid data chunk length');
          }
        } else if (type === CHUNK_END) {
          // The terminator has a fixed layout: size(8) + sha256(32) + tag(16).
          if (len !== END_PAYLOAD_LENGTH + TAG_LENGTH) {
            throw new CryptoError('Invalid terminator frame length');
          }
        } else {
          throw new CryptoError(`Unknown chunk type ${type}`);
        }

        if (!(await need(5 + len))) throw new CryptoError('Truncated container');
        // A view, not a copy: `open()` reads this synchronously and the buffer
        // is not reused for another frame before the next `need()`. Copying
        // each 4-64 MiB chunk doubled transient allocation for every download.
        const ct = buf.subarray(pos + 5, pos + 5 + len);
        pos += 5 + len;

        if (type === CHUNK_DATA) {
          // Checked before the nonce is built: at END_COUNTER this chunk would
          // share the terminator's nonce, and GCM nonce reuse leaks the auth key.
          assertCounterAvailable(counter);
        }
        const plain = open(key, nonceFor(baseNonce, type === CHUNK_END ? END_COUNTER : counter), headerBytes, ct);
        if (type === CHUNK_DATA) counter += 1;

        if (type === CHUNK_DATA) {
          hash.update(plain);
          total += plain.length;
          yield plain;
        } else {
          if (plain.length !== END_PAYLOAD_LENGTH) throw new CryptoError('Invalid container terminator');
          const expectedSize = Number(plain.readBigUInt64BE(0));
          const expectedSha = plain.subarray(8, 40).toString('hex');
          if (expectedSize !== total) {
            throw new CryptoError('Size mismatch: container is truncated or corrupted', {
              expected: expectedSize,
              actual: total,
            });
          }
          const digest = hash.digest('hex');
          if (expectedSha !== digest) {
            throw new CryptoError('Checksum mismatch: container is corrupted');
          }
          finished = true;
          state.settled = true;
          resolveResult({ metadata, size: total, sha256: digest });
          break;
        }
      }

      if (!finished) throw new CryptoError('Container ended without a terminator');

      // The terminator is the end of the container. Anything after it means
      // the object was tampered with or concatenated; accepting it would let
      // `verify()` report ok for a container that has extra bytes appended.
      if (buf.length - pos > 0) throw new CryptoError('Trailing data after container terminator');
      for (;;) {
        const { done } = await it.next();
        if (done) break;
        throw new CryptoError('Trailing data after container terminator');
      }
    } finally {
      await releaseIterator();
    }
  }

  const stream = Readable.from(generate(), { objectMode: false });
  stream.result = result;
  // Settle the result promise on every terminal path so callers awaiting it
  // never hang when the stream is destroyed or the consumer stops early.
  stream.on('error', (err) => {
    state.settled = true;
    rejectResult(err);
  });
  stream.on('close', () => {
    if (!state.settled) {
      state.settled = true;
      rejectResult(new CryptoError('Decryption stream closed before the container terminator'));
    }
  });
  return stream;
}

/** Convenience helper: encrypt a Buffer. */
export async function encryptBuffer(buf, options) {
  const chunks = [];
  for await (const chunk of encryptStream(Readable.from([buf]), options)) chunks.push(chunk);
  return Buffer.concat(chunks);
}

/** Convenience helper: decrypt a Buffer. */
export async function decryptBuffer(buf, options) {
  const stream = decryptStream(Readable.from([buf]), options);
  const chunks = [];
  for await (const chunk of stream) chunks.push(chunk);
  const info = await stream.result;
  return { plaintext: Buffer.concat(chunks), ...info };
}

/**
 * Reads a container header and validates every field it can validate without
 * a key: magic, version, chunk size, scrypt ranges, and the metadata length.
 *
 * Callers may safely use `chunkSize` for allocation after this returns; the
 * scrypt parameters are range-checked here and their memory cost is checked in
 * `deriveKey` (which is where the 1 GiB ceiling lives).
 */
export function readContainerHeader(buf) {
  if (buf.length < FIXED_HEADER_LENGTH) throw new CryptoError('Not an encrypted container (too short)');
  if (!buf.subarray(0, 4).equals(MAGIC)) throw new CryptoError('Not an encrypted container (bad magic)');
  const version = buf.readUInt8(4);
  if (version !== VERSION) throw new CryptoError(`Unsupported container version ${version}`);
  const flags = buf.readUInt8(5);
  const chunkSize = buf.readUInt32BE(6);
  // Validated here so a caller that trusts this for sizing an allocation is not
  // exposed to an attacker-chosen 4 GiB buffer.
  if (!Number.isInteger(chunkSize) || chunkSize < MIN_CHUNK_SIZE || chunkSize > MAX_CHUNK_SIZE) {
    throw new CryptoError('Invalid chunk size in header');
  }
  const salt = Buffer.from(buf.subarray(10, 10 + SALT_LENGTH));
  let o = 10 + SALT_LENGTH;
  const scryptParams = {
    N: buf.readUInt32BE(o),
    r: buf.readUInt32BE(o + 4),
    p: buf.readUInt32BE(o + 8),
  };
  o += 12;
  validateScryptHeader(scryptParams);
  const baseNonce = Buffer.from(buf.subarray(o, o + BASE_NONCE_LENGTH));
  o += BASE_NONCE_LENGTH;
  const metaLen = buf.readUInt32BE(o);
  if (metaLen < TAG_LENGTH || metaLen > MAX_META_CIPHERTEXT_LENGTH) {
    throw new CryptoError('Invalid metadata length');
  }
  return {
    version,
    flags,
    passphraseDerived: (flags & FLAG_PASSPHRASE) !== 0,
    chunkSize,
    salt,
    scrypt: scryptParams,
    baseNonce,
    metaLength: metaLen,
    headerLength: FIXED_HEADER_LENGTH + metaLen,
  };
}

/**
 * Decrypts only the metadata of a container from its leading bytes.
 * `buf` must contain at least the full header (see readContainerHeader).
 */
export async function readContainerMetadata(buf, { rawKey, passphrase } = {}) {
  const header = readContainerHeader(buf);
  if (buf.length < header.headerLength) throw new CryptoError('Container header is truncated');

  const fixed = Buffer.from(buf.subarray(0, FIXED_HEADER_LENGTH));
  const metaCt = Buffer.from(buf.subarray(FIXED_HEADER_LENGTH, header.headerLength));
  const metaAad = Buffer.from(fixed);
  metaAad.writeUInt32BE(0, FIXED_HEADER_LENGTH - 4);

  const useRaw = Boolean(rawKey) && !header.passphraseDerived;
  const key = await deriveKey({
    rawKey: useRaw ? rawKey : undefined,
    passphrase: useRaw ? undefined : passphrase,
    salt: header.salt,
    scrypt: header.scrypt,
  });

  const plain = open(key, nonceFor(header.baseNonce, META_COUNTER), metaAad, metaCt);
  try {
    return {
      header: { ...header, rawHeader: Buffer.concat([fixed, metaCt]) },
      metadata: JSON.parse(plain.toString('utf8')),
      // Returned so a caller reading the footer of the same container can
      // reuse the derived key instead of running scrypt twice per object.
      key,
    };
  } catch {
    throw new CryptoError('Container metadata is not valid JSON');
  }
}

/**
 * Decrypts the terminator frame from the tail of a container.
 * `tail` must contain at least the last END_FRAME_LENGTH bytes of the object.
 *
 * `header` MUST be the object returned by `readContainerMetadata()`, not
 * `readContainerHeader()`. The footer is authenticated against the metadata
 * ciphertext (which is part of the AAD), and only `readContainerMetadata`
 * populates `header.rawHeader` with it. Passing a bare header leaves that
 * undefined and fails inside Node's decipher with a type error rather than a
 * CryptoError.
 */
export async function readContainerFooter(tail, header, { rawKey, passphrase, key: derivedKey } = {}) {
  if (tail.length < END_FRAME_LENGTH) throw new CryptoError('Container tail is too short');
  // Enforced at runtime too, not just documented: setAAD(undefined) throws a
  // TypeError from inside Node's crypto, which is a confusing way to learn that
  // the caller passed a bare header instead of one from readContainerMetadata.
  if (!header?.rawHeader) {
    throw new CryptoError('readContainerFooter requires the header returned by readContainerMetadata');
  }
  const frameBytes = tail.subarray(tail.length - END_FRAME_LENGTH);
  const type = frameBytes.readUInt8(0);
  const len = frameBytes.readUInt32BE(1);
  if (type !== CHUNK_END) throw new CryptoError('Container does not end with a terminator');
  if (len !== END_PAYLOAD_LENGTH + TAG_LENGTH) throw new CryptoError('Invalid terminator length');

  const ct = frameBytes.subarray(5);
  const useRaw = Boolean(rawKey) && !header.passphraseDerived;
  const key =
    derivedKey ??
    (await deriveKey({
      rawKey: useRaw ? rawKey : undefined,
      passphrase: useRaw ? undefined : passphrase,
      salt: header.salt,
      scrypt: header.scrypt,
    }));
  const plain = open(key, nonceFor(header.baseNonce, END_COUNTER), header.rawHeader, ct);
  return {
    size: Number(plain.readBigUInt64BE(0)),
    sha256: plain.subarray(8, 40).toString('hex'),
  };
}

