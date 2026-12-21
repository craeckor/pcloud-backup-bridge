import test from 'node:test';
import assert from 'node:assert/strict';
import { ReadableStreamFrom } from '../src/pcloud/client.js';

/**
 * These tests pin the backpressure behaviour of the upload body adapter.
 *
 * The distinction matters: with a `start`-based stream the whole body is
 * enqueued immediately, so a 200 MB upload buffers 200 MB in RAM. With a
 * `pull`-based stream the source is read only as fast as the consumer drains.
 */

function countingSource(chunks, chunkSize) {
  const state = { produced: 0, chunks };
  async function* gen() {
    for (let i = 0; i < chunks; i += 1) {
      state.produced += chunkSize;
      yield Buffer.alloc(chunkSize, i & 0xff);
    }
  }
  return { state, iterable: gen() };
}

test('ReadableStreamFrom does not read the source eagerly', async () => {
  const chunkSize = 64 * 1024;
  const chunks = 64;
  const { state, iterable } = countingSource(chunks, chunkSize);

  const stream = ReadableStreamFrom(iterable);
  // Give any eager producer a chance to run to completion.
  await new Promise((r) => setTimeout(r, 50));

  assert.ok(
    state.produced < chunks * chunkSize,
    `source was fully drained before any read (${state.produced} of ${chunks * chunkSize} bytes)`,
  );
});

test('ReadableStreamFrom yields every byte in order', async () => {
  const chunkSize = 1024;
  const chunks = 8;
  const { iterable } = countingSource(chunks, chunkSize);
  const stream = ReadableStreamFrom(iterable);

  const reader = stream.getReader();
  const parts = [];
  for (;;) {
    const { value, done } = await reader.read();
    if (done) break;
    parts.push(Buffer.from(value));
  }
  const all = Buffer.concat(parts);
  assert.equal(all.length, chunks * chunkSize);
  for (let i = 0; i < chunks; i += 1) {
    assert.equal(all[i * chunkSize], i & 0xff, `chunk ${i} out of order`);
  }
});

test('ReadableStreamFrom propagates a source error', async () => {
  async function* failing() {
    yield Buffer.from('ok');
    throw new Error('source exploded');
  }
  const stream = ReadableStreamFrom(failing());
  const reader = stream.getReader();
  await reader.read();
  await assert.rejects(() => reader.read(), /source exploded/);
});

test('ReadableStreamFrom closes the source on cancel', async () => {
  let returned = false;
  async function* gen() {
    try {
      for (let i = 0; i < 100; i += 1) yield Buffer.alloc(1024);
    } finally {
      returned = true;
    }
  }
  const stream = ReadableStreamFrom(gen());
  const reader = stream.getReader();
  await reader.read();
  await reader.cancel('client went away');
  assert.equal(returned, true, 'source iterator should be closed on cancel');
});
