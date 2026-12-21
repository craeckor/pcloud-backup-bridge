#!/usr/bin/env node
/**
 * Runs the test suite in a way that behaves identically on every Node version.
 *
 * `node --test <dir>` is not portable. Node 21 changed a `--test` positional
 * argument from "a directory to search" into a glob pattern; on 21+ the
 * positional `test` matches the directory itself, which Node then tries to run
 * as a script, producing:
 *
 *     Error: Cannot find module '.../test'   (code MODULE_NOT_FOUND)
 *
 * Node 18 and 20 treat it as a directory, and 26 restored that behaviour, so the
 * failure shows up on exactly 22 and 24 — which is what CI reported. Passing
 * explicit file paths sidesteps the ambiguity on every version.
 *
 * This wrapper also runs each test file as its own process (the default), which
 * is what the suite assumes: several tests bind local ports and read the
 * process-wide temp directory.
 *
 * Usage: node tools/run-tests.mjs [extra node --test flags...]
 */
import { spawn } from 'node:child_process';
import { readdir } from 'node:fs/promises';
import { dirname, join, relative } from 'node:path';
import { fileURLToPath } from 'node:url';

const root = dirname(dirname(fileURLToPath(import.meta.url)));
const testsDir = join(root, 'test');

/** Collect `*.test.js` files, skipping the opt-in real-pCloud integration test. */
async function collect(dir) {
  const out = [];
  const walk = async (current) => {
    let entries;
    try {
      entries = await readdir(current, { withFileTypes: true });
    } catch {
      return; // no test directory yet
    }
    for (const entry of entries) {
      const full = join(current, entry.name);
      if (entry.isDirectory()) {
        // `test/integration` hits the real pCloud service and is opt-in via
        // `npm run test:integration`.
        if (entry.name === 'integration' && current === testsDir) continue;
        await walk(full);
      } else if (entry.name.endsWith('.test.js')) {
        out.push(relative(root, full).split('\\').join('/'));
      }
    }
  };
  await walk(dir);
  out.sort();
  return out;
}

const files = await collect(testsDir);
if (files.length === 0) {
  process.stderr.write('No test files found under test/\n');
  process.exit(1);
}

const extra = process.argv.slice(2);
const child = spawn(process.execPath, ['--test', ...extra, ...files], {
  cwd: root,
  stdio: 'inherit',
});

child.on('error', (err) => {
  process.stderr.write(`Failed to start the test runner: ${err.message}\n`);
  process.exit(1);
});
// Forward the runner's exit code unchanged so CI sees a real failure, and
// forward a termination signal so `Ctrl-C` stops the children too.
for (const signal of ['SIGINT', 'SIGTERM']) {
  process.on(signal, () => child.kill(signal));
}
child.on('exit', (code, signal) => {
  if (signal) {
    process.kill(process.pid, signal);
    return;
  }
  process.exit(code ?? 1);
});
