import test from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';

/**
 * A local `bin/.env` (a real credential file, gitignored) was copied into the
 * Docker image by `COPY bin ./bin` and packed by `npm pack` because
 * `package.json#files` listed the whole `bin/` directory. `.dockerignore`
 * only excluded the *root* `.env`, not nested ones.
 *
 * These tests pin the packaging boundaries so a local credential file cannot
 * silently ship in an image or a tarball again.
 */

const root = dirname(dirname(fileURLToPath(import.meta.url)));
const read = (name) => readFileSync(join(root, name), 'utf8');

test('the Docker build context excludes nested env files, not just the root one', () => {
  const lines = read('.dockerignore')
    .split(/\r?\n/)
    .map((l) => l.trim())
    .filter((l) => l && !l.startsWith('#'));
  for (const pattern of ['**/.env', '**/.env.*', '**/.env.key', '**/*.env.key']) {
    assert.ok(lines.includes(pattern), `.dockerignore must exclude ${pattern}`);
  }
});

test('the Dockerfile copies only the CLI entry point, not the whole bin directory', () => {
  const dockerfile = read('Dockerfile');
  assert.match(dockerfile, /COPY bin\/pcloud-backup\.js/);
  assert.doesNotMatch(dockerfile, /COPY bin \.\/bin/);
});

test('npm publish does not pack the whole bin directory', () => {
  const pkg = JSON.parse(read('package.json'));
  assert.ok(!pkg.files.includes('bin/'), 'files must name bin/pcloud-backup.js, not bin/');
  assert.ok(pkg.files.includes('bin/pcloud-backup.js'));
});
