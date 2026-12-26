import assert from 'node:assert/strict';
import { chmodSync, mkdtempSync, mkdirSync, readdirSync, realpathSync, renameSync, rmSync, symlinkSync, unlinkSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { test, type TestContext } from 'node:test';
import { canonicalWorkspaceRoot, readTelegramEnabled, telegramEnabledPath, writeTelegramEnabled } from './gekko-workspace.ts';

function fixture(t: TestContext) {
  const root = mkdtempSync(join(tmpdir(), 'gk-ws-'));
  t.after(() => rmSync(root, { recursive: true, force: true }));
  return root;
}

test('S3 Telegram activation reads insecure flags as off and accepts only private regular state', t => {
  const root = fixture(t), ws = 'alpha', path = telegramEnabledPath(root, ws);
  writeTelegramEnabled(root, ws, true);
  assert.equal(readTelegramEnabled(root, ws), true);

  chmodSync(path, 0o644);
  assert.equal(readTelegramEnabled(root, ws), false, '0644 flag must fail closed');
  chmodSync(path, 0o600);

  chmodSync(join(root, '.gekko-state', 'telegram'), 0o755);
  assert.equal(readTelegramEnabled(root, ws), false, '0755 telegram directory must fail closed');
  chmodSync(join(root, '.gekko-state', 'telegram'), 0o700);

  chmodSync(join(root, '.gekko-state'), 0o755);
  assert.equal(readTelegramEnabled(root, ws), false, '0755 state directory must fail closed');
  chmodSync(join(root, '.gekko-state'), 0o700);

  const target = join(root, 'target');
  mkdirSync(target, { mode: 0o700 });
  unlinkSync(path);
  symlinkSync(target, path);
  assert.equal(readTelegramEnabled(root, ws), false, 'symlink flag must fail closed');
});

test('S3 Telegram activation writes atomically with private state', t => {
  const root = fixture(t), ws = 'alpha';
  writeTelegramEnabled(root, ws, true);
  assert.equal(readTelegramEnabled(root, ws), true);
  writeTelegramEnabled(root, ws, false);
  assert.equal(readTelegramEnabled(root, ws), false);
});

test('S3 Telegram activation repairs owned state directories and verifies its read-back', t => {
  const root = fixture(t), ws = 'alpha';
  mkdirSync(join(root, '.gekko-state', 'telegram'), { recursive: true, mode: 0o755 });
  chmodSync(join(root, '.gekko-state'), 0o755);
  chmodSync(join(root, '.gekko-state', 'telegram'), 0o755);
  writeTelegramEnabled(root, ws, true);
  assert.equal(readTelegramEnabled(root, ws), true);
  assert.throws(() => writeTelegramEnabled(root, ws, true, () => false as any), /no se pudo verificar la activación Telegram/);
  assert.throws(() => writeTelegramEnabled(root, ws, false, () => false as any), /no se pudo verificar la activación Telegram/, 'off must verify exact on-disk content, not merely false');
});

test('S3 Telegram activation canonicalizes only existing directories', t => {
  const root = fixture(t);
  const nested = join(root, 'nested');
  mkdirSync(nested);
  const file = join(root, 'file');
  writeFileSync(file, 'not a directory');
  const link = join(root, 'link');
  symlinkSync(nested, link);
  assert.equal(canonicalWorkspaceRoot(''), undefined);
  assert.equal(canonicalWorkspaceRoot(file), undefined);
  assert.equal(canonicalWorkspaceRoot(link), realpathSync(link));
  const oldCwd = process.cwd();
  process.chdir(root);
  try { assert.equal(canonicalWorkspaceRoot('nested'), realpathSync('nested')); }
  finally { process.chdir(oldCwd); }
});

test('S3 Telegram activation fsyncs the state directory after renaming', t => {
  const root = fixture(t);
  let renamed = false, synced = false;
  const stateDirectory = join(root, '.gekko-state', 'telegram');
  writeTelegramEnabled(root, 'alpha', true, undefined, (from, to) => { renamed = true; renameSync(from, to); }, (path) => {
    assert.equal(renamed, true, 'directory sync follows the rename');
    assert.equal(path, stateDirectory, 'fsync receives the containing directory, not the flag path');
    synced = true;
  });
  assert.equal(synced, true);
});

test('S3 Telegram activation rejects a directory flag clearly and removes its temporary file on rename failure', t => {
  const root = fixture(t), ws = 'alpha', path = telegramEnabledPath(root, ws);
  mkdirSync(join(root, '.gekko-state', 'telegram'), { recursive: true, mode: 0o700 });
  mkdirSync(path, { mode: 0o700 });
  assert.throws(() => writeTelegramEnabled(root, ws, true), /no es un archivo regular/);
  assert.deepEqual(readdirSync(join(root, '.gekko-state', 'telegram')).sort(), [ws]);

  const other = 'beta';
  assert.throws(() => writeTelegramEnabled(root, other, true, undefined, () => { throw new Error('rename blocked'); }), /rename blocked/);
  assert.deepEqual(readdirSync(join(root, '.gekko-state', 'telegram')).sort(), [ws]);
});
