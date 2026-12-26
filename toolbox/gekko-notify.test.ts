import assert from 'node:assert/strict';
import { test, type TestContext } from 'node:test';
import { chmodSync, mkdirSync, mkdtempSync, readFileSync, realpathSync, renameSync, rmSync, statSync, writeFileSync } from 'node:fs';
import { writeTelegramEnabled } from './gekko-workspace.ts';
import { createConnection, createServer as createNetServer } from 'node:net';
import { EventEmitter } from 'node:events';
import { join, relative } from 'node:path';
import { fileURLToPath } from 'node:url';
import { createHash, scryptSync } from 'node:crypto';
import { spawn, spawnSync } from 'node:child_process';
import type { TelegramClient } from './gekko-notify.ts';

const TOKEN = '123456789:fake_bot_token_for_tests_1234';
const PIN = '913274';
const NOTIFY_SCRIPT = fileURLToPath(new URL('./gekko-notify.ts', import.meta.url));
const minute = 60_000;
const event = (kind: string, ws = 'private-target-name', dialog?: {id: string}) => ({
  type: 'event', launch: `launch-${ws}`, ws, kind, ...(dialog ? { dialog } : {}),
});
const start = (user: number, chat: number, type: string, code: string, is_forum = false) => ({
  message: { from: { id: user }, chat: { id: chat, type, is_forum }, text: `/start ${code}` },
});

async function fixture(t: TestContext, wired = false) {
  const dir = mkdtempSync('/tmp/gk-n-');
  let daemon: Awaited<ReturnType<typeof import('./gekko-notify.ts').startNotifier>> | undefined;
  t.after(async () => { try { await daemon?.stop(); } finally { rmSync(dir, { recursive: true, force: true }); } });
  const env = { HOME: dir, XDG_CONFIG_HOME: join(dir, 'config'), XDG_RUNTIME_DIR: join(dir, 'run'), GEKKO_AUDIT: join(dir, 'audit'), GEKKO_WS_ROOT: join(dir, 'workspaces') };
  const config = join(env.XDG_CONFIG_HOME, 'gekko');
  mkdirSync(env.GEKKO_WS_ROOT, { recursive: true });
  writeTelegramEnabled(env.GEKKO_WS_ROOT, 'private-target-name', true);
  let time = Date.UTC(2026, 0, 1), id = 0;
  let fail = '', failOnce = '', topicFailure = false;
  const calls: { method: string; args: Record<string, unknown> }[] = [];
  const updates: unknown[] = [];
  const approvals: { launch: string; answer: boolean; scope: 'call' | 'technique'; prompt: string; technique: string; user: number }[] = [];
  let approvalResult: unknown = { ok: true };
  const api: TelegramClient = async (token, method, args) => {
    assert.equal(token, TOKEN);
    calls.push({ method, args });
    if (fail === method || failOnce === method || (topicFailure && method === 'createForumTopic')) {
      if (failOnce === method) failOnce = '';
      throw new Error(TOKEN);
    }
    if (method === 'getMe') return { id: 9, username: 'GekkoFakeBot' };
    if (method === 'getUpdates') return updates.splice(0);
    if (method === 'createForumTopic') return { message_thread_id: ++id };
    const messageId = ++id;
    if (method === 'sendMessage') (args as any).__message_id = messageId;
    return { message_id: messageId };
  };
  const mod = await import('./gekko-notify.ts');
  const options = { env, api, now: () => time, automatic: false,
    ...(wired ? { sendApproval: async (launch: string, answer: { prompt: string; answer: boolean; scope: 'call' | 'technique'; technique: string; user: number }) => {
      approvals.push({ launch, ...answer });
      if (approvalResult instanceof Error) throw approvalResult;
      return approvalResult;
    } } : {}) };
  const cli = async (op: string, input?: unknown) => {
    let stdout = '';
    const exit = await mod.runNotifyCli([op, '--json'], options, async () => JSON.stringify(input), s => { stdout += s; });
    assert.equal(stdout.includes(TOKEN), false);
    assert.equal(stdout.includes(PIN), false);
    const json = JSON.parse(stdout);
    assert.equal(stdout, JSON.stringify(json) + '\n');
    assert.equal(exit, json.ok ? 0 : 1);
    return json;
  };
  const configure = (extra = {}) => cli('configure', { token: TOKEN, events: ['dialog', 'resolved', 'needs_decision', 'done', 'vpn_down', 'pi_exit', 'idle'], detail: {}, labels: {}, silence: null, ...extra });
  const boot = async () => { daemon = await mod.startNotifier(options); return daemon; };
  const tick = () => daemon!.tick();
  const restart = async () => { await daemon!.stop(); return boot(); };
  const push = (e: unknown) => {
    const ws = (e as { ws?: unknown })?.ws;
    if (typeof ws === 'string') writeTelegramEnabled(env.GEKKO_WS_ROOT, ws, true);
    return mod.emitNotifyEvent(e, env);
  };
  const link = async (group = false) => {
    const { code } = await cli('link-start');
    if (group) { updates.push(start(12, -18, 'supergroup', code, true)); await tick(); }
    updates.push(start(12, 12, 'private', code)); await tick();
  };
  return { mod, dir, env, config, options, cli, configure, boot, tick, restart, push, link, calls, updates, approvals,
    advance: (ms: number) => { time += ms; }, now: () => time,
    fail: (method: string) => { fail = method; }, failNext: (method: string) => { failOnce = method; },
    approvalResult: (result: unknown) => { approvalResult = result; },
    noTopics: () => { topicFailure = true; },
    texts: () => calls.filter(c => c.method === 'sendMessage' || c.method === 'editMessageText').map(c => String(c.args.text)),
  };
}

function approvalMessage(calls: { method: string; args: Record<string, unknown> }[]) {
  return calls.find(c => c.method === 'sendMessage' && objectButtons(c.args.reply_markup));
}
function objectButtons(value: unknown): value is { inline_keyboard: { text: string; callback_data: string }[][] } {
  return !!value && typeof value === 'object' && Array.isArray((value as any).inline_keyboard);
}
function callback(data: string, message: number, user = 12, chat = 12, chatType = 'private', id = `cb-${Math.random()}`) {
  return { callback_query: { id, from: { id: user }, message: { message_id: message, chat: { id: chat, type: chatType } }, data } };
}
function latestKeypad(calls: { method: string; args: Record<string, unknown> }[], message: number) {
  const call = calls.findLast(c => c.method === 'editMessageText' && c.args.message_id === message && objectButtons(c.args.reply_markup) &&
    (c.args.reply_markup as any).inline_keyboard.flat().some((button: any) => /^\d$/.test(button.text)));
  assert.ok(call, 'expected a rendered PIN keypad');
  return (call.args.reply_markup as { inline_keyboard: { text: string; callback_data: string }[][] }).inline_keyboard.flat();
}
async function enterPin(f: Awaited<ReturnType<typeof fixture>>, message: number, pin: string) {
  for (const digit of pin) {
    const key = latestKeypad(f.calls, message).find(button => button.text === digit);
    assert.ok(key);
    f.updates.push(callback(key.callback_data, message));
    await f.tick();
  }
  const confirm = latestKeypad(f.calls, message).find(button => button.text === 'Confirmar');
  assert.ok(confirm);
  f.updates.push(callback(confirm.callback_data, message));
  await f.tick();
}

test('S3 workspace activation defaults off, fails closed, and persists privately', async t => {
  const f = await fixture(t);
  const ws = 'private-target-name';
  const state = join(f.env.GEKKO_WS_ROOT, '.gekko-state', 'telegram', ws);
  writeTelegramEnabled(f.env.GEKKO_WS_ROOT, ws, false);
  assert.equal(await f.mod.emitNotifyEvent(event('done'), f.env), false, 'disabled workspace must not open a socket');
  writeTelegramEnabled(f.env.GEKKO_WS_ROOT, ws, true);
  assert.equal(readFileSync(state, 'utf8'), 'on\n');
  assert.equal(statSync(state).mode & 0o777, 0o600);
  await f.configure(); await f.boot();
  assert.equal(await f.mod.emitNotifyEvent(event('done'), f.env), true);
  writeFileSync(state, 'invalid\n');
  assert.equal(await f.mod.emitNotifyEvent(event('done'), f.env), false, 'invalid activation state fails closed without socket I/O');
});

async function rawSocketEvent(path: string, input: unknown) {
  return await new Promise<any>((resolve, reject) => {
    const client = createConnection(path);
    let text = '';
    client.setEncoding('utf8');
    client.once('connect', () => client.end(JSON.stringify(input) + '\n'));
    client.on('data', chunk => { text += chunk; });
    client.once('error', reject);
    client.once('end', () => resolve(JSON.parse(text)));
  });
}

test('S3 deactivation drops new queued events but delivers an already posted resolved edit', async t => {
  const f = await fixture(t);
  await f.configure({ events: ['done', 'dialog', 'resolved'] }); await f.boot(); await f.link();
  f.calls.length = 0;
  assert.equal(await f.push(event('done')), true);
  writeTelegramEnabled(f.env.GEKKO_WS_ROOT, 'private-target-name', false);
  f.advance(61_000); await f.tick();
  assert.equal(f.calls.some(c => c.method === 'sendMessage' || c.method === 'editMessageText'), false);
  assert.equal((await f.cli('status')).queued, 0);

  writeTelegramEnabled(f.env.GEKKO_WS_ROOT, 'private-target-name', true);
  const dialog = { id: 'deactivation-resolution' };
  assert.equal(await f.push(event('dialog', 'private-target-name', dialog)), true); await f.tick();
  f.calls.length = 0;
  writeTelegramEnabled(f.env.GEKKO_WS_ROOT, 'private-target-name', false);
  assert.equal(await f.mod.emitNotifyEvent(event('resolved', 'private-target-name', dialog), f.env), true,
    'the real emitter must forward a resolution after deactivation');
  await f.tick();
  assert.ok(f.calls.some(c => c.method === 'editMessageText' && /resuelto/.test(String(c.args.text))), 'a posted dialog must be resolved after deactivation');
  assert.equal(f.calls.some(c => c.method === 'sendMessage'), false, 'resolution must not post a new message');
  const audit = readFileSync(f.env.GEKKO_AUDIT, 'utf8');
  assert.match(audit, /"action":"deactivated"/);
  assert.doesNotMatch(audit, /Revisar opciones|target\.example|\/loot/);
});


test('S3 root-less socket fails closed and a root-less resolution uses the daemon root', async t => {
  const f = await fixture(t);
  await f.configure({ events: ['done', 'dialog', 'resolved'] }); const daemon = await f.boot(); await f.link();
  const socket = join(f.env.XDG_RUNTIME_DIR, 'gekko', 'notify.sock');
  writeTelegramEnabled(f.env.GEKKO_WS_ROOT, 'private-target-name', false);
  assert.deepEqual(await rawSocketEvent(socket, event('done')), {
    ok: false, errors: [{ field: 'event', reason: 'inactive', message: 'El workspace no tiene Telegram activado.' }],
  });
  writeTelegramEnabled(f.env.GEKKO_WS_ROOT, 'private-target-name', true);
  const dialog = { id: 'legacy-resolution' };
  assert.equal(await f.push(event('dialog', 'private-target-name', dialog)), true); await f.tick();
  f.calls.length = 0;
  writeTelegramEnabled(f.env.GEKKO_WS_ROOT, 'private-target-name', false);
  const legacyResolved = { ...event('resolved', 'private-target-name', dialog) };
  assert.deepEqual(await rawSocketEvent(socket, legacyResolved), { ok: true });
  await f.tick();
  assert.ok(f.calls.some(c => c.method === 'editMessageText' && /resuelto/.test(String(c.args.text))));
  await daemon.stop();
});

test('S3 legacy persisted queue items without a root use the daemon root and still fail closed when off', async t => {
  const f = await fixture(t);
  await f.configure({ events: ['done'] }); await f.boot(); await f.link();
  const path = join(f.config, 'telegram-state.json');
  const legacy = { ...event('done'), id: 'legacy-queued' };
  const key = JSON.stringify([legacy.ws, legacy.launch, 'event', legacy.id]);
  await f.restart();
  const state = JSON.parse(readFileSync(path, 'utf8'));
  state.queue = [{ event: legacy, key, at: f.now(), next: f.now(), tries: 0 }];
  writeFileSync(path, JSON.stringify(state) + '\n', { mode: 0o600 });
  f.calls.length = 0;
  await f.restart(); await f.tick();
  assert.ok(f.calls.some(c => c.method === 'sendMessage'), 'active legacy queue item uses the daemon root');

  const inactive = { ...event('done'), id: 'legacy-inactive' };
  const inactiveKey = JSON.stringify([inactive.ws, inactive.launch, 'event', inactive.id]);
  const after = JSON.parse(readFileSync(path, 'utf8'));
  after.queue = [{ event: inactive, key: inactiveKey, at: f.now(), next: f.now(), tries: 0 }];
  writeFileSync(path, JSON.stringify(after) + '\n', { mode: 0o600 });
  writeTelegramEnabled(f.env.GEKKO_WS_ROOT, 'private-target-name', false);
  f.calls.length = 0;
  await f.restart(); await f.tick();
  assert.equal(f.calls.some(c => c.method === 'sendMessage' || c.method === 'editMessageText'), false);
  assert.equal((await f.cli('status')).queued, 0);
});


test('S3 emits from canonical relative workspace roots', async t => {
  const f = await fixture(t);
  await f.configure(); await f.boot(); await f.link();
  const relativeRoot = relative(process.cwd(), f.env.GEKKO_WS_ROOT);
  f.calls.length = 0;
  assert.equal(await f.mod.emitNotifyEvent(event('done'), { ...f.env, GEKKO_WS_ROOT: relativeRoot }), true);
  await f.tick();
  assert.ok(f.calls.some(c => c.method === 'sendMessage'));
});

test('S3 daemon socket rejects inactive workspaces and accepts only active ones', async t => {
  const f = await fixture(t);
  const daemon = await f.boot();
  const socket = join(f.env.XDG_RUNTIME_DIR, 'gekko', 'notify.sock');
  const inactive = event('done', 'inactive-workspace');
  assert.deepEqual(await rawSocketEvent(socket, inactive), {
    ok: false, errors: [{ field: 'event', reason: 'inactive', message: 'El workspace no tiene Telegram activado.' }],
  });
  assert.equal((await f.cli('status')).queued, 0);
  assert.equal(f.calls.length, 0);
  writeTelegramEnabled(f.env.GEKKO_WS_ROOT, inactive.ws, true);
  assert.deepEqual(await rawSocketEvent(socket, inactive), { ok: true });
  assert.equal((await f.cli('status')).queued, 1);
  await daemon.stop();
});

test('S3 daemon rejects inactive resolutions unless it delivered their dialog', async t => {
  const f = await fixture(t);
  await f.configure({ events: ['dialog', 'resolved'] }); await f.boot(); await f.link();
  const socket = join(f.env.XDG_RUNTIME_DIR, 'gekko', 'notify.sock');
  const never = { id: 'never-delivered' };
  writeTelegramEnabled(f.env.GEKKO_WS_ROOT, 'private-target-name', false);
  assert.deepEqual(await rawSocketEvent(socket, event('resolved', 'private-target-name', never)), {
    ok: false, errors: [{ field: 'event', reason: 'inactive', message: 'El workspace no tiene Telegram activado.' }],
  });
  await f.tick();
  assert.equal(f.calls.some(c => c.method === 'sendMessage' || c.method === 'editMessageText'), false);
  assert.equal((await f.cli('status')).queued, 0);

  const dropped = { id: 'dropped-before-delivery' };
  writeTelegramEnabled(f.env.GEKKO_WS_ROOT, 'private-target-name', true);
  assert.deepEqual(await rawSocketEvent(socket, event('dialog', 'private-target-name', dropped)), { ok: true });
  writeTelegramEnabled(f.env.GEKKO_WS_ROOT, 'private-target-name', false);
  await f.tick();
  assert.deepEqual(await rawSocketEvent(socket, event('resolved', 'private-target-name', dropped)), {
    ok: false, errors: [{ field: 'event', reason: 'inactive', message: 'El workspace no tiene Telegram activado.' }],
  });
  await f.tick();
  assert.equal(f.calls.some(c => c.method === 'sendMessage' || c.method === 'editMessageText'), false);
  assert.equal((await f.cli('status')).queued, 0);
});

test('S3 daemon rejects relative socket roots', async t => {
  const f = await fixture(t);
  await f.configure(); await f.boot();
  const socket = join(f.env.XDG_RUNTIME_DIR, 'gekko', 'notify.sock');
  assert.deepEqual(await rawSocketEvent(socket, { ...event('done'), root: relative(process.cwd(), f.env.GEKKO_WS_ROOT) }), {
    ok: false, errors: [{ field: 'event', reason: 'invalid', message: 'Evento inválido.' }],
  });
  assert.equal((await f.cli('status')).queued, 0);
});

test('S3 daemon with an invalid own root serves valid emitter roots and rejects root-less events', async t => {
  const f = await fixture(t);
  await f.configure();
  const badDaemonEnv = { ...f.env, GEKKO_WS_ROOT: join(f.dir, 'missing-root') };
  const daemon = await f.mod.startNotifier({ ...f.options, env: badDaemonEnv });
  t.after(() => daemon.stop());
  const { code } = await f.cli('link-start');
  f.updates.push(start(12, 12, 'private', code)); await daemon.tick();
  f.calls.length = 0;
  assert.equal(await f.mod.emitNotifyEvent(event('done'), f.env), true);
  await daemon.tick();
  assert.ok(f.calls.some(c => c.method === 'sendMessage'));
  f.calls.length = 0;
  const socket = join(f.env.XDG_RUNTIME_DIR, 'gekko', 'notify.sock');
  assert.deepEqual(await rawSocketEvent(socket, event('done', 'rootless')), {
    ok: false, errors: [{ field: 'event', reason: 'inactive', message: 'El workspace no tiene Telegram activado.' }],
  });
  await daemon.stop();
});

test('S3 daemon honors each emitter root when accepting and flushing events', async t => {
  const f = await fixture(t);
  await f.configure(); await f.boot(); await f.link();
  const otherRoot = join(f.dir, 'other-root');
  mkdirSync(otherRoot, { recursive: true });
  writeTelegramEnabled(otherRoot, 'private-target-name', true);
  f.calls.length = 0;
  assert.equal(await f.mod.emitNotifyEvent(event('done'), { ...f.env, GEKKO_WS_ROOT: otherRoot }), true);
  await f.tick();
  assert.equal(f.calls.some(c => c.method === 'sendMessage'), true);
  f.calls.length = 0;
  writeTelegramEnabled(otherRoot, 'other-event', true);
  assert.equal(await f.mod.emitNotifyEvent(event('done', 'other-event'), { ...f.env, GEKKO_WS_ROOT: otherRoot }), true);
  writeTelegramEnabled(otherRoot, 'other-event', false);
  await f.tick();
  assert.equal(f.calls.some(c => c.method === 'sendMessage' || c.method === 'editMessageText'), false);
  assert.equal((await f.cli('status')).queued, 0);
});

test('S3 ensure starts one detached minimally scoped daemon and probe reports it', async t => {
  const f = await fixture(t);
  await f.configure();
  const env = { ...f.env, PATH: process.env.PATH, TZ: 'UTC', ANTHROPIC_API_KEY: 'parent-only-secret' };
  let child: ReturnType<typeof spawn> | undefined;
  // Registered after fixture teardown: node:test runs after hooks LIFO, so the daemon dies before its temp directory is removed.
  t.after(() => { if (child?.pid) { try { process.kill(child.pid, 'SIGTERM'); } catch {} } });
  const spawnFn = (file: string, args: readonly string[], options: Parameters<typeof spawn>[2]) => {
    child = spawn(file, args, options);
    return child;
  };
  const ensure = { env, root: f.env.GEKKO_WS_ROOT, ws: 'private-target-name' };
  const [one, two] = await Promise.all([f.mod.ensureNotifier(ensure, spawnFn), f.mod.ensureNotifier(ensure, spawnFn)]);
  assert.ok(one.ok && two.ok);
  assert.equal((await f.mod.probeNotifier(env)).configured, true);
  assert.equal((await f.mod.probeNotifier(env)).running, true);
  assert.ok(child?.pid);
  const childEnv = readFileSync(`/proc/${child!.pid}/environ`, 'utf8');
  assert.equal(childEnv.includes('ANTHROPIC_API_KEY='), false);
  assert.ok(childEnv.includes('TZ=UTC'));
  assert.equal([one, two].filter(reply => reply.started === true).length, 1);
});

test('S3 ensure is inert while inactive, unconfigured, or runtime is unusable, and spawn errors are contained', async t => {
  const f = await fixture(t);
  let spawns = 0;
  const spawnFn = () => { spawns++; throw new Error('must not spawn'); };
  writeTelegramEnabled(f.env.GEKKO_WS_ROOT, 'private-target-name', false);
  assert.deepEqual(await f.mod.ensureNotifier({ env: f.env, root: f.env.GEKKO_WS_ROOT, ws: 'private-target-name' }, spawnFn),
    { ok: true, running: false, reason: 'inactive' });
  assert.equal(spawns, 0);
  writeTelegramEnabled(f.env.GEKKO_WS_ROOT, 'private-target-name', true);
  assert.deepEqual(await f.mod.ensureNotifier({ env: f.env, root: f.env.GEKKO_WS_ROOT, ws: 'private-target-name' }),
    { ok: true, running: false, reason: 'unconfigured' });
  await f.configure();
  assert.deepEqual(await f.mod.ensureNotifier({ env: { ...f.env, XDG_RUNTIME_DIR: 'relative' }, root: f.env.GEKKO_WS_ROOT, ws: 'private-target-name' }),
    { ok: true, running: false, reason: 'no_runtime' });
  const emitter = new EventEmitter();
  const unavailable = await f.mod.ensureNotifier({ env: f.env, root: f.env.GEKKO_WS_ROOT, ws: 'private-target-name' }, () => {
    queueMicrotask(() => emitter.emit('error', new Error('EAGAIN')));
    return Object.assign(emitter, { unref() {}, kill() { throw new Error('must not kill'); } });
  });
  assert.deepEqual(unavailable, { ok: false, running: false, reason: 'unavailable', message: 'No se pudo iniciar el notificador local.' });
  let kills = 0;
  const slow = new EventEmitter();
  const timedOut = await f.mod.ensureNotifier({ env: f.env, root: f.env.GEKKO_WS_ROOT, ws: 'private-target-name' }, () =>
    Object.assign(slow, { unref() {}, kill() { kills++; return true; } }));
  assert.deepEqual(timedOut, { ok: false, running: false, reason: 'unavailable', message: 'No se pudo iniciar el notificador local.' });
  assert.equal(kills, 0, 'a slow detached daemon must not be SIGTERMed at the bounded wait timeout');
});

test('CLI answers exactly once, validates before writing, masks token and stores a salted PIN at 0600', async t => {
  const f = await fixture(t);
  f.fail('getMe');
  assert.deepEqual(await f.configure(), { ok: false, errors: [{ field: 'token', reason: 'invalid', message: 'No se pudo validar el token con Telegram.' }] });
  assert.equal((await f.cli('status')).token, null);
  f.fail('');
  assert.deepEqual(await f.configure(), { ok: true });
  assert.equal((await f.cli('status')).token, '****1234');
  assert.deepEqual(await f.cli('set-pin', { pin: '12345' }), { ok: false, errors: [{ field: 'pin', reason: 'invalid', message: 'El PIN debe tener al menos 6 dígitos.' }] });
  assert.deepEqual(await f.cli('set-pin', { pin: PIN }), { ok: true });
  for (const name of ['telegram.env', 'telegram-state.json']) assert.equal(statSync(join(f.config, name)).mode & 0o777, 0o600);
  const config = readFileSync(join(f.config, 'telegram.env'), 'utf8');
  assert.ok(config.includes(TOKEN));
  assert.ok(!config.includes(PIN));
  const serialized = readFileSync(join(f.config, 'telegram-state.json'), 'utf8');
  assert.ok(!serialized.includes(PIN) && !serialized.includes(TOKEN));
  const { pin } = JSON.parse(serialized);
  assert.equal(scryptSync(PIN, Buffer.from(pin.salt, 'hex'), 32).toString('hex'), pin.hash);
  await f.cli('revoke');
  assert.equal((await f.cli('status')).approvals, 'revoked');
  await f.cli('reactivate');
  assert.equal((await f.cli('status')).approvals, 'off');
  const args = ['--experimental-strip-types', NOTIFY_SCRIPT, 'status', '--json'];
  const child = spawnSync(process.execPath, args, { env: f.env, encoding: 'utf8' });
  assert.equal(child.status, 0);
  assert.equal(child.stderr, '');
  assert.equal(JSON.parse(child.stdout).token, '****1234');
  assert.deepEqual(JSON.parse(child.stdout).nextStep, {
    step: 'link', hint: 'Vinculá Telegram con: node toolbox/gekko-notify.ts setup',
  });
  args[2] = 'set-pin';
  const setPin = spawnSync(process.execPath, args, { env: f.env, input: JSON.stringify({ pin: PIN }), encoding: 'utf8' });
  assert.equal(setPin.status, 0);
  assert.equal(setPin.stderr, '');
  assert.equal(setPin.stdout, '{"ok":true}\n');
  assert.ok(!args.some(arg => arg.includes(TOKEN) || arg.includes(PIN)));
});

test('CLI usage documents configure.events as an array and configure does not accept a map', async t => {
  const f = await fixture(t);
  const child = spawnSync(process.execPath, ['--experimental-strip-types', NOTIFY_SCRIPT, 'configure'], { env: f.env, encoding: 'utf8' });
  assert.equal(child.status, 1);
  assert.equal(child.stderr, '');
  assert.equal(child.stdout, JSON.stringify({ ok: false, errors: [{ field: 'argv', reason: 'usage',
    message: 'Uso: gekko-notify.ts <status|configure|link-start|link-status|test|set-pin|revoke|reactivate|daemon> --json, o gekko-notify.ts setup (asistente interactivo). Con --json, token y PIN solo por stdin JSON. configure: events es un array de nombres de evento.' }] }) + '\n');
  assert.deepEqual(await f.cli('configure', { events: ['done', 'done', 'idle'] }), { ok: true });
  const before = await f.cli('status');
  assert.deepEqual(await f.cli('configure', { events: { done: false } }), {
    ok: false, errors: [{ field: 'events', reason: 'invalid', message: 'Tipos de evento inválidos.' }],
  });
  assert.deepEqual(await f.cli('status'), before);
  assert.deepEqual(before.events, ['done', 'idle']);
});

test('085 S1 status reports token as the next onboarding step on a fresh install', async t => {
  const f = await fixture(t);
  assert.deepEqual((await f.cli('status')).nextStep, {
    step: 'token', hint: 'Configurá el token con: node toolbox/gekko-notify.ts setup',
  });
});

test('085 S1 status reports link as the next onboarding step after configuring the token', async t => {
  const f = await fixture(t);
  await f.configure();
  assert.deepEqual((await f.cli('status')).nextStep, {
    step: 'link', hint: 'Vinculá Telegram con: node toolbox/gekko-notify.ts setup',
  });
});

test('085 S1 status reports PIN as the next onboarding step after linking', async t => {
  const f = await fixture(t);
  await f.configure(); await f.boot(); await f.link();
  assert.deepEqual((await f.cli('status')).nextStep, {
    step: 'pin', hint: 'Configurá el PIN con: node toolbox/gekko-notify.ts setup',
  });
});

test('085 S1 status reports no next onboarding step after configuration is complete', async t => {
  const f = await fixture(t);
  await f.configure(); await f.boot(); await f.link(); await f.cli('set-pin', { pin: PIN });
  assert.equal((await f.cli('status')).nextStep, null);
});

test('status round-trips saved preferences without exposing PIN, its hash or the full token', async t => {
  const f = await fixture(t);
  assert.deepEqual(await f.cli('status'), {
    ok: true, running: false, linked: { user: null, private: null, topics: false }, approvals: 'off',
    approvalsReason: 'not_wired', lastDelivery: null, queued: 0, down: false, osWarning: false, token: null,
    events: ['dialog', 'needs_decision', 'exhausted', 'done', 'idle', 'pi_exit', 'supervisor_down', 'vpn_down', 'resolved'],
    detail: {}, labels: {}, silence: null, pinConfigured: false,
    nextStep: { step: 'token', hint: 'Configurá el token con: node toolbox/gekko-notify.ts setup' },
  });
  const preferences = { events: ['done', 'idle'], detail: { alpha: true, beta: false }, labels: { alpha: 'Mesa 1' }, silence: { from: '22:00', to: '07:00' } };
  assert.deepEqual(await f.configure(preferences), { ok: true });
  assert.deepEqual(await f.cli('set-pin', { pin: PIN }), { ok: true });
  const { pin } = JSON.parse(readFileSync(join(f.config, 'telegram-state.json'), 'utf8'));
  const expected = {
    ok: true, running: false, linked: { user: null, private: null, topics: false }, approvals: 'off',
    approvalsReason: 'not_wired', lastDelivery: null, queued: 0, down: false, osWarning: false, token: '****1234',
    ...preferences, pinConfigured: true,
    nextStep: { step: 'link', hint: 'Vinculá Telegram con: node toolbox/gekko-notify.ts setup' },
  };
  const status = await f.cli('status');
  assert.ok(!JSON.stringify(status).includes(pin.hash) && !JSON.stringify(status).includes(pin.salt));
  assert.deepEqual(status, expected);
  await f.boot(); await f.restart();
  assert.deepEqual(await f.cli('status'), { ...expected, running: true });
});

test('T12 status from a separate cwd reports the running daemon wiring and cannot hang', async t => {
  const f = await fixture(t, true);
  await f.configure(); await f.cli('set-pin', { pin: PIN }); await f.boot();
  const child = spawn(process.execPath, ['--experimental-strip-types', NOTIFY_SCRIPT, 'status', '--json'], {
    cwd: '/tmp', env: f.env, stdio: ['ignore', 'pipe', 'pipe'],
  });
  let stdout = '', stderr = '';
  child.stdout.setEncoding('utf8'); child.stderr.setEncoding('utf8');
  child.stdout.on('data', chunk => { stdout += chunk; });
  child.stderr.on('data', chunk => { stderr += chunk; });
  const code = await new Promise<number | null>((resolve, reject) => {
    const kill = setTimeout(() => child.kill('SIGKILL'), 5_000);
    child.once('error', error => { clearTimeout(kill); reject(error); });
    child.once('close', value => { clearTimeout(kill); resolve(value); });
  });
  assert.equal(code, 0); assert.equal(stderr, '');
  assert.equal(JSON.parse(stdout).running, true);
  assert.equal(JSON.parse(stdout).approvals, 'on');
});

test('status explains unwired approvals even when linked with a PIN, but preserves lock and revocation', async t => {
  const f = await fixture(t);
  assert.deepEqual(await f.configure(), { ok: true });
  assert.deepEqual(await f.cli('set-pin', { pin: PIN }), { ok: true });
  const d = await f.boot(); await f.link();
  const active = await f.cli('status');
  assert.equal(active.linked.user, 12);
  assert.equal(active.approvals, 'off');
  assert.equal(active.approvalsReason, 'not_wired');
  await d.stop();
  // There is no notifier operation to fail a PIN yet; load a fake persisted lock.
  const path = join(f.config, 'telegram-state.json');
  const state = JSON.parse(readFileSync(path, 'utf8'));
  writeFileSync(path, JSON.stringify({ ...state, pinFailures: 3 }));
  const locked = await f.cli('status');
  assert.equal(locked.approvals, 'locked');
  assert.ok(!Object.hasOwn(locked, 'approvalsReason'));
  assert.deepEqual(await f.cli('revoke'), { ok: true });
  const revoked = await f.cli('status');
  assert.equal(revoked.approvals, 'revoked');
  assert.ok(!Object.hasOwn(revoked, 'approvalsReason'));
  assert.deepEqual(await f.cli('reactivate'), { ok: true });
  assert.deepEqual(await f.cli('status'), { ...active, running: false });
});

test('status warns only for a live os launch reported by launch sync', async t => {
  const f = await fixture(t);
  const warning = async () => (await f.cli('status')).osWarning;
  const d = await f.boot();
  assert.equal(await warning(), false);
  const toolbox = { launch: 'launch-box', ws: 'box', busy: true, exec: 'toolbox' } as const;
  const os = { launch: 'launch-host', ws: 'host', busy: false, exec: 'os' } as const;
  await d.syncLaunches([toolbox]);
  assert.equal(await warning(), false);
  await d.syncLaunches([toolbox, os]);
  assert.equal(await warning(), true);
  assert.equal(await f.push(event('done', 'host')), true);
  assert.equal(await warning(), true);
  await d.syncLaunches([toolbox]);
  assert.equal(await warning(), false);
  await d.syncLaunches([{ launch: 'launch-unknown', ws: 'box', busy: true }]); // execution not reported: warn (review R3-001)
  assert.equal(await warning(), true);
  await d.syncLaunches([toolbox]);
  assert.equal(await warning(), false);
  await d.syncLaunches([os]);
  assert.equal(await f.push(event('pi_exit', 'host')), true);
  assert.equal(await warning(), false);
  await d.syncLaunches([os]);
  const restarted = await f.restart();
  assert.equal(await warning(), false);
  await restarted.syncLaunches([os]);
  assert.equal(await warning(), true);
});

test('configure rejects a scope target as a label without saving changes or calling Telegram', async t => {
  const f = await fixture(t);
  const path = join(f.env.GEKKO_WS_ROOT, 'engagements', 'alpha');
  mkdirSync(path, { recursive: true });
  writeFileSync(join(path, 'scope.txt'), '# comment-only\n  192.0.2.12 # example\r\n host-name # comment\n');
  assert.deepEqual(await f.configure({ labels: { alpha: 'comment-only', beta: 'host-name' } }), { ok: true });
  await f.boot();
  const before = await f.cli('status');
  const calls = f.calls.length;
  for (const label of ['host-name', 'HOST-Name', '192.0.2.12']) { // case-insensitive (review R1-001)
    assert.deepEqual(await f.cli('configure', { token: TOKEN, labels: { alpha: label }, events: [] }), {
      ok: false, errors: [{ field: 'labels', reason: 'labels.matches_scope', message: 'La etiqueta no puede coincidir con un objetivo del scope.' }],
    });
    assert.deepEqual(await f.cli('status'), before);
    assert.equal(f.calls.length, calls);
  }
  await f.restart();
  assert.deepEqual(await f.cli('status'), before);
});

test('socket is private; linking expires, is single-use, accepts group first and ignores other senders', async t => {
  const f = await fixture(t);
  assert.equal(await f.push(event('done')), false);
  await f.configure(); await f.boot();
  assert.equal(statSync(join(f.env.XDG_RUNTIME_DIR, 'gekko', 'notify.sock')).mode & 0o777, 0o600);
  assert.equal((await f.cli('status')).running, true);
  const { code, deepLink, expires } = await f.cli('link-start');
  assert.equal(deepLink, `https://t.me/GekkoFakeBot?start=${code}`);
  assert.equal(expires, f.now() + 10 * minute);
  f.advance(10 * minute);
  f.updates.push(start(12, 12, 'private', code)); await f.tick();
  assert.deepEqual(await f.cli('link-status'), { ok: true, linked: false, user: null, chats: { private: null, topics: false } });
  const next = await f.cli('link-start');
  f.updates.push(start(12, -18, 'supergroup', next.code, true)); await f.tick();
  f.updates.push(start(13, 13, 'private', next.code), start(12, 12, 'private', next.code)); await f.tick();
  f.updates.push(start(99, 99, 'private', next.code), { message: { from: { id: 99 }, chat: { id: -18 }, text: '/estado' } });
  await f.tick();
  assert.deepEqual(await f.cli('link-status'), { ok: true, linked: true, user: 12, chats: { private: 12, group: -18, topics: true } });
  assert.equal(f.calls.filter(c => c.method === 'sendMessage').length, 0);
  assert.equal((await f.cli('test')).ok, true);
  assert.equal(f.calls.find(c => c.method === 'sendMessage')?.args.chat_id, -18);
  assert.match(readFileSync(f.env.GEKKO_AUDIT, 'utf8'), /ignored/);
});

test('only the linked operator can revoke from Telegram; revocation is audited and preserves notices', async t => {
  const f = await fixture(t);
  await f.configure(); await f.boot(); await f.link(true);
  const revoke = (user: number, chat: number, type: string) => ({
    message: { from: { id: user }, chat: { id: chat, type }, text: '/revocar' },
  });
  const revocations = () => readFileSync(f.env.GEKKO_AUDIT, 'utf8').trim().split('\n')
    .map(line => JSON.parse(line)).filter(line => line.action === 'revoked');

  f.updates.push(revoke(99, -18, 'supergroup'), revoke(12, -19, 'supergroup'));
  await f.tick();
  assert.equal((await f.cli('status')).approvals, 'off');
  assert.deepEqual(revocations(), []);

  f.updates.push(revoke(12, 12, 'private'));
  await f.tick();
  assert.equal((await f.cli('status')).approvals, 'revoked');
  assert.deepEqual(revocations(), [{ channel: 'telegram', action: 'revoked', user: 12, time: f.now() }]);
  await f.restart();
  assert.equal((await f.cli('status')).approvals, 'revoked');
  assert.deepEqual(await f.cli('test'), { ok: true });
  assert.deepEqual(f.texts(), ['🔔 Prueba de avisos de Gekko.']);
});

test('minimum notices and audit exclude data; dialog dedupe and topic ids survive restart; resolved edits the notice', async t => {
  const f = await fixture(t);
  await f.configure(); await f.boot(); await f.link(true);
  const dialog = { id: 'd-1', technique: 'bruteforce', duration: 60, exec: 'toolbox' };
  const e = { ...event('dialog', undefined, dialog), note: '10.21.30.40 /loot cmd', text: 'target.example' };
  assert.equal(await f.push(e), true); await f.tick();
  const send = f.calls.find(c => c.method === 'sendMessage' && c.args.message_thread_id)!;
  assert.match(String(send.args.text), /\[ws1\].*bruteforce/);
  assert.ok(!f.texts().join().match(/private-target-name|10\.21|\/loot|target\.example/));
  assert.equal(send.args.reply_markup, undefined);
  await f.restart();
  const count = f.calls.length;
  assert.equal(await f.push(e), true); await f.tick();
  assert.equal(f.calls.slice(count).filter(c => c.method === 'sendMessage' || c.method === 'createForumTopic').length, 0);
  await f.push(event('resolved', undefined, dialog)); await f.tick();
  assert.ok(f.calls.some(c => c.method === 'editMessageText' && /resuelto/.test(String(c.args.text))));
  const audit = readFileSync(f.env.GEKKO_AUDIT, 'utf8').trim().split('\n').map(line => JSON.parse(line));
  assert.ok(audit.some(line => line.channel === 'telegram' && line.kind === 'dialog' && line.workspace === e.ws && typeof line.time === 'number'));
  assert.ok(audit.every(line => !('text' in line) && !JSON.stringify(line).includes(TOKEN)));
  f.advance(24 * 60 * minute - 1);
  await f.tick(); await f.restart();
  const replay = f.calls.length;
  await f.push(e); await f.tick();
  assert.ok(!f.calls.slice(replay).some(c => /El guard pide/.test(String(c.args.text))));
});

test('two VPN failures in the same launch both send notices', async t => {
  const f = await fixture(t);
  await f.configure(); await f.boot(); await f.link();
  assert.equal(await f.push(event('vpn_down')), true);
  assert.equal(await f.push(event('vpn_down')), true);
  await f.tick();
  assert.equal(f.calls.filter(c => c.method === 'sendMessage' && /VPN del workspace/.test(String(c.args.text))).length, 2);
});

test('resolving one decision does not swallow a later decision or let a replay resolve it', async t => {
  const f = await fixture(t);
  await f.configure(); await f.boot(); await f.link();
  const decision = event('needs_decision');
  const resolved = { ...event('resolved'), id: 'answer-1' };
  assert.equal(await f.push(decision), true); await f.tick();
  assert.equal(await f.push(resolved), true); await f.tick();
  assert.match(f.texts().at(-1)!, /resuelto/);
  assert.equal(await f.push({ ...decision, id: 'question-2' }), true); await f.tick();
  assert.match(f.texts().at(-1)!, /resuelto[\s\S]*necesita una decisión/);
  const count = f.texts().length;
  await f.restart();
  assert.equal(await f.push(resolved), true); await f.tick();
  assert.equal(f.texts().length, count);
  assert.equal(await f.push({ ...decision, id: 'question-3' }), true); await f.tick();
  assert.equal(await f.push({ ...resolved, id: 'answer-2', resolves: 'question-2' }), true); await f.tick();
  assert.match(f.texts().at(-1)!, /resuelto[^\n]*\n[^\n]*resuelto[^\n]*\n[^\n]*necesita una decisión/);
});

test('only a replay of the same VPN event id is deduped across restart', async t => {
  const f = await fixture(t);
  await f.configure(); await f.boot(); await f.link();
  const first = { ...event('vpn_down'), id: 'vpn-1' };
  const notices = () => f.texts().filter(text => /VPN del workspace/.test(text)).length;
  assert.equal(await f.push(first), true); await f.tick();
  assert.equal(notices(), 1);
  await f.restart();
  assert.equal(await f.push(first), true); await f.tick();
  assert.equal(notices(), 1);
  assert.equal(await f.push({ ...first, id: 'vpn-2' }), true); await f.tick();
  assert.equal(notices(), 2);
});

test('seen and resolved tombstones expire after 24 h and stay pruned across restart', async t => {
  const f = await fixture(t);
  await f.configure(); await f.boot(); await f.link();
  const question = { ...event('needs_decision'), id: 'question-1' };
  const answer = { ...event('resolved'), id: 'answer-1' };
  assert.equal(await f.push(question), true); await f.tick();
  assert.equal(await f.push(answer), true); await f.tick();
  f.advance(24 * 60 * minute); await f.tick(); await f.restart();
  const count = f.texts().length;
  assert.equal(await f.push(question), true); await f.tick();
  assert.ok(f.texts().slice(count).some(text => /necesita una decisión/.test(text)));
  assert.equal(await f.push(answer), true); await f.tick();
  assert.ok(f.texts().slice(count).some(text => /resuelto/.test(text)));
});

test('outage retries persist without sending resolved dialogs, and stop after 24h', async t => {
  const f = await fixture(t);
  await f.configure(); await f.boot(); await f.link();
  f.fail('sendMessage');
  await f.push(event('dialog', undefined, { id: 'stale' })); await f.tick();
  assert.equal((await f.cli('status')).down, true);
  await f.push(event('resolved', undefined, { id: 'stale' })); await f.tick();
  await f.push(event('vpn_down')); await f.tick();
  assert.equal((await f.cli('status')).queued, 1);
  await f.restart();
  assert.equal((await f.cli('status')).queued, 1);
  f.advance(24 * 60 * minute);
  f.fail('');
  const count = f.calls.length;
  await f.tick();
  assert.equal((await f.cli('status')).queued, 0);
  assert.ok(!f.calls.slice(count).some(c => /El guard pide|VPN del workspace/.test(String(c.args.text))));
  assert.match(readFileSync(f.env.GEKKO_AUDIT, 'utf8'), /retry_expired/);
  assert.match(readFileSync(f.env.GEKKO_AUDIT, 'utf8'), /dialog_resolved/);
});

test('retry waits grow, survive restart, and recovery sends one summary', async t => {
  const f = await fixture(t);
  await f.configure(); await f.boot(); await f.link();
  f.fail('sendMessage');
  await f.push(event('vpn_down'));
  const attempts = () => f.calls.filter(c => c.method === 'sendMessage' && /VPN del workspace/.test(String(c.args.text))).length;
  await f.tick(); assert.equal(attempts(), 1);
  f.advance(999); await f.tick(); assert.equal(attempts(), 1);
  f.advance(1); await f.tick(); assert.equal(attempts(), 2);
  await f.restart();
  f.advance(1999); await f.tick(); assert.equal(attempts(), 2);
  f.fail(''); f.advance(1); await f.tick(); assert.equal(attempts(), 3);
  await f.tick();
  assert.equal(f.calls.filter(c => c.method === 'sendMessage' && /Avisos restablecidos/.test(String(c.args.text))).length, 1);
  assert.equal((await f.cli('status')).down, false);
});

test('idle and the unique reminder fire at their deadlines, even if initial delivery was delayed', async t => {
  const f = await fixture(t);
  await f.configure(); const d = await f.boot(); await f.link();
  writeTelegramEnabled(f.env.GEKKO_WS_ROOT, 'idle-workspace', true);
  const launch = [{ launch: 'idle-launch', ws: 'idle-workspace', busy: false }];
  await d.syncLaunches(launch);
  f.advance(15 * minute - 1); await d.syncLaunches(launch); await f.tick();
  assert.doesNotMatch(f.texts().join(), /quieto hace/);
  f.advance(1); await d.syncLaunches(launch); await f.tick();
  assert.match(f.texts().join(), /quieto hace 15 min/);
  f.fail('sendMessage'); await f.push(event('dialog', 'other', { id: 'delayed' })); await f.tick();
  f.advance(30 * minute); await f.tick(); assert.doesNotMatch(f.texts().join(), /Recordatorio/);
  f.fail(''); f.advance(2_000); await f.tick(); await f.tick();
  f.advance(30 * minute); await f.tick();
  assert.equal(f.calls.filter(c => c.method === 'sendMessage' && /Recordatorio/.test(String(c.args.text))).length, 1);
});

test('S3 board edits its existing message to empty when a workspace deactivates or a launch disappears', async t => {
  const f = await fixture(t);
  await f.configure(); const daemon = await f.boot(); await f.link();
  await f.push(event('done')); await f.tick();
  f.advance(10_000); await f.tick();
  assert.ok(f.calls.some(c => c.method === 'sendMessage' && /Tablero/.test(String(c.args.text))));
  f.calls.length = 0;
  writeTelegramEnabled(f.env.GEKKO_WS_ROOT, 'private-target-name', false);
  f.advance(10_000); await f.tick();
  assert.ok(f.calls.some(c => c.method === 'editMessageText' && /Sin lanzamientos activos\./.test(String(c.args.text))), 'deactivation clears an existing board');

  writeTelegramEnabled(f.env.GEKKO_WS_ROOT, 'private-target-name', true);
  await f.push(event('done')); await f.tick(); f.advance(10_000); await f.tick();
  f.calls.length = 0;
  await daemon.syncLaunches([]); f.advance(10_000); await f.tick();
  assert.ok(f.calls.some(c => c.method === 'editMessageText' && /Sin lanzamientos activos\./.test(String(c.args.text))), 'removed launch clears an existing board');
});

test('topics fall back to labels, notices group for 60s, and the board is throttled', async t => {
  const f = await fixture(t);
  f.noTopics(); await f.configure(); await f.boot(); await f.link(true);
  await f.push(event('needs_decision', 'first')); await f.tick();
  const first = f.calls.find(c => c.method === 'sendMessage' && /decisión/.test(String(c.args.text)))!;
  assert.equal(first.args.message_thread_id, undefined);
  f.advance(1_000);
  await f.push(event('done', 'second')); await f.tick();
  assert.ok(f.calls.some(c => c.method === 'editMessageText' && /\[ws1\].*decisión[\s\S]*\[ws2\].*terminó/.test(String(c.args.text))));
  assert.equal(f.calls.filter(c => c.method === 'editMessageText' && /Tablero/.test(String(c.args.text))).length, 0);
  f.advance(9_000); await f.tick();
  assert.equal(f.calls.filter(c => c.method === 'editMessageText' && /Tablero/.test(String(c.args.text))).length, 1);
});

test('T5 approves with the button PIN, rejects without PIN, audits metadata and reports wired status', async t => {
  const f = await fixture(t, true);
  await f.configure(); await f.cli('set-pin', { pin: PIN }); await f.boot(); await f.link();
  assert.equal((await f.cli('status')).approvals, 'on');
  const dialog = { id: 'approval-1', technique: 'bruteforce', duration: 60, exec: 'toolbox' };
  await f.push(event('dialog', 'approval-ws', dialog)); await f.tick();
  const sent = approvalMessage(f.calls)!;
  assert.match(String(sent.args.text), /\[ws1\][\s\S]*bruteforce[\s\S]*60 min/);
  const buttons = (sent.args.reply_markup as any).inline_keyboard.flat();
  const approve = buttons.find((b: any) => b.text === 'Aprobar esta llamada').callback_data;
  const reject = buttons.find((b: any) => b.text === 'Rechazar').callback_data;
  assert.doesNotMatch(JSON.stringify(sent.args.reply_markup), new RegExp(PIN));
  const message = Number((sent as any).args.__message_id ?? f.calls.indexOf(sent) + 1);
  f.updates.push(callback(approve, message)); await f.tick();
  const firstKeypad = latestKeypad(f.calls, message);
  for (const button of firstKeypad) {
    assert.doesNotMatch(button.callback_data, /digit/i);
    if (/^\d$/.test(button.text)) assert.doesNotMatch(button.callback_data, new RegExp(`(^|:)${button.text}(:|$)`));
  }
  const firstLayout = firstKeypad.filter(button => /^\d$/.test(button.text)).map(button => button.text).join('');
  const firstDigit = firstKeypad.find(button => button.text === PIN[0])!;
  const replayed = firstKeypad.find(button => button.text === PIN[1])!;
  f.updates.push(callback(firstDigit.callback_data, message)); await f.tick();
  const secondKeypad = latestKeypad(f.calls, message);
  assert.notEqual(secondKeypad.filter(button => /^\d$/.test(button.text)).map(button => button.text).join(''), firstLayout);
  const editsBeforeReplay = f.calls.filter(c => c.method === 'editMessageText').length;
  f.updates.push(callback(replayed.callback_data, message)); await f.tick();
  assert.equal(f.calls.filter(c => c.method === 'editMessageText').length, editsBeforeReplay);
  await enterPin(f, message, PIN.slice(1));
  assert.deepEqual(f.approvals, [{ launch: 'launch-approval-ws', prompt: 'approval-1', answer: true, scope: 'call', technique: 'bruteforce', user: 12, ws: 'approval-ws' }]);
  assert.ok(f.calls.some(c => c.method === 'deleteMessage'));
  const audit = readFileSync(f.env.GEKKO_AUDIT, 'utf8');
  assert.match(audit, /"action":"approved"/); assert.match(audit, /"user":12/);
  assert.match(audit, /"technique":"bruteforce"/); assert.match(audit, /"scope":"call"/); assert.match(audit, /"duration":60/);
  assert.doesNotMatch(audit, new RegExp(PIN));

  await f.push(event('dialog', 'approval-ws', { ...dialog, id: 'approval-2' })); await f.tick();
  const second = f.calls.filter(c => c.method === 'sendMessage' && objectButtons(c.args.reply_markup)).at(-1)!;
  const rejectData = (second.args.reply_markup as any).inline_keyboard.flat().find((b: any) => b.text === 'Rechazar').callback_data;
  f.updates.push(callback(rejectData, Number((second as any).args.__message_id ?? f.calls.indexOf(second) + 1))); await f.tick();
  assert.equal(f.approvals.at(-1)!.answer, false);
  assert.match(readFileSync(f.env.GEKKO_AUDIT, 'utf8'), /"action":"rejected"/);
  assert.equal(reject.split(':').at(-1), 'reject');
});

test('T11 accepts only decision actions on the request-id callback path, including after a keypad render', async t => {
  const f = await fixture(t, true);
  await f.configure(); await f.cli('set-pin', { pin: PIN }); await f.boot(); await f.link();
  await f.push(event('dialog', 'action-ws', { id: 'action-1', technique: 'bruteforce', duration: 60, exec: 'toolbox' })); await f.tick();
  const sent = approvalMessage(f.calls)!;
  const buttons = (sent.args.reply_markup as any).inline_keyboard.flat();
  const requestId = String(buttons[0].callback_data).split(':')[0];
  const message = Number((sent.args as any).__message_id);
  const beforeDirect = f.calls.filter(c => c.method === 'editMessageText').length;
  for (const action of ['digit:9', 'delete', 'cancel', 'confirm']) {
    f.updates.push(callback(`${requestId}:${action}`, message)); await f.tick();
  }
  assert.equal(f.calls.filter(c => c.method === 'editMessageText').length, beforeDirect);
  assert.equal(f.approvals.length, 0);

  f.updates.push(callback(buttons.find((b: any) => b.text === 'Aprobar esta llamada').callback_data, message)); await f.tick();
  const edits = f.calls.filter(c => c.method === 'editMessageText').length;
  for (const action of ['digit:9', 'delete', 'cancel', 'confirm']) {
    f.updates.push(callback(`${requestId}:${action}`, message)); await f.tick();
  }
  assert.equal(f.calls.filter(c => c.method === 'editMessageText').length, edits);
  assert.equal(f.approvals.length, 0);
});

test('T12 a failed digit edit rolls back the press so retrying it approves without a PIN failure', async t => {
  const f = await fixture(t, true);
  await f.configure(); await f.cli('set-pin', { pin: PIN }); await f.boot(); await f.link();
  await f.push(event('dialog', 'retry-ws', { id: 'retry-1', technique: 'bruteforce', duration: 60, exec: 'toolbox' })); await f.tick();
  const sent = approvalMessage(f.calls)!;
  const approve = (sent.args.reply_markup as any).inline_keyboard.flat().find((b: any) => b.text === 'Aprobar esta llamada').callback_data;
  const message = Number((sent.args as any).__message_id);
  f.updates.push(callback(approve, message)); await f.tick();
  const displayed = latestKeypad(f.calls, message);
  const first = displayed.find(button => button.text === PIN[0])!;
  f.failNext('editMessageText');
  f.updates.push(callback(first.callback_data, message, 12, 12, 'private', 'failed-digit')); await f.tick();
  assert.ok(f.calls.some(c => c.method === 'answerCallbackQuery' && c.args.callback_query_id === 'failed-digit' && /misma tecla|de nuevo/i.test(String(c.args.text))));
  f.updates.push(callback(first.callback_data, message)); await f.tick();
  await enterPin(f, message, PIN.slice(1));
  assert.equal(f.approvals.length, 1);
  assert.equal(JSON.parse(readFileSync(join(f.config, 'telegram-state.json'), 'utf8')).pinFailures, 0);
});

test('T12 an ambiguous keypad edit keeps both token sets until either one renders successfully', async t => {
  const f = await fixture(t, true);
  await f.configure(); await f.cli('set-pin', { pin: PIN }); await f.boot(); await f.link();
  const exercise = async (id: string, useAttempted: boolean) => {
    await f.push(event('dialog', 'ambiguous-ws', { id, technique: 'bruteforce', duration: 60, exec: 'toolbox' })); await f.tick();
    const sent = f.calls.filter(c => c.method === 'sendMessage' && objectButtons(c.args.reply_markup)).at(-1)!;
    const approve = (sent.args.reply_markup as any).inline_keyboard.flat().find((b: any) => b.text === 'Aprobar esta llamada').callback_data;
    const message = Number((sent.args as any).__message_id);
    f.updates.push(callback(approve, message)); await f.tick();
    const displayed = latestKeypad(f.calls, message);
    const displayedFirst = displayed.find(button => button.text === PIN[0])!;
    const displayedOther = displayed.find(button => button.text === PIN[1])!;
    f.failNext('editMessageText');
    f.updates.push(callback(displayedFirst.callback_data, message)); await f.tick();
    const attempted = latestKeypad(f.calls, message);
    const attemptedFirst = attempted.find(button => button.text === PIN[0])!;
    const attemptedOther = attempted.find(button => button.text === PIN[1])!;
    const chosen = useAttempted ? attemptedFirst : displayedFirst;
    f.updates.push(callback(chosen.callback_data, message)); await f.tick();
    const edits = f.calls.filter(c => c.method === 'editMessageText').length;
    for (const stale of [displayedOther, attemptedOther]) {
      f.updates.push(callback(stale.callback_data, message)); await f.tick();
    }
    assert.equal(f.calls.filter(c => c.method === 'editMessageText').length, edits);
    await enterPin(f, message, PIN.slice(1));
  };
  await exercise('ambiguous-old', false);
  await exercise('ambiguous-new', true);
  assert.equal(f.approvals.length, 2);
});

test('T12 a failed cancel edit preserves the active keypad, PIN input and technique scope', async t => {
  const f = await fixture(t, true);
  await f.configure(); await f.cli('set-pin', { pin: PIN }); await f.boot(); await f.link();
  await f.push(event('dialog', 'cancel-ws', { id: 'cancel-1', technique: 'bruteforce', duration: 240, exec: 'toolbox' })); await f.tick();
  const sent = approvalMessage(f.calls)!;
  const technique = (sent.args.reply_markup as any).inline_keyboard.flat().find((b: any) => b.text === 'Aprobar técnica 240 min').callback_data;
  const message = Number((sent.args as any).__message_id);
  f.updates.push(callback(technique, message)); await f.tick();
  let keypad = latestKeypad(f.calls, message);
  f.updates.push(callback(keypad.find(button => button.text === PIN[0])!.callback_data, message)); await f.tick();
  keypad = latestKeypad(f.calls, message);
  f.failNext('editMessageText');
  f.updates.push(callback(keypad.find(button => button.text === 'Cancelar')!.callback_data, message, 12, 12, 'private', 'failed-cancel')); await f.tick();
  assert.ok(f.calls.some(c => c.method === 'answerCallbackQuery' && c.args.callback_query_id === 'failed-cancel' && /de nuevo/i.test(String(c.args.text))));
  await enterPin(f, message, PIN.slice(1));
  assert.equal(f.approvals.at(-1)?.scope, 'technique');
  assert.equal(f.approvals.at(-1)?.answer, true);
});

test('T13 no-op keypad presses followed by an edit failure do not cost a PIN attempt', async t => {
  const exercise = async (pin: string, noop: (f: Awaited<ReturnType<typeof fixture>>, message: number) => Promise<void>) => {
    const f = await fixture(t, true);
    await f.configure(); await f.cli('set-pin', { pin }); await f.boot(); await f.link();
    await f.push(event('dialog', `noop-${pin.length}`, { id: `noop-${pin.length}`, technique: 'bruteforce', duration: 60, exec: 'toolbox' })); await f.tick();
    const sent = f.calls.filter(c => c.method === 'sendMessage' && objectButtons(c.args.reply_markup)).at(-1)!;
    const approve = (sent.args.reply_markup as any).inline_keyboard.flat().find((b: any) => b.text === 'Aprobar esta llamada').callback_data;
    const message = Number((sent.args as any).__message_id);
    f.updates.push(callback(approve, message)); await f.tick();
    await noop(f, message);
    await enterPin(f, message, pin);
    assert.equal(f.approvals.length, 1);
    assert.equal(JSON.parse(readFileSync(join(f.config, 'telegram-state.json'), 'utf8')).pinFailures, 0);
  };
  await exercise(PIN, async (f, message) => {
    const emptyDelete = latestKeypad(f.calls, message).find(button => button.text === '⌫')!;
    f.failNext('editMessageText');
    f.updates.push(callback(emptyDelete.callback_data, message)); await f.tick();
  });
  const maxPin = '7'.repeat(256);
  await exercise(maxPin, async (f, message) => {
    for (const digit of maxPin) {
      const key = latestKeypad(f.calls, message).find(button => button.text === digit)!;
      f.updates.push(callback(key.callback_data, message)); await f.tick();
    }
    const extra = latestKeypad(f.calls, message).find(button => button.text === '8')!;
    f.updates.push(callback(extra.callback_data, message)); await f.tick();
    const remove = latestKeypad(f.calls, message).find(button => button.text === '⌫')!;
    f.failNext('editMessageText');
    f.updates.push(callback(remove.callback_data, message)); await f.tick();
  });
});

test('T13 a failed delete edit restores the deleted digit without a PIN failure', async t => {
  const f = await fixture(t, true);
  await f.configure(); await f.cli('set-pin', { pin: PIN }); await f.boot(); await f.link();
  await f.push(event('dialog', 'delete-ws', { id: 'delete-1', technique: 'bruteforce', duration: 60, exec: 'toolbox' })); await f.tick();
  const sent = approvalMessage(f.calls)!;
  const approve = (sent.args.reply_markup as any).inline_keyboard.flat().find((b: any) => b.text === 'Aprobar esta llamada').callback_data;
  const message = Number((sent.args as any).__message_id);
  f.updates.push(callback(approve, message)); await f.tick();
  await enterPin(f, message, PIN.slice(0, 2));
  assert.equal(f.approvals.length, 0);
  const remove = latestKeypad(f.calls, message).find(button => button.text === '⌫')!;
  f.failNext('editMessageText');
  f.updates.push(callback(remove.callback_data, message)); await f.tick();
  await enterPin(f, message, PIN.slice(2));
  assert.equal(f.approvals.length, 1);
  assert.equal(JSON.parse(readFileSync(join(f.config, 'telegram-state.json'), 'utf8')).pinFailures, 0);
});

test('T13 starting approval after an ambiguous cancel clears the hidden PIN prefix', async t => {
  const f = await fixture(t, true);
  await f.configure(); await f.cli('set-pin', { pin: PIN }); await f.boot(); await f.link();
  await f.push(event('dialog', 'cancel-reset-ws', { id: 'cancel-reset-1', technique: 'bruteforce', duration: 60, exec: 'toolbox' })); await f.tick();
  const sent = approvalMessage(f.calls)!;
  const approve = (sent.args.reply_markup as any).inline_keyboard.flat().find((b: any) => b.text === 'Aprobar esta llamada').callback_data;
  const message = Number((sent.args as any).__message_id);
  f.updates.push(callback(approve, message)); await f.tick();
  let keypad = latestKeypad(f.calls, message);
  f.updates.push(callback(keypad.find(button => button.text === PIN[0])!.callback_data, message)); await f.tick();
  keypad = latestKeypad(f.calls, message);
  f.failNext('editMessageText');
  f.updates.push(callback(keypad.find(button => button.text === 'Cancelar')!.callback_data, message)); await f.tick();
  f.updates.push(callback(approve, message)); await f.tick();
  await enterPin(f, message, PIN);
  assert.equal(f.approvals.length, 1);
  assert.equal(JSON.parse(readFileSync(join(f.config, 'telegram-state.json'), 'utf8')).pinFailures, 0);
});

test('T13 retains only the displayed keypad and the latest ambiguous attempted keypad', async t => {
  const f = await fixture(t, true);
  await f.configure(); await f.cli('set-pin', { pin: PIN }); await f.boot(); await f.link();
  await f.push(event('dialog', 'cap-ws', { id: 'cap-1', technique: 'bruteforce', duration: 60, exec: 'toolbox' })); await f.tick();
  const sent = approvalMessage(f.calls)!;
  const approve = (sent.args.reply_markup as any).inline_keyboard.flat().find((b: any) => b.text === 'Aprobar esta llamada').callback_data;
  const message = Number((sent.args as any).__message_id);
  f.updates.push(callback(approve, message)); await f.tick();
  const displayed = latestKeypad(f.calls, message);
  f.failNext('editMessageText');
  f.updates.push(callback(displayed.find(button => button.text === PIN[0])!.callback_data, message)); await f.tick();
  const firstAttempt = latestKeypad(f.calls, message);
  const stale = firstAttempt.find(button => button.text === PIN[1])!;
  f.failNext('editMessageText');
  f.updates.push(callback(displayed.find(button => button.text === PIN[2])!.callback_data, message)); await f.tick();
  const edits = f.calls.filter(c => c.method === 'editMessageText').length;
  f.updates.push(callback(stale.callback_data, message)); await f.tick();
  assert.equal(f.calls.filter(c => c.method === 'editMessageText').length, edits);
  await enterPin(f, message, PIN);
  assert.equal(f.approvals.length, 1);
});

test('T5 locks after three wrong PINs across restart and reactivate clears it', async t => {
  const f = await fixture(t, true);
  await f.configure(); await f.cli('set-pin', { pin: PIN }); await f.boot(); await f.link();
  await f.push(event('dialog', 'locked-ws', { id: 'lock-1', technique: 'bruteforce', duration: 60, exec: 'toolbox' })); await f.tick();
  const sent = approvalMessage(f.calls)!;
  const approve = (sent.args.reply_markup as any).inline_keyboard.flat().find((b: any) => b.text === 'Aprobar esta llamada').callback_data;
  const message = Number((sent.args as any).__message_id);
  f.updates.push(callback(approve, message)); await f.tick();
  for (let attempt = 0; attempt < 3; attempt++) await enterPin(f, message, '000000');
  assert.equal((await f.cli('status')).approvals, 'locked');
  assert.match(f.texts().join('\n'), /bloqueada.*reactivate --json/);
  assert.ok(f.calls.some(c => c.method === 'deleteMessage' && c.args.message_id === message));
  assert.match(readFileSync(f.env.GEKKO_AUDIT, 'utf8'), /"action":"locked"/);
  await f.restart(); assert.equal((await f.cli('status')).approvals, 'locked');
  await f.cli('reactivate'); assert.equal((await f.cli('status')).approvals, 'on');
});

test('T5 approves the technique duration scope and passes it to the guard client', async t => {
  const f = await fixture(t, true);
  await f.configure(); await f.cli('set-pin', { pin: PIN }); await f.boot(); await f.link();
  await f.push(event('dialog', 'duration-ws', { id: 'duration-1', technique: 'bruteforce', duration: 240, exec: 'toolbox' })); await f.tick();
  const sent = approvalMessage(f.calls)!;
  const technique = (sent.args.reply_markup as any).inline_keyboard.flat()
    .find((b: any) => b.text === 'Aprobar técnica 240 min').callback_data;
  const message = Number((sent.args as any).__message_id);
  f.updates.push(callback(technique, message)); await f.tick();
  await enterPin(f, message, PIN);
  assert.deepEqual(f.approvals, [{ launch: 'launch-duration-ws', prompt: 'duration-1', answer: true,
    scope: 'technique', technique: 'bruteforce', user: 12, ws: 'duration-ws' }]);
  assert.match(readFileSync(f.env.GEKKO_AUDIT, 'utf8'), /"scope":"technique"/);
});

test('T10 keeps a resolved-before-dialog tombstone so the late dialog cannot post an approval', async t => {
  const f = await fixture(t, true);
  await f.configure(); await f.cli('set-pin', { pin: PIN }); await f.boot(); await f.link();
  const dialog = { id: 'ordered-1', technique: 'bruteforce', duration: 60, exec: 'toolbox' };
  await f.push(event('resolved', 'order-ws', dialog)); await f.tick();
  const before = f.calls.filter(c => c.method === 'sendMessage' && objectButtons(c.args.reply_markup)).length;
  await f.push(event('dialog', 'order-ws', dialog)); await f.tick();
  assert.equal(f.calls.filter(c => c.method === 'sendMessage' && objectButtons(c.args.reply_markup)).length, before);
  assert.equal(f.approvals.length, 0);
});

test('T5 gates callbacks, invalidates resolved requests, keeps os dialogs plain and routes group approvals privately', async t => {
  const f = await fixture(t, true);
  await f.configure(); await f.cli('set-pin', { pin: PIN }); await f.boot(); await f.link(true);
  await f.push(event('dialog', 'group-ws', { id: 'group-1', technique: 'bruteforce', duration: 240, exec: 'toolbox' })); await f.tick();
  const sent = approvalMessage(f.calls)!;
  assert.equal(sent.args.chat_id, 12);
  assert.ok(f.calls.some(c => c.method === 'sendMessage' && c.args.chat_id === -18 && /por privado/.test(String(c.args.text))));
  const reject = (sent.args.reply_markup as any).inline_keyboard.flat().find((b: any) => b.text === 'Rechazar').callback_data;
  const message = Number((sent.args as any).__message_id);
  f.updates.push(callback(reject, message, 99), callback(reject, message, 12, -18, 'supergroup'));
  await f.tick(); assert.equal(f.approvals.length, 0);
  await f.push(event('resolved', 'group-ws', { id: 'group-1', technique: 'bruteforce', duration: 240, exec: 'toolbox' })); await f.tick();
  f.updates.push(callback(reject, message), callback(reject, message)); await f.tick();
  assert.equal(f.approvals.length, 0);
  assert.ok(f.calls.some(c => c.method === 'answerCallbackQuery' && /ya resuelto/.test(String(c.args.text))));
  assert.ok(f.calls.some(c => c.method === 'editMessageText' && /ya resuelto/.test(String(c.args.text))));

  await f.push(event('dialog', 'expiring-ws', { id: 'expires-1', technique: 'bruteforce', duration: 1, exec: 'toolbox' })); await f.tick();
  const expiring = f.calls.filter(c => c.method === 'sendMessage' && objectButtons(c.args.reply_markup)).at(-1)!;
  const expiredReject = (expiring.args.reply_markup as any).inline_keyboard.flat().find((b: any) => b.text === 'Rechazar').callback_data;
  const expiringMessage = Number((expiring.args as any).__message_id);
  f.advance(24 * 60 * minute); await f.tick();
  const expiryEdit = f.calls.find(c => c.method === 'editMessageText' && c.args.message_id === expiringMessage && /ya resuelto/.test(String(c.args.text)));
  assert.ok(expiryEdit);
  assert.deepEqual((expiryEdit.args.reply_markup as any).inline_keyboard, []);
  f.updates.push(callback(expiredReject, expiringMessage)); await f.tick();
  assert.equal(f.approvals.length, 0);

  const before = f.calls.filter(c => objectButtons(c.args.reply_markup)).length;
  await f.push(event('dialog', 'os-ws', { id: 'os-1', technique: 'bruteforce', duration: 60, exec: 'os' })); await f.tick();
  await f.push(event('dialog', 'missing-exec', { id: 'missing-1', technique: 'bruteforce', duration: 60 })); await f.tick();
  await f.push(event('dialog', 'bad-duration', { id: 'bad-1', technique: 'bruteforce', duration: 0, exec: 'toolbox' })); await f.tick();
  assert.equal(f.calls.filter(c => objectButtons(c.args.reply_markup)).length, before);
});

test('T8 audits every decision outcome and warns when delivery is uncertain', async t => {
  const f = await fixture(t, true);
  await f.configure(); await f.cli('set-pin', { pin: PIN }); await f.boot(); await f.link();
  const rejectLatest = async () => {
    const sent = f.calls.filter(c => c.method === 'sendMessage' && objectButtons(c.args.reply_markup)).at(-1)!;
    const reject = (sent.args.reply_markup as any).inline_keyboard.flat().find((b: any) => b.text === 'Rechazar').callback_data;
    f.updates.push(callback(reject, Number((sent.args as any).__message_id))); await f.tick();
  };
  f.approvalResult({ ok: false, reason: 'resolved' });
  await f.push(event('dialog', 'result-ws', { id: 'result-1', technique: 'bruteforce', duration: 60, exec: 'toolbox' })); await f.tick();
  await rejectLatest();
  assert.ok(f.calls.some(c => c.method === 'editMessageText' && /ya resuelto/.test(String(c.args.text))));

  f.approvalResult({ ok: false, reason: 'timeout' });
  await f.push(event('dialog', 'result-ws', { id: 'result-2', technique: 'bruteforce', duration: 60, exec: 'toolbox' })); await f.tick();
  await rejectLatest();
  assert.match(f.texts().join('\n'), /estado.*incierto.*Verificalo en la TUI/i);

  f.approvalResult({ ok: false, reason: 'closed' });
  await f.push(event('dialog', 'result-ws', { id: 'result-3', technique: 'bruteforce', duration: 60, exec: 'toolbox' })); await f.tick();
  await rejectLatest();
  assert.match(f.texts().join('\n'), /estado.*incierto.*Verificalo en la TUI/i);

  f.approvalResult(new Error('sender failed'));
  await f.push(event('dialog', 'result-ws', { id: 'result-4', technique: 'bruteforce', duration: 60, exec: 'toolbox' })); await f.tick();
  await rejectLatest();
  const audit = readFileSync(f.env.GEKKO_AUDIT, 'utf8');
  assert.match(audit, /"action":"approval_failed"/);
  assert.match(audit, /"reason":"resolved"/);
  assert.match(audit, /"reason":"timeout"/);
  assert.match(audit, /"reason":"closed"/);
  assert.match(audit, /"reason":"unavailable"/);
  assert.doesNotMatch(audit, new RegExp(PIN));
});

test('T8 lock and revoke remove buttons from every other pending approval', async t => {
  const f = await fixture(t, true);
  await f.configure(); await f.cli('set-pin', { pin: PIN }); await f.boot(); await f.link();
  const add = async (id: string) => {
    await f.push(event('dialog', 'pending-ws', { id, technique: 'bruteforce', duration: 60, exec: 'toolbox' })); await f.tick();
    return f.calls.filter(c => c.method === 'sendMessage' && objectButtons(c.args.reply_markup)).at(-1)!;
  };
  const first = await add('pending-1'), second = await add('pending-2');
  const approve = (first.args.reply_markup as any).inline_keyboard.flat().find((b: any) => b.text === 'Aprobar esta llamada').callback_data;
  f.updates.push(callback(approve, Number((first.args as any).__message_id))); await f.tick();
  for (let attempt = 0; attempt < 3; attempt++) await enterPin(f, Number((first.args as any).__message_id), '000000');
  assert.ok(f.calls.some(c => c.method === 'editMessageText' && c.args.message_id === (second.args as any).__message_id &&
    objectButtons(c.args.reply_markup) && (c.args.reply_markup as any).inline_keyboard.length === 0));

  await f.cli('reactivate');
  const third = await add('pending-3'), fourth = await add('pending-4');
  await f.cli('revoke');
  for (const pending of [third, fourth]) assert.ok(f.calls.some(c => c.method === 'editMessageText' &&
    c.args.message_id === (pending.args as any).__message_id && objectButtons(c.args.reply_markup) &&
    (c.args.reply_markup as any).inline_keyboard.length === 0));
});

test('T8 retires resolved approval records and stale callbacks are inert', async t => {
  const f = await fixture(t, true);
  await f.configure(); await f.cli('set-pin', { pin: PIN }); await f.boot(); await f.link();
  const dialog = { id: 'retire-1', technique: 'bruteforce', duration: 60, exec: 'toolbox' };
  await f.push(event('dialog', 'retire-ws', dialog)); await f.tick();
  const sent = approvalMessage(f.calls)!;
  const stale = (sent.args.reply_markup as any).inline_keyboard.flat()[0].callback_data;
  const message = Number((sent.args as any).__message_id);
  await f.push(event('resolved', 'retire-ws', dialog)); await f.tick();
  const answers = f.calls.filter(c => c.method === 'answerCallbackQuery').length;
  f.updates.push(callback(stale, message, 99)); await f.tick();
  const reply = f.calls.filter(c => c.method === 'answerCallbackQuery').slice(answers);
  assert.ok(reply.some(c => c.args.text === 'ya resuelto'));
  assert.equal(f.approvals.length, 0);
});

test('T8 status CLI reports the running daemon approval wiring', async t => {
  const f = await fixture(t, true);
  await f.configure(); await f.cli('set-pin', { pin: PIN }); await f.boot(); await f.link();
  let stdout = '';
  const exit = await f.mod.runNotifyCli(['status', '--json'], { env: f.env }, async () => '', line => { stdout += line; });
  assert.equal(exit, 0);
  assert.equal(JSON.parse(stdout).approvals, 'on');
});

test('T3b production daemon wires makeSendApproval while CLI-local status stays unwired', () => {
  const source = readFileSync(join(import.meta.dirname, 'gekko-notify.ts'), 'utf8');
  assert.doesNotMatch(source, /user:\s*String\s*\(/);
  assert.match(source, /import \{ makeSendApproval \} from '\.\/gekko-approval-client\.ts';/);
  assert.match(source, /const client = makeSendApproval\(\{ root: process\.env\.GEKKO_WS_ROOT \|\| fileURLToPath\(new URL\('\.\.', import\.meta\.url\)\) \}\);/);
  assert.match(source, /startNotifier\(\{ sendApproval: \(launch, answer\) => client\(launch, answer\) \}\)/);
});

test('T5 status stays off with not_wired when the approval sender is absent', async t => {
  const f = await fixture(t);
  await f.configure(); await f.cli('set-pin', { pin: PIN }); await f.boot(); await f.link();
  assert.deepEqual({ approvals: (await f.cli('status')).approvals, reason: (await f.cli('status')).approvalsReason },
    { approvals: 'off', reason: 'not_wired' });
});

test('gekko_status is informative and only an opt-in safe note reaches Telegram', async t => {
  const f = await fixture(t);
  const { registerGekkoStatus } = await import('./gekko-status.ts');
  await f.configure({ detail: { second: true } }); await f.boot(); await f.link();
  const register = (ws: string) => {
    writeTelegramEnabled(f.env.GEKKO_WS_ROOT, ws, true);
    let def: any;
    registerGekkoStatus({ registerTool(tool: unknown) { def = tool; } }, { ...f.env, GEKKO_WORKSPACE: ws, GEKKO_LAUNCH_ID: `launch-${ws}` });
    assert.equal(def.name, 'gekko_status');
    return def;
  };
  const first = register('first');
  assert.deepEqual((await first.execute('call', { state: 'needs_decision', note: 'Revisar opciones' })).details, { ok: true });
  await f.tick();
  assert.doesNotMatch(f.texts().join(), /Revisar opciones/);
  const second = register('second');
  assert.deepEqual((await second.execute('call', { state: 'needs_decision', note: 'Revisar opciones\u0000' })).details, { ok: true });
  await f.tick();
  assert.match(f.texts().join(), /Revisar opciones/);
  assert.deepEqual((await second.execute('call', { state: 'needs_decision', note: 'Revisar opciones' })).details, { ok: true });
  await f.tick();
  assert.equal(f.texts().at(-1)!.match(/Revisar opciones/g)?.length, 2);
  await second.execute('call', { state: 'done', note: 'curl secret.example /loot' }); await f.tick();
  assert.doesNotMatch(f.texts().join(), /curl|secret\.example|\/loot/);
});

// Spec 085 S2: guided, resumable `setup` wizard.
const P_TOKEN = 'Pegá el token del bot (no se muestra): ';
const P_PIN = 'PIN de aprobación, 6 dígitos o más (no se muestra): ';
const P_PIN2 = 'Repetí el PIN: ';
const P_GOT = '¿Te llegó el mensaje de prueba? [S/n] ';
const P_RETRY = '¿Generar otro link? [S/n] ';
type Fixture = Awaited<ReturnType<typeof fixture>>;
function wizard(f: Fixture, answers: string[], hooks: { link?: boolean | 'late'; sleep?: (ms: number) => Promise<void> | void; issued?: () => void } = {}) {
  const log: string[] = [], asked: { prompt: string; secret: boolean }[] = [], sleeps: number[] = [];
  let pending = '';
  const io = {
    ask: async (prompt: string, secret = false) => {
      asked.push({ prompt, secret });
      assert.ok(answers.length, `unexpected prompt: ${prompt}`);
      return answers.shift()!;
    },
    say: (line: string) => {
      log.push(line);
      const code = /^https:\/\/t\.me\/GekkoFakeBot\?start=([A-Za-z0-9_-]{24})$/.exec(line)?.[1];
      if (code) hooks.issued?.();
      if (code && hooks.link === 'late') pending = code;
      else if (code && hooks.link !== false) f.updates.push(start(12, 12, 'private', code));
    },
    sleep: async (ms: number) => {
      sleeps.push(ms); await hooks.sleep?.(ms);
      if (pending) { f.updates.push(start(12, 12, 'private', pending)); pending = ''; }
    },
  };
  const run = async () => {
    const exit = await f.mod.runSetup(f.options, io);
    const out = log.join('\n');
    assert.ok(!out.includes(TOKEN) && !out.includes(PIN), 'setup output leaks a secret');
    assert.equal(answers.length, 0, 'unused answers');
    return exit;
  };
  return { run, log, asked, sleeps };
}

test('085 S2 setup walks a fresh install: hidden token, own link wait, PIN twice, test message, summary', async t => {
  const f = await fixture(t);
  const w = wizard(f, [TOKEN, PIN, PIN, 's']);
  assert.equal(await w.run(), 0);
  assert.deepEqual(w.asked, [
    { prompt: P_TOKEN, secret: true }, { prompt: P_PIN, secret: true }, { prompt: P_PIN2, secret: true }, { prompt: P_GOT, secret: false },
  ]);
  assert.ok(w.log.includes('Abrí https://t.me/BotFather en Telegram, mandá /newbot y copiá el token que te da.'));
  assert.ok(w.log.includes('Token validado (****1234).'));
  assert.ok(w.log.includes('Chat vinculado.'));
  assert.ok(w.log.includes('PIN guardado.'));
  assert.ok(w.log.includes('Mensaje de prueba enviado.'));
  assert.equal(w.log.at(-1), 'Listo.');
  assert.ok(f.texts().includes('🔔 Prueba de avisos de Gekko.'));
  const status = await f.cli('status');
  assert.equal(status.token, '****1234');
  assert.equal(status.linked.user, 12);
  assert.equal(status.pinConfigured, true);
  const { pin } = JSON.parse(readFileSync(join(f.config, 'telegram-state.json'), 'utf8'));
  assert.equal(scryptSync(PIN, Buffer.from(pin.salt, 'hex'), 32).toString('hex'), pin.hash);
});

test('085 S2 setup resumes: completed steps are skipped and only the test runs', async t => {
  const f = await fixture(t);
  await f.configure(); await f.cli('set-pin', { pin: PIN });
  const d = await f.boot(); await f.link(); await d.stop();
  const before = f.calls.filter(c => c.method === 'getMe').length;
  const w = wizard(f, ['n']);
  assert.equal(await w.run(), 0);
  assert.deepEqual(w.asked, [{ prompt: P_GOT, secret: false }]);
  assert.ok(w.log.includes('[1/4] Bot: ya configurado (****1234).'));
  assert.ok(w.log.includes('[2/4] Vínculo: ya vinculado.'));
  assert.ok(w.log.includes('[3/4] PIN: ya configurado.'));
  assert.ok(w.log.includes('Revisá que el chat vinculado sea el tuyo y que no hayas bloqueado al bot.'));
  assert.equal(f.calls.filter(c => c.method === 'getMe').length, before);
});

test('085 S2 setup re-asks an invalid token with the configure message and validation is not duplicated', async t => {
  const f = await fixture(t);
  f.failNext('getMe');
  const w = wizard(f, [TOKEN, TOKEN, PIN, PIN, 's']);
  assert.equal(await w.run(), 0);
  assert.equal(w.log.filter(l => l === 'No se pudo validar el token con Telegram.').length, 1);
  assert.deepEqual(w.asked.slice(0, 2).map(a => a.prompt), [P_TOKEN, P_TOKEN]);
});

test('085 S2 setup cancels on an empty token and stops after three invalid tokens, leaving state unchanged', async t => {
  const f = await fixture(t);
  const empty = wizard(f, ['']);
  assert.equal(await empty.run(), 1);
  assert.equal(empty.log.at(-1), 'Cancelado.');
  assert.equal(f.calls.filter(c => c.method === 'getMe').length, 0);
  f.fail('getMe');
  const bad = wizard(f, [TOKEN, TOKEN, TOKEN]);
  assert.equal(await bad.run(), 1);
  assert.equal(bad.log.at(-1), 'Demasiados intentos.');
  const status = await f.cli('status');
  assert.equal(status.token, null);
  assert.equal(status.pinConfigured, false);
});

test('085 S2 setup asks the PIN twice, rejects a mismatch and a short PIN with their messages', async t => {
  const f = await fixture(t);
  const w = wizard(f, [TOKEN, PIN, '999999', '12345', '12345', PIN, PIN, 's']);
  assert.equal(await w.run(), 0);
  assert.ok(w.log.includes('Los PIN no coinciden.'));
  assert.ok(w.log.includes('El PIN debe tener al menos 6 dígitos.'));
  const { pin } = JSON.parse(readFileSync(join(f.config, 'telegram-state.json'), 'utf8'));
  assert.equal(scryptSync(PIN, Buffer.from(pin.salt, 'hex'), 32).toString('hex'), pin.hash);
});

test('085 S2 setup without a daemon polls the /start itself while holding the lock that keeps a daemon out', async t => {
  const f = await fixture(t);
  let late = 0;
  const w = wizard(f, [TOKEN, PIN, PIN, 's'], { link: 'late', sleep: async () => {
    if (late++) return;
    await assert.rejects(f.mod.startNotifier({ ...f.options }));
    assert.equal((await f.cli('status')).ok, false);
  } });
  assert.equal(await w.run(), 0);
  assert.equal(late >= 1, true);
  assert.equal(f.calls.filter(c => c.method === 'getUpdates').length >= 2, true);
  assert.equal((await f.cli('status')).linked.user, 12);
});

test('085 S2 setup with a running daemon delegates the link wait to it', async t => {
  const f = await fixture(t);
  await f.boot();
  const w = wizard(f, [TOKEN, PIN, PIN, 's'], { sleep: () => f.tick() });
  assert.equal(await w.run(), 0);
  const status = await f.cli('status');
  assert.equal(status.running, true);
  assert.equal(status.linked.user, 12);
  assert.ok(w.log.includes('Esperando el /start (el daemon está corriendo)…'));
});

test('085 S2 setup reports an expired link and offers a new one', async t => {
  const f = await fixture(t);
  const w = wizard(f, [TOKEN, 'n'], { link: false, sleep: () => f.advance(11 * minute) });
  assert.equal(await w.run(), 1);
  assert.ok(w.log.includes('El link venció sin recibir el /start.'));
  assert.deepEqual(w.asked.at(-1), { prompt: P_RETRY, secret: false });
  assert.equal(w.log.at(-1), 'Cancelado.');
  assert.equal((await f.cli('status')).linked.user, null);
  const saved = JSON.parse(readFileSync(join(f.config, 'telegram-state.json'), 'utf8'));
  assert.equal(saved.code, null, 'cancel after expiry must not retain a stale link code');
});

// Holds the store lock the way another CLI operation would (same abstract name as the notifier).
function holdStore(f: Fixture) {
  const name = `\0gekko-notify-config-${process.getuid!()}-${createHash('sha256').update(realpathSync(f.config)).digest('hex').slice(0, 32)}`;
  const server = createNetServer(c => c.destroy());
  server.listen(name);
  return () => new Promise<void>(done => server.close(() => done()));
}

test('085 S2 setup waits for a briefly busy store lock instead of assuming a daemon', async t => {
  const f = await fixture(t);
  let release: (() => Promise<void>) | undefined, waits = 0;
  const w = wizard(f, [TOKEN, PIN, PIN, 's'], {
    issued: () => { release = holdStore(f); },
    sleep: async ms => { if (ms === 200 && ++waits === 2) await release!(); },
  });
  assert.equal(await w.run(), 0);
  assert.equal(waits, 2);
  assert.ok(!w.log.includes('Esperando el /start (el daemon está corriendo)…'));
  assert.equal((await f.cli('status')).linked.user, 12);
});

test('085 S2 setup gives up on a store lock only after the API-bound operation window', async t => {
  const f = await fixture(t);
  let release: (() => Promise<void>) | undefined;
  t.after(() => release?.());
  const w = wizard(f, [TOKEN], { link: false, issued: () => { release = holdStore(f); } });
  assert.equal(await w.run(), 1);
  assert.equal(w.log.at(-1), 'No se pudo acceder al notificador local.');
  assert.equal(w.sleeps.filter(ms => ms === 200).length, 25);
});

test('085 S2 setup falls back to self-polling when the delegated daemon stops mid-wait', async t => {
  const f = await fixture(t);
  const daemon = await f.boot();
  let stopped = false;
  const w = wizard(f, [TOKEN, PIN, PIN, 's'], { link: 'late', sleep: async () => {
    if (!stopped) { stopped = true; await daemon.stop(); }
  } });
  assert.equal(await w.run(), 0);
  assert.equal(stopped, true);
  assert.ok(w.log.includes('Esperando el /start (el daemon está corriendo)…'));
  assert.equal((await f.cli('status')).running, false);
  assert.equal((await f.cli('status')).linked.user, 12);
  assert.ok(f.calls.some(call => call.method === 'getUpdates'));
  const restarted = await f.mod.startNotifier(f.options);
  await restarted.stop();
});

test('085 S2 setup gives up after three delegated failures and resets the counter after a successful link-status reply', async t => {
  const f = await fixture(t);
  const runtime = join(f.env.XDG_RUNTIME_DIR, 'gekko');
  const socket = join(runtime, 'notify.sock');
  mkdirSync(runtime, { recursive: true, mode: 0o700 });
  let linkStatus = 0;
  const daemon = createNetServer(peer => {
    let request = '';
    peer.setEncoding('utf8');
    peer.on('data', chunk => { request += chunk; });
    peer.once('end', () => {
      const { op } = JSON.parse(request);
      const reply = op === 'status'
        ? { ok: true, token: '****1234', linked: { user: null }, pinConfigured: true, running: true, approvals: 'off' }
        : op === 'link-start'
          ? { ok: true, deepLink: 'https://t.me/GekkoFakeBot?start=abcdefghijklmnopqrstuvwx', expires: f.now() + 10 * minute }
          : op === 'link-status' && ++linkStatus === 3
            ? { ok: true, linked: false }
            : { ok: false };
      peer.end(JSON.stringify(reply) + '\n');
    });
  });
  await new Promise<void>(done => daemon.listen(socket, done));
  chmodSync(socket, 0o600);
  t.after(() => new Promise<void>(done => daemon.close(() => done())));
  const log: string[] = [];
  const exit = await f.mod.runSetup(f.options, {
    ask: async () => { throw new Error('unexpected prompt'); },
    say: line => { log.push(line); },
    sleep: async () => {},
  });
  assert.equal(exit, 1);
  assert.equal(log.at(-1), 'No se pudo acceder al notificador local.');
  assert.equal(linkStatus, 6, 'a successful link-status reply resets the delegated failure counter');
});

test('085 S2 setup releases its self-poll lock when final persistence fails', async t => {
  const f = await fixture(t);
  const state = join(f.config, 'telegram-state.json'), backup = join(f.config, 'telegram-state.backup');
  let failed = false;
  const w = wizard(f, [TOKEN], { link: false, sleep: () => {
    if (failed) return;
    failed = true;
    renameSync(state, backup);
    mkdirSync(state);
    f.advance(11 * minute);
  } });
  assert.equal(await w.run(), 1);
  assert.equal(w.log.at(-1), 'No se pudo acceder al notificador local.');
  rmSync(state, { recursive: true, force: true });
  renameSync(backup, state);
  const daemon = await f.mod.startNotifier(f.options);
  await daemon.stop();
});

test('085 S2 setup turns an unexpected wait failure into a safe exit and clears its pending code', async t => {
  const f = await fixture(t);
  const w = wizard(f, [TOKEN], { link: false, sleep: () => { throw new Error(TOKEN); } });
  assert.equal(await w.run(), 1);
  assert.equal(w.log.at(-1), 'No se pudo acceder al notificador local.');
  const saved = JSON.parse(readFileSync(join(f.config, 'telegram-state.json'), 'utf8'));
  assert.equal(saved.code, null);
  assert.equal(saved.link, null);
});

test('085 S2 setup on a real terminal: no echo once the prompt is shown, Ctrl-D cancels and the terminal is restored', { skip: spawnSync('script', ['--version']).status !== 0 }, async t => {
  const f = await fixture(t);
  mkdirSync(f.env.XDG_RUNTIME_DIR, { recursive: true, mode: 0o700 });
  const child = spawn('script', ['-qec', `${process.execPath} --experimental-strip-types ${NOTIFY_SCRIPT} setup; stty -a`, '/dev/null'],
    { env: { ...f.env, PATH: process.env.PATH }, stdio: ['pipe', 'pipe', 'pipe'] });
  let out = '', typed = false;
  child.stdout.setEncoding('utf8');
  child.stdout.on('data', chunk => {
    out += chunk;
    // Type the secret, then Ctrl-D with a non-empty buffer, right after the prompt is drawn.
    if (!typed && out.includes(P_TOKEN)) { typed = true; child.stdin.write('typed-SECRET-value'); setTimeout(() => child.stdin.write('\u0004'), 100); }
  });
  const code = await new Promise<number | null>(done => {
    const kill = setTimeout(() => child.kill('SIGKILL'), 20_000);
    child.once('close', value => { clearTimeout(kill); done(value); });
  });
  assert.equal(code, 0, out);
  assert.ok(typed, out);
  assert.ok(out.includes('Cancelado.'), out);
  assert.ok(!out.includes('typed-SECRET-value'), 'typed secret was echoed');
  assert.match(out, /(^|[\s;])echo([\s;]|$)/m);
  assert.match(out, /(^|[\s;])icanon([\s;]|$)/m);
});

test('085 S2 setup refuses a non-interactive stdin and points to the --json commands', async t => {
  const f = await fixture(t);
  const child = spawnSync(process.execPath, ['--experimental-strip-types', NOTIFY_SCRIPT, 'setup'], { env: f.env, input: TOKEN + '\n', encoding: 'utf8' });
  assert.equal(child.status, 1);
  assert.equal(child.stderr, '');
  assert.equal(child.stdout, 'El asistente necesita una terminal interactiva. Para scripts usá configure y set-pin con --json.\n');
  assert.equal(statSync(join(f.config), { throwIfNoEntry: false }), undefined);
});

test('S3 probeNotifier reports a busy daemon (socket accepts, no reply yet) as running', async t => {
  const f = await fixture(t);
  const dir = join(f.env.XDG_RUNTIME_DIR, 'gekko');
  mkdirSync(dir, { recursive: true, mode: 0o700 });
  const path = join(dir, 'notify.sock');
  const busy = createNetServer(() => { /* accepts and never answers, like a daemon inside a Telegram call */ });
  await new Promise<void>(done => busy.listen(path, () => done()));
  t.after(() => new Promise<void>(done => busy.close(() => done())));
  const { chmodSync } = await import('node:fs');
  chmodSync(path, 0o600);
  assert.deepEqual(await f.mod.probeNotifier(f.env), { configured: false, running: true });
});

test('S1 nextStep treats a missing (legacy) state field as not done', async t => {
  const f = await fixture(t);
  await f.configure();
  const d = await f.boot(); await f.link(); await d.stop();
  const path = join(f.config, 'telegram-state.json');
  const state = JSON.parse(readFileSync(path, 'utf8'));
  delete state.pin;
  writeFileSync(path, JSON.stringify(state), { mode: 0o600 });
  assert.equal((await f.cli('status')).nextStep?.step, 'pin');
});
