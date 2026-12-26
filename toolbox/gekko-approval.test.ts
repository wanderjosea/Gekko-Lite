import assert from 'node:assert/strict';
import { scryptSync } from 'node:crypto';
import { test } from 'node:test';
import { ApprovalAuthenticator, isEligible, isLinkedPrivate, pinKey, verifyPin } from './gekko-approval.ts';
import type { ApprovalDialog, ApprovalState, ApprovalStore, CallbackIdentity } from './gekko-approval.ts';

const PIN = '012345';
const BAD_PIN = '123456';
const salt = Buffer.from('00112233445566778899aabbccddeeff', 'hex');
// Independent fixture producer: the notifier hex-encodes the salt and 32-byte scrypt result.
const storedPin = { salt: salt.toString('hex'), hash: scryptSync(PIN, salt, 32).toString('hex') };
const link = { user: 42, private: 42 };
const operator: CallbackIdentity = { user: 42, chat: 42, chatType: 'private' };
const dialog: ApprovalDialog = {
  launch: 'launch-one', id: 'dialog-one', technique: 'password', expires: 2000,
  exec: 'toolbox', kind: 'technique', decision: 'ask',
};
const button = (data: string) => ({ kind: 'callback' as const, data });
const fail = <R extends string>(reason: R) => ({ ok: false, reason });

function fixture() {
  let now = 1000;
  let state: ApprovalState = { link, pin: storedPin, pinFailures: 0, revoked: false };
  const writes: number[] = [];
  const store: ApprovalStore = {
    read: () => structuredClone(state),
    setPinFailures: failures => { writes.push(failures); state = { ...state, pinFailures: failures }; },
  };
  const restart = () => new ApprovalAuthenticator(store, () => now);
  const auth = restart();
  return {
    auth, restart, writes, time: (value: number) => { now = value; },
    change: (update: Partial<ApprovalState>) => { state = { ...state, ...update }; },
  };
}
type Auth = ReturnType<typeof fixture>['auth'];

function issue(auth: Auth, current = dialog): string {
  const result = auth.issue(current);
  assert.equal(result.ok, true);
  if (!result.ok) throw new Error('request was not issued');
  assert.match(result.requestId, /^[\w-]+$/);
  return result.requestId;
}

function enter(auth: Auth, requestId: string, digits: string, current = dialog) {
  for (const [i, digit] of Array.from(digits).entries()) {
    assert.deepEqual(auth.handle(requestId, operator, current, button(`digit:${digit}`)),
      { ok: true, action: 'editing', length: i + 1 });
  }
  return auth.handle(requestId, operator, current, button('confirm'));
}

function resolved(answer: 'approve' | 'reject', current = dialog) {
  const { launch, id, technique, expires } = current;
  return { ok: true, action: 'resolved', answer, request: { launch, id, technique, expires } };
}

test('T2c (1): keypad accepts single digit callbacks and delete, never typed text', () => {
  const f = fixture();
  const id = issue(f.auth);
  assert.deepEqual(f.auth.handle(id, operator, dialog, { kind: 'text', data: PIN }), fail('invalid_input'));
  assert.deepEqual(f.auth.handle(id, operator, dialog, { kind: 'text', data: 'digit:0' }), fail('invalid_input'));
  assert.deepEqual(f.auth.handle(id, operator, dialog, button('digit:01')), fail('invalid_input'));
  assert.deepEqual(f.auth.handle(id, operator, dialog, button('digit:0')),
    { ok: true, action: 'editing', length: 1 });
  assert.deepEqual(f.auth.handle(id, operator, dialog, button('delete')),
    { ok: true, action: 'editing', length: 0 });
  assert.deepEqual(enter(f.auth, id, PIN), resolved('approve'));
  assert.deepEqual(f.writes, []);
});

test('T2c (1): short PIN cannot resolve; cancelling clears only the keypad', () => {
  const f = fixture();
  const id = issue(f.auth);
  assert.deepEqual(enter(f.auth, id, PIN.slice(0, 5)), fail('pin_too_short'));
  assert.deepEqual(f.auth.handle(id, operator, dialog, button('cancel')), { ok: true, action: 'cancelled' });
  assert.deepEqual(f.auth.handle(id, operator, dialog, button('confirm')), fail('pin_too_short'));
  assert.deepEqual(enter(f.auth, id, PIN), resolved('approve'));
  assert.deepEqual(f.writes, []);
});

test('T2c (1): keypad uses the notifier’s 256-digit input bound', () => {
  assert.deepEqual(pinKey('0'.repeat(255), button('digit:1')),
    { action: 'editing', digits: '0'.repeat(255) + '1' });
  assert.deepEqual(pinKey('0'.repeat(256), button('digit:1')), fail('pin_too_long'));
});

test('T2c (2): compares a notifier-compatible salted hash, rejecting wrong PINs and invalid records', () => {
  assert.equal(verifyPin(PIN, storedPin), true);
  assert.equal(verifyPin(BAD_PIN, storedPin), false);
  assert.equal(verifyPin(`${PIN}\n`, storedPin), false);
  assert.equal(verifyPin(PIN, { ...storedPin, hash: storedPin.hash + '\n' }), false);
  assert.equal(verifyPin(PIN, { ...storedPin, hash: storedPin.hash.slice(0, 62) }), false);
  assert.equal(verifyPin(PIN, { ...storedPin, salt: 'not-hex' }), false);
  assert.equal(verifyPin(PIN, null), false);
});

test('T2c (3): consecutive failures lock on the third, persist across instances, and need explicit reactivation', () => {
  const f = fixture();
  const id = issue(f.auth);
  assert.deepEqual(enter(f.auth, id, BAD_PIN), { ...fail('wrong_pin'), failures: 1 });
  assert.deepEqual(f.auth.handle(id, operator, dialog, button('confirm')), fail('pin_too_short'));
  assert.deepEqual(enter(f.auth, id, BAD_PIN), { ...fail('wrong_pin'), failures: 2 });
  assert.deepEqual(enter(f.auth, id, BAD_PIN), { ...fail('locked'), failures: 3 });
  assert.deepEqual(f.auth.handle(id, operator, dialog, button('reject')), fail('locked'));
  const replacement = f.restart();
  assert.deepEqual(replacement.issue(dialog), fail('locked'));
  assert.deepEqual(f.writes, [1, 2, 3]);
  replacement.reactivate();
  assert.deepEqual(enter(replacement, issue(replacement), PIN), resolved('approve'));
  assert.deepEqual(f.writes, [1, 2, 3, 0]);
});

test('T2c (3): a correct PIN before lock resets the consecutive failure streak', () => {
  const f = fixture();
  const id = issue(f.auth);
  assert.deepEqual(enter(f.auth, id, BAD_PIN), { ...fail('wrong_pin'), failures: 1 });
  assert.deepEqual(enter(f.auth, id, PIN), resolved('approve'));
  const next = { ...dialog, id: 'next' };
  assert.deepEqual(enter(f.auth, issue(f.auth, next), BAD_PIN, next), { ...fail('wrong_pin'), failures: 1 });
  assert.deepEqual(f.writes, [1, 0, 1]);
});

test('T2c (4): an opaque request resolves once; an unknown id has a different reason', () => {
  const f = fixture();
  const id = issue(f.auth);
  assert.deepEqual(f.auth.handle('unknown', operator, dialog, button('reject')), fail('unknown'));
  assert.deepEqual(f.auth.issue(dialog), fail('already_issued'));
  assert.deepEqual(f.auth.handle(id, operator, dialog, button('reject')), resolved('reject'));
  assert.deepEqual(f.auth.handle(id, operator, dialog, button('reject')), fail('repeated'));
  assert.deepEqual(f.auth.issue(dialog), fail('already_issued'));
  assert.deepEqual(f.writes, []);
});

test('T2c (4): changed launch, dialog, technique or deadline is stale; the deadline itself is expired', () => {
  const f = fixture();
  const id = issue(f.auth);
  for (const current of [null, { ...dialog, launch: 'restarted' }, { ...dialog, id: 'another-dialog' },
    { ...dialog, technique: 'account' }, { ...dialog, expires: dialog.expires + 1 }]) {
    assert.deepEqual(f.auth.handle(id, operator, current, button('reject')), fail('stale'));
  }
  f.time(dialog.expires - 1);
  assert.deepEqual(f.auth.handle(id, operator, dialog, button('digit:0')),
    { ok: true, action: 'editing', length: 1 });
  f.time(dialog.expires);
  assert.deepEqual(f.auth.handle(id, operator, dialog, button('reject')), fail('expired'));
  assert.deepEqual(f.auth.issue({ ...dialog, id: 'expired' }), fail('expired'));
  assert.deepEqual(f.writes, []);
});

test('T2c (4): a resolution on another surface gives exactly «ya resuelto»', () => {
  const f = fixture();
  const id = issue(f.auth);
  assert.equal(f.auth.resolveElsewhere('other-launch', dialog.id), false);
  assert.equal(f.auth.resolveElsewhere(dialog.launch, dialog.id), true);
  assert.deepEqual(f.auth.handle(id, operator, null, button('reject')),
    { ...fail('resolved_elsewhere'), message: 'ya resuelto' });
  assert.deepEqual(f.writes, []);
});

test('T2c (5): requires the linked user and linked private chat; relinking cannot transfer a request', () => {
  const f = fixture();
  const id = issue(f.auth);
  assert.equal(isLinkedPrivate(link, operator), true);
  assert.equal(isLinkedPrivate(null, operator), false);
  for (const actor of [{ ...operator, user: 99 }, { ...operator, chat: 99 },
    { ...operator, chatType: 'group' }, { ...operator, chatType: 'supergroup' }]) {
    assert.deepEqual(f.auth.handle(id, actor, dialog, button('reject')), fail('identity'));
  }
  f.change({ link: { user: 99, private: 99 } });
  assert.deepEqual(f.auth.handle(id, { user: 99, chat: 99, chatType: 'private' }, dialog, button('reject')), fail('identity'));
  f.change({ link });
  assert.deepEqual(f.auth.handle(id, operator, dialog, button('reject')), resolved('reject'));
  assert.deepEqual(f.writes, []);
});

test('T2c (6): only allowlisted technique dialogs in toolbox currently marked ask are eligible', () => {
  const f = fixture();
  const id = issue(f.auth);
  assert.equal(isEligible(dialog), true);
  const excluded = [{ ...dialog, exec: 'os' }, { ...dialog, decision: 'blocked' },
    { ...dialog, decision: 'allowed' },
    ...['scope', 'mode', 'exec', 'vpn', 'egress'].map(kind => ({ ...dialog, kind })),
    ...['scope', 'mode', 'exec', 'vpn', 'egress', 'destructive', 'unknown'].map(technique => ({ ...dialog, technique }))];
  for (const candidate of excluded) {
    assert.equal(isEligible(candidate), false);
    assert.deepEqual(f.auth.issue(candidate), fail('ineligible'));
  }
  assert.deepEqual(f.auth.handle(id, operator, { ...dialog, decision: 'blocked' }, button('reject')), fail('ineligible'));
  assert.deepEqual(f.auth.handle(id, operator, dialog, button('reject')), resolved('reject'));
  assert.deepEqual(f.writes, []);
});

test('revoked approvals are not issued or resolved by T2c', () => {
  const f = fixture();
  const id = issue(f.auth);
  f.change({ revoked: true });
  assert.deepEqual(f.auth.issue(dialog), fail('revoked'));
  assert.deepEqual(f.auth.handle(id, operator, dialog, button('reject')), fail('revoked'));
  assert.deepEqual(f.writes, []);
});

test('a store that cannot record a failure fails closed, even for the right PIN afterwards (review R4-001)', () => {
  const state: ApprovalState = { link, pin: storedPin, pinFailures: 0, revoked: false };
  const store: ApprovalStore = { read: () => structuredClone(state), setPinFailures: () => { throw new Error('ENOSPC'); } };
  const auth = new ApprovalAuthenticator(store, () => 1000);
  const first = issue(auth);
  assert.deepEqual(enter(auth, first, BAD_PIN), fail('locked'));
  const second = issue(auth, { ...dialog, id: 'dialog-two' });
  assert.deepEqual(auth.handle(second, operator, { ...dialog, id: 'dialog-two' }, button('digit:1')), fail('locked'));
});

test('expired requests are pruned an hour after expiry; a live repeated id is still «repeated»', () => {
  const f = fixture();
  const id = issue(f.auth);
  assert.equal(enter(f.auth, id, PIN).ok, true);
  assert.deepEqual(f.auth.handle(id, operator, dialog, button('digit:1')), fail('repeated'));
  f.time(dialog.expires + 60 * 60_000 + 1);
  issue(f.auth, { ...dialog, id: 'later', expires: dialog.expires + 2 * 60 * 60_000 });
  assert.deepEqual(f.auth.handle(id, operator, dialog, button('digit:1')), fail('unknown'));
});
