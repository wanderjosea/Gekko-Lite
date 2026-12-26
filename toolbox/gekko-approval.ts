/** Authentication only. The caller supplies trusted dialog and identity metadata,
 *  and the guard still owns the actual decision and cross-surface arbitration. */
import { randomUUID, scryptSync, timingSafeEqual } from 'node:crypto';
import { POLICY_TECHNIQUES } from './gekko-panel.ts';

const MIN_PIN = 6;
const MAX_PIN = 256; // Same input bound as gekko-notify.ts set-pin.
const MAX_FAILURES = 3;
const PRUNE_AFTER_MS = 60 * 60_000;
const TECHNIQUES = new Set<string>(POLICY_TECHNIQUES.map(({ key }) => key));

type PinHash = { salt: string; hash: string };
type LinkedIdentity = { user: number; private: number };
type RequestBinding = { launch: string; id: string; technique: string; expires: number };
export type ApprovalDialog = RequestBinding & { exec: string; kind: string; decision: string };
export type CallbackIdentity = { user: number; chat: number; chatType: string };
export type ApprovalState = {
  link: LinkedIdentity | null;
  pin: PinHash | null;
  pinFailures: number;
  revoked: boolean;
};
export type ApprovalStore = {
  read(): ApprovalState;
  /** Synchronously persist through the owner's existing state writer, or throw. */
  setPinFailures(failures: number): void;
};

type Failure<R extends string> = { ok: false; reason: R };
const fail = <R extends string>(reason: R): Failure<R> => ({ ok: false, reason });
type KeyStep = { action: 'editing'; digits: string } | { action: 'cancel' | 'confirm' | 'reject' } |
  Failure<'invalid_input' | 'pin_too_short' | 'pin_too_long'>;

export function pinKey(digits: string, input: unknown): KeyStep {
  if (!input || typeof input !== 'object' || !('kind' in input) || input.kind !== 'callback' ||
      !('data' in input) || typeof input.data !== 'string') return fail('invalid_input');
  const { data } = input;
  if (data === 'delete') return { action: 'editing', digits: digits.slice(0, -1) };
  if (data === 'cancel' || data === 'reject') return { action: data };
  if (data === 'confirm') return digits.length < MIN_PIN ? fail('pin_too_short') : { action: 'confirm' };
  if (data.length !== 7 || !/^digit:[0-9]$/.test(data)) return fail('invalid_input');
  if (digits.length >= MAX_PIN) return fail('pin_too_long');
  return { action: 'editing', digits: digits + data[6] };
}

export function verifyPin(digits: string, pin: PinHash | null): boolean {
  if (!pin || digits.length < MIN_PIN || digits.length > MAX_PIN || /[^0-9]/.test(digits) ||
      typeof pin.salt !== 'string' || pin.salt.length !== 32 || /[^0-9a-f]/i.test(pin.salt) ||
      typeof pin.hash !== 'string' || pin.hash.length !== 64 || /[^0-9a-f]/i.test(pin.hash)) return false;
  const expected = Buffer.from(pin.hash, 'hex');
  const actual = scryptSync(digits, Buffer.from(pin.salt, 'hex'), expected.length);
  return timingSafeEqual(actual, expected);
}

function validLink(link: LinkedIdentity | null): link is LinkedIdentity {
  return !!link && Number.isSafeInteger(link.user) && link.user > 0 &&
    Number.isSafeInteger(link.private) && link.private > 0;
}

export function isLinkedPrivate(link: LinkedIdentity | null, actor: CallbackIdentity): boolean {
  return validLink(link) && actor.chatType === 'private' && actor.user === link.user && actor.chat === link.private;
}

export function isEligible(dialog: ApprovalDialog): boolean {
  return dialog.exec === 'toolbox' && dialog.kind === 'technique' && dialog.decision === 'ask' &&
    TECHNIQUES.has(dialog.technique) && typeof dialog.launch === 'string' && dialog.launch.length > 0 &&
    typeof dialog.id === 'string' && dialog.id.length > 0 && Number.isSafeInteger(dialog.expires);
}

type Request = {
  binding: RequestBinding;
  link: LinkedIdentity;
  digits: string;
  status: 'pending' | 'used' | 'elsewhere';
};
const dialogKey = (launch: string, id: string) => JSON.stringify([launch, id]);
const lockActive = (failures: number) => !Number.isSafeInteger(failures) || failures < 0 || failures >= MAX_FAILURES;

/** One instance owns callback state; only the failure streak needs to survive restarts. */
export class ApprovalAuthenticator {
  readonly #store: ApprovalStore;
  readonly #now: () => number;
  readonly #requests = new Map<string, Request>();
  readonly #byDialog = new Map<string, Request>();
  #storeBroken = false; // set when a failure could not be recorded: fail closed (review R4-001)

  constructor(store: ApprovalStore, now: () => number) {
    this.#store = store;
    this.#now = now;
  }

  issue(dialog: ApprovalDialog) {
    this.#prune();
    if (!isEligible(dialog)) return fail('ineligible');
    if (this.#expired(dialog.expires)) return fail('expired');
    const { link, pinFailures, revoked } = this.#store.read();
    if (revoked) return fail('revoked');
    if (lockActive(pinFailures)) return fail('locked');
    if (!validLink(link)) return fail('identity');
    const { launch, id, technique, expires } = dialog;
    const key = dialogKey(launch, id);
    if (this.#byDialog.has(key)) return fail('already_issued');
    const requestId = randomUUID();
    const request: Request = { binding: { launch, id, technique, expires }, link: { ...link }, digits: '', status: 'pending' };
    this.#requests.set(requestId, request);
    this.#byDialog.set(key, request);
    return { ok: true as const, requestId };
  }

  /** `current` comes from the guard, never from the callback. */
  handle(requestId: string, actor: CallbackIdentity, current: ApprovalDialog | null, input: unknown) {
    const { link, pin, pinFailures, revoked } = this.#store.read();
    if (!isLinkedPrivate(link, actor)) return fail('identity');
    const request = this.#requests.get(requestId);
    if (!request) return fail('unknown');
    if (!isLinkedPrivate(request.link, actor)) return fail('identity');
    if (request.status === 'elsewhere') return { ...fail('resolved_elsewhere'), message: 'ya resuelto' };
    if (request.status === 'used') return fail('repeated');
    const { launch, id, technique, expires } = request.binding;
    if (this.#expired(expires)) return fail('expired');
    if (!current || current.launch !== launch || current.id !== id || current.technique !== technique ||
        current.expires !== expires) return fail('stale');
    if (!isEligible(current)) return fail('ineligible');
    if (revoked) return fail('revoked');
    if (lockActive(pinFailures) || this.#storeBroken) return fail('locked');

    const step = pinKey(request.digits, input);
    if ('ok' in step) return step;
    if (step.action === 'editing') {
      request.digits = step.digits;
      return { ok: true as const, action: 'editing' as const, length: step.digits.length };
    }
    if (step.action === 'cancel') {
      request.digits = '';
      return { ok: true as const, action: 'cancelled' as const };
    }
    if (step.action === 'reject') return this.#consume(request, 'reject');
    if (!pin) return fail('pin_unavailable');

    // Keep verification, fail-count update, and consumption in the same turn so
    // neither a second callback nor another instance in this process races them.
    const verified = verifyPin(request.digits, pin);
    if (this.#expired(expires)) return fail('expired');
    request.digits = '';
    if (!verified) {
      const failures = pinFailures + 1;
      // Review R4-001: if the failure cannot be recorded, fail closed for this instance from now on,
      // so a broken store can never allow unbounded PIN guessing (even the right PIN is refused after this).
      try { this.#store.setPinFailures(failures); } catch { this.#storeBroken = true; return fail('locked'); }
      return { ...fail(failures >= MAX_FAILURES ? 'locked' : 'wrong_pin'), failures };
    }
    if (pinFailures !== 0) { try { this.#store.setPinFailures(0); } catch { /* streak stays counted: safe side */ } }
    return this.#consume(request, 'approve');
  }

  /** Forget requests whose dialog expired more than an hour ago, so a long-lived daemon does not grow forever. */
  #prune(): void {
    for (const [requestId, request] of this.#requests) {
      if (this.#expired(request.binding.expires + PRUNE_AFTER_MS)) {
        this.#requests.delete(requestId);
        const key = dialogKey(request.binding.launch, request.binding.id);
        if (this.#byDialog.get(key) === request) this.#byDialog.delete(key); // never drop a newer live request
      }
    }
  }

  /** Report a resolution already committed by another surface. */
  resolveElsewhere(launch: string, id: string): boolean {
    const request = this.#byDialog.get(dialogKey(launch, id));
    if (!request || request.status !== 'pending') return false;
    request.status = 'elsewhere';
    request.digits = '';
    return true;
  }

  /** Local administrative operation; never wire this to callback data. */
  reactivate(): void {
    this.#store.setPinFailures(0);
  }

  #expired(expires: number): boolean {
    const now = this.#now();
    return !Number.isFinite(now) || now >= expires;
  }

  #consume(request: Request, answer: 'approve' | 'reject') {
    request.status = 'used';
    request.digits = '';
    return { ok: true as const, action: 'resolved' as const, answer, request: { ...request.binding } };
  }
}
