// Spec 084 / T5. Host notifier; Telegram approval only answers an existing guard dialog.
import { createHash, randomBytes, randomUUID, scrypt } from 'node:crypto';
import { appendFileSync, chmodSync, closeSync, constants, fstatSync, fsyncSync, lstatSync, mkdirSync, openSync, readFileSync, realpathSync, renameSync, unlinkSync, writeFileSync } from 'node:fs';
import { spawn } from 'node:child_process';
import { createConnection, createServer, type Server, type Socket } from 'node:net';
import { homedir } from 'node:os';
import { basename, dirname, isAbsolute, join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { promisify } from 'node:util';
import { ApprovalAuthenticator, isEligible, isLinkedPrivate } from './gekko-approval.ts';
import type { ApprovalDialog, CallbackIdentity } from './gekko-approval.ts';
import { ALWAYS_CONFIRM, POLICY_TECHNIQUES } from './gekko-panel.ts';
import { canonicalWorkspaceRoot, readRegularFile, readTelegramEnabled, scopeEntries, workspaceDir } from './gekko-workspace.ts';
import { makeSendApproval } from './gekko-approval-client.ts';

const MIN = 60_000;
export const T_QUIETO = 15 * MIN, T_RECORDATORIO = 30 * MIN;
const GROUP = MIN, BOARD = 10_000, LINK = 10 * MIN, DRAIN = 2 * MIN, RETRY = 24 * 60 * MIN;
const MAX_APPROVAL_MINUTES = 24 * 60;
const FRAME = 32_768, API_TIMEOUT = 5_000, CLI_TIMEOUT = 30_000, EMIT_TIMEOUT = 100;
const SETUP_LOCK_RETRY = 200, SETUP_LOCK_WAIT = API_TIMEOUT;
const MESSAGES = {
  dialog: '🟡 El guard pide tu aprobación',
  needs_decision: '🔵 El agente necesita una decisión tuya',
  exhausted: '⚪ El agente se detuvo: probó todo lo que tenía y no puede seguir',
  done: '🟢 El agente dice que terminó',
  idle: '⚪ Pi está quieto hace 15 min sin decir por qué',
  pi_exit: '🔴 Pi terminó inesperadamente',
  supervisor_down: '🔴 El supervisor se cayó',
  vpn_down: '🔴 La VPN del workspace se cayó',
  resolved: '✅ resuelto',
};
type Kind = keyof typeof MESSAGES;
type Phase = Kind | 'busy';
const PHASES: Record<Phase, string> = {
  busy: 'ocupado', dialog: 'esperando aprobación', needs_decision: 'esperando decisión', exhausted: 'sin salida',
  done: 'terminado', idle: 'quieto', pi_exit: 'Pi salió', supervisor_down: 'supervisor caído', vpn_down: 'VPN caída', resolved: 'ocupado',
};
const PRIORITY = new Set<Kind>(['dialog', 'resolved', 'pi_exit', 'supervisor_down', 'vpn_down']);
const TECHNIQUES = new Set<string>([...POLICY_TECHNIQUES.map(t => t.key), ...ALWAYS_CONFIRM]);
const OPS = new Set(['status', 'configure', 'link-start', 'link-status', 'test', 'set-pin', 'revoke', 'reactivate']);
const ID = /^[a-zA-Z0-9_-]{1,128}$/;
const LABEL = /^[\p{L}\p{N}][\p{L}\p{N} _-]{0,31}$/u;
const TOKEN = /^\d{1,20}:[A-Za-z0-9_-]{12,128}$/;
const BOT = /^[A-Za-z0-9_]{5,32}$/;
const TIME = /^([01]\d|2[0-3]):[0-5]\d$/;
const SECRET_OPS = new Set(['configure', 'set-pin']);
const SETUP_COMMAND = 'node toolbox/gekko-notify.ts setup';
const ONBOARDING_STEPS = [
  { step: 'token', hint: `Configurá el token con: ${SETUP_COMMAND}` },
  { step: 'link', hint: `Vinculá Telegram con: ${SETUP_COMMAND}` },
  { step: 'pin', hint: `Configurá el PIN con: ${SETUP_COMMAND}` },
] as const;

export type NotifyEvent = { type: 'event'; launch: string; ws: string; kind: Kind; root?: string; id?: string; resolves?: string; dialog?: { id: string; technique?: string; duration?: number; exec?: 'os' | 'toolbox' }; note?: string };
export type LaunchObservation = { launch: string; ws: string; busy: boolean; exec?: 'os' | 'toolbox' };
export type TelegramClient = (token: string, method: string, args: Record<string, unknown>) => Promise<unknown>;
export type ApprovalAnswer = { prompt: string; answer: boolean; scope: 'call' | 'technique'; technique: string; user: number; ws: string };
export type ApprovalReply = { ok: boolean; reason?: string };
export type Options = { env?: NodeJS.ProcessEnv; api?: TelegramClient; now?: () => number; automatic?: boolean; launches?: () => readonly LaunchObservation[]; onDrained?: () => void; sendApproval?: (launch: string, answer: ApprovalAnswer) => Promise<ApprovalReply> };
type RecordValue = Record<string, any>;
type Reply = { ok: boolean; [key: string]: unknown };
type Chat = { user: number; private: number; group?: number; topics: boolean };
type Settings = { token: string | null; bot: string | null; events: Kind[]; detail: Record<string, boolean>; labels: Record<string, string>; silence: { from: string; to: string } | null };
type Notice = { event: NotifyEvent; key: string; at: number; next: number; tries: number; reminder?: boolean; inFlight?: boolean };
type Line = { key: string; ws: string; text: string };
type Post = { chat: number; thread?: number; id: number; at: number; lines: Line[] };
type Launch = { ws: string; root?: string; phase: Phase; idleSince?: number; key?: string };
type ApprovalRecord = { requestId: string; key: string; event: NotifyEvent; dialog: ApprovalDialog; chat: number; text: string; message?: number; keypad: boolean; scope?: 'call' | 'technique'; resolved: boolean; keypadTokens?: Map<string, string>; attemptedKeypadTokens?: Map<string, string>; lastDigitLayout?: string; pinInput?: string };
type KeypadRender = { markup: { inline_keyboard: { text: string; callback_data: string }[][] }; tokens: Map<string, string>; layout: string };
type State = {
  link: Chat | null; code: { hash: string; expires: number; group?: number; topics?: boolean; user?: number } | null;
  pin: { salt: string; hash: string } | null; pinFailures: number; revoked: boolean;
  offset: number; queue: Notice[]; seen: Record<string, number>; resolved: Record<string, number>;
  pending: Record<string, { event: NotifyEvent; at: number; reminded?: boolean }>; posts: Record<string, Post[]>; recent: Record<string, Post>;
  topics: Record<string, number | null>; labels: Record<string, string>; muted: Record<string, number>;
  board: { id: number; pinned: boolean; text: string } | null; boardAt: number | null; boardCreating: boolean;
  degraded: boolean; fallbackNotice: boolean;
  launches: Record<string, Launch>; lastDelivery: number | null; down: boolean; missed: number; resumeAt: number;
};
const defaults = (): Settings => ({ token: null, bot: null, events: Object.keys(MESSAGES) as Kind[], detail: {}, labels: {}, silence: null });
const initial = (): State => ({ link: null, code: null, pin: null, pinFailures: 0, revoked: false, offset: 0,
  queue: [], seen: {}, resolved: {}, pending: {}, posts: {}, recent: {}, topics: {}, labels: {}, muted: {},
  board: null, boardAt: null, boardCreating: false, degraded: false, fallbackNotice: false,
  launches: {}, lastDelivery: null, down: false, missed: 0, resumeAt: 0 });
const object = (input: unknown): input is RecordValue => !!input && typeof input === 'object' && !Array.isArray(input);
const string = (v: unknown, re: RegExp): v is string => typeof v === 'string' && re.test(v);
const number = (v: unknown): v is number => Number.isSafeInteger(v);
const slot = (id: string) => `:${id}`;
const digest = (str: string) => createHash('sha256').update(str).digest('hex');
const err = (field: string, reason: string, message: string): Reply => ({ ok: false, errors: [{ field, reason, message }] });
const ok = (fields = {}): Reply => ({ ok: true, ...fields });
const time = (ms: number) => new Date(ms).toTimeString().slice(0, 5);
const codeOf = (e: unknown) => object(e) ? e.code : undefined;

// Text from a model is not trusted, even with detail enabled. Free text cannot be
// declassified by removing IPs and paths: use only these fixed operational notes.
const NOTES = ['Revisar opciones', 'Esperando al operador', 'Listo para revisión', 'Review options', 'Waiting for operator', 'Ready for review'];
export function safeStatusNote(note: unknown): string | undefined {
  if (typeof note !== 'string') return;
  const candidate = note.slice(0, 200).replace(/[\p{Cc}\p{Cf}]/gu, '').trim().replace(/\s+/g, ' ');
  return NOTES.find(value => value.toLowerCase() === candidate.toLowerCase());
}

function parseEvent(input: unknown): NotifyEvent | undefined {
  if (!object(input) || input.type !== 'event' || !string(input.launch, ID) || !string(input.ws, ID) ||
      typeof input.kind !== 'string' || !Object.hasOwn(MESSAGES, input.kind)) return;
  const { launch, ws, kind } = input;
  // Socket clients name a daemon-owned filesystem boundary: relative roots would
  // resolve in the daemon's detached cwd, not in the emitter's workspace.
  const root = input.root === undefined ? undefined : typeof input.root === 'string' && isAbsolute(input.root)
    ? canonicalWorkspaceRoot(input.root) : undefined;
  if (input.root !== undefined && !root) return;
  const result: NotifyEvent = { type: 'event', launch, ws, kind, ...(root ? { root } : {}) };
  if (input.id !== undefined) {
    if (!string(input.id, ID)) return;
    result.id = input.id;
  }
  if (kind === 'resolved' && input.resolves !== undefined) {
    if (!string(input.resolves, ID)) return;
    result.resolves = input.resolves;
  }
  if ((kind === 'dialog' || kind === 'resolved') && object(input.dialog) && string(input.dialog.id, ID)) {
    result.dialog = { id: input.dialog.id };
    if (TECHNIQUES.has(input.dialog.technique)) result.dialog.technique = input.dialog.technique;
    if (Number.isSafeInteger(input.dialog.duration) && input.dialog.duration > 0 && input.dialog.duration <= MAX_APPROVAL_MINUTES)
      result.dialog.duration = input.dialog.duration;
    if (input.dialog.exec === 'toolbox' || input.dialog.exec === 'os') result.dialog.exec = input.dialog.exec;
  }
  if (kind === 'dialog' && !result.dialog) return;
  if (kind === 'needs_decision' || kind === 'exhausted' || kind === 'done') {
    const note = safeStatusNote(input.note);
    if (note) result.note = note;
  }
  return result;
}
function eventKey(event: NotifyEvent) {
  return JSON.stringify([event.ws, event.launch, event.dialog ? 'dialog' : 'event', event.dialog?.id ?? event.id]);
}

function locations(env: NodeJS.ProcessEnv) {
  const config = join(env.XDG_CONFIG_HOME || join(env.HOME || homedir(), '.config'), 'gekko');
  // Never silently fall back to a shared /tmp socket.
  const runtime = env.XDG_RUNTIME_DIR && isAbsolute(env.XDG_RUNTIME_DIR) ? join(env.XDG_RUNTIME_DIR, 'gekko') : null;
  return { config, prefs: join(config, 'telegram.env'), state: join(config, 'telegram-state.json'), runtime, socket: runtime && join(runtime, 'notify.sock') };
}
function labelMatchesScope(root: string, ws: string, label: string) {
  const dir = workspaceDir(root, ws);
  const stat = lstatSync(dir, { throwIfNoEntry: false });
  if (!stat) return false;
  if (!stat.isDirectory()) throw new Error('unsafe workspace directory');
  const scope = readRegularFile(join(dir, 'scope.txt'));
  const wanted = label.trim().toLowerCase(); // hostnames are case-insensitive (review R1-001)
  return scope !== null && scopeEntries(scope).some((entry) => entry.toLowerCase() === wanted);
}
function owned(stat: ReturnType<typeof lstatSync>) { return stat.uid === process.getuid?.(); }
function secureDir(path: string, privateDir: boolean) {
  mkdirSync(path, { recursive: true, mode: 0o700 });
  const stat = lstatSync(path);
  if (!stat.isDirectory() || !owned(stat) || (stat.mode & (privateDir ? 0o077 : 0o022))) throw new Error('unsafe directory');
}
function readPrivate<T>(path: string, empty: () => T): T {
  let fd: number;
  try { fd = openSync(path, constants.O_RDONLY | constants.O_NOFOLLOW | constants.O_NONBLOCK); }
  catch (e) { if (codeOf(e) === 'ENOENT') return empty(); throw e; }
  try {
    const stat = fstatSync(fd);
    if (!stat.isFile() || !owned(stat) || (stat.mode & 0o777) !== 0o600) throw new Error('unsafe file');
    return JSON.parse(readFileSync(fd, 'utf8')) as T;
  } finally { closeSync(fd); }
}
function save(path: string, serialized: string) {
  const tmp = join(dirname(path), `.${basename(path)}.${randomBytes(12).toString('hex')}`);
  const fd = openSync(tmp, 'wx', 0o600);
  try {
    try { writeFileSync(fd, serialized + '\n'); fsyncSync(fd); } finally { closeSync(fd); }
    renameSync(tmp, path);
  } catch (e) { try { unlinkSync(tmp); } catch { /* original error */ } throw e; }
}

class ApiFailure extends Error {
  status: number; retryAfter: number; missing: boolean; unchanged: boolean;
  constructor(status: number, retryAfter: number, description: string) {
    super('Telegram request failed');
    this.status = status; this.retryAfter = retryAfter;
    this.missing = /message to edit not found|message to pin not found|message thread not found/i.test(description);
    this.unchanged = /message is not modified/i.test(description);
  }
}
const telegram: TelegramClient = async (token, method, args) => {
  const response = await fetch(`https://api.telegram.org/bot${token}/${method}`, {
    method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify(args),
    signal: AbortSignal.timeout(API_TIMEOUT), redirect: 'error',
  });
  const result = await response.json();
  if (!response.ok || result.ok !== true) throw new ApiFailure(result.error_code ?? response.status,
    (Number(result.parameters?.retry_after) || 0) * 1000, String(result.description ?? ''));
  return result.result;
};

class Notifier {
  options: Options; paths: ReturnType<typeof locations>; config: Settings; state: State;
  now: () => number; api: TelegramClient; env: NodeJS.ProcessEnv; lastState?: string;
  private approvals: ApprovalAuthenticator;
  private approvalByRequest = new Map<string, ApprovalRecord>();
  private approvalByDialog = new Map<string, ApprovalRecord>();
  private keypadActions = new Map<string, { record: ApprovalRecord; action: string; tokens: Map<string, string> }>();
  // Only the current launch sync can attest to a live launch's execution mode.
  private osLaunches = new Set<string>();
  private root?: string;
  constructor(options: Options) {
    this.options = options;
    this.env = options.env ?? process.env;
    this.paths = locations(this.env);
    this.root = canonicalWorkspaceRoot(this.env.GEKKO_WS_ROOT || fileURLToPath(new URL('..', import.meta.url)));
    secureDir(this.paths.config, false);
    this.config = readPrivate(this.paths.prefs, defaults);
    this.state = readPrivate(this.paths.state, initial);
    this.now = options.now ?? Date.now;
    this.api = options.api ?? telegram;
    this.approvals = new ApprovalAuthenticator({
      read: () => ({ link: this.state.link && { user: this.state.link.user, private: this.state.link.private }, pin: this.state.pin,
        pinFailures: this.state.pinFailures, revoked: this.state.revoked }),
      setPinFailures: failures => { this.state.pinFailures = failures; this.persist(); },
    }, this.now);
    this.pruneTombstones(this.now());
    // Telegram has no idempotency key or lookup for a lost sendMessage result.
    // After a crash, prefer an audited omission over a possible duplicate send.
    for (const n of this.state.queue.slice()) if (n.inFlight && n.event.kind !== 'resolved') this.drop(n, 'delivery_uncertain');
    if (this.state.boardCreating) this.degraded();
  }
  persist() {
    const serialized = JSON.stringify(this.state);
    if (serialized === this.lastState) return;
    save(this.paths.state, serialized); this.lastState = serialized;
  }
  audit(action: string, kind?: string, workspace?: string, fields: Record<string, unknown> = {}) {
    if (!this.env.GEKKO_AUDIT) return;
    try { appendFileSync(this.env.GEKKO_AUDIT, JSON.stringify({ channel: 'telegram', action, kind, workspace, ...fields, time: this.now() }) + '\n', { mode: 0o600 }); }
    catch { /* An unavailable audit sink must not stop the launcher. */ }
  }
  call(method: string, args: Record<string, unknown> = {}) {
    if (!this.config.token) throw new Error('unconfigured');
    return this.api(this.config.token, method, args);
  }
  label(ws: string) {
    const key = slot(ws);
    this.state.labels[key] ??= `ws${Object.keys(this.state.labels).length + 1}`;
    return (Object.hasOwn(this.config.labels, ws) && this.config.labels[ws]) || this.state.labels[key];
  }
  chat() { return this.state.link?.group ?? this.state.link?.private; }
  chats() {
    const link = this.state.link;
    return { private: link?.private ?? null, ...(link?.group !== undefined ? { group: link.group } : {}), topics: link?.topics ?? false };
  }
  async operation(op: string, input: unknown, running: boolean): Promise<Reply> {
    const s = this.state;
    switch (op) {
      case 'status': {
        const approvals = s.revoked ? 'revoked' : s.pinFailures >= 3 ? 'locked' : this.options.sendApproval && s.pin ? 'on' : 'off';
        const { token, events, detail, labels, silence } = this.config;
        const completed = [Boolean(token), Boolean(s.link), Boolean(s.pin)];
        const nextStep = ONBOARDING_STEPS.find((_, index) => !completed[index]) ?? null;
        return ok({ running, linked: { user: s.link?.user ?? null, ...this.chats() }, approvals,
          ...(approvals === 'off' && !this.options.sendApproval ? { approvalsReason: 'not_wired' } : {}), lastDelivery: s.lastDelivery,
          queued: s.queue.length, down: s.down, osWarning: this.osLaunches.size > 0,
          token: token ? `****${token.slice(-4)}` : null, events, detail, labels, silence, pinConfigured: s.pin !== null, nextStep });
      }
      case 'link-status': return ok({ linked: !!s.link, user: s.link?.user ?? null, chats: this.chats() });
      case 'configure': return this.configure(input);
      case 'link-start': {
        if (!this.config.bot) return err('token', 'required', 'Configurá el bot primero.');
        const code = randomBytes(18).toString('base64url');
        const expires = this.now() + LINK;
        s.code = { hash: digest(code), expires };
        this.persist();
        return ok({ code, expires, deepLink: `https://t.me/${this.config.bot}?start=${code}` });
      }
      case 'test':
        if (this.chat() === undefined) return err('linked', 'required', 'Vinculá un chat primero.');
        try {
          await this.send(this.chat()!, '🔔 Prueba de avisos de Gekko.');
          s.lastDelivery = this.now(); this.persist(); this.audit('sent', 'test');
          return ok();
        } catch { return err('delivery', 'unavailable', 'No se pudo enviar el aviso de prueba.'); }
      case 'set-pin': {
        if (!object(input) || !string(input.pin, /^\d{6,256}$/) || Object.keys(input).length !== 1)
          return err('pin', 'invalid', 'El PIN debe tener al menos 6 dígitos.');
        const salt = randomBytes(16);
        const hash = (await promisify(scrypt)(input.pin, salt, 32) as Buffer).toString('hex');
        s.pin = { salt: salt.toString('hex'), hash }; this.persist();
        return ok();
      }
      case 'revoke': await this.revoke(); return ok();
      case 'reactivate': s.revoked = false; this.approvals.reactivate(); this.persist(); this.audit('reactivated'); return ok();
      default: return usage();
    }
  }
  async configure(input: unknown): Promise<Reply> {
    if (!object(input) || Object.keys(input).some(k => !['token', 'events', 'detail', 'labels', 'silence'].includes(k)))
      return err('stdin', 'invalid', 'Se esperaba un objeto de configuración.');
    const next = { ...this.config };
    if ('events' in input) {
      if (!Array.isArray(input.events) || input.events.some(e => typeof e !== 'string' || !Object.hasOwn(MESSAGES, e)))
        return err('events', 'invalid', 'Tipos de evento inválidos.');
      next.events = [...new Set<Kind>(input.events)];
    }
    for (const field of ['detail', 'labels'] as const) if (field in input) {
      const invalid = () => err(field, 'invalid', 'Configuración de workspace inválida.');
      if (!object(input[field])) return invalid();
      const entries = Object.entries(input[field]);
      if (entries.some(([k, v]) => !ID.test(k) || typeof v !== (field === 'detail' ? 'boolean' : 'string'))) return invalid();
      if (field === 'labels') {
        const root = this.env.GEKKO_WS_ROOT || fileURLToPath(new URL('..', import.meta.url));
        if (entries.some(([ws, label]) => labelMatchesScope(root, ws, label)))
          return err('labels', 'labels.matches_scope', 'La etiqueta no puede coincidir con un objetivo del scope.');
        if (entries.some(([, label]) => !LABEL.test(label))) return invalid();
      }
      Object.assign(next, { [field]: input[field] });
    }
    if ('silence' in input) {
      if (input.silence !== null && (!object(input.silence) || !string(input.silence.from, TIME) || !string(input.silence.to, TIME) || Object.keys(input.silence).length !== 2))
        return err('silence', 'invalid', 'Usá horas locales HH:MM de inicio y fin.');
      next.silence = input.silence;
    }
    if ('token' in input) {
      try {
        if (!string(input.token, TOKEN)) throw new Error();
        const me = await this.api(input.token, 'getMe', {});
        if (!object(me) || !string(me.username, BOT)) throw new Error();
        next.token = input.token; next.bot = me.username;
      } catch { return err('token', 'invalid', 'No se pudo validar el token con Telegram.'); }
    }
    if (next.token !== this.config.token) {
      this.state.link = null; this.state.code = null; this.state.offset = 0;
      this.resetDestination();
      // Do not pair a newly saved token with a previous bot's recipient after a crash.
      this.persist();
    }
    save(this.paths.prefs, JSON.stringify(next));
    this.config = next; this.persist();
    return ok();
  }
  resetDestination() {
    Object.assign(this.state, { posts: {}, recent: {}, topics: {}, board: null, boardAt: null, boardCreating: false,
      degraded: false, fallbackNotice: false, lastDelivery: null, down: false, missed: 0, resumeAt: 0 });
  }
  async revoke(user?: number) {
    this.state.revoked = true;
    const pending = [...this.approvalByRequest.values()].filter(record => !record.resolved);
    for (const record of pending) this.resolveApproval(record.event.launch, record.event.dialog!.id);
    this.persist();
    if (pending.length) for (const record of pending) this.audit('revoked', 'dialog', record.event.ws,
      { ...(user === undefined ? {} : { user }), technique: record.dialog.technique, scope: record.scope ?? 'call', duration: record.event.dialog!.duration });
    else this.audit('revoked', undefined, undefined, user === undefined ? {} : { user });
    for (const record of pending) await this.showResolved(record);
  }
  enabled(event: NotifyEvent) {
    const root = event.root ?? this.root;
    return root !== undefined && readTelegramEnabled(root, event.ws);
  }
  deliveredResolution(event: NotifyEvent) {
    if (event.kind !== 'resolved') return false;
    let key = eventKey(event);
    if (!event.dialog) {
      const matches = Object.entries(this.state.pending).filter(([, p]) => p.event.kind === 'needs_decision' &&
        p.event.ws === event.ws && p.event.launch === event.launch && (!event.resolves || p.event.id === event.resolves));
      if (matches.length !== 1) return false;
      key = matches[0][0];
    }
    return (this.state.posts[key]?.length ?? 0) > 0 || this.approvalByDialog.has(key);
  }
  accept(event: NotifyEvent) {
    const s = this.state, at = this.now(), launch = slot(event.launch);
    const live = s.launches[launch];
    if (live && live.ws !== event.ws) return false;
    event.id ??= randomUUID();
    let key = eventKey(event);
    if (event.kind === 'resolved') {
      if (!event.dialog) {
        if (s.seen[key] !== undefined) return true;
        s.seen[key] = at;
        // Legacy senders can omit the reference when there is only one open decision.
        const matches = Object.entries(s.pending).filter(([, p]) => p.event.kind === 'needs_decision' &&
          p.event.ws === event.ws && p.event.launch === event.launch && (!event.resolves || p.event.id === event.resolves));
        if (matches.length !== 1) { this.persist(); return true; }
        key = matches[0][0];
      }
      if (s.resolved[key] !== undefined) return true;
      s.resolved[key] = at;
      delete s.pending[key];
      if (event.dialog) this.resolveApproval(event.launch, event.dialog.id);
      for (const queued of s.queue.filter(q => q.key === key)) this.drop(queued, 'dialog_resolved');
      if (live && (live.key === key || (!live.key && event.dialog && live.phase === 'dialog')))
        s.launches[launch] = { ws: event.ws, ...(event.root ? { root: event.root } : {}), phase: 'busy' };
      s.queue.push({ event, key, at, next: at, tries: 0 });
    } else {
      if (s.seen[key] !== undefined || s.resolved[key] !== undefined || s.pending[key]) return true;
      s.seen[key] = at;
      this.label(event.ws);
      if (event.kind === 'pi_exit') {
        this.osLaunches.delete(launch);
        delete s.launches[launch];
        for (const pending of Object.values(s.pending).filter(p => p.event.dialog && p.event.launch === event.launch)) {
          const resolved = { ...pending.event, kind: 'resolved' as const };
          this.accept(resolved);
        }
      } else if (event.kind !== 'vpn_down' && event.kind !== 'supervisor_down') {
        s.launches[launch] = { ws: event.ws, ...(event.root ? { root: event.root } : {}), phase: event.kind, key };
      }
      // Detail is not persisted if it was not opted in at admission.
      if (!Object.hasOwn(this.config.detail, event.ws) || !this.config.detail[event.ws]) delete event.note;
      if (this.config.events.includes(event.kind)) {
        s.queue.push({ event, key, at, next: at, tries: 0 });
        if (event.kind === 'dialog' || event.kind === 'needs_decision') s.pending[key] = { event, at };
      }
    }
    this.persist();
    return true;
  }
  sync(observations: readonly LaunchObservation[]) {
    const active = new Set<string>();
    const s = this.state;
    this.osLaunches.clear();
    for (const { launch, ws, busy, exec } of observations) {
      if (!ID.test(launch) || !ID.test(ws) || typeof busy !== 'boolean') continue;
      const key = slot(launch);
      active.add(key);
      const live = s.launches[key] ??= { ws, phase: 'busy' };
      if (live.ws !== ws) continue;
      if (exec !== 'toolbox') this.osLaunches.add(key); // unknown execution warns too: fail safe (review R3-001)
      this.label(ws);
      if (busy) {
        live.phase = 'busy'; delete live.idleSince; delete live.key;
      } else if (live.phase === 'busy') {
        live.idleSince ??= this.now();
        if (this.now() - live.idleSince >= T_QUIETO) this.accept({ type: 'event', launch, ws, kind: 'idle' });
      }
    }
    for (const key of Object.keys(s.launches)) if (!active.has(key)) {
      delete s.launches[key];
      for (const pending of Object.values(s.pending).filter(p => p.event.dialog && slot(p.event.launch) === key)) this.accept({ ...pending.event, kind: 'resolved' });
    }
    this.persist();
  }
  text(notice: Notice) {
    const { event } = notice;
    const label = this.label(event.ws);
    if (event.kind === 'resolved') return `✅ [${label}] resuelto a las ${time(notice.at)}`;
    const note = Object.hasOwn(this.config.detail, event.ws) && this.config.detail[event.ws] && event.note;
    const technique = event.dialog?.technique;
    const message = technique ? `${MESSAGES[event.kind]} (técnica: ${technique})` : MESSAGES[event.kind];
    const split = message.indexOf(' ');
    return `${message.slice(0, split)} [${label}] ${notice.reminder ? 'Recordatorio: ' : ''}${message.slice(split + 1)}. ${time(notice.at)}. Resolvelo en la TUI.${note ? ` ${note}` : ''}`;
  }
  quiet(ws: string) {
    if ((this.state.muted[slot(ws)] ?? 0) > this.now()) return true;
    const silence = this.config.silence;
    if (!silence || silence.from === silence.to) return false;
    const now = time(this.now());
    return silence.from < silence.to ? silence.from <= now && now < silence.to : silence.from <= now || now < silence.to;
  }
  async send(chat: number, text: string, thread?: number, extra: Record<string, unknown> = {}) {
    const result = await this.call('sendMessage', { chat_id: chat, text, link_preview_options: { is_disabled: true }, ...(thread !== undefined ? { message_thread_id: thread } : {}), ...extra });
    if (!object(result) || !number(result.message_id)) throw new Error('missing message ID');
    return result.message_id;
  }
  async edit(chat: number, id: number, text: string, extra: Record<string, unknown> = {}) {
    try { await this.call('editMessageText', { chat_id: chat, message_id: id, text, link_preview_options: { is_disabled: true }, ...extra }); }
    catch (e) { if (!(e instanceof ApiFailure && e.unchanged)) throw e; }
  }
  degraded() {
    if (this.state.degraded) return;
    this.state.degraded = true; this.state.fallbackNotice = true; this.persist();
    this.audit('fallback');
  }
  async reportFallback() {
    const chat = this.chat();
    if (chat === undefined || !this.state.fallbackNotice || this.state.down || this.state.resumeAt > this.now()) return;
    this.state.fallbackNotice = false; this.persist();
    try { await this.send(chat, 'ℹ️ No se pudieron usar todos los temas o el tablero fijado. Los avisos siguen activos.'); this.audit('sent', 'fallback'); }
    catch { /* do not delay notices with a diagnostic */ }
  }
  async thread(ws: string) {
    const s = this.state, key = slot(ws);
    if (!s.link?.topics) return undefined;
    if (!Object.hasOwn(s.topics, key)) {
      // Reserve before calling Telegram; a lost response must not make a second topic.
      s.topics[key] = null; this.persist();
      try {
        const topic = await this.call('createForumTopic', { chat_id: s.link.group, name: this.label(ws) });
        if (!object(topic) || !number(topic.message_thread_id)) throw new Error('missing topic ID');
        s.topics[key] = topic.message_thread_id;
      } catch (e) {
        if (e instanceof ApiFailure && (e.status === 429 || e.status >= 500)) { delete s.topics[key]; this.persist(); throw e; }
        this.degraded();
      }
      this.persist();
    }
    return s.topics[key] ?? undefined;
  }
  async delivery(notice: Notice, chat: number) {
    const s = this.state, { event, key } = notice;
    if (!this.enabled(event) && !(event.kind === 'resolved' && this.deliveredResolution(event))) { this.drop(notice, 'deactivated'); return; }
    if (event.kind === 'dialog' && this.approvalDialog(event) && this.options.sendApproval && s.pin && !s.revoked && s.pinFailures < 3) {
      await this.deliverApproval(notice, chat);
      return;
    }
    const line = { key, ws: event.ws, text: this.text(notice) };
    if (event.kind === 'resolved') {
      const approval = event.dialog && [...this.approvalByRequest.values()].find(record =>
        record.event.launch === event.launch && record.event.dialog?.id === event.dialog!.id);
      if (approval) await this.showResolved(approval);
      const posts = s.posts[key] ?? [];
      for (const saved of posts) {
        const route = `${saved.chat}:${saved.thread ?? ''}`;
        const recent: Post | undefined = s.recent[route];
        const post = recent?.id === saved.id ? recent : saved;
        const lines = post.lines.map(l => l.key === key ? line : l);
        try { await this.edit(post.chat, post.id, lines.map(l => l.text).join('\n')); }
        catch (e) { if (!(e instanceof ApiFailure && e.missing)) throw e; this.audit('notice_missing', event.kind, event.ws); }
        post.lines = lines; this.remember(post);
        s.lastDelivery = this.now(); this.audit('sent', 'resolved', event.ws);
      }
      delete s.posts[key];
      return;
    }
    let thread = await this.thread(event.ws);
    if (s.resolved[key] !== undefined) return;
    let route = `${chat}:${thread ?? ''}`;
    const post: Post | undefined = s.recent[route];
    const groupable = !PRIORITY.has(event.kind) && !notice.reminder;
    if (groupable && post && this.now() - post.at < GROUP) {
      const lines = [...post.lines, line];
      const text = lines.map(l => l.text).join('\n');
      if (text.length <= 4000) {
        try {
          await this.edit(chat, post.id, text);
          post.lines = lines; this.remember(post); this.delivered(notice);
          return;
        } catch (e) { if (!(e instanceof ApiFailure && e.missing)) throw e; delete s.recent[route]; }
      }
    }
    let id: number;
    try { id = await this.send(chat, line.text, thread); }
    catch (e) {
      if (thread === undefined || !(e instanceof ApiFailure && e.missing)) throw e;
      s.topics[slot(event.ws)] = null; this.persist(); this.degraded();
      if (s.resolved[key] !== undefined) return;
      thread = undefined; route = `${chat}:`; id = await this.send(chat, line.text);
    }
    const fresh = { chat, thread, id, at: this.now(), lines: [line] };
    if (groupable) s.recent[route] = fresh;
    this.remember(fresh); this.delivered(notice);
  }
  remember(post: Post) {
    for (const line of post.lines) {
      const posts = this.state.posts[line.key] ??= [];
      const index = posts.findIndex(p => p.chat === post.chat && p.id === post.id);
      if (index === -1) posts.push(post); else posts[index] = post;
    }
  }
  delivered(n: Notice) { this.state.lastDelivery = this.now(); this.audit('sent', n.event.kind, n.event.ws); }
  drop(n: Notice, reason: string) { this.state.queue = this.state.queue.filter(q => q !== n); this.audit(reason, n.event.kind, n.event.ws); }
  pruneTombstones(at: number) {
    const s = this.state;
    for (const marks of [s.seen, s.resolved]) {
      for (const [key, time] of Object.entries(marks)) if (at - time >= RETRY) delete marks[key];
    }
    for (const [key, p] of Object.entries(s.pending)) {
      if (p.event.kind === 'needs_decision' && at - p.at >= RETRY) delete s.pending[key];
    }
  }
  async flush(deadline = Infinity) {
    const s = this.state, at = this.now();
    this.pruneTombstones(at);
    for (const record of this.approvalByRequest.values()) if (!record.resolved && at >= record.dialog.expires) {
      this.resolveApproval(record.event.launch, record.event.dialog!.id);
      await this.showResolved(record);
    }
    for (const [key, p] of Object.entries(s.pending)) if (p.event.dialog && !p.reminded && at - p.at >= T_RECORDATORIO) {
      if (!this.enabled(p.event)) continue;
      if (s.posts[key]?.length) {
        p.reminded = true;
        s.queue.push({ event: p.event, key, at, next: at, tries: 0, reminder: true });
      } else if (at - p.at >= RETRY) p.reminded = true;
    }
    const chat = this.chat();
    const due = s.queue.slice().sort((a, b) => Number(PRIORITY.has(b.event.kind)) - Number(PRIORITY.has(a.event.kind)) || a.at - b.at);
    for (const n of due) {
      if (Date.now() >= deadline) break;
      if (!s.queue.includes(n)) continue;
      if (!this.enabled(n.event) && !(n.event.kind === 'resolved' && this.deliveredResolution(n.event))) { this.drop(n, 'deactivated'); continue; }
      if (at - n.at >= RETRY) { this.drop(n, 'retry_expired'); continue; }
      if (n.event.kind !== 'resolved' && s.resolved[n.key] !== undefined) { this.drop(n, 'dialog_resolved'); continue; }
      if (n.event.kind !== 'resolved' && (!this.config.events.includes(n.event.kind) || this.quiet(n.event.ws))) { this.drop(n, 'suppressed'); continue; }
      if (chat === undefined || n.next > at || s.resumeAt > at) continue;
      try {
        n.inFlight = true; this.persist();
        await this.delivery(n, chat);
        s.queue = s.queue.filter(q => q !== n); this.persist();
      } catch (e) {
        if (!s.queue.includes(n)) continue;
        delete n.inFlight;
        if (n.tries++ === 0) s.missed++;
        s.down = true;
        const delay = e instanceof ApiFailure ? e.retryAfter : 0;
        n.next = Math.min(n.at + RETRY, this.now() + Math.max(delay, 1000 * 2 ** Math.min(n.tries - 1, 16)));
        // Pause all API sends on an explicit rate limit, not just this notice.
        if (delay) s.resumeAt = this.now() + Math.min(delay, RETRY);
        this.persist();
      }
    }
    if (Date.now() < deadline && s.down && !s.queue.some(q => q.tries > 0) && chat !== undefined && s.resumeAt <= at) {
      try {
        await this.send(chat, `ℹ️ Avisos restablecidos. Avisos afectados durante el corte: ${s.missed}.`);
        s.lastDelivery = this.now(); s.down = false; s.missed = 0; this.audit('sent', 'recovery');
      } catch { s.resumeAt = this.now() + MIN; }
    }
    for (const [key, posts] of Object.entries(s.posts)) {
      if (!s.pending[key] && !s.queue.some(q => q.key === key) && posts.every(p => at - p.at >= RETRY)) delete s.posts[key];
    }
    for (const [key, post] of Object.entries(s.recent)) if (at - post.at >= GROUP) delete s.recent[key];
    this.persist();
  }
  boardLaunches() {
    return Object.values(this.state.launches).filter(l => this.enabled({ type: 'event', launch: 'board', ws: l.ws, kind: 'done', ...(l.root ? { root: l.root } : {}) }));
  }
  boardText() {
    const rows = this.boardLaunches().map(l => `[${this.label(l.ws)}] ${PHASES[l.phase]}`);
    return `📌 Tablero de Gekko\n${rows.join('\n').slice(0, 3900) || 'Sin lanzamientos activos.'}\nÚltimo envío: ${this.state.lastDelivery === null ? '—' : time(this.state.lastDelivery)}`;
  }
  async board() {
    const s = this.state, chat = this.chat(), at = this.now();
    if (chat === undefined || s.down || s.resumeAt > at || s.boardCreating || (this.boardLaunches().length === 0 && !s.board) ||
        (s.boardAt !== null && at - s.boardAt < BOARD)) return;
    const text = this.boardText();
    if (s.board?.text === text) return;
    s.boardAt = at; this.persist();
    try {
      if (s.board) {
        try { await this.edit(chat, s.board.id, text); s.board.text = text; this.audit('sent', 'board'); return; }
        catch (e) { if (!(e instanceof ApiFailure && e.missing)) throw e; s.board = null; this.persist(); }
      }
      s.boardCreating = true; this.persist();
      s.board = { id: await this.send(chat, text), pinned: false, text };
      s.boardCreating = false; this.persist(); this.audit('sent', 'board');
      try { await this.call('pinChatMessage', { chat_id: chat, message_id: s.board.id, disable_notification: true }); s.board.pinned = true; }
      catch { this.degraded(); }
    } catch (e) {
      s.boardCreating = false;
      if (e instanceof ApiFailure && e.retryAfter) s.resumeAt = at + Math.min(e.retryAfter, RETRY);
    } finally { this.persist(); }
  }
  approvalDialog(event: NotifyEvent): ApprovalDialog | null {
    const d = event.dialog;
    if (!d?.technique || !d.duration || !d.exec) return null;
    const expires = this.now() + RETRY;
    if (!Number.isSafeInteger(expires)) return null;
    const dialog = { launch: event.launch, id: d.id, technique: d.technique, expires, exec: d.exec, kind: 'technique', decision: 'ask' };
    return isEligible(dialog) ? dialog : null;
  }
  approvalText(event: NotifyEvent) {
    const minutes = event.dialog!.duration!;
    const duration = `${minutes} min`;
    return `🟡 [${this.label(event.ws)}] Pedido de aprobación\nTécnica: ${event.dialog!.technique}\nDuración: ${duration}`;
  }
  buttons(requestId: string, duration: number) {
    return { inline_keyboard: [[{ text: 'Aprobar esta llamada', callback_data: `${requestId}:call` }],
      [{ text: `Aprobar técnica ${duration} min`, callback_data: `${requestId}:technique` }],
      [{ text: 'Rechazar', callback_data: `${requestId}:reject` }]] };
  }
  opaqueCallback() {
    return [...randomBytes(24)].map(value => String.fromCharCode(97 + value % 26)).join('');
  }
  clearKeypad(record: ApprovalRecord) {
    for (const tokens of [record.keypadTokens, record.attemptedKeypadTokens])
      for (const token of tokens?.keys() ?? []) this.keypadActions.delete(token);
    record.keypadTokens = undefined;
    record.attemptedKeypadTokens = undefined;
  }
  keypad(record: ApprovalRecord): KeypadRender {
    const digits = [...'0123456789'];
    for (let i = digits.length - 1; i > 0; i--) {
      const j = randomBytes(1)[0] % (i + 1);
      [digits[i], digits[j]] = [digits[j], digits[i]];
    }
    let layout = digits.join('');
    if (layout === record.lastDigitLayout) {
      digits.push(digits.shift()!);
      layout = digits.join('');
    }
    const tokens = new Map<string, string>();
    const tokenFor = (action: string) => {
      let token: string;
      do token = this.opaqueCallback(); while (this.keypadActions.has(token) || tokens.has(token));
      tokens.set(token, action);
      return token;
    };
    const digit = (value: string) => ({ text: value, callback_data: tokenFor(`digit:${value}`) });
    const markup = { inline_keyboard: [digits.slice(0, 3), digits.slice(3, 6), digits.slice(6, 9)].map(row => row.map(digit)).concat([
      [digit(digits[9]), { text: '⌫', callback_data: tokenFor('delete') }],
      [{ text: 'Cancelar', callback_data: tokenFor('cancel') }, { text: 'Confirmar', callback_data: tokenFor('confirm') }],
    ]) };
    return { markup, tokens, layout };
  }
  registerKeypad(record: ApprovalRecord, tokens: Map<string, string>) {
    for (const [token, action] of tokens) this.keypadActions.set(token, { record, action, tokens });
  }
  dropKeypad(tokens?: Map<string, string>) {
    for (const token of tokens?.keys() ?? []) this.keypadActions.delete(token);
  }
  retainAttemptedKeypad(record: ApprovalRecord, rendered: KeypadRender) {
    this.dropKeypad(record.attemptedKeypadTokens);
    record.attemptedKeypadTokens = rendered.tokens;
    this.registerKeypad(record, rendered.tokens);
  }
  installKeypad(record: ApprovalRecord, rendered: KeypadRender) {
    this.clearKeypad(record);
    record.lastDigitLayout = rendered.layout;
    record.keypadTokens = rendered.tokens;
    this.registerKeypad(record, rendered.tokens);
  }
  promoteKeypad(record: ApprovalRecord, tokens: Map<string, string>) {
    if (tokens !== record.attemptedKeypadTokens) return;
    this.dropKeypad(record.keypadTokens);
    record.keypadTokens = tokens;
    record.attemptedKeypadTokens = undefined;
  }
  async editKeypad(record: ApprovalRecord, text: string) {
    const rendered = this.keypad(record);
    try { await this.edit(record.chat, record.message!, text, { reply_markup: rendered.markup }); }
    catch (error) {
      // Telegram can reject an edit after applying it. Keep the keypad known to be
      // displayed plus only the latest possibly-applied attempt.
      this.retainAttemptedKeypad(record, rendered);
      throw error;
    }
    this.installKeypad(record, rendered);
  }
  restorePinInput(record: ApprovalRecord, actor: CallbackIdentity, digits: string) {
    for (const digit of digits) this.approvals.handle(record.requestId, actor, record.dialog, { kind: 'callback', data: `digit:${digit}` });
  }
  rollbackPinEdit(record: ApprovalRecord, actor: CallbackIdentity, action: string, previous: string, resultLength: number) {
    if (resultLength === previous.length) return;
    if (action.startsWith('digit:')) this.approvals.handle(record.requestId, actor, record.dialog, { kind: 'callback', data: 'delete' });
    else if (action === 'delete' && previous.length > 0) this.restorePinInput(record, actor, previous.slice(-1));
  }
  async deliverApproval(notice: Notice, destination: number) {
    const { event, key } = notice;
    let record = this.approvalByDialog.get(key);
    if (!record) {
      const dialog = this.approvalDialog(event)!;
      const issued = this.approvals.issue(dialog);
      if (!issued.ok) { await this.send(destination, this.text(notice), await this.thread(event.ws)); this.delivered(notice); return; }
      record = { requestId: issued.requestId, key, event, dialog, chat: this.state.link!.private, text: this.approvalText(event), keypad: false, resolved: false };
      this.approvalByDialog.set(key, record); this.approvalByRequest.set(record.requestId, record);
    }
    if (record.message === undefined) record.message = await this.send(record.chat, record.text, undefined,
      { reply_markup: this.buttons(record.requestId, event.dialog!.duration!) });
    if (destination !== record.chat) await this.send(destination, `🟡 [${this.label(event.ws)}] pedido de aprobación enviado por privado`, await this.thread(event.ws));
    this.delivered(notice);
  }
  resolveApproval(launch: string, id: string) {
    this.approvals.resolveElsewhere(launch, id);
    for (const record of this.approvalByRequest.values()) if (record.event.launch === launch && record.event.dialog?.id === id) record.resolved = true;
  }
  retireApproval(record: ApprovalRecord) {
    this.clearKeypad(record);
    this.approvalByRequest.delete(record.requestId);
    if (this.approvalByDialog.get(record.key) === record) this.approvalByDialog.delete(record.key);
  }
  async showResolved(record: ApprovalRecord) {
    try {
      if (record.message !== undefined) await this.edit(record.chat, record.message, `${record.text}\n\nya resuelto`, { reply_markup: { inline_keyboard: [] } });
    } catch { /* A missing old Telegram message is already resolved locally. */ }
    finally { this.retireApproval(record); }
  }
  async answerCallback(id: string, text?: string) {
    try { await this.call('answerCallbackQuery', { callback_query_id: id, ...(text ? { text } : {}) }); } catch { /* acknowledgement is best effort */ }
  }
  async deleteApproval(record: ApprovalRecord) {
    if (record.message === undefined) return;
    try { await this.call('deleteMessage', { chat_id: record.chat, message_id: record.message }); } catch { /* already deleted */ }
  }
  async callback(update: RecordValue) {
    const query = update.callback_query;
    if (!object(query) || typeof query.id !== 'string') return;
    let answer: string | undefined;
    try {
      const from = query.from, message = query.message;
      if (!object(from) || !number(from.id) || !object(message) || !number(message.message_id) || !object(message.chat) ||
          !number(message.chat.id) || typeof message.chat.type !== 'string' || typeof query.data !== 'string') return;
      const opaque = this.keypadActions.get(query.data);
      const split = query.data.indexOf(':');
      const requestId = opaque?.record.requestId ?? (split < 1 ? '' : query.data.slice(0, split));
      const action = opaque?.action ?? (split < 1 ? '' : query.data.slice(split + 1));
      const record = opaque?.record ?? this.approvalByRequest.get(requestId);
      const actor: CallbackIdentity = { user: from.id, chat: message.chat.id, chatType: message.chat.type };
      if (!record) { if (split >= 1) answer = 'ya resuelto'; return; }
      if (!isLinkedPrivate(this.state.link && { user: this.state.link.user, private: this.state.link.private }, actor)) return;
      if (record.message !== message.message_id || record.resolved) { answer = 'ya resuelto'; return; }
      if (!opaque && action !== 'call' && action !== 'technique' && action !== 'reject') return;
      if (opaque) this.promoteKeypad(record, opaque.tokens);
      if (action === 'call' || action === 'technique') {
        this.approvals.handle(requestId, actor, record.dialog, { kind: 'callback', data: 'cancel' });
        record.scope = action;
        record.keypad = true;
        record.pinInput = '';
        try { await this.editKeypad(record, `${record.text}\n\nPIN:`); }
        catch { answer = 'No se pudo actualizar. Probá de nuevo.'; }
        return;
      }
      if (action === 'reject') record.scope = 'call';
      const result = this.approvals.handle(requestId, actor, record.dialog, { kind: 'callback', data: action });
      if (!result.ok) {
        if (result.reason === 'wrong_pin') {
          record.pinInput = '';
          try { await this.editKeypad(record, `${record.text}\n\nPIN incorrecto`); }
          catch { answer = 'No se pudo actualizar. Probá de nuevo.'; }
        } else if (result.reason === 'locked') {
          const pending = [...this.approvalByRequest.values()].filter(item => !item.resolved);
          for (const item of pending) item.resolved = true;
          this.audit('locked', 'dialog', record.event.ws, { user: actor.user, technique: record.dialog.technique,
            scope: record.scope ?? 'call', duration: record.event.dialog!.duration });
          await this.deleteApproval(record);
          this.retireApproval(record);
          for (const item of pending) if (item !== record) await this.showResolved(item);
          await this.send(record.chat, '🔒 La aprobación por Telegram quedó bloqueada. Revisá el bloqueo en la terminal antes de usar reactivate --json.');
        } else if (['unknown', 'repeated', 'stale', 'expired', 'resolved_elsewhere'].includes(result.reason)) answer = 'ya resuelto';
        return;
      }
      if (result.action === 'editing') {
        const previous = record.pinInput ?? '';
        const next = action.startsWith('digit:') ? previous + action.slice(6) : action === 'delete' ? previous.slice(0, -1) : previous;
        try {
          await this.editKeypad(record, `${record.text}\n\nPIN: ${'•'.repeat(result.length)}`);
          record.pinInput = next;
        } catch {
          this.rollbackPinEdit(record, actor, action, previous, result.length);
          answer = 'No se pudo actualizar. Probá la misma tecla de nuevo.';
        }
        return;
      }
      if (result.action === 'cancelled') {
        const previous = record.pinInput ?? '';
        try {
          await this.edit(record.chat, record.message!, record.text, { reply_markup: this.buttons(requestId, record.event.dialog!.duration!) });
          record.keypad = false; record.scope = undefined; record.pinInput = '';
          this.clearKeypad(record);
        } catch {
          this.restorePinInput(record, actor, previous);
          answer = 'No se pudo actualizar. Probá de nuevo.';
        }
        return;
      }
      const approved = result.answer === 'approve';
      let outcome: ApprovalReply;
      try { outcome = await this.options.sendApproval!(record.event.launch, { prompt: record.dialog.id, answer: approved,
        scope: record.scope ?? 'call', technique: record.dialog.technique, user: actor.user, ws: record.event.ws }); }
      catch { outcome = { ok: false, reason: 'unavailable' }; }
      record.resolved = true;
      const metadata = { user: actor.user, technique: record.dialog.technique, scope: record.scope ?? 'call', duration: record.event.dialog!.duration };
      if (outcome.ok) this.audit(approved ? 'approved' : 'rejected', 'dialog', record.event.ws, metadata);
      else {
        const reason = ['resolved', 'mismatch', 'ineligible', 'timeout', 'closed'].includes(outcome.reason ?? '') ? outcome.reason! : 'unavailable';
        this.audit('approval_failed', 'dialog', record.event.ws, { ...metadata, reason });
        if (reason === 'resolved') { answer = 'ya resuelto'; await this.showResolved(record); return; }
        await this.deleteApproval(record);
        this.retireApproval(record);
        const uncertain = reason === 'timeout' || reason === 'closed';
        await this.send(record.chat, uncertain
          ? '⚠️ El estado de la decisión es incierto. Verificalo en la TUI.'
          : '⚠️ No se pudo registrar la decisión. Resolvela en la TUI.');
        return;
      }
      await this.deleteApproval(record);
      this.retireApproval(record);
    } finally { await this.answerCallback(query.id, answer); }
  }
  async update(update: unknown) {
    if (!object(update)) return;
    if (object(update.callback_query)) { await this.callback(update); return; }
    if (!object(update.message)) return;
    const { from, chat, text } = update.message;
    if (!object(from) || !object(chat) || !number(from.id) || !number(chat.id) || typeof text !== 'string' || from.is_bot) return;
    const s = this.state;
    const start = /^\/start(?:@[A-Za-z0-9_]+)?\s+([A-Za-z0-9_-]{24})$/.exec(text);
    if (start) {
      const pending = s.code;
      if (!pending || this.now() >= pending.expires || pending.hash !== digest(start[1]) || (pending.user !== undefined && pending.user !== from.id)) {
        this.audit('ignored', 'link'); return;
      }
      if (chat.type === 'private' && chat.id === from.id) {
        s.link = { user: from.id, private: chat.id, ...(pending.group === undefined ? {} : { group: pending.group }), topics: pending.topics ?? false };
        this.resetDestination(); s.code = null; this.persist(); this.audit('linked', 'link');
      } else if ((chat.type === 'group' || chat.type === 'supergroup') && pending.group === undefined) {
        pending.user = from.id; pending.group = chat.id; pending.topics = chat.is_forum === true;
        this.persist();
      } else this.audit('ignored', 'link');
      return;
    }
    if (!s.link || from.id !== s.link.user || (chat.id !== s.link.private && chat.id !== s.link.group)) { this.audit('ignored', 'command'); return; }
    const match = /^\/(estado|revocar|silenciar)(?:@[A-Za-z0-9_]+)?(?: (.+))?$/.exec(text);
    if (!match) return;
    if (match[1] === 'estado' && !match[2]) { await this.send(chat.id, this.boardText()); this.audit('sent', 'status'); }
    if (match[1] === 'revocar' && !match[2]) await this.revoke(from.id);
    if (match[1] === 'silenciar') {
      const args = /^(.{1,32}) (\d{1,3})(m|h)$/.exec(match[2] ?? '');
      if (!args || +args[2] === 0) return;
      const keys = Object.keys(s.labels).filter(key => this.label(key.slice(1)) === args[1]);
      if (keys.length !== 1) return;
      s.muted[keys[0]] = this.now() + +args[2] * (args[3] === 'h' ? 60 : 1) * MIN;
      this.persist(); this.audit('silenced', 'command', keys[0].slice(1));
    }
  }
  async poll() {
    if (!this.config.token || this.state.resumeAt > this.now() || (!this.state.code && !this.state.link)) return;
    try {
      const updates = await this.call('getUpdates', { offset: this.state.offset, timeout: 0, allowed_updates: ['message', 'callback_query'] });
      if (!Array.isArray(updates)) return;
      for (const update of updates) {
        const id = update?.update_id;
        if (number(id) && id < this.state.offset) continue;
        if (number(id)) { this.state.offset = id + 1; this.persist(); }
        await this.update(update);
      }
    } catch (e) {
      if (e instanceof ApiFailure && e.retryAfter) { this.state.resumeAt = this.now() + Math.min(RETRY, e.retryAfter); this.persist(); }
    }
  }
}

function usage() { return err('argv', 'usage', 'Uso: gekko-notify.ts <status|configure|link-start|link-status|test|set-pin|revoke|reactivate|daemon> --json, o gekko-notify.ts setup (asistente interactivo). Con --json, token y PIN solo por stdin JSON. configure: events es un array de nombres de evento.'); }
const localError = () => err('notifier', 'unavailable', 'No se pudo acceder al notificador local.');
function socketIsPrivate(path: string) {
  const dir = lstatSync(dirname(path)), sock = lstatSync(path);
  return dir.isDirectory() && owned(dir) && (dir.mode & 0o777) === 0o700 && sock.isSocket() && owned(sock) && (sock.mode & 0o777) === 0o600;
}
function request(path: string | null, input: unknown, timeout: number): Promise<Reply | null> {
  // Verify the peer before sending anything (including local CLI secrets).
  try { if (!path || !socketIsPrivate(path)) return Promise.resolve(null); } catch { return Promise.resolve(null); }
  return new Promise(done => {
    let frame: string;
    try { frame = JSON.stringify(input) + '\n'; } catch { done(null); return; }
    if (Buffer.byteLength(frame) > FRAME) { done(null); return; }
    let data = '';
    const client = createConnection(path!);
    const finish = (reply: Reply | null) => { clearTimeout(timer); client.destroy(); done(reply); };
    const timer = setTimeout(() => finish(null), timeout);
    client.once('connect', () => { client.end(frame); });
    client.setEncoding('utf8');
    client.on('data', chunk => { data += chunk; if (data.length > FRAME) finish(null); });
    client.once('error', () => finish(null));
    client.once('end', () => { try { finish(JSON.parse(data)); } catch { finish(null); } });
  });
}

/** Best-effort delivery to the local owner; never waits for Telegram. */
export async function emitNotifyEvent(input: unknown, env: NodeJS.ProcessEnv = process.env): Promise<boolean> {
  const event = parseEvent(input);
  if (!event) return false;
  const root = canonicalWorkspaceRoot(env.GEKKO_WS_ROOT || fileURLToPath(new URL('..', import.meta.url)));
  if (!root || (event.kind !== 'resolved' && !readTelegramEnabled(root, event.ws))) return false;
  event.root = root;
  event.id ??= randomUUID();
  return (await request(locations(env).socket, event, EMIT_TIMEOUT))?.ok === true;
}
function listen(server: Server, path: string): Promise<void> {
  return new Promise((done, reject) => {
    server.once('error', reject);
    server.listen(path, () => { server.off('error', reject); done(); });
  });
}
const close = (server: Server) => new Promise<void>(done => server.close(() => done()));
async function lock(directory: string, role = 'config') {
  secureDir(directory, role === 'runtime');
  // Linux abstract socket: kernel releases it on process exit. Canonical paths
  // serialize store writes and (separately) stale runtime socket recovery.
  const server = createServer(client => client.destroy());
  await listen(server, `\0gekko-notify-${role}-${process.getuid?.()}-${digest(realpathSync(directory)).slice(0, 32)}`);
  server.unref();
  return server;
}

export type NotifierProbe = { configured: boolean; running: boolean };
export type EnsureNotifierReply = { ok: boolean; running: boolean; started?: boolean; reason?: 'unconfigured' | 'no_runtime' | 'inactive' | 'unavailable'; message?: string };
export type EnsureNotifierOptions = { env?: NodeJS.ProcessEnv; root: string; ws: string };
export type NotifierSpawn = (file: string, args: string[], options: { detached: true; stdio: 'ignore'; env: NodeJS.ProcessEnv }) => {
  unref(): void; kill(signal?: NodeJS.Signals | number): boolean; once(event: 'error', listener: (error: Error) => void): unknown;
};
const ENSURE_WAIT = 3_000, ENSURE_RETRY = 25;
const ensureFailure = (): EnsureNotifierReply => ({ ok: false, running: false, reason: 'unavailable', message: 'No se pudo iniciar el notificador local.' });

/** Cheap, non-secret status for the TUI; it never acquires the notifier store lock. */
export async function probeNotifier(env: NodeJS.ProcessEnv = process.env): Promise<NotifierProbe> {
  const paths = locations(env);
  let configured = false;
  try { configured = readPrivate(paths.prefs, defaults).token !== null; } catch { /* fail closed */ }
  // A busy daemon answers status only after its current Telegram call, so
  // liveness is "our private socket accepts a connection", not a reply.
  return { configured, running: await listening(paths.socket) };
}
function listening(path: string | null): Promise<boolean> {
  try { if (!path || !socketIsPrivate(path)) return Promise.resolve(false); } catch { return Promise.resolve(false); }
  return new Promise(done => {
    const client = createConnection(path);
    const finish = (value: boolean) => { clearTimeout(timer); client.destroy(); done(value); };
    const timer = setTimeout(() => finish(false), EMIT_TIMEOUT * 5);
    client.once('connect', () => finish(true));
    client.once('error', () => finish(false));
  });
}

async function waitForNotifier(env: NodeJS.ProcessEnv, timeout = ENSURE_WAIT) {
  const end = Date.now() + timeout;
  do {
    if ((await probeNotifier(env)).running) return true;
    if (Date.now() >= end) break;
    await new Promise<void>(done => setTimeout(done, ENSURE_RETRY));
  } while (true);
  return false;
}

/** Starts the one per-user daemon only after an explicit workspace activation. */
export async function ensureNotifier(options: EnsureNotifierOptions, spawnFn?: NotifierSpawn): Promise<EnsureNotifierReply> {
  const env = options.env ?? process.env;
  if (!readTelegramEnabled(options.root, options.ws)) return { ok: true, running: false, reason: 'inactive' };
  const initial = await probeNotifier(env);
  if (!initial.configured) return { ok: true, running: false, reason: 'unconfigured' };
  const paths = locations(env);
  if (!paths.runtime || !paths.socket) return { ok: true, running: false, reason: 'no_runtime' };
  if (initial.running) return { ok: true, running: true, started: false };
  let launcher: Server | undefined;
  try { launcher = await lock(paths.config, 'ensure'); }
  catch {
    if (await waitForNotifier(env)) return { ok: true, running: true, started: false };
    return ensureFailure();
  }
  try {
    if ((await probeNotifier(env)).running) return { ok: true, running: true, started: false };
    const childEnv: NodeJS.ProcessEnv = {};
    for (const name of ['PATH', 'HOME', 'XDG_CONFIG_HOME', 'XDG_RUNTIME_DIR', 'GEKKO_WS_ROOT', 'GEKKO_AUDIT', 'LANG', 'LC_ALL', 'TZ'])
      if (env[name] !== undefined) childEnv[name] = env[name];
    const child = (spawnFn ?? ((file, args, childOptions) => spawn(file, args, childOptions)))(process.execPath,
      ['--experimental-strip-types', fileURLToPath(import.meta.url), 'daemon', '--json'], { detached: true, stdio: 'ignore', env: childEnv });
    const spawnFailed = new Promise<boolean>(done => child.once('error', () => done(false)));
    child.unref();
    // Do not kill a slow daemon: its store/runtime locks make a second daemon exit on its own.
    if (await Promise.race([waitForNotifier(env), spawnFailed])) return { ok: true, running: true, started: true };
    return ensureFailure();
  } catch { return ensureFailure(); }
  finally { await close(launcher); }
}

export async function startNotifier(options: Options = {}) {
  const paths = locations(options.env ?? process.env);
  if (!paths.runtime || !paths.socket) throw new Error('XDG_RUNTIME_DIR required');
  const path = paths.socket;
  const root = canonicalWorkspaceRoot((options.env ?? process.env).GEKKO_WS_ROOT || fileURLToPath(new URL('..', import.meta.url)));
  const runtimeGuard = await lock(paths.runtime, 'runtime');
  let guard: Server;
  try { guard = await lock(paths.config); }
  catch (e) { await close(runtimeGuard); throw e; }
  let n: Notifier;
  let serial = Promise.resolve<unknown>(undefined);
  let ready = false, stopping = false, timer: NodeJS.Timeout | undefined;
  let drained: Promise<void> | undefined;
  let observedLaunch = false, drainAt = 0;
  const schedule = <T,>(f: () => Promise<T> | T) => {
    const next = serial.then(f); serial = next.catch(() => {}); return next;
  };
  const peers = new Set<Socket>();
  const server = createServer({ allowHalfOpen: true }, (peer) => {
    peers.add(peer);
    let data = '', handled = false;
    const deadline = setTimeout(() => peer.destroy(), CLI_TIMEOUT);
    peer.setTimeout(EMIT_TIMEOUT * 10, () => { if (!handled) peer.destroy(); });
    peer.once('close', () => { clearTimeout(deadline); peers.delete(peer); });
    peer.on('error', () => peer.destroy());
    const answer = (value: Reply) => { if (!peer.destroyed) peer.end(JSON.stringify(value) + '\n'); };
    const handle = () => {
      if (handled) return;
      handled = true;
      try {
        const input = JSON.parse(data);
        if (!ready || stopping) { answer(localError()); return; }
        if (input?.type === 'event') {
          const event = parseEvent(input);
          if (!event) answer(err('event', 'invalid', 'Evento inválido.'));
          else {
            event.root ??= root;
            if (!n.enabled(event) && !(event.kind === 'resolved' && n.deliveredResolution(event))) {
              n.audit('inactive', event.kind, event.ws);
              answer(err('event', 'inactive', 'El workspace no tiene Telegram activado.'));
            } else answer(n.accept(event) ? ok() : err('event', 'invalid', 'Evento inválido.'));
          }
        } else if (input?.type === 'cli' && OPS.has(input.op)) {
          void schedule(() => n.operation(input.op, input.input, true)).then(answer, () => answer(localError()));
        } else answer(usage());
      } catch { answer(localError()); }
    };
    peer.setEncoding('utf8');
    peer.on('data', chunk => { if (handled) return; data += chunk; if (Buffer.byteLength(data) > FRAME) peer.destroy(); else if (data.includes('\n')) handle(); });
    peer.once('end', handle);
  });
  try {
    n = new Notifier(options);
    try {
      if (!socketIsPrivate(path)) throw new Error('unsafe socket');
      // Do not detach an already running listener, even under a different config directory.
      const listening = await new Promise<boolean>(done => {
        const client = createConnection(path);
        client.setTimeout(EMIT_TIMEOUT, () => { client.destroy(); done(true); });
        client.once('connect', () => { client.destroy(); done(true); });
        client.once('error', e => done(codeOf(e) !== 'ECONNREFUSED'));
      });
      if (listening) throw new Error('notifier already running');
      unlinkSync(path);
    } catch (e) { if (codeOf(e) !== 'ENOENT') throw e; }
    await listen(server, path);
    chmodSync(path, 0o600);
    n.persist(); ready = true;
  } catch (e) {
    await close(server); await close(guard); await close(runtimeGuard); throw e;
  }
  const tick = () => schedule(async () => {
    if (stopping) return;
    if (options.launches) {
      const active = options.launches();
      n.sync(active);
      if (active.length) { observedLaunch = true; drainAt = 0; }
      else if (observedLaunch) drainAt ||= n.now() + DRAIN;
    }
    if (drainAt && n.now() >= drainAt) { void stop(false).then(options.onDrained, () => {}); return; }
    await n.flush(drainAt ? Date.now() + Math.max(0, drainAt - n.now() - API_TIMEOUT) : Infinity);
    if (stopping) return;
    await n.poll();
    if (stopping) return;
    await n.board();
    await n.reportFallback();
    if (drainAt && (!n.state.queue.length || n.now() >= drainAt)) void stop(false).then(options.onDrained, () => {});
  });
  let ticking = false;
  if (options.automatic !== false) timer = setInterval(() => {
    if (ticking) return;
    ticking = true;
    void tick().catch(() => {}).finally(() => { ticking = false; });
  }, 1000);
  function stop(drain = false) {
    if (drained) return drained;
    stopping = true; clearInterval(timer);
    for (const peer of peers) peer.destroy();
    drained = (async () => {
      await close(server);
      // Every production Bot API call is bounded; the CLI signal handler also
      // enforces the hard deadline for a large queue or a slow disk.
      await serial;
      if (drain) {
        const deadline = Date.now() + DRAIN;
        do {
          await n.flush(deadline - API_TIMEOUT);
          if (!n.state.queue.length || n.chat() === undefined) break;
          const next = Math.max(n.state.resumeAt, Math.min(...n.state.queue.map(q => q.next)));
          const delay = Math.max(25, next - n.now());
          if (Date.now() + delay + API_TIMEOUT > deadline) break;
          await new Promise<void>(done => setTimeout(done, delay));
        } while (Date.now() + API_TIMEOUT < deadline);
      }
      try { n.persist(); } finally { await close(guard); await close(runtimeGuard); }
    })();
    return drained;
  }
  return { tick, stop, syncLaunches: (active: readonly LaunchObservation[]) => schedule(() => n.sync(active)) };
}

async function stdin() {
  const input: Buffer[] = [];
  let bytes = 0;
  for await (const chunk of process.stdin) {
    bytes += chunk.length;
    if (bytes > FRAME) throw new Error('stdin too large');
    input.push(chunk);
  }
  return Buffer.concat(input).toString('utf8');
}
export async function runNotifyCli(argv: string[], options: Options = {}, readInput = stdin,
  write = (line: string) => { process.stdout.write(line); }): Promise<number> {
  const [op, mode] = argv;
  let reply: Reply;
  if (argv.length !== 2 || mode !== '--json' || !OPS.has(op)) reply = usage();
  else {
    let input: unknown;
    if (SECRET_OPS.has(op)) {
      try { input = JSON.parse(await readInput()); }
      catch { const bad = err('stdin', 'invalid', 'Se esperaba JSON por stdin.'); write(JSON.stringify(bad) + '\n'); return 1; }
    }
    reply = await dispatch(op, input, options);
  }
  write(JSON.stringify(reply) + '\n');
  return reply.ok ? 0 : 1;
}
/** One operation: through the running daemon, else locally under the config lock. */
async function dispatch(op: string, input: unknown, options: Options): Promise<Reply> {
  const paths = locations(options.env ?? process.env);
  try {
    const running = await request(paths.socket, { type: 'cli', op, input }, CLI_TIMEOUT);
    if (running) return running;
    // If an RPC timed out while a daemon still owns the store, fail instead
    // of silently executing the same operation twice.
    const guard = await lock(paths.config);
    try { return await new Notifier(options).operation(op, input, false); }
    finally { await close(guard); }
  } catch { return localError(); }
}

/** Interactive I/O for `setup`; secrets are read without echo and never logged. */
export type SetupIo = { ask(prompt: string, secret?: boolean): Promise<string>; say(line: string): void; sleep(ms: number): Promise<void> };
const SETUP_ATTEMPTS = 3;
const NOT_TTY = 'El asistente necesita una terminal interactiva. Para scripts usá configure y set-pin con --json.';
class SetupCancelled extends Error {}
const message = (reply: Reply) => (reply as { errors?: { message: string }[] }).errors?.[0]?.message ?? 'No se pudo acceder al notificador local.';
const yes = (answer: string) => !/^\s*n/i.test(answer);

/**
 * Spec 085 S2: guided, resumable onboarding on top of the --json operations
 * (same validation). Returns the process exit code.
 */
export async function runSetup(options: Options, io: SetupIo): Promise<number> {
  const op = (name: string, input?: unknown) => dispatch(name, input, options);
  const now = options.now ?? Date.now;
  const status = async () => {
    const reply = await op('status') as Reply & { ok: boolean; token?: string | null; linked?: { user: number | null }; pinConfigured?: boolean; running?: boolean; approvals?: string };
    if (!reply.ok) { io.say(message(reply)); throw new SetupCancelled(); }
    return reply;
  };
  try {
    io.say('Asistente de Telegram de Gekko. Retoma donde quedaste; Ctrl-C para salir.');
    let s = await status();
    if (s.token) io.say(`[1/4] Bot: ya configurado (${s.token}).`);
    else {
      io.say('[1/4] Bot');
      io.say('Abrí https://t.me/BotFather en Telegram, mandá /newbot y copiá el token que te da.');
      for (let attempt = 1; ; attempt++) {
        const token = (await io.ask('Pegá el token del bot (no se muestra): ', true)).trim();
        if (!token) throw new SetupCancelled('Cancelado.');
        const reply = await op('configure', { token });
        if (reply.ok) break;
        io.say(message(reply));
        if (attempt >= SETUP_ATTEMPTS) throw new SetupCancelled('Demasiados intentos.');
      }
      s = await status();
      io.say(`Token validado (${s.token}).`);
    }
    if (s.linked?.user != null) io.say('[2/4] Vínculo: ya vinculado.');
    else {
      io.say('[2/4] Vínculo');
      while (!await link(options, op, now, s.running === true, io)) {
        io.say('El link venció sin recibir el /start.');
        if (!yes(await io.ask('¿Generar otro link? [S/n] '))) throw new SetupCancelled('Cancelado.');
        s = await status();
      }
      io.say('Chat vinculado.');
    }
    if (s.pinConfigured) io.say('[3/4] PIN: ya configurado.');
    else {
      io.say('[3/4] PIN');
      io.say('El PIN autoriza las aprobaciones desde Telegram. Se define acá y se guarda solo su hash.');
      for (let attempt = 1; ; attempt++) {
        const pin = await io.ask('PIN de aprobación, 6 dígitos o más (no se muestra): ', true);
        if (!pin) throw new SetupCancelled('Cancelado.');
        const again = await io.ask('Repetí el PIN: ', true);
        let failure: string;
        if (pin !== again) failure = 'Los PIN no coinciden.';
        else {
          const reply = await op('set-pin', { pin });
          if (reply.ok) break;
          failure = message(reply);
        }
        io.say(failure);
        if (attempt >= SETUP_ATTEMPTS) throw new SetupCancelled('Demasiados intentos.');
      }
      io.say('PIN guardado.');
    }
    io.say('[4/4] Prueba');
    const sent = await op('test');
    if (!sent.ok) { io.say(message(sent)); throw new SetupCancelled(); }
    io.say('Mensaje de prueba enviado.');
    if (!yes(await io.ask('¿Te llegó el mensaje de prueba? [S/n] ')))
      io.say('Revisá que el chat vinculado sea el tuyo y que no hayas bloqueado al bot.');
    s = await status();
    io.say(`Bot: ${s.token} · chat: ${s.linked?.user} · PIN: sí · aprobaciones: ${s.approvals}`);
    io.say(s.running ? 'Daemon: corriendo.'
      : 'Daemon: no está corriendo. Para recibir avisos, corré: node toolbox/gekko-notify.ts daemon --json');
    io.say('Listo.');
    return 0;
  } catch (e) {
    if (e instanceof SetupCancelled) {
      if (e.message) io.say(e.message);
    } else io.say(message(localError()));
    return 1;
  }
}

/**
 * Issues a link code and waits for its /start until it expires. With a running
 * daemon the daemon polls and we only watch link-status; otherwise we poll
 * Telegram ourselves while holding the config lock, so no daemon can start and
 * run a concurrent getUpdates (Telegram answers 409) during the wait.
 */
async function link(options: Options, op: (name: string, input?: unknown) => Promise<Reply>, now: () => number, running: boolean, io: SetupIo) {
  const issued = await op('link-start') as Reply & { deepLink?: string; expires?: number };
  if (!issued.ok || !issued.deepLink || !issued.expires) { io.say(message(issued)); throw new SetupCancelled(); }
  io.say('Abrí este link desde tu Telegram y tocá Iniciar (vence en 10 minutos):');
  io.say(issued.deepLink);
  const expires = issued.expires;
  let guard: Server | undefined;
  let delegated = false, failures = 0;
  const unavailable = () => { io.say(message(localError())); throw new SetupCancelled(); };
  // A local one-shot operation holds the store only while its single Telegram
  // request is in flight, which is bounded by API_TIMEOUT.
  const acquire = async () => {
    for (let attempt = 0; !guard && !running; attempt++) {
      try { guard = await lock(locations(options.env ?? process.env).config); }
      catch {
        const state = await op('status') as Reply & { running?: boolean };
        if (state.ok && state.running) running = true;
        else if (attempt >= SETUP_LOCK_WAIT / SETUP_LOCK_RETRY) unavailable();
        else await io.sleep(SETUP_LOCK_RETRY);
      }
    }
  };
  for (;;) {
    if (!running && !guard) await acquire();
    if (running) {
      if (!delegated) { io.say('Esperando el /start (el daemon está corriendo)…'); delegated = true; }
      const status = await op('status') as Reply & { running?: boolean };
      if (!status.ok) {
        if (++failures >= SETUP_ATTEMPTS) unavailable();
      } else if (!status.running) {
        running = false;
        failures = 0;
        continue;
      } else {
        const state = await op('link-status') as Reply & { linked?: boolean };
        if (!state.ok) {
          if (++failures >= SETUP_ATTEMPTS) unavailable();
        } else {
          failures = 0;
          if (state.linked) return true;
        }
      }
      if (now() >= expires) return false;
      await io.sleep(2000);
      continue;
    }
    io.say('Esperando el /start…');
    let n: Notifier | undefined, original: unknown;
    try {
      n = new Notifier(options);
      for (;;) {
        // Do not make another Telegram call after the code expires.
        if (n.now() >= expires) return false;
        await n.poll();
        if (n.state.link) return true;
        if (!n.state.code) return false;
        await io.sleep(1000);
      }
    } catch (error) {
      original = error;
      throw error;
    } finally {
      // This wizard owns the store while self-polling, so no stale code may
      // survive any cancellation or unexpected failure on this path.
      try {
        if (n?.state.code) {
          n.state.code = null;
          try { n.persist(); } catch (error) { if (original === undefined) throw error; }
        }
      } finally { await close(guard!); }
    }
  }
}

/** Terminal I/O: raw mode for every answer so secrets are never echoed. */
function terminalIo(): SetupIo {
  const ask = (prompt: string, secret = false) => new Promise<string>((done, fail) => {
    const input = process.stdin;
    let value = '';
    // Echo off before the prompt appears, so nothing typed early is shown.
    try { input.setRawMode(true); } catch (e) { fail(e); return; }
    const finish = (error?: Error) => {
      input.off('data', onData);
      try { input.setRawMode(false); } catch { /* restored again by main() */ }
      input.pause();
      process.stdout.write('\n');
      // Drop bracketed-paste markers and any remaining control characters.
      if (error) fail(error); else done(value.replace(/\x1b\[20[01]~/g, '').replace(/[\x00-\x1f\x7f]/g, ''));
    };
    const onData = (chunk: string) => {
      for (const ch of chunk) {
        if (ch === '\r' || ch === '\n') { finish(); return; }
        if (ch === '\u0003' || ch === '\u0004') { finish(new SetupCancelled('Cancelado.')); return; }
        if (ch === '\u007f' || ch === '\b') {
          if (value) { value = value.slice(0, -1); if (!secret) process.stdout.write('\b \b'); }
        } else if (value.length < 1024) { value += ch; if (!secret && ch >= ' ') process.stdout.write(ch); }
      }
    };
    try {
      input.setEncoding('utf8');
      input.on('data', onData);
      input.resume();
      process.stdout.write(prompt);
    } catch (e) { finish(e as Error); }
  });
  return { ask, say: line => { process.stdout.write(line + '\n'); }, sleep: ms => new Promise(done => setTimeout(done, ms)) };
}

async function main() {
  const args = process.argv.slice(2);
  if (args.length === 2 && args[0] === 'daemon' && args[1] === '--json') {
    const client = makeSendApproval({ root: process.env.GEKKO_WS_ROOT || fileURLToPath(new URL('..', import.meta.url)) });
    const daemon = await startNotifier({ sendApproval: (launch, answer) => client(launch, answer) });
    process.stdout.write(JSON.stringify(ok({ running: true })) + '\n');
    let closing = false;
    const stop = () => {
      if (closing) return;
      closing = true;
      const cap = setTimeout(() => process.exit(0), DRAIN);
      void daemon.stop(true).then(() => { clearTimeout(cap); }, () => { clearTimeout(cap); process.exitCode = 1; });
    };
    process.on('SIGINT', stop); process.on('SIGTERM', stop);
  } else if (args.length === 1 && args[0] === 'setup') {
    if (!process.stdin.isTTY || !process.stdout.isTTY) { process.stdout.write(NOT_TTY + '\n'); process.exitCode = 1; return; }
    // Whatever happens, leave the operator's terminal in cooked mode with echo.
    const restore = () => { try { process.stdin.setRawMode(false); } catch { /* not a TTY anymore */ } };
    process.once('exit', restore);
    try { process.exitCode = await runSetup({}, terminalIo()); }
    finally { restore(); process.stdin.unref?.(); }
  } else process.exitCode = await runNotifyCli(args);
}
if (process.argv[1] && resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  void main().catch(() => { process.stdout.write(JSON.stringify(localError()) + '\n'); process.exitCode = 1; });
}
