import { createHash, randomBytes, timingSafeEqual } from "node:crypto";
import { chmodSync, closeSync, constants as fsConstants, fchmodSync, fstatSync, lstatSync, mkdirSync, openSync, realpathSync, renameSync, unlinkSync, writeFileSync } from "node:fs";
import { createServer, type Server, type Socket } from "node:net";
import { basename, dirname, isAbsolute, join, resolve } from "node:path";

export type ApprovalScope = "call" | "technique";
export type PromptMeta = { technique: string; duration: number; exec: "os" | "toolbox"; timeoutMs?: number };
export type PromptAnswer = { value: boolean; scope: ApprovalScope; channel: "telegram"; user?: number };
export type ConfirmResult = { approved: boolean; scope: ApprovalScope; channel: "tui" | "telegram"; user?: number };
export type OpenPrompt = { id: string; meta: Readonly<PromptMeta>; answered: Promise<PromptAnswer>; close(): void };
export type AnswerResult = { ok: true } | { ok: false; reason: "resolved" | "ineligible" };
export type Revalidate = (prompt: string, technique: string) => boolean | { ok: boolean; reason?: string } | Promise<boolean | { ok: boolean; reason?: string }>;

const prompts = new Map<string, { meta: PromptMeta; resolve: (answer: PromptAnswer) => void; reject: (reason: Error) => void; timer?: ReturnType<typeof setTimeout> }>();
const AUTH_TIMEOUT_MS = 3000;
const MAX_FRAME = 64 * 1024;
// Linux sun_path includes a trailing NUL; reject 108-byte names before listen for portable fail-closed behavior.
const MAX_SOCKET_PATH_BYTES = 108;

export type ApprovalSocketPath = { ok: true; dir: string; sock: string; temp: string } | { ok: false; reason: "no_runtime" | "path_too_long" };
/** Derives the private runtime socket from the same canonical panel-state path used by both endpoints. */
export function approvalSocketPath(panelState: string, runtimeDir = process.env.XDG_RUNTIME_DIR): ApprovalSocketPath {
  if (typeof runtimeDir !== "string" || !isAbsolute(runtimeDir)) return { ok: false, reason: "no_runtime" };
  // Canonicalize like the client (realpath of the state directory), so a symlinked root hashes the same.
  let canonical = resolve(panelState);
  try { canonical = join(realpathSync(dirname(canonical)), basename(canonical)); } catch { /* not created yet */ }
  const hash = createHash("sha256").update(canonical).digest("hex").slice(0, 32);
  const dir = join(runtimeDir, "gekko", "approval");
  const sock = join(dir, `${hash}.sock`);
  // Per-launch temporary listen name: the approval directory is shared by every launch of this user.
  return Buffer.byteLength(sock) >= MAX_SOCKET_PATH_BYTES ? { ok: false, reason: "path_too_long" } : { ok: true, dir, sock, temp: join(dir, `${hash}.t`) };
}

function currentUid(): number | undefined { return process.getuid?.(); }
function validMeta(meta: PromptMeta): boolean {
  return !!meta && typeof meta.technique === "string" && meta.technique.length > 0 && meta.technique.length <= 64
    && Number.isFinite(meta.duration) && meta.duration > 0 && meta.duration <= 24 * 60 * 60
    && (meta.exec === "os" || meta.exec === "toolbox")
    && (meta.timeoutMs === undefined || (Number.isFinite(meta.timeoutMs) && meta.timeoutMs > 0 && meta.timeoutMs <= 24 * 60 * 60 * 1000));
}
function validAnswer(answer: PromptAnswer): boolean {
  return !!answer && typeof answer.value === "boolean" && (answer.scope === "call" || answer.scope === "technique")
    && answer.channel === "telegram" && (answer.user === undefined || (Number.isSafeInteger(answer.user) && answer.user > 0));
}
function takePrompt(id: string) {
  const entry = prompts.get(id);
  if (!entry) return undefined;
  prompts.delete(id); if (entry.timer) clearTimeout(entry.timer);
  return entry;
}
function resolvePrompt(id: string, answer: PromptAnswer): AnswerResult {
  if (!validAnswer(answer)) return { ok: false, reason: "ineligible" };
  const entry = takePrompt(id);
  if (!entry) return { ok: false, reason: "resolved" };
  entry.resolve(answer);
  return { ok: true };
}
/** Claims a prompt for the TUI side of operatorConfirm; only one channel can take it. */
function claimPrompt(id: string): boolean {
  const entry = takePrompt(id);
  if (!entry) return false;
  // Settle the public promise too: onOpen consumers must never retain a pending prompt after a TUI win.
  entry.reject(new Error("resolved"));
  return true;
}

/** Opens an in-process prompt. `close()` and timeout reject `answered` and make every later answer resolved. */
export function openPrompt(meta: PromptMeta): OpenPrompt {
  if (!validMeta(meta)) throw new Error("invalid approval metadata");
  const id = randomBytes(32).toString("base64url");
  let resolveAnswer!: (answer: PromptAnswer) => void, rejectAnswer!: (reason: Error) => void;
  const answered = new Promise<PromptAnswer>((resolveAnswer_, rejectAnswer_) => { resolveAnswer = resolveAnswer_; rejectAnswer = rejectAnswer_; });
  const entry = { meta: Object.freeze({ ...meta }), resolve: resolveAnswer, reject: rejectAnswer } as { meta: PromptMeta; resolve: (answer: PromptAnswer) => void; reject: (reason: Error) => void; timer?: ReturnType<typeof setTimeout> };
  const close = (reason = "closed") => {
    if (prompts.get(id) !== entry) return;
    prompts.delete(id); if (entry.timer) clearTimeout(entry.timer);
    entry.reject(new Error(reason));
  };
  if (meta.timeoutMs !== undefined) entry.timer = setTimeout(() => close("timeout"), meta.timeoutMs);
  prompts.set(id, entry);
  return { id, meta: entry.meta, answered, close: () => close() };
}

/** Atomically takes an open prompt. Later, closed, and expired ids are always `resolved`. */
export function answerPrompt(id: unknown, answer: PromptAnswer): AnswerResult {
  if (typeof id !== "string") return { ok: false, reason: "resolved" };
  return resolvePrompt(id, answer);
}

export type ConfirmUI = { confirm(title: string, body: string, options?: { signal?: AbortSignal }): Promise<boolean> };
export async function operatorConfirm(ui: ConfirmUI, title: string, body: string, meta: PromptMeta,
  options: { signal?: AbortSignal; onOpen?: (prompt: OpenPrompt) => void } = {}): Promise<ConfirmResult> {
  if (options.signal?.aborted) return { approved: false, scope: "call", channel: "tui" };
  const prompt = openPrompt(meta), abort = new AbortController();
  options.onOpen?.(prompt);
  const abortLocal = () => abort.abort();
  options.signal?.addEventListener("abort", abortLocal, { once: true });
  try {
    const tui = Promise.resolve(ui.confirm(title, body, { signal: abort.signal })).then(
      (approved) => claimPrompt(prompt.id) ? { approved: approved === true, scope: "call" as const, channel: "tui" as const } : new Promise<ConfirmResult>(() => {}),
      () => claimPrompt(prompt.id) ? { approved: false, scope: "call" as const, channel: "tui" as const } : new Promise<ConfirmResult>(() => {}),
    );
    const remote = prompt.answered.then(
      (answer) => ({ approved: answer.value, scope: answer.scope, channel: "telegram" as const, ...(answer.user === undefined ? {} : { user: answer.user }) }),
      () => ({ approved: false, scope: "call" as const, channel: "tui" as const }),
    );
    const externalAbort = options.signal ? new Promise<ConfirmResult>((resolveAbort) => options.signal!.addEventListener("abort", () => resolveAbort({ approved: false, scope: "call", channel: "tui" }), { once: true })) : new Promise<ConfirmResult>(() => {});
    const result = await Promise.race([tui, remote, externalAbort]);
    abort.abort();
    return result;
  } finally {
    options.signal?.removeEventListener("abort", abortLocal);
    abort.abort(); prompt.close();
  }
}

export type ApprovalServer = { dir: string; sock: string; auth: string; stop(): Promise<void> };
type Identity = { dev: number; ino: number };
function safeParent(dir: string): boolean {
  try {
    // Creation is allowed for a missing state parent; existing parents are check-only and never repaired.
    mkdirSync(dir, { recursive: true, mode: 0o700 });
    const info = lstatSync(dir);
    return info.isDirectory() && !info.isSymbolicLink() && info.uid === currentUid() && (info.mode & 0o022) === 0;
  } catch { return false; }
}
function safeDir(dir: string): boolean {
  try { mkdirSync(dir, { recursive: true, mode: 0o700 }); } catch { return false; }
  let fd: number | undefined, pathOnly = false;
  try {
    // Open the directory itself without following a replacement symlink, then repair through its fd.
    try { fd = openSync(dir, fsConstants.O_RDONLY | fsConstants.O_NOFOLLOW | fsConstants.O_DIRECTORY); }
    catch {
      // Linux only: O_PATH plus /proc/self/fd pins a 0300 directory without traversing a symlink.
      // Other platforms lack this Linux-specific fallback and fail closed as before.
      if (process.platform !== "linux") return false;
      fd = openSync(dir, 0x200000 | fsConstants.O_NOFOLLOW | fsConstants.O_DIRECTORY); pathOnly = true;
    }
    const info = fstatSync(fd);
    if (!info.isDirectory() || info.uid !== currentUid()) return false;
    if ((info.mode & 0o777) !== 0o700) {
      if (pathOnly) chmodSync(`/proc/self/fd/${fd}`, 0o700);
      else fchmodSync(fd, 0o700);
    }
    const repaired = fstatSync(fd);
    return repaired.isDirectory() && repaired.uid === currentUid() && (repaired.mode & 0o777) === 0o700;
  } catch { return false; }
  finally { if (fd !== undefined) closeSync(fd); }
}
function identity(path: string, type: "socket" | "file", mode?: number): Identity | undefined {
  try {
    const info = lstatSync(path);
    if (info.isSymbolicLink() || info.uid !== currentUid() || (type === "socket" ? !info.isSocket() : !info.isFile()) || (mode !== undefined && (info.mode & 0o777) !== mode)) return undefined;
    return { dev: info.dev, ino: info.ino };
  } catch { return undefined; }
}
function removeOwned(path: string, type: "socket" | "file", expected?: Identity): boolean {
  try { lstatSync(path); } catch (error: any) { return error?.code === "ENOENT"; }
  try {
    const actual = identity(path, type);
    if (!actual || (expected && (actual.dev !== expected.dev || actual.ino !== expected.ino))) return false;
    unlinkSync(path); return true;
  } catch { return false; }
}
function removeOwnedSocket(path: string, expected?: Identity): boolean { return removeOwned(path, "socket", expected); }
function removeOwnedFile(path: string, expected?: Identity): boolean { return removeOwned(path, "file", expected); }
function exactAnswer(msg: any): msg is PromptAnswer & { prompt: string; technique: string } {
  const keys = msg && typeof msg === "object" ? Object.keys(msg).sort().join(",") : "";
  return keys === "channel,prompt,scope,technique,type,user,value" && msg.type === "answer" && msg.channel === "telegram"
    && typeof msg.prompt === "string" && msg.prompt.length > 0 && msg.prompt.length <= 128
    && typeof msg.technique === "string" && msg.technique.length > 0 && msg.technique.length <= 64
    && typeof msg.value === "boolean" && (msg.scope === "call" || msg.scope === "technique")
    && Number.isSafeInteger(msg.user) && msg.user > 0;
}

/** Starts the TUI-native, per-launch approval endpoint consumed by `makeSendApproval`. */
export async function startApprovalServer({ panelState, revalidate }: { panelState: string; revalidate: Revalidate }): Promise<ApprovalServer> {
  if (typeof panelState !== "string" || !panelState) throw new Error("invalid panel state");
  const dir = `${resolve(panelState)}.chat.d`, auth = join(dir, "approval.auth");
  const socketPath = approvalSocketPath(panelState);
  if (!socketPath.ok) throw new Error(socketPath.reason);
  const sock = socketPath.sock;
  // The panel-state and runtime parents are shared state: validate them, but never repair or widen their permissions.
  if (!safeParent(dirname(dir))) throw new Error("parent_unsafe");
  try { mkdirSync(dirname(socketPath.dir), { mode: 0o700 }); } catch { /* exists: validated below */ }
  if (!safeDir(dir) || !safeParent(dirname(socketPath.dir)) || !safeDir(socketPath.dir)
    || !removeOwnedSocket(sock) || !removeOwnedFile(auth)) throw new Error("channel_unsafe");
  const key = randomBytes(32).toString("base64");
  let authIdentity: Identity | undefined;
  try {
    const fd = openSync(auth, "wx", 0o600);
    try { fchmodSync(fd, 0o600); writeFileSync(fd, key + "\n"); } finally { closeSync(fd); }
    authIdentity = identity(auth, "file", 0o600);
    if (!authIdentity) throw new Error("unsafe approval auth");
  } catch { throw new Error("auth_failed"); }

  const expected = Buffer.from(key); const clients = new Set<Socket>(); let stopping = false;
  const server: Server = createServer((socket) => {
    clients.add(socket); socket.setEncoding("utf8");
    let authed = false, processing = false, replied = false, connected = true, buffer = "";
    const timeout = setTimeout(() => { if (!authed) socket.destroy(); }, AUTH_TIMEOUT_MS); timeout.unref?.();
    const close = () => { connected = false; clearTimeout(timeout); clients.delete(socket); socket.destroy(); };
    const reply = (value: unknown) => { if (replied || !connected) return; replied = true; buffer = ""; socket.end(JSON.stringify(value) + "\n", () => socket.destroy()); };
    socket.on("error", close); socket.on("close", () => { connected = false; clearTimeout(timeout); clients.delete(socket); });
    socket.on("data", async (chunk: string) => {
      if (processing || replied || !connected) return;
      buffer += chunk; if (Buffer.byteLength(buffer) > MAX_FRAME) return close();
      let newline: number;
      while (!processing && !replied && (newline = buffer.indexOf("\n")) >= 0) {
        const line = buffer.slice(0, newline); buffer = buffer.slice(newline + 1);
        let msg: any; try { msg = JSON.parse(line); } catch { return close(); }
        if (!authed) {
          const given = Buffer.from(typeof msg?.key === "string" ? msg.key : "");
          if (msg?.type !== "auth" || given.length !== expected.length || !timingSafeEqual(given, expected)) return close();
          authed = true; clearTimeout(timeout); continue;
        }
        processing = true; // Exactly one post-auth answer frame is considered per connection.
        if (!exactAnswer(msg)) return reply({ ok: false, reason: "ineligible" });
        if (!prompts.has(msg.prompt)) return reply({ ok: false, reason: "resolved" });
        let check: Awaited<ReturnType<Revalidate>>;
        try { check = await revalidate(msg.prompt, msg.technique); } catch { return reply({ ok: false, reason: "ineligible" }); }
        if (!connected || stopping) return;
        const valid = check === true || (typeof check === "object" && check?.ok === true);
        if (!valid) return reply({ ok: false, reason: typeof check === "object" && typeof check?.reason === "string" ? check.reason : "ineligible" });
        const taken = answerPrompt(msg.prompt, { value: msg.value, scope: msg.scope, channel: "telegram", user: msg.user });
        return reply(taken.ok ? { ok: true } : { ok: false, reason: taken.reason });
      }
    });
  });
  // Node unlinks the path it listened on during close(). Listen under a private temporary name, then
  // publish by rename so close() can never unlink a replacement at the public path.
  // Keep this name shorter than `sock`: Unix-domain socket paths have a small kernel limit.
  const temporarySock = socketPath.temp;
  let socketIdentity: Identity | undefined, stage = "listen_failed";
  try {
    if (!removeOwnedSocket(temporarySock)) throw new Error("unsafe approval socket");
    await new Promise<void>((resolveListen, rejectListen) => server.listen(temporarySock, resolveListen).once("error", rejectListen));
    if (!identity(temporarySock, "socket")) throw new Error("unsafe approval socket");
    stage = "rename_failed";
    renameSync(temporarySock, sock);
    stage = "publish_failed";
    chmodSync(sock, 0o600);
    socketIdentity = identity(sock, "socket", 0o600);
    if (!socketIdentity) throw new Error("unsafe approval socket");
  } catch (error) {
    try { server.close(); } catch { /* not listening */ }
    removeOwnedSocket(temporarySock); removeOwnedSocket(sock, socketIdentity); removeOwnedFile(auth, authIdentity);
    // Keep the caller's audit stable and local-only; never expose an OS error string.
    throw new Error(stage);
  }
  return { dir, sock, auth, async stop() {
    stopping = true;
    for (const client of clients) client.destroy();
    await new Promise<void>((resolveClose) => server.close(() => resolveClose()));
    removeOwnedSocket(sock, socketIdentity); removeOwnedFile(auth, authIdentity);
  } };
}
