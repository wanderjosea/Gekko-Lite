// Spec 085 S3: operator-only Telegram activation in the native Pi TUI.
import assert from "node:assert/strict";
import { after, afterEach, test } from "node:test";
import { chmodSync, lstatSync, mkdtempSync, mkdirSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { createServer } from "node:net";
import { join, relative } from "node:path";
import guard, { createGekkoGuard } from "./gekko-guard.ts";
import { makeSendApproval } from "./gekko-approval-client.ts";
import { buildPanelState, newRuntime, parsePanelState, TELEGRAM_STATES } from "./gekko-panel.ts";
import { readTelegramEnabled, writeTelegramEnabled } from "./gekko-workspace.ts";
import { DEFAULT_APPEARANCE } from "./panel/appearance-schema.ts";

// Telegram approval sockets live under XDG_RUNTIME_DIR: never depend on the ambient one.
const originalRuntimeDir = process.env.XDG_RUNTIME_DIR;
const originalAppearanceFile = process.env.GEKKO_APPEARANCE_FILE;
const privateRuntimeDir = mkdtempSync("/tmp/gk-rt-");
process.env.XDG_RUNTIME_DIR = privateRuntimeDir;
process.env.GEKKO_APPEARANCE_FILE = join(privateRuntimeDir, "appearance.json");
writeFileSync(process.env.GEKKO_APPEARANCE_FILE, JSON.stringify({ ...DEFAULT_APPEARANCE, language: "English" }));
// Sin docker ni podman reales: Podman crea XDG_RUNTIME_DIR/libpod mientras la prueba borra su carpeta (ENOTEMPTY).
for (const name of ["docker", "podman"]) writeFileSync(join(privateRuntimeDir, name), "#!/bin/sh\nexit 1\n", { mode: 0o700 });
process.env.PATH = `${privateRuntimeDir}:${process.env.PATH}`;
after(() => {
  if (originalRuntimeDir === undefined) delete process.env.XDG_RUNTIME_DIR; else process.env.XDG_RUNTIME_DIR = originalRuntimeDir;
  if (originalAppearanceFile === undefined) delete process.env.GEKKO_APPEARANCE_FILE; else process.env.GEKKO_APPEARANCE_FILE = originalAppearanceFile;
  rmSync(privateRuntimeDir, { recursive: true, force: true });
});

type Notifier = { probe: () => Promise<{ configured: boolean; running: boolean }>; ensure: (input: { root: string; ws: string }) => Promise<{ ok: boolean }> };
type Registered = { commands: Record<string, any>; shortcuts: Record<string, any>; handlers: Record<string, any> };
const activeGuards: Registered[] = [];
afterEach(() => { for (const guard of activeGuards.splice(0)) guard.handlers.session_shutdown?.({ reason: "quit" }); });
function registered(notifier?: Notifier): Registered {
  const commands: Record<string, any> = {}, shortcuts: Record<string, any> = {}, handlers: Record<string, any> = {};
  const pi = new Proxy({
    registerCommand(name: string, def: unknown) { commands[name] = def; },
    registerShortcut(name: string, def: unknown) { shortcuts[name] = def; },
    on(name: string, fn: unknown) { handlers[name] = fn; },
  }, { get: (obj, key) => Reflect.get(obj, key) ?? (() => {}) }) as any;
  if (notifier) createGekkoGuard(pi, notifier); else guard(pi);
  const result = { commands, shortcuts, handlers };
  activeGuards.push(result);
  return result;
}
function savedEnv() { return { ...process.env }; }
function restoreEnv(saved: NodeJS.ProcessEnv) { for (const key of Object.keys(process.env)) if (!(key in saved)) delete process.env[key]; Object.assign(process.env, saved); }
function tui(component: { current?: any }, renders?: { count: number }) {
  const notices: unknown[][] = [];
  const ctx = { hasUI: true, mode: "tui", getContextUsage: () => undefined, sessionManager: { getBranch: () => [] }, ui: {
    notify(...args: unknown[]) { notices.push(args); }, setStatus() {}, setWidget() {}, setFooter() {},
    custom(factory: any) { component.current = factory({ requestRender() { if (renders) renders.count++; } }, {}, {}, () => {}); },
  } };
  return { notices, ctx };
}
async function tick() { await new Promise<void>((resolve) => setImmediate(resolve)); }
async function settle() { await tick(); await tick(); }
function deferred<T>() { let resolve!: (value: T) => void; const promise = new Promise<T>((r) => { resolve = r; }); return { promise, resolve }; }
async function waitForEvent(events: any[], kind: string, timeoutMs = 1000): Promise<any> {
  const deadline = Date.now() + timeoutMs;
  while (Date.now() < deadline) { const event = events.find((item) => item.kind === kind); if (event) return event; await tick(); }
  throw new Error(`${kind} timeout`);
}
function shortTemp(prefix: string) { return mkdtempSync(`/tmp/gk-a-${prefix}-`); }

// R2-002: this checks registration, not global shortcut-conflict resolution by Pi.
test("085 S3: registers /gekko-telegram and Alt+T", () => {
  const { commands, shortcuts } = registered();
  assert.equal(typeof commands["gekko-telegram"]?.handler, "function");
  assert.equal(typeof shortcuts["alt+t"]?.handler, "function");
});

test("090: el perfil pendiente no abre Telegram con Alt+T ni inicia el notificador", async () => {
  const dir = shortTemp("pending"), saved = savedEnv();
  let probes = 0;
  const notifier = {
    probe: async () => { probes++; return { configured: true, running: false }; },
    ensure: async () => { throw new Error("notificador en sesión pendiente"); },
  };
  try {
    const wsDir = join(dir, "engagements", "alpha");
    mkdirSync(wsDir, { recursive: true });
    Object.assign(process.env, {
      GEKKO_WS_ROOT: dir, GEKKO_WORKSPACE: "alpha", GEKKO_WORKSPACE_DIR: wsDir, GEKKO_EXEC: "pending",
    });
    const { shortcuts } = registered(notifier), view: { current?: any } = {}, { ctx } = tui(view);
    await shortcuts["alt+t"].handler(ctx);
    await settle();
    assert.equal(view.current, undefined);
    assert.equal(probes, 0);
  } finally { restoreEnv(saved); rmSync(dir, { recursive: true, force: true }); }
});

test("085 S3 ii/d: native TUI opens; RPC and headless notify without writes", async () => {
  const dir = shortTemp("ui"), saved = savedEnv();
  const notifier: Notifier = { probe: async () => ({ configured: true, running: false }), ensure: async () => ({ ok: true }) };
  const stderr: string[] = [], originalError = console.error;
  try {
    Object.assign(process.env, { GEKKO_WS_ROOT: dir, GEKKO_WORKSPACE: "alpha", GEKKO_WORKSPACE_DIR: join(dir, "engagements", "alpha") });
    mkdirSync(process.env.GEKKO_WORKSPACE_DIR!, { recursive: true });
    const { commands } = registered(notifier), view: { current?: any } = {}, { ctx } = tui(view);
    await commands["gekko-telegram"].handler("", ctx); await settle();
    assert.match(view.current.render(80).join("\n"), /Status: off/);
    const notices: unknown[][] = [];
    await commands["gekko-telegram"].handler("", { hasUI: true, mode: "rpc", ui: { notify(...args: unknown[]) { notices.push(args); } } });
    console.error = (...args: unknown[]) => { stderr.push(args.join(" ")); };
    await commands["gekko-telegram"].handler("", { hasUI: false, mode: "print", ui: {} });
    assert.match(String(notices[0]?.[0]), /TUI/i);
    assert.match(stderr.join("\n"), /Telegram.*TUI/i);
    assert.equal(readTelegramEnabled(dir, "alpha"), false);
  } finally { console.error = originalError; restoreEnv(saved); rmSync(dir, { recursive: true, force: true }); }
});

test("085 S3 e: configured workspace can deactivate while probe reports unconfigured or failed", async () => {
  const dir = shortTemp("ui"), saved = savedEnv();
  try {
    Object.assign(process.env, { GEKKO_WS_ROOT: dir, GEKKO_WORKSPACE: "alpha", GEKKO_WORKSPACE_DIR: join(dir, "engagements", "alpha") });
    mkdirSync(process.env.GEKKO_WORKSPACE_DIR!, { recursive: true });
    for (const probe of [async () => ({ configured: false, running: false }), async () => { throw new Error("offline"); }]) {
      writeTelegramEnabled(dir, "alpha", true);
      const { commands } = registered({ probe, ensure: async () => ({ ok: true }) }), view: { current?: any } = {}, { ctx } = tui(view);
      await commands["gekko-telegram"].handler("", ctx); await settle();
      assert.match(view.current.render(80).join("\n"), /Disable/);
      view.current.handleInput("\r"); await settle();
      assert.equal(readTelegramEnabled(dir, "alpha"), false);
    }
  } finally { restoreEnv(saved); rmSync(dir, { recursive: true, force: true }); }
});

test("085 S3: rejected activation write shows its clear error, audits it, and preserves the prior state", async () => {
  const dir = shortTemp("ui"), saved = savedEnv();
  try {
    const audit = join(dir, "audit.jsonl");
    Object.assign(process.env, { GEKKO_WS_ROOT: dir, GEKKO_WORKSPACE: "alpha", GEKKO_WORKSPACE_DIR: join(dir, "engagements", "alpha"), GEKKO_AUDIT: audit });
    mkdirSync(process.env.GEKKO_WORKSPACE_DIR!, { recursive: true });
    mkdirSync(join(dir, ".gekko-state", "telegram", "alpha"), { recursive: true, mode: 0o700 });
    const { commands } = registered({ probe: async () => ({ configured: true, running: false }), ensure: async () => ({ ok: true }) });
    const view: { current?: any } = {}, { ctx } = tui(view);
    await commands["gekko-telegram"].handler("", ctx); await settle();
    view.current.handleInput("\r"); await settle();
    assert.equal(readTelegramEnabled(dir, "alpha"), false);
    assert.match(view.current.render(100).join("\n"), /Error:/);
    assert.match(readFileSync(audit, "utf8"), /no se pudo guardar la activación/);
  } finally { restoreEnv(saved); rmSync(dir, { recursive: true, force: true }); }
});

test("085 S3 f: activation queues a fresh post-ensure probe after an in-flight pre-start probe", async () => {
  const dir = shortTemp("ui"), saved = savedEnv();
  const first = deferred<{ configured: boolean; running: boolean }>(), second = deferred<{ configured: boolean; running: boolean }>();
  let probes = 0;
  try {
    Object.assign(process.env, { GEKKO_WS_ROOT: dir, GEKKO_WORKSPACE: "alpha", GEKKO_WORKSPACE_DIR: join(dir, "engagements", "alpha") });
    mkdirSync(process.env.GEKKO_WORKSPACE_DIR!, { recursive: true });
    const { commands } = registered({ probe: () => ++probes === 1 ? Promise.resolve({ configured: true, running: false }) : probes === 2 ? first.promise : second.promise, ensure: async () => ({ ok: true }) });
    const view: { current?: any } = {}, renders = { count: 0 }, { ctx } = tui(view, renders);
    await commands["gekko-telegram"].handler("", ctx); await settle();
    await commands["gekko-telegram"].handler("", ctx);
    view.current.handleInput("\r"); await tick();
    first.resolve({ configured: true, running: false }); await settle();
    assert.equal(probes, 3, "ensure queues a probe after the pre-start request completes");
    const beforeSecond = renders.count;
    second.resolve({ configured: true, running: true }); await settle();
    assert.ok(renders.count > beforeSecond, "fresh probe repaints the overlay");
    assert.match(view.current.render(80).join("\n"), /Status: active/);
  } finally { restoreEnv(saved); rmSync(dir, { recursive: true, force: true }); }
});

test("085 S3: activation ensure failure shows a clear overlay error and repaints", async () => {
  const dir = shortTemp("ui"), saved = savedEnv();
  try {
    Object.assign(process.env, { GEKKO_WS_ROOT: dir, GEKKO_WORKSPACE: "alpha", GEKKO_WORKSPACE_DIR: join(dir, "engagements", "alpha") });
    mkdirSync(process.env.GEKKO_WORKSPACE_DIR!, { recursive: true });
    const { commands } = registered({ probe: async () => ({ configured: true, running: false }), ensure: async () => ({ ok: false }) });
    const view: { current?: any } = {}, renders = { count: 0 }, { ctx } = tui(view, renders);
    await commands["gekko-telegram"].handler("", ctx); await settle();
    view.current.handleInput("\r"); await settle();
    assert.match(view.current.render(80).join("\n"), /Could not start the notifier\./);
    assert.ok(renders.count > 0);
  } finally { restoreEnv(saved); rmSync(dir, { recursive: true, force: true }); }
});

test("085 S3: a relative canonical workspace root activates the same flag as the emitter", async () => {
  const dir = shortTemp("ui"), saved = savedEnv();
  try {
    Object.assign(process.env, { GEKKO_WS_ROOT: relative(process.cwd(), dir), GEKKO_WORKSPACE: "alpha", GEKKO_WORKSPACE_DIR: join(dir, "engagements", "alpha") });
    mkdirSync(process.env.GEKKO_WORKSPACE_DIR!, { recursive: true });
    const { commands } = registered({ probe: async () => ({ configured: true, running: false }), ensure: async () => ({ ok: true }) });
    const view: { current?: any } = {}, { ctx } = tui(view);
    await commands["gekko-telegram"].handler("", ctx); await settle();
    view.current.handleInput("\r"); await settle();
    assert.equal(readTelegramEnabled(dir, "alpha"), true);
  } finally { restoreEnv(saved); rmSync(dir, { recursive: true, force: true }); }
});

test("085 S3: live panel probe detects daemon loss, throttles calls, and republishes rejected probes as caído", async () => {
  const dir = shortTemp("ui"), saved = savedEnv(), originalNow = Date.now, originalSetInterval = globalThis.setInterval;
  const intervals: Array<() => void> = [];
  let now = 10_000, probes = 0, state: "active" | "fallen" | "reject" = "active";
  try {
    Date.now = () => now;
    globalThis.setInterval = ((callback: () => void) => {
      intervals.push(callback);
      return { unref() {} } as unknown as ReturnType<typeof setInterval>;
    }) as typeof setInterval;
    Object.assign(process.env, { GEKKO_WS_ROOT: dir, GEKKO_WORKSPACE: "alpha", GEKKO_WORKSPACE_DIR: join(dir, "engagements", "alpha"), GEKKO_PANEL_STATE: join(dir, "panel.json"), GEKKO_AUDIT: join(dir, "audit.jsonl") });
    mkdirSync(process.env.GEKKO_WORKSPACE_DIR!, { recursive: true }); writeTelegramEnabled(dir, "alpha", true);
    const notifier: Notifier = {
      probe: async () => {
        probes++;
        if (state === "reject") throw new Error("offline");
        return { configured: true, running: state === "active" };
      },
      ensure: async () => ({ ok: true }),
    };
    const { handlers } = registered(notifier), view: { current?: any } = {}, { ctx } = tui(view);
    handlers.session_start({}, ctx); await settle();
    assert.equal(JSON.parse(readFileSync(process.env.GEKKO_PANEL_STATE!, "utf8")).indicators.telegram, "activo");
    const tickLivePanels = () => { for (const callback of intervals) callback(); };
    const before = probes;
    now += 2999;
    tickLivePanels(); await settle();
    assert.equal(probes, before, "an idle probe remains throttled before its 3-second window");
    state = "fallen"; now += 1;
    tickLivePanels(); tickLivePanels(); await settle();
    assert.equal(probes, before + 1, "the 3-second probe window allows one call");
    assert.equal(JSON.parse(readFileSync(process.env.GEKKO_PANEL_STATE!, "utf8")).indicators.telegram, "caído");
    state = "active"; now += 3000;
    tickLivePanels(); await settle();
    assert.equal(JSON.parse(readFileSync(process.env.GEKKO_PANEL_STATE!, "utf8")).indicators.telegram, "activo");
    state = "reject"; now += 3000;
    tickLivePanels(); await settle();
    assert.equal(JSON.parse(readFileSync(process.env.GEKKO_PANEL_STATE!, "utf8")).indicators.telegram, "caído");
  } finally { Date.now = originalNow; globalThis.setInterval = originalSetInterval; restoreEnv(saved); rmSync(dir, { recursive: true, force: true }); }
});

test("085 S3: a synchronous live probe fault does not prevent panel publishing", async () => {
  const dir = shortTemp("ui"), saved = savedEnv(), originalNow = Date.now, originalSetInterval = globalThis.setInterval;
  const intervals: Array<() => void> = [];
  let now = 10_000, failProbe = false;
  try {
    Date.now = () => now;
    globalThis.setInterval = ((callback: () => void) => {
      intervals.push(callback);
      return { unref() {} } as unknown as ReturnType<typeof setInterval>;
    }) as typeof setInterval;
    Object.assign(process.env, { GEKKO_WS_ROOT: dir, GEKKO_WORKSPACE: "alpha", GEKKO_WORKSPACE_DIR: join(dir, "engagements", "alpha"), GEKKO_PANEL_STATE: join(dir, "panel.json") });
    mkdirSync(process.env.GEKKO_WORKSPACE_DIR!, { recursive: true });
    const { handlers } = registered({
      probe: () => { if (failProbe) throw new Error("probe fault"); return Promise.resolve({ configured: true, running: true }); },
      ensure: async () => ({ ok: true }),
    });
    const view: { current?: any } = {}, { ctx } = tui(view);
    handlers.session_start({}, ctx); await settle();
    writeFileSync(process.env.GEKKO_PANEL_STATE!, "stale");
    failProbe = true; now += 3000;
    for (const callback of intervals) callback();
    await settle();
    assert.doesNotMatch(readFileSync(process.env.GEKKO_PANEL_STATE!, "utf8"), /^stale$/, "a probe fault cannot block the independent panel publish");
  } finally { Date.now = originalNow; globalThis.setInterval = originalSetInterval; restoreEnv(saved); rmSync(dir, { recursive: true, force: true }); }
});

test("085 S3 g: guard maps every probe/flag state into the panel and overlay", async () => {
  const dir = shortTemp("ui"), saved = savedEnv();
  try {
    Object.assign(process.env, { GEKKO_WS_ROOT: dir, GEKKO_WORKSPACE: "alpha", GEKKO_WORKSPACE_DIR: join(dir, "engagements", "alpha") });
    mkdirSync(process.env.GEKKO_WORKSPACE_DIR!, { recursive: true });
    const cases: Array<[typeof TELEGRAM_STATES[number], boolean, { configured: boolean; running: boolean }]> = [
      ["sin configurar", false, { configured: false, running: false }], ["desactivado", false, { configured: true, running: false }],
      ["caído", true, { configured: true, running: false }], ["activo", true, { configured: true, running: true }],
    ];
    const rendered = new Map([["sin configurar", "not configured"], ["desactivado", "off"], ["caído", "down"], ["activo", "active"]]);
    for (const [index, [expected, enabled, result]] of cases.entries()) {
      // Match pi-hitl.sh: a late refresh from another launch must write to its own panel.
      const panel = join(dir, `panel.alpha.${index + 1}.json`);
      process.env.GEKKO_PANEL_STATE = panel;
      writeTelegramEnabled(dir, "alpha", enabled);
      const { commands, handlers } = registered({ probe: async () => result, ensure: async () => ({ ok: true }) });
      const view: { current?: any } = {}, { ctx } = tui(view);
      handlers.session_start({}, ctx); await settle();
      assert.equal(JSON.parse(readFileSync(panel, "utf8")).indicators.telegram, expected);
      await commands["gekko-telegram"].handler("", ctx); await settle();
      assert.match(view.current.render(80).join("\n"), new RegExp(`Status: ${rendered.get(expected)}`));
    }
  } finally { restoreEnv(saved); rmSync(dir, { recursive: true, force: true }); }
});

test("085 S3 h: ensure failures are audited without raw errors and leave TUI usable", async () => {
  const dir = shortTemp("ui"), saved = savedEnv();
  try {
    const audit = join(dir, "audit.jsonl");
    Object.assign(process.env, { GEKKO_WS_ROOT: dir, GEKKO_WORKSPACE: "alpha", GEKKO_WORKSPACE_DIR: join(dir, "engagements", "alpha"), GEKKO_AUDIT: audit });
    mkdirSync(process.env.GEKKO_WORKSPACE_DIR!, { recursive: true }); writeTelegramEnabled(dir, "alpha", true);
    for (const ensure of [async () => ({ ok: false }), async () => { throw new Error("SECRET raw notifier failure"); }]) {
      const { commands, handlers } = registered({ probe: async () => ({ configured: true, running: false }), ensure });
      const view: { current?: any } = {}, { ctx } = tui(view);
      handlers.session_start({}, ctx); await settle();
      await commands["gekko-telegram"].handler("", ctx); await settle();
      assert.match(view.current.render(80).join("\n"), /Status:/);
    }
    const text = readFileSync(audit, "utf8");
    assert.match(text, /notificador no disponible/);
    assert.doesNotMatch(text, /SECRET|raw notifier failure/);
  } finally { restoreEnv(saved); rmSync(dir, { recursive: true, force: true }); }
});

test("085 S3: unresolved workspace roots audit and render the fail-closed overlay without writes", async () => {
  const dir = shortTemp("ui"), saved = savedEnv();
  try {
    const audit = join(dir, "audit.jsonl");
    Object.assign(process.env, { GEKKO_WS_ROOT: join(dir, "missing-root"), GEKKO_WORKSPACE: "alpha", GEKKO_WORKSPACE_DIR: join(dir, "engagements", "alpha"), GEKKO_AUDIT: audit });
    mkdirSync(process.env.GEKKO_WORKSPACE_DIR!, { recursive: true });
    let ensures = 0;
    const { commands } = registered({ probe: async () => ({ configured: true, running: false }), ensure: async () => { ensures++; return { ok: true }; } });
    const view: { current?: any } = {}, { ctx } = tui(view);
    await commands["gekko-telegram"].handler("", ctx); await settle();
    assert.match(view.current.render(100).join("\n"), /Could not resolve the workspace root/);
    assert.equal(ensures, 0);
    assert.equal(readTelegramEnabled(join(dir, "missing-root"), "alpha"), false);
    assert.match(readFileSync(audit, "utf8"), /raíz de workspace inválida/);
  } finally { restoreEnv(saved); rmSync(dir, { recursive: true, force: true }); }
});

test("T3b: only a TUI toolbox Policy confirm uses the remote race; other confirms stay local", async () => {
  const saved = savedEnv(), panel = shortTemp("guard");
  try {
    const open = deferred<boolean>(); let options: { signal?: AbortSignal } | undefined;
    Object.assign(process.env, { GEKKO_EXEC: "toolbox", GEKKO_PANEL_STATE: join(panel, "panel.alpha.123.json"), GEKKO_WORKSPACE: "alpha" });
    const { handlers } = registered();
    const ctx: any = { hasUI: true, mode: "tui", cwd: panel, getContextUsage: () => undefined, sessionManager: { getBranch: () => [] }, ui: {
      confirm: (_title: string, _body: string, next?: { signal?: AbortSignal }) => { options = next; return open.promise; },
      notify() {}, setStatus() {}, setWidget() {}, setFooter() {},
    } };
    handlers.session_start({}, ctx); await settle();
    const pending = handlers.tool_call({ toolName: "bash", input: { command: "passwd operator" } }, ctx);
    await tick();
    assert.ok(options?.signal, "eligible toolbox Policy confirmation receives the broker abort signal");
    open.resolve(true); assert.equal(await pending, undefined);

    let plainOptions: unknown = Symbol("unset");
    process.env.GEKKO_EXEC = "os";
    ctx.ui.confirm = async (_title: string, _body: string, next?: unknown) => { plainOptions = next ?? null; return true; };
    assert.equal(await handlers.tool_call({ toolName: "bash", input: { command: "passwd operator2" } }, ctx), undefined);
    assert.equal(plainOptions, null, "non-eligible confirmation retains ctx.ui.confirm's original call shape");
    handlers.session_shutdown?.({}, ctx);
  } finally { restoreEnv(saved); rmSync(panel, { recursive: true, force: true }); }
});

test("T3d: a restarted TUI session serializes the old approval server and accepts the new launch channel", async () => {
  const saved = savedEnv(), root = shortTemp("restart");
  const dialog = deferred<any>(), runtime = join(root, "run", "gekko"), socketPath = join(runtime, "notify.sock");
  const notifier = createServer((socket) => {
    let data = ""; socket.setEncoding("utf8");
    socket.on("data", (chunk) => { data += chunk; });
    socket.on("end", () => { if (!data) return socket.destroy(); const event = JSON.parse(data); if (event.kind === "dialog") dialog.resolve(event); socket.end('{"ok":true}'); });
  });
  try {
    mkdirSync(runtime, { recursive: true, mode: 0o700 });
    await new Promise<void>((resolve, reject) => notifier.listen(socketPath, resolve).once("error", reject)); chmodSync(socketPath, 0o600);
    writeTelegramEnabled(root, "alpha", true);
    Object.assign(process.env, { GEKKO_EXEC: "toolbox", GEKKO_PANEL_STATE: join(root, ".gekko-state", "panel.alpha.123.json"), GEKKO_WORKSPACE: "alpha", GEKKO_WS_ROOT: root, XDG_RUNTIME_DIR: join(root, "run") });
    const open = deferred<boolean>();
    const { handlers } = registered();
    const ctx: any = { hasUI: true, mode: "tui", cwd: root, getContextUsage: () => undefined, sessionManager: { getBranch: () => [] }, ui: {
      confirm: (_title: string, _body: string, options?: { signal?: AbortSignal }) => new Promise<boolean>((resolve) => {
        options?.signal?.addEventListener("abort", () => resolve(false), { once: true }); open.promise.then(resolve);
      }), notify() {}, setStatus() {}, setWidget() {}, setFooter() {},
    } };
    handlers.session_start({}, ctx); await settle();
    handlers.session_start({}, ctx); await settle(); await settle();
    const pending = handlers.tool_call({ toolName: "bash", input: { command: "passwd operator" } }, ctx);
    const event = await Promise.race([dialog.promise, new Promise<never>((_resolve, reject) => setTimeout(() => reject(new Error("dialog timeout")), 1000))]);
    const send = makeSendApproval({ root, timeoutMs: 500 });
    assert.deepEqual(await send("123", { prompt: event.dialog.id, answer: true, scope: "call", technique: "password", user: 42, ws: "alpha" }), { ok: true });
    assert.equal(await pending, undefined);
    handlers.session_shutdown?.({}, ctx);
  } finally {
    await new Promise<void>((resolve) => notifier.close(() => resolve()));
    restoreEnv(saved); rmSync(root, { recursive: true, force: true });
  }
});

test("T3f: every session restart closes the old approval socket and rejects its prompt", async () => {
  for (const restart of ["non-tui", "no-panel"] as const) {
    const saved = savedEnv(), root = shortTemp("restart-stop"), runtime = join(root, "run", "gekko");
    const events: any[] = [], notifier = createServer((socket) => {
      let data = ""; socket.setEncoding("utf8"); socket.on("error", () => {}); socket.on("data", (chunk) => { data += chunk; });
      socket.on("end", () => { try { const event = JSON.parse(data); if (event.kind === "dialog") events.push(event); } catch {} if (!socket.destroyed) socket.end('{"ok":true}'); });
    });
    try {
      mkdirSync(runtime, { recursive: true, mode: 0o700 });
      await new Promise<void>((resolve, reject) => notifier.listen(join(runtime, "notify.sock"), resolve).once("error", reject)); chmodSync(join(runtime, "notify.sock"), 0o600);
      writeTelegramEnabled(root, "alpha", true);
      const panel = join(root, ".gekko-state", "panel.alpha.123.json");
      Object.assign(process.env, { GEKKO_EXEC: "toolbox", GEKKO_PANEL_STATE: panel, GEKKO_WORKSPACE: "alpha", GEKKO_WS_ROOT: root, XDG_RUNTIME_DIR: join(root, "run") });
      const open = deferred<boolean>(), { handlers } = registered();
      const ctx: any = { hasUI: true, mode: "tui", cwd: root, getContextUsage: () => undefined, sessionManager: { getBranch: () => [] }, ui: {
        confirm: (_t: string, _b: string, options?: { signal?: AbortSignal }) => new Promise<boolean>((resolve) => { options?.signal?.addEventListener("abort", () => resolve(false), { once: true }); open.promise.then(resolve); }),
        notify() {}, setStatus() {}, setWidget() {}, setFooter() {},
      } };
      await handlers.session_start({}, ctx);
      const pending = handlers.tool_call({ toolName: "bash", input: { command: "passwd operator" } }, ctx);
      const event = await Promise.race([waitForEvent(events, "dialog"), new Promise<never>((_r, reject) => setTimeout(() => reject(new Error("dialog timeout")), 1000))]);
      const nextCtx = restart === "non-tui" ? { ...ctx, mode: "print" } : ctx;
      if (restart === "no-panel") delete process.env.GEKKO_PANEL_STATE;
      await handlers.session_start({}, nextCtx);
      assert.throws(() => lstatSync(join(`${panel}.chat.d`, "sock")), /ENOENT/, `${restart} closes the old socket before returning`);
      const send = makeSendApproval({ root, timeoutMs: 250 });
      assert.equal((await send("123", { prompt: event.dialog.id, answer: true, scope: "call", technique: event.dialog.technique, user: 7, ws: "alpha" })).ok, false);
      assert.notEqual(await pending, undefined, `${restart} closes the old prompt`);
    } finally { await new Promise<void>((resolve) => notifier.close(() => resolve())); restoreEnv(saved); rmSync(root, { recursive: true, force: true }); }
  }
});

test("085 S3: panel Telegram state constant serializes, renders, and rejects invalid values", () => {
  for (const telegram of TELEGRAM_STATES) {
    const state = buildPanelState(newRuntime(Date.now()), { indicators: { telegram } }, Date.now());
    assert.equal(state.indicators?.telegram, telegram);
    assert.match(JSON.stringify(state.cards[0]), new RegExp(`telegram.*${telegram}`));
  }
  const state = buildPanelState(newRuntime(Date.now()), { indicators: { telegram: "activo" } }, Date.now());
  const bad = JSON.parse(JSON.stringify(state)); bad.indicators.telegram = "unknown";
  assert.deepEqual(parsePanelState(JSON.stringify(bad)), { ok: false, reason: "indicators inválido" });
});
