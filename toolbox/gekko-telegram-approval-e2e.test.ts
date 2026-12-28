// T3b: real approval client → TUI-native per-launch server → open guard-style prompt.
import assert from "node:assert/strict";
import { chmodSync, mkdirSync, mkdtempSync, readFileSync, rmSync, symlinkSync, writeFileSync } from "node:fs";
import { createServer } from "node:net";
import { join } from "node:path";
import { after, test } from "node:test";
import { makeSendApproval } from "./gekko-approval-client.ts";
import { createGekkoGuard } from "./gekko-guard.ts";
import { operatorConfirm, startApprovalServer, type OpenPrompt } from "./gekko-telegram-approval.ts";
import { runtime } from "./gekko-panel.ts";
import { remoteDurationValid } from "./gekko-guard.ts";
import { writeTelegramEnabled } from "./gekko-workspace.ts";

// Telegram approval sockets live under XDG_RUNTIME_DIR: never depend on the ambient one.
const originalRuntimeDir = process.env.XDG_RUNTIME_DIR;
const privateRuntimeDir = mkdtempSync("/tmp/gk-rt-");
// Sin docker ni podman reales: Podman crea XDG_RUNTIME_DIR/libpod mientras la prueba borra su carpeta (ENOTEMPTY) y deja un proceso por carpeta.
for (const name of ["docker", "podman"]) writeFileSync(join(privateRuntimeDir, name), "#!/bin/sh\nexit 1\n", { mode: 0o700 });
process.env.PATH = `${privateRuntimeDir}:${process.env.PATH}`;
process.env.XDG_RUNTIME_DIR = privateRuntimeDir;
after(() => { if (originalRuntimeDir === undefined) delete process.env.XDG_RUNTIME_DIR; else process.env.XDG_RUNTIME_DIR = originalRuntimeDir; rmSync(privateRuntimeDir, { recursive: true, force: true }); });

const waitFor = async (predicate: () => boolean, ms = 2000) => {
  const end = Date.now() + ms;
  while (!predicate()) {
    if (Date.now() > end) throw new Error("timeout");
    await new Promise((resolve) => setTimeout(resolve, 10));
  }
};

test("T3b: makeSendApproval answers one real eligible TUI prompt end to end", async () => {
  const root = mkdtempSync("/tmp/gk-tga-e2e-");
  const panel = join(root, ".gekko-state", "panel.demo.123.json");
  mkdirSync(join(root, ".gekko-state"), { mode: 0o700 });
  let prompt: OpenPrompt | undefined;
  const server = await startApprovalServer({ panelState: panel, revalidate: (id, technique) =>
    prompt?.id === id && prompt.meta.technique === technique && prompt.meta.exec === "toolbox" });
  try {
    const pending = operatorConfirm({ confirm: (_title, _body, options) =>
      new Promise<boolean>((resolve) => options?.signal?.addEventListener("abort", () => resolve(false))) },
    "GEKKO · modo DEFAULT", "modificar contraseña", { technique: "password", duration: 60, exec: "toolbox" },
    { onOpen: (opened) => { prompt = opened; } });
    await waitFor(() => prompt !== undefined);
    const sendApproval = makeSendApproval({ root, timeoutMs: 1000 });
    assert.deepEqual(await sendApproval("123", {
      prompt: prompt!.id, answer: true, scope: "technique", technique: "password", user: 17, ws: "demo",
    }), { ok: true });
    assert.deepEqual(await pending, { approved: true, scope: "technique", channel: "telegram", user: 17 });
  } finally {
    await server.stop();
    rmSync(root, { recursive: true, force: true });
  }
});

type RecordedEvent = { kind: "dialog" | "resolved"; dialog: { id: string; technique: string; duration: number; exec: string } };
function savedEnv() { return { ...process.env }; }
function restoreEnv(saved: NodeJS.ProcessEnv) { for (const key of Object.keys(process.env)) if (!(key in saved)) delete process.env[key]; Object.assign(process.env, saved); }
const tick = () => new Promise<void>(resolve => setImmediate(resolve));
async function settle() { await tick(); await tick(); await tick(); }
async function waitForEvent(events: RecordedEvent[], kind: RecordedEvent["kind"], count = 1) {
  await waitFor(() => events.filter(event => event.kind === kind).length >= count);
  return events.filter(event => event.kind === kind).at(-1)!;
}

/** Real guard + real approval client, with only the notifier daemon replaced by a private recorder. */
async function guardHarness(options: { duration?: string; badChannel?: boolean; parentUnsafe?: boolean; runtimeDir?: string } = {}) {
  const root = mkdtempSync("/tmp/gk-tga-guard-"), saved = savedEnv(), ws = "demo", launch = "123";
  const panel = join(root, ".gekko-state", `panel.${ws}.${launch}.json`), runtimeRoot = options.runtimeDir ?? join(root, "runtime"), runtime = join(runtimeRoot, "gekko"), audit = join(root, "audit.jsonl");
  const events: RecordedEvent[] = [];
  mkdirSync(join(root, ".gekko-state"), { recursive: true, mode: 0o700 });
  mkdirSync(runtime, { recursive: true, mode: 0o700 });
  writeTelegramEnabled(root, ws, true);
  if (options.parentUnsafe) chmodSync(join(root, ".gekko-state"), 0o775);
  const notifier = createServer(socket => {
    let input = ""; socket.setEncoding("utf8"); socket.on("error", () => {});
    socket.on("data", chunk => { input += chunk; });
    socket.on("end", () => {
      try { const event = JSON.parse(input); if (event.kind === "dialog" || event.kind === "resolved") events.push(event); } catch { /* test recorder */ }
      if (!socket.destroyed) socket.end('{"ok":true}\n');
    });
  });
  const notifierPath = join(runtime, "notify.sock");
  await new Promise<void>((resolve, reject) => notifier.listen(notifierPath, resolve).once("error", reject)); chmodSync(notifierPath, 0o600);
  Object.assign(process.env, { GEKKO_WS_ROOT: root, GEKKO_WORKSPACE: ws, GEKKO_EXEC: "toolbox", GEKKO_PANEL_STATE: panel,
    GEKKO_AUDIT: audit, XDG_RUNTIME_DIR: runtimeRoot, ...(options.duration === undefined ? {} : { GEKKO_POLICY_MINS: options.duration }) });
  if (options.badChannel) symlinkSync(root, `${panel}.chat.d`);
  const handlers: Record<string, any> = {}, commands: Record<string, any> = {};
  createGekkoGuard({ on(name: string, handler: any) { handlers[name] = handler; }, registerCommand(name: string, command: any) { commands[name] = command; }, registerShortcut() {} } as any);
  let confirmCalls = 0, resolveConfirm: ((value: boolean) => void) | undefined, confirmOptions: any;
  const ctx: any = { hasUI: true, mode: "tui", cwd: root, getContextUsage: () => undefined, sessionManager: { getBranch: () => [] }, ui: {
    confirm(_title: string, _body: string, options?: any) { confirmCalls++; confirmOptions = options; return new Promise<boolean>(resolve => { resolveConfirm = resolve; options?.signal?.addEventListener("abort", () => resolve(false), { once: true }); }); },
    notify() {}, setStatus() {}, setWidget() {}, setFooter() {},
  } };
  await handlers.session_start({}, ctx);
  const call = (command = "passwd operator") => handlers.tool_call({ toolName: "bash", input: { command } }, ctx);
  const sender = makeSendApproval({ root, timeoutMs: 700 });
  const close = async () => { handlers.session_shutdown?.({}, ctx); await settle(); await new Promise<void>(resolve => notifier.close(() => resolve())); await settle(); restoreEnv(saved); rmSync(root, { recursive: true, force: true }); };
  return { root, ws, launch, audit, events, handlers, commands, ctx, call, sender, close, get confirmCalls() { return confirmCalls; }, get confirmOptions() { return confirmOptions; }, tui: (value: boolean) => resolveConfirm?.(value) };
}

async function dialog(h: Awaited<ReturnType<typeof guardHarness>>) {
  const count = h.events.filter(event => event.kind === "dialog").length;
  const pending = h.call(); const event = await waitForEvent(h.events, "dialog", count + 1);
  return { pending, event };
}

// S3 (a): the remote call scope authorizes exactly this pending invocation.
test("T3e a: Telegram call allows only the pending call and does not grant the technique", async () => {
  const h = await guardHarness();
  try {
    const { pending, event } = await dialog(h);
    assert.deepEqual(await h.sender(h.launch, { prompt: event.dialog.id, answer: true, scope: "call", technique: event.dialog.technique, user: 7, ws: h.ws }), { ok: true });
    assert.equal(await pending, undefined); await waitForEvent(h.events, "resolved");
    assert.equal(runtime.auth.some((grant) => grant.action === event.dialog.technique), false, "call scope grants nothing");
    const next = h.call(); await waitFor(() => h.confirmCalls === 2); h.tui(false); assert.notEqual(await next, undefined);
    assert.match(readFileSync(h.audit, "utf8"), /confirmado:telegram:call/);
  } finally { await h.close(); }
});

test("T3e b: Telegram technique grants once and a later grant answer never revokes it", async () => {
  const h = await guardHarness();
  try {
    const first = await dialog(h);
    assert.deepEqual(await h.sender(h.launch, { prompt: first.event.dialog.id, answer: true, scope: "technique", technique: first.event.dialog.technique, user: 7, ws: h.ws }), { ok: true });
    assert.equal(await first.pending, undefined); await waitForEvent(h.events, "resolved");
    const firstGrant = runtime.auth.find((grant) => grant.action === first.event.dialog.technique);
    assert.ok(firstGrant && firstGrant.until > Date.now(), "technique scope grants once with a live configured expiry");
    const second = await dialog(h);
    assert.deepEqual(await h.sender(h.launch, { prompt: second.event.dialog.id, answer: true, scope: "technique", technique: second.event.dialog.technique, user: 7, ws: h.ws }), { ok: true });
    assert.equal(await second.pending, undefined); await waitForEvent(h.events, "resolved", 2);
    assert.equal(runtime.auth.find((grant) => grant.action === first.event.dialog.technique)?.until, firstGrant.until, "a later technique answer never revokes or extends the existing expiry");
    // Tras aprobar scope:"technique", cambiar a modo agresivo y verificar que la siguiente llamada pasa sin dialog ni segunda confirmación; repetir una aprobación de técnica existente y comprobar que sigue autoautorizada.
    await h.commands["gekko-mode"].handler("aggressive", h.ctx);
    assert.equal(runtime.mode.effective, "aggressive");
    assert.equal(await h.call("passwd operator-aggressive"), undefined, "the granted technique remains autoauthorized for the next call");
    assert.equal(h.confirmCalls, 2, "the next call opens neither a dialog nor a second confirmation");
  } finally { await h.close(); }
});

test("T3e c: another technique is rejected and leaves the original call pending and ungranted", async () => {
  const h = await guardHarness();
  try {
    const { pending, event } = await dialog(h);
    assert.deepEqual(await h.sender(h.launch, { prompt: event.dialog.id, answer: true, scope: "technique", technique: "account", user: 7, ws: h.ws }), { ok: false, reason: "ineligible" });
    assert.equal(h.confirmCalls, 1); h.tui(false); assert.notEqual(await pending, undefined);
    await waitForEvent(h.events, "resolved"); assert.doesNotMatch(readFileSync(h.audit, "utf8"), /confirmado:telegram/);
  } finally { await h.close(); }
});

test("T3e d: changing GEKKO_EXEC while the dialog is open rejects Telegram authorization", async () => {
  const h = await guardHarness();
  try {
    const { pending, event } = await dialog(h); process.env.GEKKO_EXEC = "os";
    assert.deepEqual(await h.sender(h.launch, { prompt: event.dialog.id, answer: true, scope: "call", technique: event.dialog.technique, user: 7, ws: h.ws }), { ok: false, reason: "ineligible" });
    h.tui(false); assert.notEqual(await pending, undefined); await waitForEvent(h.events, "resolved");
  } finally { await h.close(); }
});

test("T3e e: TUI first makes Telegram receive resolved and grants nothing extra", async () => {
  const h = await guardHarness();
  try {
    const { pending, event } = await dialog(h); h.tui(true); assert.equal(await pending, undefined); await waitForEvent(h.events, "resolved");
    assert.equal(runtime.auth.some((grant) => grant.action === event.dialog.technique), false, "TUI-first grants nothing extra");
    assert.deepEqual(await h.sender(h.launch, { prompt: event.dialog.id, answer: true, scope: "technique", technique: event.dialog.technique, user: 7, ws: h.ws }), { ok: false, reason: "resolved" });
    const next = h.call(); await waitFor(() => h.confirmCalls === 2); h.tui(false); assert.notEqual(await next, undefined);
  } finally { await h.close(); }
});

test("T3e f: session shutdown closes the remote prompt and authorizes nothing", async () => {
  const h = await guardHarness();
  try {
    const { pending, event } = await dialog(h); h.handlers.session_shutdown({}, h.ctx); await settle();
    assert.notEqual(await pending, undefined, "shutdown resolves the local race as rejection");
    assert.equal((await h.sender(h.launch, { prompt: event.dialog.id, answer: true, scope: "call", technique: event.dialog.technique, user: 7, ws: h.ws })).ok, false);
    await waitForEvent(h.events, "resolved");
  } finally { await h.close(); }
});

test("T3e g: every close path emits resolved without awaiting notifier delivery", async () => {
  const h = await guardHarness();
  try {
    for (const answer of [true, false]) { const { pending } = await dialog(h); h.tui(answer); await pending; }
    const remoteYes = await dialog(h); await h.sender(h.launch, { prompt: remoteYes.event.dialog.id, answer: true, scope: "call", technique: remoteYes.event.dialog.technique, user: 7, ws: h.ws }); await remoteYes.pending;
    const remoteNo = await dialog(h); await h.sender(h.launch, { prompt: remoteNo.event.dialog.id, answer: false, scope: "call", technique: remoteNo.event.dialog.technique, user: 7, ws: h.ws }); await remoteNo.pending;
    await waitForEvent(h.events, "resolved", 4);
    assert.equal(h.events.filter(event => event.kind === "resolved").length, 4);
  } finally { await h.close(); }
});

test("T3e h: remote audit records channel, user, scope and duration but never a PIN", async () => {
  const h = await guardHarness();
  try {
    const { pending, event } = await dialog(h); await h.sender(h.launch, { prompt: event.dialog.id, answer: true, scope: "call", technique: event.dialog.technique, user: 77, ws: h.ws }); await pending;
    const audit = readFileSync(h.audit, "utf8"); assert.match(audit, /user=77 scope=call duration=/); assert.doesNotMatch(audit, /913274|PIN/i);
  } finally { await h.close(); }
});

test("T3e i: an unsafe approval channel is audited and confirmation remains local-only", async () => {
  const h = await guardHarness({ parentUnsafe: true });
  try {
    const before = h.events.filter(event => event.kind === "dialog").length;
    const pending = h.call(); await waitFor(() => h.confirmCalls === 1); assert.equal(h.events.filter(event => event.kind === "dialog").length, before, "the live recorder observes no new remote dialog");
    assert.match(readFileSync(h.audit, "utf8"), /servidor_aprobacion_no_disponible.*parent_unsafe/); assert.equal(h.confirmOptions, undefined); h.tui(true); assert.equal(await pending, undefined);
  } finally { await h.close(); }
});

test("T3g: an over-long approval socket path is audited and stays local-only", async () => {
  const runtimeDir = mkdtempSync(join("/tmp", `gk-runtime-${"x".repeat(48)}-`));
  const h = await guardHarness({ runtimeDir });
  try {
    const pending = h.call(); await waitFor(() => h.confirmCalls === 1); await settle();
    assert.equal(h.events.filter(event => event.kind === "dialog").length, 0, "no remote dialog is advertised");
    assert.equal(h.confirmOptions, undefined, "the local dialog keeps its original call shape");
    assert.match(readFileSync(h.audit, "utf8"), /servidor_aprobacion_no_disponible.*path_too_long/);
    h.tui(true); assert.equal(await pending, undefined);
  } finally { await h.close(); rmSync(runtimeDir, { recursive: true, force: true }); }
});

test("T3e j: real client derives the guard daemon path from its panel root and launch id", async () => {
  const h = await guardHarness();
  try {
    const { pending, event } = await dialog(h);
    assert.deepEqual(await h.sender("999", { prompt: event.dialog.id, answer: true, scope: "call", technique: event.dialog.technique, user: 7, ws: h.ws }), { ok: false, reason: "dir_missing" });
    assert.deepEqual(await h.sender(h.launch, { prompt: event.dialog.id, answer: true, scope: "call", technique: event.dialog.technique, user: 7, ws: h.ws }), { ok: true }); assert.equal(await pending, undefined);
  } finally { await h.close(); }
});

test("T3f: remote duration validity follows the policy-duration parser", () => {
  for (const [raw, valid] of [["0", false], ["", false], [" 60 ", true], ["1234567890", false], ["not-a-number", false]] as const)
    assert.equal(remoteDurationValid(raw), valid, `GEKKO_POLICY_MINS=${JSON.stringify(raw)}`);
});

test("T3e k: a non-numeric policy duration pins the local-only confirmation path", async () => {
  const h = await guardHarness({ duration: "not-a-number" });
  try {
    const pending = h.call(); await waitFor(() => h.confirmCalls === 1); assert.equal(h.events.filter(event => event.kind === "dialog").length, 0); assert.equal(h.confirmOptions, undefined); h.tui(false); assert.notEqual(await pending, undefined);
  } finally { await h.close(); }
});
