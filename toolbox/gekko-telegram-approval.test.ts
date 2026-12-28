import assert from "node:assert/strict";
import { chmodSync, lstatSync, mkdirSync, mkdtempSync, readFileSync, rmSync, symlinkSync, unlinkSync, writeFileSync } from "node:fs";
import { connect, createServer } from "node:net";
import { join } from "node:path";
import { after, afterEach, test } from "node:test";
import { answerPrompt, approvalSocketPath, openPrompt, operatorConfirm, startApprovalServer } from "./gekko-telegram-approval.ts";
import { makeSendApproval } from "./gekko-approval-client.ts";

const temps: string[] = [];
const originalRuntimeDir = process.env.XDG_RUNTIME_DIR;
const runtimeDir = mkdtempSync("/tmp/gk-a-runtime-");
process.env.XDG_RUNTIME_DIR = runtimeDir;
afterEach(() => { for (const dir of temps.splice(0)) rmSync(dir, { recursive: true, force: true }); });
after(() => { if (originalRuntimeDir === undefined) delete process.env.XDG_RUNTIME_DIR; else process.env.XDG_RUNTIME_DIR = originalRuntimeDir; rmSync(runtimeDir, { recursive: true, force: true }); });
const meta = { technique: "network", duration: 60, exec: "toolbox" as const };
const tick = () => new Promise<void>((resolve) => setImmediate(resolve));
function temp() { const dir = mkdtempSync("/tmp/gk-a-"); temps.push(dir); return dir; }
function deferred<T>() { let resolve!: (value: T) => void; const promise = new Promise<T>((r) => { resolve = r; }); return { promise, resolve }; }

async function frames(sock: string, input: unknown[]): Promise<any[]> {
  return await new Promise((resolve, reject) => {
    const socket = connect(sock); let buffer = ""; const received: any[] = [];
    socket.setEncoding("utf8");
    socket.once("error", reject);
    socket.on("connect", () => { for (const frame of input) socket.write(typeof frame === "string" ? frame + "\n" : JSON.stringify(frame) + "\n"); });
    socket.on("data", (chunk: string) => { buffer += chunk; let nl; while ((nl = buffer.indexOf("\n")) >= 0) { received.push(JSON.parse(buffer.slice(0, nl))); buffer = buffer.slice(nl + 1); } });
    socket.on("close", () => resolve(received));
  });
}

test("T3g derives one short runtime socket and rejects an over-long path", () => {
  const panelState = "/tmp/gk-a/panel.demo.123.json";
  const first = approvalSocketPath(panelState, "/tmp/gk-runtime");
  assert.equal(first.ok, true);
  if (first.ok) assert.match(first.sock, /^\/tmp\/gk-runtime\/gekko\/approval\/[0-9a-f]{32}\.sock$/);
  assert.deepEqual(approvalSocketPath(panelState, join("/tmp", "x".repeat(100))), { ok: false, reason: "path_too_long" });
  assert.deepEqual(approvalSocketPath(panelState, "relative"), { ok: false, reason: "no_runtime" });
});

test("T3a broker resolves exactly one answer and removes it", async () => {
  const prompt = openPrompt(meta);
  assert.equal(answerPrompt(prompt.id, { value: true, scope: "call", channel: "telegram", user: 42 }).ok, true);
  assert.deepEqual(await prompt.answered, { value: true, scope: "call", channel: "telegram", user: 42 });
  assert.deepEqual(answerPrompt(prompt.id, { value: false, scope: "call", channel: "telegram", user: 42 }), { ok: false, reason: "resolved" });
});

test("T3a broker closes and expires unresolved prompts", async () => {
  const closed = openPrompt(meta), expired = openPrompt({ ...meta, timeoutMs: 10 });
  closed.close();
  await assert.rejects(closed.answered, /closed/);
  await assert.rejects(expired.answered, /timeout/);
  assert.deepEqual(answerPrompt(closed.id, { value: true, scope: "call", channel: "telegram", user: 1 }), { ok: false, reason: "resolved" });
  assert.deepEqual(answerPrompt(expired.id, { value: true, scope: "call", channel: "telegram", user: 1 }), { ok: false, reason: "resolved" });
});

test("T3a operatorConfirm returns the TUI result, settles its remote prompt, and closes it", async () => {
  let signal: AbortSignal | undefined, opened: ReturnType<typeof openPrompt> | undefined;
  const result = await operatorConfirm({ confirm: async (_t, _b, options) => { signal = options?.signal; return true; } }, "title", "body", meta,
    { onOpen: (prompt) => { opened = prompt; } });
  assert.deepEqual(result, { approved: true, scope: "call", channel: "tui" });
  assert.equal(signal?.aborted, true);
  await assert.rejects(opened!.answered, /resolved/);
});

test("T3a operatorConfirm lets Telegram win and aborts Pi's supported dialog", async () => {
  const ui = deferred<boolean>(); let signal: AbortSignal | undefined; let promptId = "";
  const result = operatorConfirm({ confirm: async (_t, _b, options) => { signal = options?.signal; return ui.promise; } }, "title", "body", meta, { onOpen: (prompt) => { promptId = prompt.id; } });
  await tick();
  assert.equal(answerPrompt(promptId, { value: true, scope: "technique", channel: "telegram", user: 7 }).ok, true);
  assert.deepEqual(await result, { approved: true, scope: "technique", channel: "telegram", user: 7 });
  assert.equal(signal?.aborted, true);
  ui.resolve(false);
});

test("T3a server authenticates only its approval key and accepts one exact answer after revalidation", async () => {
  const root = temp(), panelState = join(root, ".gekko-state", "panel.lab_1.123.json");
  const prompt = openPrompt(meta); let calls = 0;
  const server = await startApprovalServer({ panelState, revalidate: (id, technique) => { calls++; return id === prompt.id && technique === "network"; } });
  try {
    assert.equal(lstatSync(server.dir).mode & 0o777, 0o700);
    assert.equal(lstatSync(server.auth).mode & 0o777, 0o600);
    const key = readFileSync(server.auth, "utf8").trim();
    assert.deepEqual(await frames(server.sock, [{ type: "auth", key: "wrong" }]), []);
    assert.deepEqual(await frames(server.sock, [{ type: "auth", key }, { type: "answer", channel: "telegram", prompt: prompt.id, value: true, scope: "technique", technique: "network", user: 42 }, { type: "answer", channel: "telegram", prompt: prompt.id, value: false, scope: "call", technique: "network", user: 42 }]), [{ ok: true }]);
    assert.equal(calls, 1);
    assert.deepEqual(await prompt.answered, { value: true, scope: "technique", channel: "telegram", user: 42 });
  } finally { await server.stop(); }
});

test("T3a server rejects malformed modes, stale prompts, and failed revalidation", async () => {
  const root = temp(), panelState = join(root, ".gekko-state", "panel.lab_1.123.json");
  const prompt = openPrompt(meta);
  const server = await startApprovalServer({ panelState, revalidate: () => ({ ok: false, reason: "mismatch" }) });
  try {
    const key = readFileSync(server.auth, "utf8").trim();
    assert.deepEqual(await frames(server.sock, [{ type: "auth", key }, { type: "answer", channel: "telegram", prompt: prompt.id, value: true, scope: "call", technique: "network", user: 42, extra: true }]), [{ ok: false, reason: "ineligible" }]);
    assert.deepEqual(await frames(server.sock, [{ type: "auth", key }, { type: "answer", channel: "telegram", prompt: prompt.id, value: true, scope: "call", technique: "network", user: 42 }]), [{ ok: false, reason: "mismatch" }]);
    prompt.close();
    await assert.rejects(prompt.answered, /closed/);
    assert.deepEqual(await frames(server.sock, [{ type: "auth", key }, { type: "answer", channel: "telegram", prompt: prompt.id, value: true, scope: "call", technique: "network", user: 42 }]), [{ ok: false, reason: "resolved" }]);
  } finally { await server.stop(); }
});

test("T3a server cleanup deletes its key and socket and refuses a symlinked channel directory", async () => {
  const root = temp(), panelState = join(root, ".gekko-state", "panel.lab_1.123.json");
  const server = await startApprovalServer({ panelState, revalidate: () => true });
  const { auth, sock } = server;
  await server.stop();
  assert.throws(() => lstatSync(auth)); assert.throws(() => lstatSync(sock));
  const target = join(root, "target"), symlinkedPanel = join(root, ".gekko-state", "panel.lab_1.124.json");
  symlinkSync(target, `${symlinkedPanel}.chat.d`);
  await assert.rejects(startApprovalServer({ panelState: symlinkedPanel, revalidate: () => true }), /channel_unsafe/);
});

test("T3c rejects timeout and pre-aborted TUI confirmation without opening a dialog", async () => {
  await assert.doesNotReject(async () => {
    const result = await operatorConfirm({ confirm: async () => new Promise<boolean>(() => {}) }, "title", "body", { ...meta, timeoutMs: 10 });
    assert.deepEqual(result, { approved: false, scope: "call", channel: "tui" });
  });

  let opened = false, confirmed = false;
  const abort = new AbortController(); abort.abort();
  assert.deepEqual(await operatorConfirm({ confirm: async () => { confirmed = true; return true; } }, "title", "body", meta, { signal: abort.signal, onOpen: () => { opened = true; } }),
    { approved: false, scope: "call", channel: "tui" });
  assert.equal(opened, false);
  assert.equal(confirmed, false);
});

test("T3c claims the prompt atomically for the first TUI or Telegram answer", async () => {
  const tui = deferred<boolean>(); let id = "";
  const tuiFirst = operatorConfirm({ confirm: async () => tui.promise }, "title", "body", meta, { onOpen: (prompt) => { id = prompt.id; } });
  tui.resolve(true);
  await tick();
  assert.deepEqual(answerPrompt(id, { value: false, scope: "call", channel: "telegram", user: 1 }), { ok: false, reason: "resolved" });
  assert.deepEqual(await tuiFirst, { approved: true, scope: "call", channel: "tui" });

  const other = deferred<boolean>(); let otherId = "";
  const telegramFirst = operatorConfirm({ confirm: async () => other.promise }, "title", "body", meta, { onOpen: (prompt) => { otherId = prompt.id; } });
  assert.equal(answerPrompt(otherId, { value: true, scope: "call", channel: "telegram", user: 2 }).ok, true);
  other.resolve(true);
  assert.deepEqual(await telegramFirst, { approved: true, scope: "call", channel: "telegram", user: 2 });
});

test("T3d repairs only the owned channel directory, never its parent, and preserves file replacements", { skip: process.platform !== "linux" }, async () => {
  for (const parentMode of [0o755, 0o300]) {
    const root = temp(), parent = join(root, ".gekko-state"), panelState = join(parent, "panel.lab_1.123.json");
    const dir = `${panelState}.chat.d`;
    mkdirSync(parent, { recursive: true, mode: 0o700 }); chmodSync(parent, parentMode);
    mkdirSync(dir, { recursive: true, mode: 0o700 }); chmodSync(dir, 0o300);
    const server = await startApprovalServer({ panelState, revalidate: () => true });
    try {
      assert.equal(lstatSync(parent).mode & 0o777, parentMode);
      assert.equal(lstatSync(server.dir).mode & 0o777, 0o700);
      assert.equal(lstatSync(server.sock).mode & 0o777, 0o600);
      unlinkSync(server.auth); writeFileSync(server.auth, "replacement\n", { mode: 0o600 });
    } finally { await server.stop(); }
    assert.equal(readFileSync(server.auth, "utf8"), "replacement\n");
    chmodSync(parent, 0o700);
  }
});

test("T3d stop preserves a replacement socket at the public path", async () => {
  const root = temp(), parent = join(root, ".gekko-state"), panelState = join(parent, "panel.lab_1.123.json");
  mkdirSync(parent, { recursive: true, mode: 0o700 });
  const server = await startApprovalServer({ panelState, revalidate: () => true });
  const replacement = createServer();
  try {
    unlinkSync(server.sock);
    await new Promise<void>((resolve, reject) => replacement.listen(server.sock, resolve).once("error", reject));
    await server.stop();
    assert.equal(lstatSync(server.sock).isSocket(), true);
  } finally { await new Promise<void>((resolve) => replacement.close(() => resolve())); }
});

test("T3c server serializes split answer frames while revalidation is pending", async () => {
  const root = temp(), panelState = join(root, ".gekko-state", "panel.lab_1.123.json");
  const first = openPrompt(meta), second = openPrompt(meta), entered = deferred<void>(), release = deferred<boolean>();
  const server = await startApprovalServer({ panelState, revalidate: async () => { entered.resolve(); return await release.promise; } });
  try {
    const key = readFileSync(server.auth, "utf8").trim();
    const received = new Promise<any[]>((resolve, reject) => {
      const socket = connect(server.sock); const replies: any[] = []; let buffer = "";
      socket.setEncoding("utf8"); socket.once("error", reject);
      socket.on("connect", async () => {
        socket.write(JSON.stringify({ type: "auth", key }) + "\n");
        socket.write(JSON.stringify({ type: "answer", channel: "telegram", prompt: first.id, value: true, scope: "call", technique: "network", user: 1 }) + "\n");
        await entered.promise;
        socket.write(JSON.stringify({ type: "answer", channel: "telegram", prompt: second.id, value: true, scope: "call", technique: "network", user: 2 }) + "\n");
        await new Promise<void>((resolve) => setTimeout(resolve, 20)); // el servidor debe leer el segundo mensaje antes de cerrar: sin leer, el cierre llega como ECONNRESET
        release.resolve(true);
      });
      socket.on("data", (chunk: string) => { buffer += chunk; let nl; while ((nl = buffer.indexOf("\n")) >= 0) { replies.push(JSON.parse(buffer.slice(0, nl))); buffer = buffer.slice(nl + 1); } });
      socket.on("close", () => resolve(replies));
    });
    assert.deepEqual(await received, [{ ok: true }]);
    assert.deepEqual(await first.answered, { value: true, scope: "call", channel: "telegram", user: 1 });
    assert.deepEqual(answerPrompt(second.id, { value: false, scope: "call", channel: "telegram", user: 2 }), { ok: true });
  } finally { await server.stop(); }
});

test("T3c leaves the prompt open when the client disconnects during revalidation", async () => {
  const root = temp(), panelState = join(root, ".gekko-state", "panel.lab_1.123.json");
  const prompt = openPrompt(meta), entered = deferred<void>(), release = deferred<boolean>();
  const server = await startApprovalServer({ panelState, revalidate: async () => { entered.resolve(); return await release.promise; } });
  try {
    const key = readFileSync(server.auth, "utf8").trim();
    const socket = connect(server.sock);
    await new Promise<void>((resolve, reject) => { socket.once("connect", resolve); socket.once("error", reject); });
    socket.write(JSON.stringify({ type: "auth", key }) + "\n");
    socket.write(JSON.stringify({ type: "answer", channel: "telegram", prompt: prompt.id, value: true, scope: "call", technique: "network", user: 1 }) + "\n");
    await entered.promise;
    const closed = new Promise<void>((resolve) => socket.once("close", () => resolve()));
    socket.destroy(); await closed; await new Promise<void>((resolve) => setTimeout(resolve, 20)); release.resolve(true); await tick();
    assert.equal(answerPrompt(prompt.id, { value: false, scope: "call", channel: "telegram", user: 1 }).ok, true);
    assert.deepEqual(await prompt.answered, { value: false, scope: "call", channel: "telegram", user: 1 });
  } finally { await server.stop(); }
});

test("T3c fails closed for rejected or false TUI answers and closes an unauthenticated client within the auth timeout", async () => {
  assert.deepEqual(await operatorConfirm({ confirm: async () => { throw new Error("cancel"); } }, "title", "body", meta), { approved: false, scope: "call", channel: "tui" });
  assert.deepEqual(await operatorConfirm({ confirm: async () => false }, "title", "body", meta), { approved: false, scope: "call", channel: "tui" });
  const root = temp(), parent = join(root, ".gekko-state"), panelState = join(parent, "panel.lab_1.123.json");
  mkdirSync(parent, { recursive: true, mode: 0o700 });
  const server = await startApprovalServer({ panelState, revalidate: () => true });
  try {
    const started = Date.now();
    const elapsed = await new Promise<number>((resolve, reject) => {
      const socket = connect(server.sock); socket.once("error", reject); socket.on("close", () => resolve(Date.now() - started));
    });
    assert.ok(elapsed >= 2_500 && elapsed < 4_500, `auth timeout closed after ${elapsed}ms`);
  } finally { await server.stop(); }
});

test("T3c fails closed for invalid frames and revalidation errors", async () => {
  const root = temp(), panelState = join(root, ".gekko-state", "panel.lab_1.123.json");
  const prompt = openPrompt(meta);
  const server = await startApprovalServer({ panelState, revalidate: () => { throw new Error("no"); } });
  try {
    const key = readFileSync(server.auth, "utf8").trim();
    assert.deepEqual(await frames(server.sock, [{ type: "auth", key }, { type: "answer", channel: "telegram", prompt: "x".repeat(64 * 1024 + 1), value: true, scope: "call", technique: "network", user: 1 }]), []);
    assert.deepEqual(await frames(server.sock, [{ type: "auth", key }, "not-json"]), []);
    assert.deepEqual(await frames(server.sock, [{ type: "auth", key }, { type: "answer", channel: "telegram", prompt: prompt.id, value: true, scope: "call", technique: "network", user: 1 }]), [{ ok: false, reason: "ineligible" }]);
  } finally { await server.stop(); }
});

test("T3a interoperates with the unchanged approval client", async () => {
  const root = temp(), panelState = join(root, ".gekko-state", "panel.lab_1.123.json");
  const prompt = openPrompt(meta);
  const server = await startApprovalServer({ panelState, revalidate: (id, technique) => id === prompt.id && technique === meta.technique });
  try {
    const sendApproval = makeSendApproval({ root, timeoutMs: 500 });
    assert.deepEqual(await sendApproval("123", { prompt: prompt.id, answer: false, scope: "call", technique: "network", user: 11, ws: "lab_1" }), { ok: true });
    assert.deepEqual(await prompt.answered, { value: false, scope: "call", channel: "telegram", user: 11 });
  } finally { await server.stop(); }
});

test("T3g correction: a symlinked root yields the same socket path as its canonical root", () => {
  const real = temp(); const link = `${real}-link`; symlinkSync(real, link); temps.push(link);
  mkdirSync(join(real, ".gekko-state"), { mode: 0o700 });
  const viaLink = approvalSocketPath(join(link, ".gekko-state", "panel.ws.1.json"));
  const viaReal = approvalSocketPath(join(real, ".gekko-state", "panel.ws.1.json"));
  assert.ok(viaLink.ok && viaReal.ok); assert.equal(viaLink.sock, viaReal.sock);
});

test("T3g correction: two launches can start their approval servers concurrently", async () => {
  const states = [temp(), temp()].map((root) => { mkdirSync(join(root, ".gekko-state"), { mode: 0o700 }); return join(root, ".gekko-state", "panel.ws.1.json"); });
  const servers = await Promise.all(states.map((panelState) => startApprovalServer({ panelState, revalidate: () => true })));
  try { assert.notEqual(servers[0].sock, servers[1].sock); for (const s of servers) assert.equal(lstatSync(s.sock).isSocket(), true); }
  finally { await Promise.all(servers.map((s) => s.stop())); }
});
