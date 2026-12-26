// Spec 084 T7/S9: host approval client, fake local Unix socket only.
// Run: node --experimental-strip-types --test toolbox/gekko-approval-client.test.ts
import assert from "node:assert/strict";
import { chmodSync, lstatSync, mkdirSync, mkdtempSync, rmSync, symlinkSync, writeFileSync } from "node:fs";
import { createServer, type Server } from "node:net";
import { dirname, join } from "node:path";
import { after, afterEach, test } from "node:test";
import { makeSendApproval } from "./gekko-approval-client.ts";
import { approvalSocketPath } from "./gekko-telegram-approval.ts";

const temps: string[] = [];
const originalRuntimeDir = process.env.XDG_RUNTIME_DIR;
const runtimeDir = mkdtempSync("/tmp/gk-ac-runtime-");
process.env.XDG_RUNTIME_DIR = runtimeDir;
afterEach(() => { for (const dir of temps.splice(0)) rmSync(dir, { recursive: true, force: true }); });
after(() => { if (originalRuntimeDir === undefined) delete process.env.XDG_RUNTIME_DIR; else process.env.XDG_RUNTIME_DIR = originalRuntimeDir; rmSync(runtimeDir, { recursive: true, force: true }); });

const input = { prompt: "prompt-7", answer: true, scope: "technique" as const, technique: "network", user: 42, ws: "lab_1" };

function shortTemp(): string {
  const dir = mkdtempSync("/tmp/gk-ac-");
  temps.push(dir);
  return dir;
}

function layout(options: { authMode?: number; makeSocket?: boolean } = {}) {
  const root = shortTemp();
  const panelState = join(root, ".gekko-state", "panel.lab_1.123.json");
  const dir = `${panelState}.chat.d`;
  const socketPath = approvalSocketPath(panelState);
  assert.equal(socketPath.ok, true);
  mkdirSync(dir, { recursive: true, mode: 0o700 });
  mkdirSync(dirname(socketPath.sock), { recursive: true, mode: 0o700 });
  const auth = join(dir, "approval.auth");
  writeFileSync(auth, "fake-approval-secret\n", { mode: options.authMode ?? 0o600 });
  chmodSync(auth, options.authMode ?? 0o600);
  return { root, dir, auth, sock: socketPath.sock };
}

async function fakeServer(sock: string, onFrames: (frames: any[], socket: any) => void): Promise<Server> {
  const server = createServer((socket) => {
    socket.setEncoding("utf8");
    let buffer = "";
    const frames: any[] = [];
    socket.on("data", (chunk: string) => {
      buffer += chunk;
      let nl: number;
      while ((nl = buffer.indexOf("\n")) >= 0) {
        frames.push(JSON.parse(buffer.slice(0, nl)));
        buffer = buffer.slice(nl + 1);
        onFrames(frames, socket);
      }
    });
  });
  await new Promise<void>((resolve, reject) => server.listen(sock, resolve).once("error", reject));
  return server;
}

async function closeServer(server: Server): Promise<void> {
  await new Promise<void>((resolve) => server.close(() => resolve()));
}

test("S9 success authenticates separately and sends the exact answer shape", async () => {
  const h = layout();
  let received: any[] = [];
  const server = await fakeServer(h.sock, (frames, socket) => {
    received = frames;
    if (frames.length === 1) socket.write(JSON.stringify({ type: "hello", v: 1 }) + "\n");
    if (frames.length === 2) socket.write(JSON.stringify({ ok: true }) + "\n");
  });
  try {
    const sendApproval = makeSendApproval({ root: h.root, timeoutMs: 500 });
    assert.deepEqual(await sendApproval("123", input), { ok: true });
    assert.deepEqual(received, [
      { type: "auth", key: "fake-approval-secret" },
      { type: "answer", channel: "telegram", prompt: "prompt-7", value: true, scope: "technique", technique: "network", user: 42 },
    ]);
  } finally { await closeServer(server); }
});

test("S9 passes through resolved and mismatch server reasons", async () => {
  for (const reason of ["resolved", "mismatch"]) {
    const h = layout();
    const server = await fakeServer(h.sock, (frames, socket) => {
      if (frames.length === 2) socket.write(JSON.stringify({ ok: false, reason }) + "\n");
    });
    try {
      const sendApproval = makeSendApproval({ root: h.root, timeoutMs: 500 });
      assert.deepEqual(await sendApproval("123", input), { ok: false, reason });
    } finally { await closeServer(server); }
  }
});

test("S9 timeout is bounded and never throws", async () => {
  const h = layout();
  const server = await fakeServer(h.sock, () => {});
  try {
    const sendApproval = makeSendApproval({ root: h.root, timeoutMs: 30 });
    assert.deepEqual(await sendApproval("123", input), { ok: false, reason: "timeout" });
  } finally { await closeServer(server); }
});

test("S9 refuses approval.auth with a mode other than 0600", async () => {
  const h = layout({ authMode: 0o640 });
  const sendApproval = makeSendApproval({ root: h.root });
  assert.deepEqual(await sendApproval("123", input), { ok: false, reason: "auth_mode" });
});

test("S9 refuses a symlinked per-launch directory", async () => {
  const root = shortTemp();
  const state = join(root, ".gekko-state"); mkdirSync(state, { mode: 0o700 });
  const target = join(root, "actual"); mkdirSync(target, { mode: 0o700 });
  symlinkSync(target, join(state, "panel.lab_1.123.json.chat.d"));
  const sendApproval = makeSendApproval({ root });
  assert.deepEqual(await sendApproval("123", input), { ok: false, reason: "dir_symlink" });
});

test("S9 refuses a symlinked .gekko-state before sending to a valid server", async () => {
  const root = shortTemp();
  const targetRoot = shortTemp();
  const targetState = join(targetRoot, "state");
  const dir = join(targetState, "panel.lab_1.123.json.chat.d");
  mkdirSync(dir, { recursive: true, mode: 0o700 });
  const auth = join(dir, "approval.auth");
  writeFileSync(auth, "fake-approval-secret\n", { mode: 0o600 });
  chmodSync(auth, 0o600);
  symlinkSync(targetState, join(root, ".gekko-state"));

  const received: any[] = [];
  const server = await fakeServer(join(dir, "sock"), (frames, socket) => {
    received.splice(0, received.length, ...frames);
    if (frames.length === 2) socket.write(JSON.stringify({ ok: true }) + "\n");
  });
  try {
    const sendApproval = makeSendApproval({ root, timeoutMs: 500 });
    assert.deepEqual(await sendApproval("123", input), { ok: false, reason: "path_symlink" });
    assert.deepEqual(received, []);
  } finally { await closeServer(server); }
});

test("S9 rejects invalid workspace and launch before path access", async () => {
  const root = shortTemp();
  const sendApproval = makeSendApproval({ root });
  assert.deepEqual(await sendApproval("123", { ...input, ws: "../lab" }), { ok: false, reason: "invalid_ws" });
  assert.deepEqual(await sendApproval("12x", input), { ok: false, reason: "invalid_launch" });
  assert.deepEqual(await sendApproval("", input), { ok: false, reason: "invalid_launch" });
});

test("S9 rejects a non-positive or unsafe user before sending", async () => {
  const h = layout();
  const received: any[] = [];
  const server = await fakeServer(h.sock, (frames, socket) => {
    received.splice(0, received.length, ...frames);
    if (frames.length === 2) socket.write(JSON.stringify({ ok: true }) + "\n");
  });
  try {
    const sendApproval = makeSendApproval({ root: h.root, timeoutMs: 500 });
    for (const user of [0, -1, 1.5, Number.MAX_SAFE_INTEGER + 1, "42"]) {
      assert.deepEqual(await sendApproval("123", { ...input, user } as any), { ok: false, reason: "invalid_user" });
    }
    assert.deepEqual(received, []);
  } finally { await closeServer(server); }
});

test("S9 reports a missing socket without connecting", async () => {
  const h = layout();
  const sendApproval = makeSendApproval({ root: h.root });
  assert.deepEqual(await sendApproval("123", input), { ok: false, reason: "socket_missing" });
});

test("S9 refuses symlinked auth and socket files", async () => {
  const h = layout();
  rmSync(h.auth);
  const authTarget = join(h.root, "approval-auth-target");
  writeFileSync(authTarget, "fake-approval-secret\n", { mode: 0o600 });
  symlinkSync(authTarget, h.auth);
  let sendApproval = makeSendApproval({ root: h.root });
  assert.deepEqual(await sendApproval("123", input), { ok: false, reason: "auth_symlink" });

  rmSync(h.auth); writeFileSync(h.auth, "fake-approval-secret\n", { mode: 0o600 });
  const socketTarget = join(h.root, "socket-target"); writeFileSync(socketTarget, "not a socket");
  symlinkSync(socketTarget, h.sock);
  sendApproval = makeSendApproval({ root: h.root });
  assert.deepEqual(await sendApproval("123", input), { ok: false, reason: "socket_symlink" });
  assert.equal(lstatSync(h.sock).isSymbolicLink(), true);
});

test("S9 fails closed for malformed, oversized, incomplete, and reasonless socket replies", async () => {
  const cases: [string, (socket: any) => void, { ok: boolean; reason?: string }][] = [
    ["malformed", socket => socket.write("not-json\n"), { ok: false, reason: "invalid_response" }],
    ["oversized", socket => socket.write("x".repeat(64 * 1024 + 1)), { ok: false, reason: "invalid_response" }],
    ["closed", socket => socket.end(), { ok: false, reason: "closed" }],
    ["reasonless", socket => socket.write(JSON.stringify({ ok: false }) + "\n"), { ok: false }],
  ];
  for (const [_name, reply, expected] of cases) {
    const h = layout();
    const server = await fakeServer(h.sock, (frames, socket) => { if (frames.length === 2) reply(socket); });
    try {
      assert.deepEqual(await makeSendApproval({ root: h.root, timeoutMs: 500 })("123", input), expected);
    } finally { await closeServer(server); }
  }
});

test("S9 refuses a non-socket endpoint before connecting", async () => {
  const h = layout();
  writeFileSync(h.sock, "not a socket", { mode: 0o600 });
  assert.deepEqual(await makeSendApproval({ root: h.root })("123", input), { ok: false, reason: "socket_type" });
});

test("S9 refuses a socket whose owner differs after trusted directory and auth checks", async () => {
  const h = layout();
  const server = await fakeServer(h.sock, () => {});
  try {
    const sendApproval = makeSendApproval({ root: h.root, lstat: (path) => new Proxy(lstatSync(path), {
      get(target, property, receiver) { return path === h.sock && property === "uid" ? target.uid + 1 : Reflect.get(target, property, receiver); },
    }) as ReturnType<typeof lstatSync> });
    assert.deepEqual(await sendApproval("123", input), { ok: false, reason: "socket_owner" });
  } finally { await closeServer(server); }
});
