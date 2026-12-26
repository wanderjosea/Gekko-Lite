// Spec 084 T7/S9: least-privilege host client for a Telegram-approved guard answer.
import { closeSync, constants, fstatSync, lstatSync, openSync, readFileSync, realpathSync } from "node:fs";
import { connect, type Socket } from "node:net";
import { join } from "node:path";
import { validWorkspaceName } from "./gekko-workspace.ts";
import { approvalSocketPath } from "./gekko-telegram-approval.ts";

export type ApprovalInput = {
  prompt: string;
  answer: boolean;
  scope: "call" | "technique";
  technique: string;
  user: number;
  ws: string;
};

export type ApprovalResult = { ok: boolean; reason?: string };

const DEFAULT_TIMEOUT_MS = 3000;
const MAX_RESPONSE_BYTES = 64 * 1024;

function uid(): number | undefined { return process.getuid?.(); }

function secureAuth(path: string): { ok: true; value: string } | { ok: false; reason: string } {
  try {
    const link = lstatSync(path);
    if (link.isSymbolicLink()) return { ok: false, reason: "auth_symlink" };
  } catch (error: any) {
    return { ok: false, reason: error?.code === "ENOENT" ? "auth_missing" : "auth_unavailable" };
  }

  let fd: number | undefined;
  try {
    fd = openSync(path, constants.O_RDONLY | constants.O_NOFOLLOW);
    const info = fstatSync(fd);
    if (!info.isFile()) return { ok: false, reason: "auth_type" };
    if (info.uid !== uid()) return { ok: false, reason: "auth_owner" };
    if ((info.mode & 0o777) !== 0o600) return { ok: false, reason: "auth_mode" };
    const value = readFileSync(fd, "utf8").trim();
    if (!value) return { ok: false, reason: "auth_empty" };
    return { ok: true, value };
  } catch (error: any) {
    return { ok: false, reason: error?.code === "ELOOP" ? "auth_symlink" : "auth_unavailable" };
  } finally {
    if (fd !== undefined) try { closeSync(fd); } catch { /* best effort */ }
  }
}

function validatePaths(root: string, name: string, lstat: typeof lstatSync = lstatSync): { ok: true; auth: string; panelState: string } | { ok: false; reason: string } {
  const state = join(root, ".gekko-state");
  const dir = join(state, name);
  try {
    const stateInfo = lstat(state);
    if (stateInfo.isSymbolicLink()) return { ok: false, reason: "path_symlink" };
    if (!stateInfo.isDirectory()) return { ok: false, reason: "dir_type" };

    const dirInfo = lstat(dir);
    if (dirInfo.isSymbolicLink()) return { ok: false, reason: "dir_symlink" };
    if (!dirInfo.isDirectory()) return { ok: false, reason: "dir_type" };
    if (dirInfo.uid !== uid()) return { ok: false, reason: "dir_owner" };

    const expected = join(realpathSync(root), ".gekko-state", name);
    if (realpathSync(dir) !== expected) return { ok: false, reason: "path_mismatch" };
  } catch (error: any) {
    return { ok: false, reason: error?.code === "ENOENT" ? "dir_missing" : "dir_unavailable" };
  }

  const auth = join(dir, "approval.auth");
  const checked = secureAuth(auth);
  if (!checked.ok) return checked;

  return { ok: true, auth: checked.value, panelState: join(realpathSync(root), ".gekko-state", name.slice(0, -".chat.d".length)) };
}

function validateSocket(sock: string, lstat: typeof lstatSync = lstatSync): { ok: true } | { ok: false; reason: string } {
  try {
    const info = lstat(sock);
    if (info.isSymbolicLink()) return { ok: false, reason: "socket_symlink" };
    if (!info.isSocket()) return { ok: false, reason: "socket_type" };
    if (info.uid !== uid()) return { ok: false, reason: "socket_owner" };
  } catch (error: any) {
    return { ok: false, reason: error?.code === "ENOENT" ? "socket_missing" : "socket_unavailable" };
  }
  return { ok: true };
}

export function makeSendApproval(options: { root: string; timeoutMs?: number; lstat?: typeof lstatSync }) {
  const timeoutMs = Number.isFinite(options.timeoutMs) && (options.timeoutMs ?? 0) > 0
    ? Math.floor(options.timeoutMs!) : DEFAULT_TIMEOUT_MS;

  return async function sendApproval(launch: string, input: ApprovalInput): Promise<ApprovalResult> {
    try {
      if (!validWorkspaceName(input?.ws)) return { ok: false, reason: "invalid_ws" };
      if (typeof launch !== "string" || !/^\d+$/.test(launch)) return { ok: false, reason: "invalid_launch" };
      if (!Number.isSafeInteger(input?.user) || input.user <= 0) return { ok: false, reason: "invalid_user" };
      const name = `panel.${input.ws}.${launch}.json.chat.d`;
      const paths = validatePaths(options.root, name, options.lstat);
      if (!paths.ok) return paths;
      const socketPath = approvalSocketPath(paths.panelState);
      if (!socketPath.ok) return socketPath;
      const socket = validateSocket(socketPath.sock, options.lstat);
      if (!socket.ok) return socket;

      return await new Promise<ApprovalResult>((resolve) => {
        let settled = false;
        let buffer = "";
        let socket: Socket | undefined;
        const finish = (result: ApprovalResult) => {
          if (settled) return;
          settled = true;
          clearTimeout(timer);
          socket?.destroy();
          resolve(result);
        };
        const timer = setTimeout(() => finish({ ok: false, reason: "timeout" }), timeoutMs);
        timer.unref?.();

        socket = connect(socketPath.sock);
        socket.setEncoding("utf8");
        socket.on("connect", () => {
          socket!.write(JSON.stringify({ type: "auth", key: paths.auth }) + "\n");
          socket!.write(JSON.stringify({
            type: "answer",
            channel: "telegram",
            prompt: input.prompt,
            value: input.answer,
            scope: input.scope,
            technique: input.technique,
            user: input.user,
          }) + "\n");
        });
        socket.on("data", (chunk: string) => {
          buffer += chunk;
          if (Buffer.byteLength(buffer) > MAX_RESPONSE_BYTES) return finish({ ok: false, reason: "invalid_response" });
          let nl: number;
          while ((nl = buffer.indexOf("\n")) >= 0) {
            const line = buffer.slice(0, nl); buffer = buffer.slice(nl + 1);
            let response: any;
            try { response = JSON.parse(line); } catch { return finish({ ok: false, reason: "invalid_response" }); }
            if (response?.ok === true) return finish({ ok: true });
            if (response?.ok === false) return finish({ ok: false, ...(typeof response.reason === "string" ? { reason: response.reason } : {}) });
          }
        });
        socket.on("error", () => finish({ ok: false, reason: "connect" }));
        socket.on("close", () => finish({ ok: false, reason: "closed" }));
      });
    } catch {
      return { ok: false, reason: "unavailable" };
    }
  };
}
