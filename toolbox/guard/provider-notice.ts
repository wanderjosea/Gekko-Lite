// Aviso previo al primer uso de un proveedor en workspaces de cliente (spec 103).
import type { ExtensionAPI, ExtensionContext } from "@earendil-works/pi-coding-agent";
import {
  chmodSync, closeSync, constants, fstatSync, fsyncSync, lstatSync, mkdirSync, openSync, readSync, renameSync, unlinkSync, writeFileSync,
} from "node:fs";
import { homedir } from "node:os";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { randomBytes } from "node:crypto";
import { runtime as panelRuntime } from "../gekko-panel.ts";
import { parseExecMode } from "../gekko-workspace.ts";
import { t } from "../panel/i18n.ts";
import { isApprovedChild, SUBAGENT_TOOLS } from "./subagents.ts";

const AUTH_MAX = 64 * 1024;
const RECORD_MAX = 64 * 1024;
const TEMPLATE_ORDER = "<doc/ID/fecha de la autorización escrita + firmante>";
const DESTINATION_UNREPORTED = "pi:destination-unreported";
const REPO_ROOT = fileURLToPath(new URL("../..", import.meta.url));
const SAFE_NAME = /^[A-Za-z0-9][A-Za-z0-9._-]{0,62}$/;
const SAFE_VALUE = /^[^\u0000-\u001f\u007f-\u009f]{1,512}$/;

type Confirmation = { provider: string; destination: string; date: string };
type NoticeRecord = { version: 1; client: true; confirmations: Confirmation[] };
type RecordRead = { kind: "absent" } | { kind: "damaged" } | { kind: "valid"; value: NoticeRecord };
type ModelLike = { provider?: unknown; id?: unknown; baseUrl?: unknown };
type RegistryLike = { find(provider: string, model: string): ModelLike | undefined };
type PreparedRequest = { model?: ModelLike; [key: string]: unknown };
type PrepareRequest = (model: ModelLike, options?: unknown) => Promise<PreparedRequest>;
type RuntimeLike = { prepareRequest?: PrepareRequest; [key: symbol]: unknown };
export type ProviderTarget = { provider: string; model: string; destination: string };
export type ClientInspection = { client: boolean; reason: "filled" | "clear" | "missing" | "unsafe" };
const ORIGINAL_PREPARE = Symbol.for("gekko.provider-notice.original-prepare-request");

class ProviderNoticeSaveError extends Error {
  readonly code: string;
  constructor(code: string) {
    super(t("GEKKO: no se pudo guardar la confirmación en .gekko-state/provider-notice/ ({code}); no se envió ninguna petición.", { code }));
    this.name = "ProviderNoticeSaveError";
    this.code = code;
  }
}

function readFdBounded(fd: number, max: number): Buffer {
  const chunks: Buffer[] = [];
  let total = 0;
  while (total <= max) {
    const chunk = Buffer.allocUnsafe(Math.min(8192, max + 1 - total));
    const count = readSync(fd, chunk, 0, chunk.length, null);
    if (count === 0) break;
    chunks.push(chunk.subarray(0, count)); total += count;
  }
  if (total > max) throw new Error("unsafe_file");
  return Buffer.concat(chunks, total);
}

function readBoundedNoFollow(path: string, max: number): Buffer {
  const fd = openSync(path, constants.O_RDONLY | constants.O_NOFOLLOW | constants.O_NONBLOCK);
  try {
    const st = fstatSync(fd);
    if (!st.isFile() || st.size > max || st.uid !== process.getuid()) throw new Error("unsafe_file");
    return readFdBounded(fd, max);
  } finally { closeSync(fd); }
}

export function inspectClientWorkspace(input: { root: string; workspace: string; workspaceDir: string }): ClientInspection {
  if (!SAFE_NAME.test(input.workspace) || !input.workspaceDir) return { client: false, reason: "missing" };
  const path = join(input.workspaceDir, "AUTHORIZATION.md");
  let raw: string;
  try {
    raw = readBoundedNoFollow(path, AUTH_MAX).toString("utf8");
  } catch (error) {
    return (error as NodeJS.ErrnoException).code === "ENOENT"
      ? { client: false, reason: "missing" }
      : { client: true, reason: "unsafe" };
  }
  const line = raw.split(/\r?\n/).find((value) => /^\s*-\s*Orden firmada \(ref\):/.test(value));
  if (!line) return { client: false, reason: "clear" };
  const value = line.replace(/^\s*-\s*Orden firmada \(ref\):\s*/, "").trim();
  return value !== "" && value !== TEMPLATE_ORDER
    ? { client: true, reason: "filled" }
    : { client: false, reason: "clear" };
}

function activeWorkspace(env: NodeJS.ProcessEnv = process.env): { root: string; workspace: string; workspaceDir: string } | null {
  const workspace = env.GEKKO_WORKSPACE?.trim();
  const workspaceDir = env.GEKKO_WORKSPACE_DIR;
  const root = env.GEKKO_WS_ROOT || REPO_ROOT;
  if (!workspace || !workspaceDir || !SAFE_NAME.test(workspace)) return null;
  return { root: resolve(root), workspace, workspaceDir: resolve(workspaceDir) };
}

export function providerNoticeRecordPath(root: string, workspace: string): string {
  if (!SAFE_NAME.test(workspace)) throw new Error("workspace_invalid");
  return join(resolve(root), ".gekko-state", "provider-notice", workspace + ".json");
}

function validRecord(value: unknown): value is NoticeRecord {
  if (!value || typeof value !== "object" || Array.isArray(value)) return false;
  const item = value as Record<string, unknown>;
  if (item.version !== 1 || item.client !== true || !Array.isArray(item.confirmations) || item.confirmations.length > 128) return false;
  return item.confirmations.every((entry) => {
    if (!entry || typeof entry !== "object" || Array.isArray(entry)) return false;
    const row = entry as Record<string, unknown>;
    return typeof row.provider === "string" && SAFE_VALUE.test(row.provider)
      && typeof row.destination === "string" && SAFE_VALUE.test(row.destination)
      && typeof row.date === "string" && /^\d{4}-\d{2}-\d{2}T/.test(row.date);
  });
}

function readRecord(path: string): RecordRead {
  try {
    const fd = openSync(path, constants.O_RDONLY | constants.O_NOFOLLOW | constants.O_NONBLOCK);
    try {
      const st = fstatSync(fd);
      if (!st.isFile() || st.uid !== process.getuid() || st.size > RECORD_MAX || (st.mode & 0o077) !== 0) return { kind: "damaged" };
      const raw = readFdBounded(fd, RECORD_MAX).toString("utf8");
      const value: unknown = JSON.parse(raw);
      return validRecord(value) ? { kind: "valid", value } : { kind: "damaged" };
    } finally {
      closeSync(fd);
    }
  } catch (error) {
    return (error as NodeJS.ErrnoException).code === "ENOENT" ? { kind: "absent" } : { kind: "damaged" };
  }
}

function ensurePrivateDir(path: string): void {
  try {
    const st = lstatSync(path);
    if (!st.isDirectory() || st.isSymbolicLink() || st.uid !== process.getuid()) throw new Error("state_dir_unsafe");
    chmodSync(path, 0o700);
  } catch (error) {
    if ((error as NodeJS.ErrnoException).code !== "ENOENT") throw error;
    mkdirSync(path, { mode: 0o700 });
  }
}

function writeRecord(path: string, value: NoticeRecord): void {
  ensurePrivateDir(dirname(dirname(path)));
  ensurePrivateDir(dirname(path));
  const temp = join(dirname(path), `.provider-notice.${process.pid}.${randomBytes(6).toString("hex")}`);
  let fd: number | null = null;
  try {
    fd = openSync(temp, constants.O_WRONLY | constants.O_CREAT | constants.O_EXCL | constants.O_NOFOLLOW, 0o600);
    writeFileSync(fd, JSON.stringify(value) + "\n", "utf8");
    fsyncSync(fd);
    closeSync(fd);
    fd = null;
    chmodSync(temp, 0o600);
    renameSync(temp, path);
  } finally {
    if (fd !== null) closeSync(fd);
    try { unlinkSync(temp); } catch { /* renamed or absent */ }
  }
}

function noticeState(): { active: ReturnType<typeof activeWorkspace>; record: NoticeRecord | null; recordPath: string | null } {
  const active = activeWorkspace();
  if (!active) return { active: null, record: null, recordPath: null };
  const recordPath = providerNoticeRecordPath(active.root, active.workspace);
  const stored = readRecord(recordPath);
  const signal = inspectClientWorkspace(active);
  const client = stored.kind !== "absent" || signal.client;
  if (!client) return { active, record: null, recordPath };
  if (stored.kind === "valid") return { active, record: stored.value, recordPath };
  const record: NoticeRecord = { version: 1, client: true, confirmations: [] };
  try { writeRecord(recordPath, record); } catch { return { active, record, recordPath }; }
  return { active, record, recordPath };
}

function destinationOf(model: ModelLike): string | null {
  const raw = typeof model.baseUrl === "string" ? model.baseUrl.trim() : "";
  if (/[{}]/.test(raw) && /^https?:\/\/[^\s\u0000-\u001f\u007f-\u009f]{1,480}$/i.test(raw)) return raw;
  if (!raw) return DESTINATION_UNREPORTED;
  try {
    const url = new URL(raw);
    return (url.protocol === "http:" || url.protocol === "https:") && url.host ? url.origin : DESTINATION_UNREPORTED;
  } catch {
    return DESTINATION_UNREPORTED;
  }
}

function displayedDestination(destination: string): string {
  return destination === DESTINATION_UNREPORTED ? t("destino no informado por Pi") : destination;
}

function profileDir(env: NodeJS.ProcessEnv = process.env): string {
  return env.PI_CODING_AGENT_DIR ? resolve(env.PI_CODING_AGENT_DIR) : join(homedir(), ".pi", "agent");
}

function readModeAlias(alias: string): { provider: string; model: string } | null {
  try {
    const raw = JSON.parse(readBoundedNoFollow(join(profileDir(), "modealias.json"), RECORD_MAX).toString("utf8")) as unknown;
    if (!raw || typeof raw !== "object" || !Array.isArray((raw as { aliases?: unknown }).aliases)) return null;
    const entry = ((raw as { aliases: unknown[] }).aliases).find((value) => value && typeof value === "object" && (value as { id?: unknown }).id === alias) as Record<string, unknown> | undefined;
    if (!entry) return null;
    if (typeof entry.target === "string") {
      const slash = entry.target.indexOf("/");
      if (slash > 0 && slash < entry.target.length - 1) return { provider: entry.target.slice(0, slash), model: entry.target.slice(slash + 1) };
    }
    return typeof entry.provider === "string" && typeof entry.model === "string" ? { provider: entry.provider, model: entry.model } : null;
  } catch {
    return null;
  }
}

export function resolveProviderTarget(model: ModelLike | undefined, registry: RegistryLike): { ok: true; target: ProviderTarget } | { ok: false; reason: string } {
  if (!model || typeof model.provider !== "string" || typeof model.id !== "string") return { ok: false, reason: t("no hay un proveedor/modelo activo resoluble") };
  let resolved = model;
  if (model.provider === "modealias") {
    const alias = readModeAlias(model.id);
    if (!alias) return { ok: false, reason: t("el alias modealias/{alias} no se pudo resolver", { alias: model.id }) };
    resolved = registry.find(alias.provider, alias.model);
    if (!resolved || resolved.provider === "modealias") return { ok: false, reason: t("el destino real de modealias/{alias} no está disponible", { alias: model.id }) };
  }
  if (typeof resolved.provider !== "string" || typeof resolved.id !== "string") return { ok: false, reason: t("el proveedor real no es válido") };
  const destination = destinationOf(resolved);
  if (!destination) return { ok: false, reason: t("el proveedor {provider} no tiene un baseUrl HTTP(S) válido", { provider: resolved.provider }) };
  return { ok: true, target: { provider: resolved.provider, model: resolved.id, destination } };
}

function isConfirmed(record: NoticeRecord, target: ProviderTarget): boolean {
  return record.confirmations.some((entry) => entry.provider === target.provider && entry.destination === target.destination);
}

function confirmTarget(path: string, current: NoticeRecord, target: ProviderTarget): void {
  const latest = readRecord(path);
  const record = latest.kind === "valid" ? latest.value : current;
  if (!isConfirmed(record, target)) {
    record.confirmations.push({ provider: target.provider, destination: target.destination, date: new Date().toISOString() });
  }
  writeRecord(path, record);
}

function restoreEditor(ctx: ExtensionContext, text: string): void {
  try { ctx.ui.setEditorText?.(text); } catch { /* no UI editor */ }
}

function notify(ctx: ExtensionContext, text: string, level: "info" | "warning" | "error", vars?: Record<string, string | number>): void {
  try {
    if (ctx.hasUI) ctx.ui.notify(t(text, vars), level);
    else console.error(t(text, vars));
  } catch { /* safety hooks never throw */ }
}

function currentTarget(ctx: ExtensionContext) {
  return resolveProviderTarget(ctx.model as ModelLike | undefined, ctx.modelRegistry as unknown as RegistryLike);
}

function unconfirmedReason(target: ProviderTarget): string {
  return t("GEKKO: el proveedor {provider} ({destination}) todavía no fue confirmado por el operador para este workspace de cliente", {
    provider: target.provider, destination: displayedDestination(target.destination),
  });
}

function statusFor(targetResult: ReturnType<typeof currentTarget>) {
  const state = noticeState();
  if (!state.record) return { ok: true as const, client: false as const };
  if (!targetResult.ok) return { ok: false as const, client: true as const, reason: targetResult.reason };
  if (isConfirmed(state.record, targetResult.target)) return { ok: true as const, client: true as const, target: targetResult.target };
  return { ok: false as const, client: true as const, target: targetResult.target, reason: unconfirmedReason(targetResult.target), state };
}

export function mountProviderNotice(pi: ExtensionAPI): void {
  const pending = new Map<string, Promise<boolean>>();
  const declined = new Set<string>();
  let fallback = false;

  const ask = async (ctx: ExtensionContext, target: ProviderTarget, newInput = false): Promise<boolean> => {
    const state = noticeState();
    if (!state.record || isConfirmed(state.record, target)) return true;
    const key = `${target.provider}\u0000${target.destination}`;
    if (newInput) declined.delete(key);
    else if (declined.has(key)) return false;
    const existing = pending.get(key);
    if (existing) return existing;
    if (ctx.mode !== "tui" || !ctx.hasUI) return false;
    const question = (async () => {
      // Cancelar va primero: con varias extensiones en pantalla una tecla puede no llegar al diálogo, y un Enter suelto no debe confirmar.
      const yes = t("Confirmar y enviar a este proveedor");
      const accepted = await ctx.ui.select(
        `${t("GEKKO · primer uso de proveedor")}\n${t("Workspace de cliente: {workspace}\nProveedor: {provider}\nDestino: {destination}\n\nGEKKO sólo informa el destino; no evalúa contrato, región ni política de datos. ¿Confirmás este primer uso?", {
          workspace: state.active!.workspace, provider: target.provider, destination: displayedDestination(target.destination),
        })}`,
        [t("Cancelar"), yes],
      ) === yes;
      if (accepted) {
        try { confirmTarget(state.recordPath!, state.record!, target); }
        catch (error) {
          const code = (error as NodeJS.ErrnoException).code;
          throw new ProviderNoticeSaveError(typeof code === "string" ? code : "UNKNOWN");
        }
      }
      else declined.add(key);
      return accepted;
    })();
    pending.set(key, question);
    try { return await question; }
    finally { pending.delete(key); }
  };

  const installRuntimeGate = (ctx: ExtensionContext): void => {
    const runtime = (ctx.modelRegistry as unknown as { runtime?: RuntimeLike } | undefined)?.runtime;
    if (!runtime || typeof runtime.prepareRequest !== "function") {
      fallback = true;
      notify(ctx, "GEKKO: proveedor bloqueado: esta versión de Pi no expone runtime.prepareRequest; se usa el freno de compatibilidad.", "error");
      return;
    }
    fallback = false;
    const stored = runtime[ORIGINAL_PREPARE];
    const original = typeof stored === "function" ? stored as PrepareRequest : runtime.prepareRequest;
    const parentSessionId = ctx.sessionManager?.getSessionId?.();
    if (typeof stored !== "function") Object.defineProperty(runtime, ORIGINAL_PREPARE, { value: original, configurable: false });
    runtime.prepareRequest = async function (model, options) {
      const prepared = await original.call(runtime, model, options);
      const request = options && typeof options === "object"
        ? options as { sessionId?: unknown; cacheRetention?: unknown; prepareNextTurn?: unknown; toolExecution?: unknown }
        : {};
      const containedToolbox = parseExecMode(process.env.GEKKO_EXEC ?? null) === "toolbox" && !panelRuntime.skipContainment;
      const piSummary = request.cacheRetention === "none"
        && typeof request.prepareNextTurn !== "function" && !("toolExecution" in request);
      if (containedToolbox && typeof request.sessionId === "string"
        && (typeof parentSessionId !== "string" || (request.sessionId !== parentSessionId && !piSummary))
        && !isApprovedChild(request.sessionId)) {
        throw new Error(t("GEKKO: subagentes bloqueados en modo toolbox: la petición pertenece a otra sesión de Pi."));
      }
      const state = noticeState();
      if (!state.record) return prepared;
      const target = resolveProviderTarget(prepared.model, ctx.modelRegistry as unknown as RegistryLike);
      if (!target.ok) throw new Error(t("GEKKO: petición bloqueada: {reason}", { reason: target.reason }));
      if (!await ask(ctx, target.target)) throw new Error(unconfirmedReason(target.target));
      return prepared;
    };
  };

  const targetForInput = async (ctx: ExtensionContext): Promise<ReturnType<typeof currentTarget>> => {
    const runtime = (ctx.modelRegistry as unknown as { runtime?: RuntimeLike }).runtime;
    const original = runtime?.[ORIGINAL_PREPARE];
    if (ctx.model && typeof original === "function" && (ctx.model as ModelLike).provider !== "modealias") {
      try {
        const prepared = await (original as PrepareRequest).call(runtime, ctx.model as ModelLike);
        return resolveProviderTarget(prepared.model, ctx.modelRegistry as unknown as RegistryLike);
      } catch {
        return { ok: false, reason: t("no se pudo preparar el proveedor/modelo activo") };
      }
    }
    return currentTarget(ctx);
  };

  pi.on("input", async (event, ctx) => {
    try {
      const state = noticeState();
      if (!state.record) return { action: "continue" as const };
      const text = typeof event.text === "string" ? event.text : "";
      const cheap = statusFor(currentTarget(ctx));
      if (cheap.ok) return { action: "continue" as const };
      const target = await targetForInput(ctx);
      const status = statusFor(target);
      if (status.ok) return { action: "continue" as const };
      if (!("target" in status)) {
        restoreEditor(ctx, text);
        notify(ctx, "GEKKO: no se envió nada: {reason}", "error", { reason: status.reason });
        return { action: "handled" as const };
      }
      if (event.source !== "interactive" || ctx.mode !== "tui" || !ctx.hasUI) {
        restoreEditor(ctx, text);
        notify(ctx, "GEKKO: no se envió nada: este workspace de cliente requiere confirmar el proveedor en la TUI.", "error");
        return { action: "handled" as const };
      }
      const accepted = await ask(ctx, status.target, true);
      if (!accepted) {
        restoreEditor(ctx, text);
        notify(ctx, "GEKKO: cancelado; el texto quedó en el editor y no se envió ninguna petición.", "warning");
        return { action: "handled" as const };
      }
      return { action: "continue" as const };
    } catch (error) {
      const text = typeof event.text === "string" ? event.text : "";
      restoreEditor(ctx, text);
      if (error instanceof ProviderNoticeSaveError) {
        try {
          if (ctx.hasUI) ctx.ui.notify(error.message, "error");
          else console.error(error.message);
        } catch { /* safety hooks never throw */ }
      } else notify(ctx, "GEKKO: no se envió nada: no se pudo verificar el aviso de proveedor.", "error");
      return { action: "handled" as const };
    }
  });

  const abortUnlessConfirmed = (_event: unknown, ctx: ExtensionContext) => {
    if (!fallback) return;
    try {
      const status = statusFor(currentTarget(ctx));
      if (status.ok) return;
      notify(ctx, "GEKKO: petición al proveedor abortada: {reason}", "error", { reason: status.reason });
      ctx.abort();
    } catch {
      notify(ctx, "GEKKO: petición al proveedor abortada: no se pudo verificar el aviso.", "error");
      try { ctx.abort(); } catch { /* safety hook never throws */ }
    }
  };
  pi.on("before_provider_request", abortUnlessConfirmed);
  pi.on("before_provider_headers", abortUnlessConfirmed);

  pi.on("tool_call", (event, ctx) => {
    if (!fallback || !noticeState().record || !SUBAGENT_TOOLS.has(event.toolName)) return;
    notify(ctx, "GEKKO: subagentes bloqueados: esta versión de Pi no expone runtime.prepareRequest.", "error");
    return { block: true, reason: "GEKKO: subagentes bloqueados: runtime.prepareRequest no está disponible" };
  });

  pi.on("session_start", (_event, ctx) => installRuntimeGate(ctx));
}

