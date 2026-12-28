// Spec 073A / 073B — Extensión de coordinación multimodelo y buzón en Pi.
// Cero dependencias runtime externas: sólo `import type` de Pi/TypeBox, built-ins de Node,
// ./gekko-workspace.ts y la función pura formatCoordInboxBatch de ./guard/coord-format.ts.
// Registra exactamente 7 tools (6 de tablero + coord_mail_send, sin identidad por argumento)
// y el comando /gekko-coord (sólo TUI). Nunca toca modo/egress/alcance/autorizaciones.
import type { ExtensionAPI, ExtensionCommandContext, ExtensionContext } from "@earendil-works/pi-coding-agent";
import type { TSchema } from "typebox";
import { randomBytes } from "node:crypto";
import { execFile } from "node:child_process";
import { readFileSync } from "node:fs";
import { homedir } from "node:os";
import { join, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { formatCoordInboxBatch } from "./guard/coord-format.ts";
import { COORD_MIGRATION_HINT, COORD_NAME_RE, resolvePythonBin } from "./gekko-workspace.ts";
import { t } from "./panel/i18n.ts";

export type CoordReply = Record<string, unknown>;
export type CoordRunner = (args: string[]) => Promise<CoordReply>;

export type CoordDeps = {
  runCoord?: CoordRunner;
  repoRoot?: string;
  stateFile?: () => string | undefined;
  modelsFile?: () => string;
  llmUrl?: () => string;
  heartbeatMs?: number;
  makeClaimToken?: () => string;
};

export const HEARTBEAT_INTERVAL_MS = 15_000;
export const COORD_INBOX_CUSTOM_TYPE = "gekko-coord-inbox";
export const COORD_INBOX_STAGED_ENTRY = "gekko-coord-inbox-staged";
export const COORD_INBOX_COMMITTED_ENTRY = "gekko-coord-inbox-committed";
export const COORD_TOOL_NAMES = [
  "coord_task_create",
  "coord_task_list",
  "coord_task_claim",
  "coord_task_renew",
  "coord_task_complete",
  "coord_task_release",
  "coord_mail_send",
] as const;

const TASK_ID_RE = /^T-\d{4,12}$/;
const SESSION_ID_RE = /^ses-[0-9a-f]{32}$/;
const CLAIM_TOKEN_RE = /^[0-9a-f]{32}$/;
const GROUP_REF_RE = /^(?:T-\d{4,12}|[a-z0-9][a-z0-9_-]{0,31})$/;
const TASK_STATUSES: ReadonlySet<string> = new Set(["pendiente", "en_curso", "terminada", "cancelada"]);
const CTRL_RE = /[\x00-\x1f\x7f]/g;
const SAFE_TOKEN_RE = /^[A-Za-z0-9_.:-]{1,64}$/;
const MAX_MESSAGE_BYTES = 4096;

function readSessionIdFromStateFile(stateFile: string | undefined): string | null {
  if (!stateFile) return null;
  try {
    const parsed: unknown = JSON.parse(readFileSync(stateFile, "utf-8"));
    if (!isPlainRecord(parsed)) return null;
    const sid = parsed.session_id ?? parsed.previous_session_id;
    return typeof sid === "string" && SESSION_ID_RE.test(sid) ? sid : null;
  } catch {
    return null;
  }
}

type PendingReconcile = {
  origin: "claim" | "ack";
  sessionId: string | null;
  identityUnverifiable: boolean;
};

type StagedInboxData = {
  claimToken: string;
  turnIndex: number;
  formattedBatch: string;
  timestamp: number;
};

type InboxCustomMessage = {
  role: "custom";
  customType: typeof COORD_INBOX_CUSTOM_TYPE;
  content: string;
  display: true;
  details: { claimToken: string; turnIndex: number };
  timestamp: number;
};

type ProjectionEntry = {
  sourceEntry?: { type?: string; customType?: string; data?: unknown };
  messages?: unknown[];
};

type SessionManagerLike = {
  getBranch?: () => Array<{ type?: string; customType?: string; data?: unknown }>;
  buildSessionProjection?: () => { entries?: ProjectionEntry[] };
};

function defaultRepoRoot(): string {
  return resolve(fileURLToPath(new URL("..", import.meta.url)));
}

function defaultModelsFile(): string {
  const cfgDir = process.env.PI_CODING_AGENT_DIR || join(homedir(), ".pi", "agent");
  return join(cfgDir, "models.json");
}

function stripCtrl(value: string, maxLen = 160): string {
  return value.replace(CTRL_RE, " ").trim().slice(0, maxLen);
}

function safeToken(value: unknown, fallback = "?"): string {
  if (typeof value !== "string") return fallback;
  return SAFE_TOKEN_RE.test(value) ? value : fallback;
}

function cleanModels(value: unknown): string[] {
  if (!Array.isArray(value)) return [];
  return value
    .filter((m): m is string => typeof m === "string")
    .map((m) => stripCtrl(m, 128))
    .filter((m) => m.length > 0);
}

function defaultRunCoord(repoRoot: string): CoordRunner {
  const script = join(repoRoot, ".claude", "tools", "coord.py");
  return (args: string[]) =>
    new Promise<CoordReply>((resolvePromise) => {
      const py = resolvePythonBin();
      execFile(
        py,
        ["-I", "-B", script, ...args],
        { timeout: 10_000, maxBuffer: 1024 * 1024, encoding: "utf-8" },
        (_err, stdout) => {
          const raw = String(stdout ?? "").trim();
          if (raw !== "") {
            try {
              const parsed: unknown = JSON.parse(raw);
              if (parsed !== null && typeof parsed === "object" && !Array.isArray(parsed)) {
                resolvePromise(parsed as CoordReply);
                return;
              }
            } catch {
              /* fall through */
            }
          }
          resolvePromise({ ok: false, code: "indeterminate_transport" });
        },
      );
    });
}

function isPlainRecord(value: unknown): value is Record<string, unknown> {
  return value !== null && typeof value === "object" && !Array.isArray(value);
}

function onlyAllowedKeys(value: Record<string, unknown>, allowed: ReadonlySet<string>): boolean {
  for (const key of Object.keys(value)) {
    if (!allowed.has(key)) return false;
  }
  return true;
}

function asToolResult(reply: CoordReply) {
  return { content: [{ type: "text" as const, text: JSON.stringify(reply) }] };
}

function invalidInput() {
  return asToolResult({ ok: false, code: "invalid_input" });
}

function isValidClaimSeq(value: unknown): value is number {
  return typeof value === "number" && Number.isInteger(value) && value >= 0 && value <= Number.MAX_SAFE_INTEGER;
}

const schema = (obj: Record<string, unknown>): TSchema => obj as unknown as TSchema;

const CREATE_KEYS: ReadonlySet<string> = new Set(["title", "description", "group_ref"]);
const LIST_KEYS: ReadonlySet<string> = new Set(["status"]);
const CLAIM_KEYS: ReadonlySet<string> = new Set(["task_id"]);
const RENEW_KEYS: ReadonlySet<string> = new Set(["task_id", "claim_seq"]);
const COMPLETE_KEYS: ReadonlySet<string> = new Set(["task_id", "claim_seq", "note"]);
const RELEASE_KEYS: ReadonlySet<string> = new Set(["task_id", "claim_seq", "note"]);
const MAIL_SEND_KEYS: ReadonlySet<string> = new Set(["to", "body"]);

function parseStagedData(raw: unknown): StagedInboxData | null {
  if (!isPlainRecord(raw)) return null;
  const { claimToken, turnIndex, formattedBatch, timestamp } = raw;
  if (typeof claimToken !== "string" || !CLAIM_TOKEN_RE.test(claimToken)) return null;
  if (typeof turnIndex !== "number" || !Number.isSafeInteger(turnIndex) || turnIndex < 0) return null;
  if (typeof formattedBatch !== "string" || formattedBatch.length === 0) return null;
  if (typeof timestamp !== "number" || !Number.isFinite(timestamp)) return null;
  return { claimToken, turnIndex, formattedBatch, timestamp };
}

function makeInboxMessage(data: StagedInboxData): InboxCustomMessage {
  return {
    role: "custom",
    customType: COORD_INBOX_CUSTOM_TYPE,
    content: data.formattedBatch,
    display: true,
    details: { claimToken: data.claimToken, turnIndex: data.turnIndex },
    timestamp: data.timestamp,
  };
}

function sessionManagerOf(ctx: ExtensionContext | null): SessionManagerLike | null {
  const sm = (ctx as { sessionManager?: unknown } | null)?.sessionManager;
  return sm && typeof sm === "object" ? (sm as SessionManagerLike) : null;
}

function buildCommittedClaims(ctx: ExtensionContext | null): Set<string> {
  const out = new Set<string>();
  const branch = sessionManagerOf(ctx)?.getBranch?.();
  if (!Array.isArray(branch)) return out;
  for (const entry of branch) {
    if (entry?.type === "custom" && entry.customType === COORD_INBOX_COMMITTED_ENTRY && isPlainRecord(entry.data)) {
      const tok = entry.data.claimToken;
      if (typeof tok === "string" && CLAIM_TOKEN_RE.test(tok)) out.add(tok);
    }
  }
  return out;
}

function hasStagedEntryOnProjection(
  ctx: ExtensionContext | null,
  claimToken: string,
  turnIndex: number,
): boolean {
  const entries = sessionManagerOf(ctx)?.buildSessionProjection?.()?.entries;
  if (!Array.isArray(entries)) return false;
  for (const pe of entries) {
    const se = pe?.sourceEntry;
    if (se && se.type === "custom" && se.customType === COORD_INBOX_STAGED_ENTRY) {
      const data = parseStagedData(se.data);
      if (data && data.claimToken === claimToken && data.turnIndex === turnIndex) return true;
    }
  }
  return false;
}

function reconstructMessages(
  evMessages: unknown[],
  ctx: ExtensionContext | null,
  currentTurnBatch?: StagedInboxData,
): { messages: unknown[]; hasHistorical: boolean; currentIncluded: boolean } {
  const committedClaims = buildCommittedClaims(ctx);
  const projEntries = sessionManagerOf(ctx)?.buildSessionProjection?.()?.entries;
  if (!Array.isArray(projEntries) || projEntries.length === 0) {
    if (currentTurnBatch) {
      return { messages: evMessages, hasHistorical: false, currentIncluded: false };
    }
    return { messages: evMessages, hasHistorical: false, currentIncluded: false };
  }
  const out: unknown[] = [];
  const emitted = new Set<string>();
  let hasHistorical = false;
  let currentIncluded = false;
  let currentMsg: InboxCustomMessage | null = null;
  let msgIdx = 0;

  for (const pe of projEntries) {
    const se = pe?.sourceEntry;
    if (se && se.type === "custom" && se.customType === COORD_INBOX_STAGED_ENTRY) {
      const data = parseStagedData(se.data);
      if (!data || emitted.has(data.claimToken)) continue;
      if (currentTurnBatch && data.claimToken === currentTurnBatch.claimToken) {
        currentMsg = makeInboxMessage(data);
        currentIncluded = true;
        emitted.add(data.claimToken);
        out.push(currentMsg);
      } else if (committedClaims.has(data.claimToken)) {
        emitted.add(data.claimToken);
        hasHistorical = true;
        out.push(makeInboxMessage(data));
      }
      continue;
    }
    if (Array.isArray(pe?.messages) && pe.messages.length > 0) {
      for (const pm of pe.messages) {
        if (pm && (pm as { role?: unknown }).role === "system") {
          if (msgIdx < evMessages.length && (evMessages[msgIdx] as { role?: unknown })?.role === "system") {
            out.push(evMessages[msgIdx++]);
          }
          continue;
        }
        if (msgIdx < evMessages.length) {
          out.push(evMessages[msgIdx++]);
        }
      }
    }
  }
  if (msgIdx < evMessages.length) {
    const tail = evMessages.slice(msgIdx);
    if (currentMsg !== null && out.length > 0 && out[out.length - 1] === currentMsg) {
      out.pop();
      out.push(...tail, currentMsg);
    } else {
      out.push(...tail);
    }
  }
  return { messages: out, hasHistorical, currentIncluded };
}

export function createGekkoCoord(deps: CoordDeps = {}) {
  const codeRoot = deps.repoRoot ?? defaultRepoRoot();
  const repoRoot = deps.repoRoot ?? (process.env.GEKKO_WS_ROOT || codeRoot);
  const runCoord = deps.runCoord ?? defaultRunCoord(codeRoot);
  const getStateFile = deps.stateFile ?? (() => process.env.GEKKO_COORD_STATE);
  const getModelsFile = deps.modelsFile ?? defaultModelsFile;
  const getLlmUrl = deps.llmUrl ?? (() => process.env.GEKKO_LLM_URL ?? "");
  const heartbeatMs = deps.heartbeatMs ?? HEARTBEAT_INTERVAL_MS;
  const makeClaimToken = deps.makeClaimToken ?? (() => randomBytes(16).toString("hex"));

  return function gekkoCoord(pi: ExtensionAPI) {
    let timer: ReturnType<typeof setInterval> | null = null;
    let expiredNotified = false;
    const degradedNotices = new Set<string>();
    let lastCtx: ExtensionContext | null = null;
    let activeTurnIndex = 0;
    let knownSessionId: string | null = null;
    let inFlightClaim: { claimToken: string; turnIndex: number; incorporated: boolean } | null = null;
    const unreconciledClaims = new Map<string, PendingReconcile>();

    const notify = (ctx: ExtensionContext | null, message: string, level: "info" | "warning" | "error" = "info") => {
      if (ctx?.hasUI) ctx.ui.notify(message, level);
    };

    const setCoordStatus = (ctx: ExtensionContext | null, text: string | undefined) => {
      if (ctx?.hasUI && typeof ctx.ui.setStatus === "function") ctx.ui.setStatus("gekko-coord", text);
    };

    const handleExpired = (ctx: ExtensionContext | null) => {
      if (expiredNotified) return;
      expiredNotified = true;
      notify(
        ctx,
        t("GEKKO: la sesión de coordinación expiró (session_expired); usá /gekko-coord replace-session en la TUI para abrir una nueva identidad"),
        "warning",
      );
    };

    const updateProviderNotice = (ctx: ExtensionContext | null, modelId: string, others: string[]) => {
      if (others.length > 0) {
        const cur = stripCtrl(modelId, 128) || "?";
        const msg = t("GEKKO: Provider con otro modelo activo ({others}; esta sesión usa {current}) — posible recarga en el servidor", { others: others.join(", "), current: cur });
        setCoordStatus(ctx, `Provider: ${others.join(", ")} + ${cur}`);
        notify(ctx, msg, "warning");
      } else {
        setCoordStatus(ctx, undefined);
      }
    };

    const callCoord = async (args: string[]): Promise<CoordReply> => {
      try {
        const reply = await runCoord(args);
        return isPlainRecord(reply) ? reply : { ok: false, code: "indeterminate_transport" };
      } catch {
        return { ok: false, code: "indeterminate_transport" };
      }
    };

    const captureSessionId = (sf: string | undefined): string | null => {
      const sid = readSessionIdFromStateFile(sf) ?? knownSessionId;
      if (sid !== null) knownSessionId = sid;
      return sid;
    };

    const reconcilePendingClaims = async (ctx: ExtensionContext | null) => {
      const sf = getStateFile();
      if (unreconciledClaims.size === 0) return;
      for (const [tok, entry] of Array.from(unreconciledClaims.entries())) {
        const shortTok = tok.slice(0, 8);
        if (entry.identityUnverifiable) {
          unreconciledClaims.delete(tok);
          const kindLabel = entry.origin === "claim" ? t("reclamo") : t("confirmación");
          notify(
            ctx,
            t("GEKKO: buzón no pudo acreditar el desenlace de {kind} (claim {claim}): la identidad o sus registros fueron reemplazados/purgados antes de reconciliar; el resultado permanece desconocido y no habrá reentrega automática", { kind: kindLabel, claim: shortTok }),
            "warning",
          );
          continue;
        }
        if (!sf) continue;
        const args = [
          "mail-reconcile",
          "--root", repoRoot,
          "--state-file", sf,
          "--claim-token", tok,
          ...(entry.sessionId !== null ? ["--session-id", entry.sessionId] : []),
        ];
        const reply = await callCoord(args);
        if (reply.ok === true) {
          const status = reply.status;
          if (status !== "completed" && status !== "uncertain" && status !== "not_found" && status !== "unknown") continue;
          unreconciledClaims.delete(tok);
          if (status === "unknown") {
            const kindLabel = entry.origin === "claim" ? t("reclamo") : t("confirmación");
            notify(
              ctx,
              t("GEKKO: buzón no pudo acreditar el desenlace de {kind} (claim {claim}): no se conserva el registro de la sesión original en PostgreSQL; el resultado permanece desconocido y no habrá reentrega automática", { kind: kindLabel, claim: shortTok }),
              "warning",
            );
          } else if (entry.origin === "claim") {
            if (status === "not_found") {
              notify(ctx, t("GEKKO: buzón reconcilió reclamo indeterminado (claim {claim}: sin evidencia persistida en PostgreSQL; los mensajes no fueron reclamados por ese token)", { claim: shortTok }), "info");
            } else if (status === "uncertain") {
              notify(ctx, t("GEKKO: buzón reconcilió reclamo indeterminado (claim {claim}: entrega reclamada persistida sin turno completado; marcada incierta y sin reentrega automática)", { claim: shortTok }), "warning");
            } else {
              notify(ctx, t("GEKKO: buzón reconcilió reclamo indeterminado (claim {claim}: entrega confirmada en PostgreSQL)", { claim: shortTok }), "info");
            }
          } else {
            if (status === "completed") {
              notify(ctx, t("GEKKO: buzón reconcilió confirmación previa en PostgreSQL (claim {claim}: turno completado)", { claim: shortTok }), "info");
            } else if (status === "uncertain") {
              notify(ctx, t("GEKKO: buzón reconcilió entrega incierta en PostgreSQL (claim {claim}: turn_completed_at permanece sin registrar; sin reentrega automática)", { claim: shortTok }), "warning");
            } else {
              notify(ctx, t("GEKKO: buzón reconcilió confirmación indeterminada (claim {claim}: sin evidencia persistida para ese claim_token en PostgreSQL; sin reentrega automática)", { claim: shortTok }), "warning");
            }
          }
        } else if (reply.code === "session_expired") {
          handleExpired(ctx);
        }
      }
    };

    const stopHeartbeat = () => {
      if (timer !== null) {
        clearInterval(timer);
        timer = null;
      }
    };

    const runHeartbeat = async () => {
      const sf = getStateFile();
      if (!sf) return;
      const reply = await callCoord(["session-heartbeat", "--root", repoRoot, "--state-file", sf]);
      if (reply.ok === false && reply.code === "session_expired") handleExpired(lastCtx);
    };

    const startHeartbeat = () => {
      stopHeartbeat();
      if (heartbeatMs <= 0) return;
      timer = setInterval(() => {
        void runHeartbeat();
      }, heartbeatMs);
      if (typeof (timer as { unref?: () => void }).unref === "function") {
        (timer as { unref: () => void }).unref();
      }
    };

    const invokeTool = async (subArgs: string[]) => {
      const sf = getStateFile();
      if (!sf) return asToolResult({ ok: false, code: "not_configured" });
      const reply = await callCoord([subArgs[0], "--root", repoRoot, "--state-file", sf, ...subArgs.slice(1)]);
      if (reply.ok === false && reply.code === "session_expired") handleExpired(lastCtx);
      return asToolResult(reply);
    };

    pi.on("session_start", async (_ev, ctx) => {
      lastCtx = ctx;
      expiredNotified = false;
      degradedNotices.clear();
      activeTurnIndex = 0;
      knownSessionId = readSessionIdFromStateFile(getStateFile());
      inFlightClaim = null;
      startHeartbeat();
    });

    pi.on("turn_start", async (ev, ctx) => {
      lastCtx = ctx;
      activeTurnIndex = typeof ev.turnIndex === "number" ? ev.turnIndex : activeTurnIndex;
      const sf = getStateFile();
      if (inFlightClaim !== null) {
        const orphan = inFlightClaim;
        inFlightClaim = null;
        notify(
          ctx,
          t("GEKKO: entrega incierta del buzón en turno previo interrumpido (claim {claim}); no habrá reentrega automática", { claim: orphan.claimToken.slice(0, 8) }),
          "warning",
        );
        if (sf) {
          await callCoord(["mail-uncertain", "--root", repoRoot, "--state-file", sf, "--claim-token", orphan.claimToken]);
        }
      }
      if (unreconciledClaims.size > 0) {
        await reconcilePendingClaims(ctx);
      }
    });

    pi.on("context", async (ev, ctx) => {
      lastCtx = ctx;
      const evMessages = Array.isArray(ev.messages) ? (ev.messages as unknown[]) : [];
      const returnHistoricalOnly = () => {
        const rebuilt = reconstructMessages(evMessages, ctx);
        return rebuilt.hasHistorical ? { messages: rebuilt.messages } : undefined;
      };
      if (unreconciledClaims.size > 0) {
        await reconcilePendingClaims(ctx);
      }
      const sf = getStateFile();
      if (!sf) {
        return returnHistoricalOnly();
      }
      const claimToken = makeClaimToken();
      const reply = await callCoord(["mail-claim", "--root", repoRoot, "--state-file", sf, "--claim-token", claimToken]);
      if (reply.ok === false) {
        if (reply.committed === false) {
          if (reply.code === "session_expired") {
            handleExpired(ctx);
            notify(ctx, t("GEKKO: buzón no disponible en este turno (session_expired); los mensajes pendientes no se reclaman"), "warning");
          } else if (reply.code === "coord_degraded") {
            const reason = safeToken(reply.reason, "coord_degraded");
            if (ctx.hasUI && !degradedNotices.has(reason)) {
              degradedNotices.add(reason);
              const hint = reason === "migration_pending"
                ? t(COORD_MIGRATION_HINT)
                : t("Revisá /gekko-coord status.");
              notify(ctx, t("GEKKO: buzón no disponible ({reason}). {hint} Los mensajes quedan pendientes.", { reason, hint }), "warning");
            }
          } else if (reply.code !== "not_configured") {
            notify(ctx, t("GEKKO: buzón no disponible al iniciar turno ({code}); los mensajes pendientes se conservan sin reclamar", { code: safeToken(reply.code, "unavailable") }), "warning");
          }
        } else {
          if (reply.code === "session_expired") handleExpired(ctx);
          unreconciledClaims.set(claimToken, {
            origin: "claim",
            sessionId: captureSessionId(sf),
            identityUnverifiable: false,
          });
          notify(
            ctx,
            t("GEKKO: entrega incierta del buzón — resultado indeterminado al reclamar mensajes (claim {claim}); no habrá reentrega automática", { claim: claimToken.slice(0, 8) }),
            "warning",
          );
          await callCoord(["mail-uncertain", "--root", repoRoot, "--state-file", sf, "--claim-token", claimToken]);
        }
        inFlightClaim = null;
        return returnHistoricalOnly();
      }
      const formatted = formatCoordInboxBatch(JSON.stringify(reply));
      if (!formatted.ok || formatted.claimToken !== claimToken) {
        await callCoord(["mail-uncertain", "--root", repoRoot, "--state-file", sf, "--claim-token", claimToken]);
        notify(
          ctx,
          t("GEKKO: entrega incierta del buzón — lote retenido por formato inválido (claim {claim}); sin reentrega automática", { claim: claimToken.slice(0, 8) }),
          "warning",
        );
        inFlightClaim = null;
        return returnHistoricalOnly();
      }
      if (formatted.priorUncertainCount > 0) {
        notify(
          ctx,
          t("GEKKO: buzón detectó {count} entrega(s) previa(s) con procesamiento incierto; no se reentregarán automáticamente", { count: formatted.priorUncertainCount }),
          "warning",
        );
        await callCoord(["mail-uncertain", "--root", repoRoot, "--state-file", sf, "--prior", "--exclude-claim-token", claimToken]);
      }
      if (formatted.count === 0) {
        return returnHistoricalOnly();
      }
      try {
        const ts = Date.now();
        const batch: StagedInboxData = {
          claimToken,
          turnIndex: activeTurnIndex,
          formattedBatch: formatted.text,
          timestamp: ts,
        };
        pi.appendEntry(COORD_INBOX_STAGED_ENTRY, batch);
        const rebuilt = reconstructMessages(evMessages, ctx, batch);
        const stagedOnProj = hasStagedEntryOnProjection(ctx, claimToken, activeTurnIndex);
        const msgPresent = rebuilt.messages.some((m) => {
          if (!isPlainRecord(m)) return false;
          const details = isPlainRecord(m.details) ? m.details : null;
          return (
            m.role === "custom" &&
            m.customType === COORD_INBOX_CUSTOM_TYPE &&
            m.content === formatted.text &&
            details?.claimToken === claimToken
          );
        });
        if (!stagedOnProj || !msgPresent || !rebuilt.currentIncluded) {
          throw new Error("inbox_incorporation_unverified");
        }
        inFlightClaim = { claimToken, turnIndex: activeTurnIndex, incorporated: true };
        return { messages: rebuilt.messages } as unknown as { messages: typeof ev.messages };
      } catch {
        inFlightClaim = null;
        await callCoord(["mail-uncertain", "--root", repoRoot, "--state-file", sf, "--claim-token", claimToken]);
        notify(
          ctx,
          t("GEKKO: entrega incierta del buzón — fallo al incorporar el lote en el contexto del turno (claim {claim}); sin reentrega automática", { claim: claimToken.slice(0, 8) }),
          "warning",
        );
        return returnHistoricalOnly();
      }
    });

    pi.on("turn_end", async (ev, ctx) => {
      lastCtx = ctx;
      if (inFlightClaim === null) return;
      const current = inFlightClaim;
      inFlightClaim = null;
      const sf = getStateFile();
      const evTurnIndex = typeof ev.turnIndex === "number" ? ev.turnIndex : -1;
      const evOutcome = (ev as { outcome?: unknown }).outcome;
      const stagedOnBranch = hasStagedEntryOnProjection(ctx, current.claimToken, evTurnIndex);
      if (!current.incorporated || current.turnIndex !== evTurnIndex || !stagedOnBranch || evOutcome !== "completed") {
        notify(
          ctx,
          t("GEKKO: entrega incierta del buzón — el turno no completó el procesamiento del lote reclamado (claim {claim}, outcome={outcome}); sin reentrega automática", { claim: current.claimToken.slice(0, 8), outcome: safeToken(evOutcome, "unknown") }),
          "warning",
        );
        if (sf) {
          await callCoord(["mail-uncertain", "--root", repoRoot, "--state-file", sf, "--claim-token", current.claimToken]);
        }
        return;
      }
      pi.appendEntry(COORD_INBOX_COMMITTED_ENTRY, {
        claimToken: current.claimToken,
        turnIndex: evTurnIndex,
      });
      const ack: CoordReply = sf
        ? await callCoord(["mail-ack", "--root", repoRoot, "--state-file", sf, "--claim-token", current.claimToken])
        : { ok: false, code: "not_configured", committed: false };
      if (ack.ok === true) return;
      const shortTok = current.claimToken.slice(0, 8);
      if (ack.committed === false) {
        notify(
          ctx,
          t("GEKKO: fallo confirmado antes del commit al registrar fin de turno del buzón (claim {claim}, {code}); la entrega queda incierta en PostgreSQL y no habrá reentrega automática", { claim: shortTok, code: safeToken(ack.code, "unavailable") }),
          "warning",
        );
        if (sf) {
          await callCoord(["mail-uncertain", "--root", repoRoot, "--state-file", sf, "--claim-token", current.claimToken]);
        }
        return;
      }
      unreconciledClaims.set(current.claimToken, {
        origin: "ack",
        sessionId: captureSessionId(sf),
        identityUnverifiable: false,
      });
      notify(
        ctx,
        t("GEKKO: resultado indeterminado al confirmar fin de turno del buzón (claim {claim}); se desconoce si PostgreSQL persistió turn_completed_at, se reconciliará por claim_token y no habrá reentrega automática", { claim: shortTok }),
        "warning",
      );
    });

    pi.on("model_select", async (ev, ctx) => {
      lastCtx = ctx;
      const sf = getStateFile();
      if (!sf) {
        setCoordStatus(ctx, undefined);
        return;
      }
      const nextModel = ev.model ?? ctx.model;
      const provider = typeof nextModel?.provider === "string" ? nextModel.provider : "";
      const modelId = typeof nextModel?.id === "string" ? nextModel.id : "";
      const reply = await callCoord([
        "session-model",
        "--root", repoRoot,
        "--state-file", sf,
        "--provider", provider,
        "--model", modelId,
        "--llm-url", getLlmUrl(),
        "--models-file", getModelsFile(),
      ]);
      if (reply.ok === true) {
        updateProviderNotice(ctx, modelId, cleanModels(reply.other_provider_models));
      } else if (reply.code === "session_expired") {
        setCoordStatus(ctx, undefined);
        handleExpired(ctx);
      } else {
        setCoordStatus(ctx, undefined);
      }
    });

    pi.on("session_shutdown", async (_ev, ctx) => {
      const activeCtx = ctx ?? lastCtx;
      if (inFlightClaim !== null) {
        const orphan = inFlightClaim;
        inFlightClaim = null;
        const sf = getStateFile();
        notify(
          activeCtx,
          t("GEKKO: entrega incierta del buzón al cerrar la sesión con reclamo en vuelo (claim {claim}); sin reentrega automática", { claim: orphan.claimToken.slice(0, 8) }),
          "warning",
        );
        if (sf) {
          await callCoord(["mail-uncertain", "--root", repoRoot, "--state-file", sf, "--claim-token", orphan.claimToken]);
        }
      }
      if (unreconciledClaims.size > 0) {
        await reconcilePendingClaims(activeCtx);
      }
      stopHeartbeat();
      const sf = getStateFile();
      if (!sf) return;
      await callCoord(["session-close", "--root", repoRoot, "--state-file", sf]);
    });

    pi.registerTool({
      name: "coord_task_create",
      label: "Crear tarea en tablero",
      description: "Crea una tarea pendiente en el tablero de coordinación del workspace actual.",
      parameters: schema({
        type: "object",
        properties: {
          title: { type: "string", minLength: 1, maxLength: 240 },
          description: { type: "string", maxLength: 4096 },
          group_ref: { type: "string" },
        },
        required: ["title"],
        additionalProperties: false,
      }),
      async execute(_toolCallId, params, _signal, _onUpdate, ctx) {
        lastCtx = ctx;
        if (!isPlainRecord(params) || !onlyAllowedKeys(params, CREATE_KEYS)) return invalidInput();
        const { title, description, group_ref } = params;
        if (typeof title !== "string" || title.trim() === "" || title.length > 240) return invalidInput();
        if (description !== undefined && (typeof description !== "string" || description.length > 4096)) return invalidInput();
        if (group_ref !== undefined && (typeof group_ref !== "string" || !GROUP_REF_RE.test(group_ref))) return invalidInput();
        const args = ["task-create", "--title", title];
        if (description !== undefined) args.push("--description", description);
        if (group_ref !== undefined) args.push("--group-ref", group_ref);
        return invokeTool(args);
      },
    });

    pi.registerTool({
      name: "coord_task_list",
      label: "Listar tareas del tablero",
      description: "Lista tareas del tablero del workspace actual, opcionalmente filtradas por estado.",
      parameters: schema({
        type: "object",
        properties: {
          status: { type: "string", enum: ["pendiente", "en_curso", "terminada", "cancelada"] },
        },
        additionalProperties: false,
      }),
      async execute(_toolCallId, params, _signal, _onUpdate, ctx) {
        lastCtx = ctx;
        if (!isPlainRecord(params) || !onlyAllowedKeys(params, LIST_KEYS)) return invalidInput();
        const { status } = params;
        if (status !== undefined && (typeof status !== "string" || !TASK_STATUSES.has(status))) return invalidInput();
        const args = ["task-list"];
        if (status !== undefined) args.push("--status", status);
        return invokeTool(args);
      },
    });

    pi.registerTool({
      name: "coord_task_claim",
      label: "Tomar tarea del tablero",
      description: "Toma una tarea pendiente (la especificada o la más antigua disponible) para esta sesión.",
      parameters: schema({
        type: "object",
        properties: {
          task_id: { type: "string" },
        },
        additionalProperties: false,
      }),
      async execute(_toolCallId, params, _signal, _onUpdate, ctx) {
        lastCtx = ctx;
        if (!isPlainRecord(params) || !onlyAllowedKeys(params, CLAIM_KEYS)) return invalidInput();
        const { task_id } = params;
        if (task_id !== undefined && (typeof task_id !== "string" || !TASK_ID_RE.test(task_id))) return invalidInput();
        const args = ["task-claim"];
        if (task_id !== undefined) args.push("--task-id", task_id);
        return invokeTool(args);
      },
    });

    pi.registerTool({
      name: "coord_task_renew",
      label: "Renovar asignación",
      description: "Renueva el plazo de una asignación propia vigente identificada por task_id y claim_seq.",
      parameters: schema({
        type: "object",
        properties: {
          task_id: { type: "string" },
          claim_seq: { type: "integer", minimum: 0 },
        },
        required: ["task_id", "claim_seq"],
        additionalProperties: false,
      }),
      async execute(_toolCallId, params, _signal, _onUpdate, ctx) {
        lastCtx = ctx;
        if (!isPlainRecord(params) || !onlyAllowedKeys(params, RENEW_KEYS)) return invalidInput();
        const { task_id, claim_seq } = params;
        if (typeof task_id !== "string" || !TASK_ID_RE.test(task_id) || !isValidClaimSeq(claim_seq)) return invalidInput();
        return invokeTool(["task-renew", "--task-id", task_id, "--claim-seq", String(claim_seq)]);
      },
    });

    pi.registerTool({
      name: "coord_task_complete",
      label: "Completar tarea",
      description: "Marca como terminada una asignación propia vigente.",
      parameters: schema({
        type: "object",
        properties: {
          task_id: { type: "string" },
          claim_seq: { type: "integer", minimum: 0 },
          note: { type: "string", maxLength: 2048 },
        },
        required: ["task_id", "claim_seq"],
        additionalProperties: false,
      }),
      async execute(_toolCallId, params, _signal, _onUpdate, ctx) {
        lastCtx = ctx;
        if (!isPlainRecord(params) || !onlyAllowedKeys(params, COMPLETE_KEYS)) return invalidInput();
        const { task_id, claim_seq, note } = params;
        if (typeof task_id !== "string" || !TASK_ID_RE.test(task_id) || !isValidClaimSeq(claim_seq)) return invalidInput();
        if (note !== undefined && (typeof note !== "string" || note.length > 2048)) return invalidInput();
        const args = ["task-complete", "--task-id", task_id, "--claim-seq", String(claim_seq)];
        if (note !== undefined) args.push("--note", note);
        return invokeTool(args);
      },
    });

    pi.registerTool({
      name: "coord_task_release",
      label: "Liberar tarea",
      description: "Libera una asignación propia vigente devolviéndola al estado pendiente.",
      parameters: schema({
        type: "object",
        properties: {
          task_id: { type: "string" },
          claim_seq: { type: "integer", minimum: 0 },
          note: { type: "string", maxLength: 2048 },
        },
        required: ["task_id", "claim_seq"],
        additionalProperties: false,
      }),
      async execute(_toolCallId, params, _signal, _onUpdate, ctx) {
        lastCtx = ctx;
        if (!isPlainRecord(params) || !onlyAllowedKeys(params, RELEASE_KEYS)) return invalidInput();
        const { task_id, claim_seq, note } = params;
        if (typeof task_id !== "string" || !TASK_ID_RE.test(task_id) || !isValidClaimSeq(claim_seq)) return invalidInput();
        if (note !== undefined && (typeof note !== "string" || note.length > 2048)) return invalidInput();
        const args = ["task-release", "--task-id", task_id, "--claim-seq", String(claim_seq)];
        if (note !== undefined) args.push("--note", note);
        return invokeTool(args);
      },
    });

    pi.registerTool({
      name: "coord_mail_send",
      label: "Enviar mensaje al buzón",
      description: "Envía un mensaje a una sesión viva del workspace actual o a '*' (difusión).",
      parameters: schema({
        type: "object",
        properties: {
          to: { type: "string", minLength: 1, maxLength: 32 },
          body: { type: "string", minLength: 1, maxLength: 4096 },
        },
        required: ["to", "body"],
        additionalProperties: false,
      }),
      async execute(_toolCallId, params, _signal, _onUpdate, ctx) {
        lastCtx = ctx;
        if (!isPlainRecord(params) || !onlyAllowedKeys(params, MAIL_SEND_KEYS)) return invalidInput();
        const { to, body } = params;
        if (typeof to !== "string" || (to !== "*" && !COORD_NAME_RE.test(to))) {
          return asToolResult({ ok: false, code: "invalid_recipient" });
        }
        if (typeof body !== "string" || body.includes("\x00") || body.trim().length === 0) {
          return asToolResult({ ok: false, code: "invalid_body" });
        }
        if (Buffer.byteLength(body, "utf-8") > MAX_MESSAGE_BYTES) {
          return asToolResult({ ok: false, code: "message_too_large" });
        }
        return invokeTool(["mail-send", "--to", to, "--body", body]);
      },
    });

    pi.registerCommand("gekko-coord", {
      description: t("Administración de coordinación del operador (status | cancel <T-NNNN> | purge | replace-session [nombre])"),
      async handler(rawArgs: string, ctx: ExtensionCommandContext) {
        lastCtx = ctx;
        if (ctx.mode !== "tui") {
          if (ctx.hasUI) ctx.ui.notify(t("GEKKO: /gekko-coord sólo funciona en la TUI de Pi: la administración del tablero es del operador"), "warning");
          return;
        }
        const sf = getStateFile();
        if (!sf) {
          notify(ctx, t("GEKKO: coordinación no configurada en esta sesión"), "warning");
          return;
        }
        const trimmed = (rawArgs ?? "").trim();
        const parts = trimmed === "" ? [] : trimmed.split(/\s+/);
        const sub = parts[0] ?? "status";

        if (sub === "status" && parts.length <= 1) {
          if (unreconciledClaims.size > 0) {
            await reconcilePendingClaims(ctx);
          }
          const reply = await callCoord(["admin-status", "--root", repoRoot, "--state-file", sf]);
          if (reply.ok !== true) {
            notify(ctx, `GEKKO · coord: error ${safeToken(reply.code, "unavailable")}`, "warning");
            return;
          }
          const sess = isPlainRecord(reply.session_state) ? reply.session_state : null;
          const counts = isPlainRecord(reply.task_counts)
            ? reply.task_counts
            : isPlainRecord(reply.tasks_by_status)
              ? reply.tasks_by_status
              : null;
          const liveCount = Array.isArray(reply.live_sessions) ? reply.live_sessions.length : undefined;
          const summary = [
            t("estado={value}", { value: safeToken(sess?.state) }),
            sess?.session_name ? t("sesion={value}", { value: safeToken(sess.session_name) }) : "",
            liveCount !== undefined ? t("vivas={value}", { value: liveCount }) : "",
            typeof counts?.pendiente === "number" ? t("pendientes={value}", { value: counts.pendiente }) : "",
            typeof counts?.en_curso === "number" ? t("en_curso={value}", { value: counts.en_curso }) : "",
            typeof counts?.terminada === "number" ? t("terminadas={value}", { value: counts.terminada }) : "",
            typeof counts?.cancelada === "number" ? t("canceladas={value}", { value: counts.cancelada }) : "",
            typeof reply.pending_deliveries === "number" ? t("buzon_pendientes={value}", { value: reply.pending_deliveries }) : "",
            typeof reply.uncertain_deliveries === "number" ? t("buzon_inciertas={value}", { value: reply.uncertain_deliveries }) : "",
            typeof reply.unnotified_uncertain === "number" ? t("inciertas_sin_notificar={value}", { value: reply.unnotified_uncertain }) : "",
            sess?.reason ? t("motivo={value}", { value: safeToken(sess.reason) }) : "",
          ].filter(Boolean).join(" · ");
          notify(ctx, `GEKKO · coord: ${stripCtrl(summary, 320)}`, "info");
          return;
        }

        if (sub === "cancel" && parts.length === 2) {
          const taskId = parts[1];
          if (!TASK_ID_RE.test(taskId)) {
            notify(ctx, t("GEKKO · coord: ID de tarea inválido (formato T-NNNN)"), "warning");
            return;
          }
          const reply = await callCoord(["admin-cancel", "--root", repoRoot, "--state-file", sf, "--task-id", taskId]);
          if (reply.ok === true) {
            notify(ctx, t("GEKKO · coord: tarea {task} cancelada", { task: taskId }), "info");
          } else {
            notify(ctx, t("GEKKO · coord: no se pudo cancelar {task} ({code})", { task: taskId, code: safeToken(reply.code, "unavailable") }), "warning");
          }
          return;
        }

        if (sub === "purge" && parts.length === 1) {
          if (unreconciledClaims.size > 0) {
            await reconcilePendingClaims(ctx);
          }
          if (ctx.hasUI) {
            const confirmed = await ctx.ui.confirm(
              t("GEKKO · coordinación"),
              t("¿Purgar sesiones cerradas y tareas terminales de este workspace? (La autoría ya registrada en history permanece intacta.)"),
            );
            if (!confirmed) {
              notify(ctx, t("GEKKO · coord: purga cancelada por el operador"), "info");
              return;
            }
          }
          const reply = await callCoord(["admin-purge", "--root", repoRoot, "--state-file", sf]);
          if (reply.ok === true) {
            if (unreconciledClaims.size > 0) {
              for (const entry of unreconciledClaims.values()) {
                entry.identityUnverifiable = true;
              }
              await reconcilePendingClaims(ctx);
            }
            const tasks = typeof reply.purged_tasks === "number" ? reply.purged_tasks : 0;
            const sessions = typeof reply.purged_sessions === "number" ? reply.purged_sessions : 0;
            const deliveries = typeof reply.purged_deliveries === "number" ? reply.purged_deliveries : undefined;
            const messages = typeof reply.purged_messages === "number" ? reply.purged_messages : undefined;
            const mailPart = deliveries !== undefined || messages !== undefined
              ? t(", {deliveries} entrega(s) y {messages} mensaje(s)", { deliveries: deliveries ?? 0, messages: messages ?? 0 })
              : "";
            notify(ctx, t("GEKKO · coord: purgados {tasks} tarea(s) terminal(es), {sessions} sesión(es) cerrada(s){mail}", { tasks, sessions, mail: mailPart }), "info");
          } else {
            notify(ctx, t("GEKKO · coord: no se pudo purgar ({code})", { code: safeToken(reply.code, "unavailable") }), "warning");
          }
          return;
        }

        if (sub === "replace-session" && parts.length <= 2) {
          const requestedName = parts[1];
          if (requestedName !== undefined && !COORD_NAME_RE.test(requestedName)) {
            notify(ctx, t("GEKKO · coord: nombre de sesión inválido (debe cumplir [a-z0-9][a-z0-9_-]{0,31})"), "warning");
            return;
          }
          if (unreconciledClaims.size > 0) {
            await reconcilePendingClaims(ctx);
          }
          const currentSid = readSessionIdFromStateFile(sf) ?? knownSessionId;
          for (const entry of unreconciledClaims.values()) {
            if (entry.sessionId === null && currentSid !== null) entry.sessionId = currentSid;
          }
          const provider = typeof ctx.model?.provider === "string" ? ctx.model.provider : "";
          const modelId = typeof ctx.model?.id === "string" ? ctx.model.id : "";
          const args = [
            "session-replace",
            "--root", repoRoot,
            "--state-file", sf,
            ...(requestedName !== undefined ? ["--name", requestedName] : []),
            "--provider", provider,
            "--model", modelId,
            "--llm-url", getLlmUrl(),
            "--models-file", getModelsFile(),
          ];
          const reply = await callCoord(args);
          if (reply.ok === true) {
            if (typeof reply.session_id === "string" && SESSION_ID_RE.test(reply.session_id)) {
              knownSessionId = reply.session_id;
            } else {
              knownSessionId = readSessionIdFromStateFile(sf);
            }
            let anyUnverifiable = false;
            for (const entry of unreconciledClaims.values()) {
              if (entry.sessionId === null) {
                entry.identityUnverifiable = true;
                anyUnverifiable = true;
              }
            }
            if (anyUnverifiable) {
              await reconcilePendingClaims(ctx);
            }
            expiredNotified = false;
            degradedNotices.clear();
            const newName = safeToken(reply.session_name);
            const others = cleanModels(reply.other_provider_models);
            notify(ctx, t("GEKKO · coord: nueva sesión activa '{name}'", { name: newName }), "info");
            updateProviderNotice(ctx, modelId, others);
          } else {
            notify(ctx, t("GEKKO · coord: no se pudo reemplazar la sesión ({code})", { code: safeToken(reply.code, "unavailable") }), "warning");
          }
          return;
        }

        notify(ctx, t("GEKKO · coord: uso /gekko-coord [status | cancel <T-NNNN> | purge | replace-session [nombre]]"), "warning");
      },
    });
  };
}

export default function gekkoCoord(pi: ExtensionAPI) {
  createGekkoCoord()(pi);
}
