// Formato cerrado de las respuestas de coordinación que ve el modelo (spec 073).
import { processContent } from "./firewall.ts";

export const COORD_TOOLS: ReadonlySet<string> = new Set([
  "coord_task_create",
  "coord_task_list",
  "coord_task_claim",
  "coord_task_renew",
  "coord_task_complete",
  "coord_task_release",
  "coord_mail_send",
]);
export const COORD_DIAG_CODES: ReadonlySet<string> = new Set([
  "not_configured", "service_absent", "driver_missing", "not_initialized",
  "migration_pending", "cut_inconsistent", "restore_incomplete", "unavailable",
  "permission", "schema_incompatible", "database_error", "storage_unavailable",
  "unsafe_state", "invalid_state", "installation_mismatch", "coord_degraded",
  "session_expired", "session_closed", "invalid_session", "name_taken",
  "invalid_name", "invalid_input", "invalid_args", "not_found", "not_owner",
  "stale_assignment", "assignment_expired", "task_terminal",
  "invalid_claim_seq", "invalid_group_ref", "invalid_title", "invalid_description",
  "invalid_note", "invalid_status", "invalid_task_id", "invalid_workspace", "invalid_time",
  "self_recipient", "recipient_not_live", "invalid_recipient", "invalid_body",
  "message_too_large", "invalid_claim_token", "indeterminate_transport",
  "compatibility_unverified", "installation_connection_mismatch", "another_cut_pending",
  "cut_journal_mismatch", "destination_is_restore", "history_key_missing", "unsafe_lock",
  "invalid_provenance", "source_changed", "migration_cycle", "migration_reference",
  "exchange_unavailable", "config_libpq_override", "config_password_env", "config_socket",
  "provision_failed", "provision_target_mismatch", "duplicate_finding_id",
  "effects_inconsistent", "effects_pending", "history_incomplete", "immutable_identity",
  "invalid_creation_operation", "invalid_operation", "invalid_row", "migration_conflict",
  "receipt_inconsistent", "request_already_committed", "request_key_conflict",
  "revision_conflict", "row_removal_unsupported", "stored_payload_invalid",
  "not_regular", "too_large", "artifact_control", "stale",
]);
export const COORD_FAIL_CLOSED_TEXT = "[GEKKO: salida de coordinación retenida por formato inválido (fail-closed)]";

const COORD_TASK_ID_RE = /^T-\d{4,12}$/;
const COORD_MSG_ID_RE = /^M-\d{4,12}$/;
const COORD_CLAIM_TOKEN_RE = /^[0-9a-f]{32}$/;
const COORD_SESSION_NAME_RE = /^[a-z0-9][a-z0-9_-]{0,31}$/;
const COORD_GROUP_REF_RE = /^(?:T-\d{4,12}|[a-z0-9][a-z0-9_-]{0,31})$/;
const COORD_TASK_STATUSES: ReadonlySet<string> = new Set(["pendiente", "en_curso", "terminada", "cancelada"]);
const COORD_TASK_KEYS = ["task_id", "status", "session_name", "claim_seq", "group_ref", "title", "description", "note"] as const;
const COORD_MAIL_SEND_KEYS = ["ok", "kind", "message_id", "to", "recipients"] as const;
const COORD_INBOX_KEYS = ["ok", "kind", "claim_token", "messages", "remaining_pending", "prior_uncertain_count"] as const;
const COORD_INBOX_MSG_KEYS = ["message_id", "sender_name", "target_kind", "body"] as const;
const COORD_MAX_TASKS = 500;
const COORD_MAX_INBOX_BATCH = 5;
const COORD_MAX_MESSAGE_BYTES = 4096;

export type FormattedCoordInbox =
  | {
      ok: true;
      text: string;
      claimToken: string;
      count: number;
      remainingPending: number;
      priorUncertainCount: number;
    }
  | { ok: false; text: string };

function isPlainObject(value: unknown): value is Record<string, unknown> {
  if (value === null || typeof value !== "object" || Array.isArray(value)) return false;
  const proto = Object.getPrototypeOf(value);
  return proto === Object.prototype || proto === null;
}

function formatCoordTask(raw: unknown): string | null {
  if (!isPlainObject(raw)) return null;
  const keys = Object.keys(raw);
  if (keys.length !== COORD_TASK_KEYS.length) return null;
  for (const key of COORD_TASK_KEYS) {
    if (!Object.prototype.hasOwnProperty.call(raw, key)) return null;
  }
  const { task_id, status, session_name, claim_seq, group_ref, title, description, note } = raw;
  if (typeof task_id !== "string" || !COORD_TASK_ID_RE.test(task_id)) return null;
  if (typeof status !== "string" || !COORD_TASK_STATUSES.has(status)) return null;
  if (session_name !== null && (typeof session_name !== "string" || !COORD_SESSION_NAME_RE.test(session_name))) return null;
  if (typeof claim_seq !== "number" || !Number.isInteger(claim_seq) || claim_seq < 0 || claim_seq > Number.MAX_SAFE_INTEGER) return null;
  if (group_ref !== null && (typeof group_ref !== "string" || !COORD_GROUP_REF_RE.test(group_ref))) return null;
  if (typeof title !== "string" || title.length < 1 || title.length > 240) return null;
  if (description !== null && (typeof description !== "string" || description.length > 4096)) return null;
  if (note !== null && (typeof note !== "string" || note.length > 2048)) return null;
  const header = `[GEKKO · tablero] tarea ${task_id} · estado ${status} · sesion ${session_name ?? "-"} · asignacion ${claim_seq}${group_ref !== null ? ` · grupo ${group_ref}` : ""}`;
  const lines = [header, `titulo:\n${processContent(title)}`];
  if (description !== null && description !== "") lines.push(`descripcion:\n${processContent(description)}`);
  if (note !== null && note !== "") lines.push(`nota:\n${processContent(note)}`);
  return lines.join("\n");
}

// Firewall cerrado para resultados de herramientas de coordinación (spec 073A, B2 / AC22):
// nunca delega en sanitizeContent, nunca pasa bloques no textuales, nunca interpola errores ni bytes crudos.
export function formatCoordToolResult(
  toolName: string,
  content: Array<{ type?: string; text?: string }> | undefined,
): { content: Array<{ type: "text"; text: string }>; failed: boolean } {
  const fail = () => ({ content: [{ type: "text" as const, text: COORD_FAIL_CLOSED_TEXT }], failed: true });
  try {
    if (!COORD_TOOLS.has(toolName)) return fail();
    if (!Array.isArray(content) || content.length !== 1) return fail();
    const block = content[0];
    if (!block || typeof block !== "object" || block.type !== "text" || typeof block.text !== "string" || block.text.trim() === "") {
      return fail();
    }
    const parsed: unknown = JSON.parse(block.text);
    if (!isPlainObject(parsed)) return fail();
    const keys = Object.keys(parsed);
    if (
      parsed.ok === false &&
      Object.prototype.hasOwnProperty.call(parsed, "code") &&
      typeof parsed.code === "string" &&
      COORD_DIAG_CODES.has(parsed.code) &&
      (keys.length === 2 ||
        (keys.length === 3 &&
          Object.prototype.hasOwnProperty.call(parsed, "committed") &&
          typeof parsed.committed === "boolean"))
    ) {
      const label = toolName === "coord_mail_send" ? "buzón" : "tablero";
      return { content: [{ type: "text", text: `[GEKKO · ${label}] error: ${parsed.code}` }], failed: false };
    }
    if (toolName === "coord_mail_send") {
      if (parsed.ok !== true || parsed.kind !== "envio" || keys.length !== COORD_MAIL_SEND_KEYS.length) return fail();
      for (const key of COORD_MAIL_SEND_KEYS) {
        if (!Object.prototype.hasOwnProperty.call(parsed, key)) return fail();
      }
      const { message_id, to, recipients } = parsed;
      if (typeof message_id !== "string" || !COORD_MSG_ID_RE.test(message_id)) return fail();
      if (typeof to !== "string" || (to !== "*" && !COORD_SESSION_NAME_RE.test(to))) return fail();
      if (typeof recipients !== "number" || !Number.isInteger(recipients) || recipients < 0 || recipients > COORD_MAX_TASKS) {
        return fail();
      }
      return {
        content: [{ type: "text", text: `[GEKKO · buzón] enviado ${message_id} · destino ${to} · destinatarios ${recipients}` }],
        failed: false,
      };
    }
    if (parsed.ok === true && parsed.kind === "sin_tareas" && keys.length === 2 && toolName === "coord_task_claim") {
      return { content: [{ type: "text", text: "[GEKKO · tablero] sin tareas" }], failed: false };
    }
    if (parsed.ok === true && parsed.kind === "tarea" && keys.length === 3 && Object.prototype.hasOwnProperty.call(parsed, "task")) {
      const text = formatCoordTask(parsed.task);
      return text === null ? fail() : { content: [{ type: "text", text }], failed: false };
    }
    if (
      parsed.ok === true &&
      parsed.kind === "lista" &&
      keys.length === 3 &&
      Object.prototype.hasOwnProperty.call(parsed, "tasks") &&
      Array.isArray(parsed.tasks) &&
      parsed.tasks.length <= COORD_MAX_TASKS
    ) {
      if (parsed.tasks.length === 0) {
        return { content: [{ type: "text", text: "[GEKKO · tablero] 0 tareas" }], failed: false };
      }
      const rendered: string[] = [];
      for (const item of parsed.tasks) {
        const text = formatCoordTask(item);
        if (text === null) return fail();
        rendered.push(text);
      }
      return { content: [{ type: "text", text: rendered.join("\n\n") }], failed: false };
    }
    return fail();
  } catch {
    return fail();
  }
}

// Firewall cerrado para lotes del buzón entre sesiones (spec 073B, AC9–AC11, AC14, AC22):
// función pura importada únicamente por gekko-coord.ts; nunca delega en sanitizeContent ni filtra e.message o bytes crudos.
export function formatCoordInboxBatch(rawJson: unknown): FormattedCoordInbox {
  const fail = (): FormattedCoordInbox => ({ ok: false, text: COORD_FAIL_CLOSED_TEXT });
  try {
    if (typeof rawJson !== "string" || rawJson.trim() === "") return fail();
    const parsed: unknown = JSON.parse(rawJson);
    if (!isPlainObject(parsed)) return fail();
    const keys = Object.keys(parsed);
    if (keys.length !== COORD_INBOX_KEYS.length) return fail();
    for (const key of COORD_INBOX_KEYS) {
      if (!Object.prototype.hasOwnProperty.call(parsed, key)) return fail();
    }
    const { ok, kind, claim_token, messages, remaining_pending, prior_uncertain_count } = parsed;
    if (ok !== true || kind !== "buzon") return fail();
    if (typeof claim_token !== "string" || !COORD_CLAIM_TOKEN_RE.test(claim_token)) return fail();
    if (typeof remaining_pending !== "number" || !Number.isSafeInteger(remaining_pending) || remaining_pending < 0) return fail();
    if (typeof prior_uncertain_count !== "number" || !Number.isSafeInteger(prior_uncertain_count) || prior_uncertain_count < 0) return fail();
    if (!Array.isArray(messages) || messages.length > COORD_MAX_INBOX_BATCH) return fail();
    if (messages.length === 0) {
      return {
        ok: true,
        text: "",
        claimToken: claim_token,
        count: 0,
        remainingPending: remaining_pending,
        priorUncertainCount: prior_uncertain_count,
      };
    }
    const rendered: string[] = [];
    for (const item of messages) {
      if (!isPlainObject(item)) return fail();
      const mkeys = Object.keys(item);
      if (mkeys.length !== COORD_INBOX_MSG_KEYS.length) return fail();
      for (const mk of COORD_INBOX_MSG_KEYS) {
        if (!Object.prototype.hasOwnProperty.call(item, mk)) return fail();
      }
      const { message_id, sender_name, target_kind, body } = item;
      if (typeof message_id !== "string" || !COORD_MSG_ID_RE.test(message_id)) return fail();
      if (typeof sender_name !== "string" || !COORD_SESSION_NAME_RE.test(sender_name)) return fail();
      if (target_kind !== "direct" && target_kind !== "broadcast") return fail();
      if (
        typeof body !== "string" ||
        body.includes("\x00") ||
        body.trim().length < 1 ||
        Buffer.byteLength(body, "utf-8") > COORD_MAX_MESSAGE_BYTES
      ) {
        return fail();
      }
      rendered.push(
        `[GEKKO · buzón] mensaje ${message_id} · de ${sender_name} · tipo ${target_kind}\ncuerpo:\n${processContent(body)}`,
      );
    }
    if (remaining_pending > 0) {
      rendered.push(`[GEKKO · buzón] quedan ${remaining_pending} mensaje(s) pendiente(s) para próximos turnos`);
    }
    return {
      ok: true,
      text: rendered.join("\n\n"),
      claimToken: claim_token,
      count: messages.length,
      remainingPending: remaining_pending,
      priorUncertainCount: prior_uncertain_count,
    };
  } catch {
    return fail();
  }
}
