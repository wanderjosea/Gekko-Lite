"""Multi-session coordination primitives over local PostgreSQL (spec 073A/073B)."""
from __future__ import annotations

import hashlib
import json
import os
import re
import secrets
import stat
import tempfile
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

from findings_pkg import contract, cut, postgres

SESSION_TTL_S = 60
TASK_LEASE_S = 300

SESSION_ID_RE = re.compile(r"ses-[0-9a-f]{32}\Z")
SESSION_NAME_RE = re.compile(r"[a-z0-9][a-z0-9_-]{0,31}\Z")
TASK_ID_RE = re.compile(r"T-[0-9]{4,12}\Z")
MODEL_TAG_RE = re.compile(r"[A-Za-z0-9._:/-]{1,96}\Z")
GROUP_REF_RE = re.compile(r"(?:T-[0-9]{4,12}|[a-z0-9][a-z0-9_-]{0,31})\Z")

TASK_STATUSES = ("pendiente", "en_curso", "terminada", "cancelada")
TERMINAL_STATUSES = ("terminada", "cancelada")

TITLE_MAX = 200
DESCRIPTION_MAX = 4000
NOTE_MAX = 2000

MAX_MESSAGE_BYTES = 4096
MAX_MESSAGES_PER_TURN = 5
MESSAGE_ID_RE = re.compile(r"M-[0-9]{4,12}\Z")
CLAIM_TOKEN_RE = re.compile(r"[0-9a-f]{32}\Z")

DEGRADED_CODES = frozenset({
    "service_absent",
    "driver_missing",
    "not_initialized",
    "migration_pending",
    "cut_inconsistent",
    "restore_incomplete",
    "unavailable",
    "permission",
    "schema_incompatible",
    "database_error",
    "storage_unavailable",
})

_STATE_VERSION = 1
_STATE_MAX_BYTES = 8192
_VALID_STATES = frozenset({"not_configured", "active", "degraded", "expired", "closed"})


class CoordError(RuntimeError):
    def __init__(self, code: str, *, committed: bool | None = False):
        self.code = code
        self.committed = committed
        super().__init__(code)


def _commit_or_indeterminate(conn) -> None:
    try:
        conn.commit()
    except Exception:
        try:
            conn.close()
        except Exception:
            pass
        raise CoordError("indeterminate_transport", committed=None) from None


def _workspace(value: str) -> str:
    if not isinstance(value, str) or not value or len(value) > 255 or "\x00" in value:
        raise CoordError("invalid_workspace")
    return value


def _validate_session_id(value: str) -> str:
    if not isinstance(value, str) or not SESSION_ID_RE.fullmatch(value):
        raise CoordError("invalid_session")
    return value


def _validate_session_name(value: str) -> str:
    if not isinstance(value, str) or not SESSION_NAME_RE.fullmatch(value):
        raise CoordError("invalid_name")
    return value


def _validate_task_id(value: str) -> str:
    if not isinstance(value, str) or not TASK_ID_RE.fullmatch(value):
        raise CoordError("invalid_task_id")
    return value


def _validate_status(value: str) -> str:
    if not isinstance(value, str) or value not in TASK_STATUSES:
        raise CoordError("invalid_status")
    return value


def _validate_claim_seq(value: Any) -> int:
    if type(value) is not int or value < 0:
        raise CoordError("invalid_claim_seq")
    return value


def _validate_model_tag(value: str | None) -> str | None:
    if value is None or value == "":
        return None
    if isinstance(value, str) and MODEL_TAG_RE.fullmatch(value):
        return value
    return None


def _validate_title(value: str) -> str:
    if not isinstance(value, str) or "\x00" in value or not value.strip() or len(value) > TITLE_MAX:
        raise CoordError("invalid_title")
    return value


def _validate_optional_text(value: str | None, limit: int, code: str) -> str | None:
    if value is None or value == "":
        return None
    if not isinstance(value, str) or "\x00" in value or len(value) > limit:
        raise CoordError(code)
    return value


def _validate_group_ref(value: str | None) -> str | None:
    if value is None or value == "":
        return None
    if not isinstance(value, str) or not GROUP_REF_RE.fullmatch(value):
        raise CoordError("invalid_group_ref")
    return value


def _validate_recipient(to: str) -> tuple[str, str]:
    if not isinstance(to, str):
        raise CoordError("invalid_recipient")
    if to == "*":
        return ("broadcast", "*")
    if SESSION_NAME_RE.fullmatch(to):
        return ("direct", to)
    raise CoordError("invalid_recipient")


def _validate_message_body(body: str) -> str:
    if not isinstance(body, str) or "\x00" in body or not body.strip():
        raise CoordError("invalid_body")
    if len(body.encode("utf-8")) > MAX_MESSAGE_BYTES:
        raise CoordError("message_too_large")
    return body


def _validate_claim_token(tok: str) -> str:
    if not isinstance(tok, str) or not CLAIM_TOKEN_RE.fullmatch(tok):
        raise CoordError("invalid_claim_token")
    return tok


def _normalize_now(now: datetime | None) -> datetime | None:
    if now is None:
        return None
    if not isinstance(now, datetime) or now.tzinfo is None:
        raise CoordError("invalid_time")
    return now.astimezone(timezone.utc)


def _advisory_lock_key(install_id: str, workspace: str) -> int:
    raw = f"gekko-coord\0{install_id}\0{workspace}".encode("utf-8")
    return int.from_bytes(hashlib.sha256(raw).digest()[:8], "big", signed=True)


def _lock_workspace(cur, install_id: str, workspace: str) -> None:
    cur.execute("SELECT pg_advisory_xact_lock(%s)", (_advisory_lock_key(install_id, workspace),))


def _next_monotonic_counter(counter: int, current_max: int) -> int:
    """Return a strictly advancing workspace identifier even when prior rows were purged."""
    return max(int(counter), int(current_max) + 1)


def _lock_workspace_counters(cur, q: str, install_id: str, workspace: str) -> tuple[int, int, int]:
    cur.execute(
        f"""INSERT INTO {q}.coord_workspace (install_id, workspace, next_task_ordinal, next_claim_seq, next_message_seq)
            VALUES (%s, %s, 1, 1, 1)
            ON CONFLICT (install_id, workspace) DO NOTHING""",
        (install_id, workspace),
    )
    cur.execute(
        f"""SELECT next_task_ordinal, next_claim_seq, next_message_seq FROM {q}.coord_workspace
            WHERE install_id = %s AND workspace = %s FOR UPDATE""",
        (install_id, workspace),
    )
    row = cur.fetchone()
    return int(row[0]), int(row[1]), int(row[2])


def _canonical_endpoint(url: str | None) -> str | None:
    if not isinstance(url, str) or not url.strip():
        return None
    try:
        parsed = urlsplit(url.strip())
    except ValueError:
        return None
    scheme = parsed.scheme.lower()
    if scheme not in ("http", "https") or not parsed.hostname:
        return None
    host = parsed.hostname.lower()
    if ":" in host:
        host = f"[{host}]"
    try:
        port = parsed.port
    except ValueError:
        return None
    if port is None:
        port = 80 if scheme == "http" else 443
    path = parsed.path.rstrip("/").lower()
    return f"{scheme}://{host}:{port}{path}"


def _models_file_base_url(provider: str | None, models_file: str | Path | None) -> str | None:
    if not provider or not models_file:
        return None
    try:
        raw = Path(models_file).read_text(encoding="utf-8")
        data = json.loads(raw)
    except (OSError, UnicodeDecodeError, json.JSONDecodeError):
        return None
    if not isinstance(data, dict):
        return None
    providers = data.get("providers")
    if not isinstance(providers, dict):
        return None
    entry = providers.get(provider)
    if not isinstance(entry, dict):
        return None
    base_url = entry.get("baseUrl")
    return base_url if isinstance(base_url, str) else None


def provider_fingerprint(provider: str | None, llm_url: str | None, models_file: str | Path | None = None) -> str | None:
    """Return a SHA-256 server fingerprint only when talking to a known local Provider endpoint."""
    prov = (provider or "").strip().lower()
    canon_llm = _canonical_endpoint(llm_url)
    base_url = _models_file_base_url(provider, models_file) if provider else None
    canon_base = _canonical_endpoint(base_url)

    endpoint: str | None = None
    if prov == "provider":
        endpoint = canon_base or canon_llm
    elif canon_base is not None and canon_llm is not None and canon_base == canon_llm:
        endpoint = canon_base
    if endpoint is None:
        return None
    return hashlib.sha256(b"gekko-provider-v1\0" + endpoint.encode("utf-8")).hexdigest()


def _task_dict(
    task_id: str,
    status: str,
    session_name: str | None,
    claim_seq: int,
    group_ref: str | None,
    title: str,
    description: str | None,
    note: str | None,
) -> dict[str, Any]:
    return {
        "task_id": task_id,
        "status": status,
        "session_name": session_name,
        "claim_seq": claim_seq,
        "group_ref": group_ref,
        "title": title,
        "description": description,
        "note": note,
    }


def _now_sql(cur, _now: datetime | None) -> datetime:
    cur.execute("SELECT COALESCE(%s::timestamptz, clock_timestamp())", (_normalize_now(_now),))
    return cur.fetchone()[0]


def _release_session_tasks(cur, q: str, install_id: str, workspace: str, session_id: str, now: datetime) -> int:
    cur.execute(
        f"""UPDATE {q}.coord_tasks
            SET status = 'pendiente',
                assigned_session_id = NULL,
                assigned_session_name = NULL,
                lease_expires_at = NULL,
                updated_at = %s
            WHERE install_id = %s AND workspace = %s
              AND status = 'en_curso' AND assigned_session_id = %s""",
        (now, install_id, workspace, session_id),
    )
    return cur.rowcount


def _provider_contention(cur, q: str, install_id: str, fingerprint: str | None, model_tag: str | None, now: datetime) -> list[str]:
    if not fingerprint:
        return []
    cur.execute(
        f"""SELECT DISTINCT model_tag FROM {q}.coord_sessions
            WHERE install_id = %s AND server_fingerprint = %s
              AND ended_at IS NULL AND heartbeat_until > %s
              AND model_tag IS NOT NULL AND model_tag <> %s
            ORDER BY model_tag""",
        (install_id, fingerprint, now, model_tag or ""),
    )
    return [row[0] for row in cur.fetchall()]


def _derive_session_name(taken: set[str]) -> str:
    n = 1
    while f"s{n}" in taken:
        n += 1
    return f"s{n}"


def _require_live_session(cur, q: str, install_id: str, workspace: str, session_id: str, now: datetime) -> str:
    _validate_session_id(session_id)
    cur.execute(
        f"""SELECT session_name, heartbeat_until, ended_at FROM {q}.coord_sessions
            WHERE install_id = %s AND workspace = %s AND session_id = %s FOR UPDATE""",
        (install_id, workspace, session_id),
    )
    row = cur.fetchone()
    if row is None:
        raise CoordError("invalid_session")
    sname, heartbeat_until, ended_at = row
    if ended_at is not None:
        raise CoordError("session_closed")
    if heartbeat_until <= now:
        raise CoordError("session_expired")
    return sname


def _owner_is_live(cur, q: str, install_id: str, workspace: str, owner_id: str | None, now: datetime) -> bool:
    if not owner_id:
        return False
    cur.execute(
        f"""SELECT 1 FROM {q}.coord_sessions
            WHERE install_id = %s AND workspace = %s AND session_id = %s
              AND ended_at IS NULL AND heartbeat_until > %s""",
        (install_id, workspace, owner_id, now),
    )
    return cur.fetchone() is not None


def _run_store(fn):
    try:
        return fn()
    except (CoordError, postgres.StoreError):
        raise
    except Exception:
        raise CoordError("database_error") from None


def is_session_live(store: postgres.Store, workspace: str, session_id: str, *, _now: datetime | None = None) -> bool:
    """Return True iff session exists, has not ended, and heartbeat_until > now."""
    workspace = _workspace(workspace)
    _validate_session_id(session_id)
    with postgres._connect(store.config) as conn, conn.cursor() as cur:
        store._check_version(cur)
        now = _now_sql(cur, _now)
        cur.execute(
            f"""SELECT 1 FROM {store.q}.coord_sessions
                WHERE install_id = %s AND workspace = %s AND session_id = %s
                  AND ended_at IS NULL AND heartbeat_until > %s""",
            (store.install_id, workspace, session_id, now),
        )
        return cur.fetchone() is not None


def register_session(
    store: postgres.Store,
    workspace: str,
    *,
    name: str | None = None,
    server_fingerprint: str | None = None,
    model_tag: str | None = None,
    ttl_s: int = SESSION_TTL_S,
    _now: datetime | None = None,
    _session_id: str | None = None,
) -> dict[str, Any]:
    workspace = _workspace(workspace)
    explicit_name = _validate_session_name(name) if name else None
    clean_model = _validate_model_tag(model_tag)
    sid = _validate_session_id(_session_id) if _session_id is not None else f"ses-{secrets.token_hex(16)}"

    def _op():
        with postgres._connect(store.config) as conn, conn.cursor() as cur:
            store._check_version(cur)
            _lock_workspace(cur, store.install_id, workspace)
            now = _now_sql(cur, _now)
            cur.execute(
                f"""SELECT session_name FROM {store.q}.coord_sessions
                    WHERE install_id = %s AND workspace = %s
                      AND ended_at IS NULL AND heartbeat_until > %s""",
                (store.install_id, workspace, now),
            )
            taken = {row[0] for row in cur.fetchall()}
            if explicit_name is not None:
                if explicit_name in taken:
                    raise CoordError("name_taken")
                chosen_name = explicit_name
            else:
                chosen_name = _derive_session_name(taken)
            heartbeat_until = now + timedelta(seconds=ttl_s)
            cur.execute(
                f"""INSERT INTO {store.q}.coord_sessions
                    (install_id, workspace, session_id, session_name, server_fingerprint, model_tag,
                     started_at, heartbeat_until, ended_at)
                    VALUES (%s, %s, %s, %s, %s, %s, %s, %s, NULL)""",
                (store.install_id, workspace, sid, chosen_name, server_fingerprint, clean_model, now, heartbeat_until),
            )
            other_models = _provider_contention(cur, store.q, store.install_id, server_fingerprint, clean_model, now)
            return {
                "session_id": sid,
                "session_name": chosen_name,
                "other_provider_models": other_models,
            }

    return _run_store(_op)


def replace_session(
    store: postgres.Store,
    workspace: str,
    *,
    previous_session_id: str | None = None,
    name: str | None = None,
    preferred_name: str | None = None,
    server_fingerprint: str | None = None,
    model_tag: str | None = None,
    ttl_s: int = SESSION_TTL_S,
    _now: datetime | None = None,
) -> dict[str, Any]:
    workspace = _workspace(workspace)
    explicit_name = _validate_session_name(name) if name else None
    pref_name = preferred_name if (preferred_name and SESSION_NAME_RE.fullmatch(preferred_name)) else None
    clean_model = _validate_model_tag(model_tag)
    prev_sid = previous_session_id if (previous_session_id and SESSION_ID_RE.fullmatch(previous_session_id)) else None
    new_sid = f"ses-{secrets.token_hex(16)}"

    def _op():
        with postgres._connect(store.config) as conn, conn.cursor() as cur:
            store._check_version(cur)
            _lock_workspace(cur, store.install_id, workspace)
            now = _now_sql(cur, _now)
            cur.execute(
                f"""SELECT session_id, session_name FROM {store.q}.coord_sessions
                    WHERE install_id = %s AND workspace = %s
                      AND ended_at IS NULL AND heartbeat_until > %s""",
                (store.install_id, workspace, now),
            )
            taken_by_others = {row[1] for row in cur.fetchall() if row[0] != prev_sid}
            if explicit_name is not None:
                if explicit_name in taken_by_others:
                    raise CoordError("name_taken")
                chosen_name = explicit_name
            elif pref_name is not None and pref_name not in taken_by_others:
                chosen_name = pref_name
            else:
                chosen_name = _derive_session_name(taken_by_others)
            if prev_sid is not None:
                cur.execute(
                    f"""UPDATE {store.q}.coord_sessions
                        SET ended_at = COALESCE(ended_at, %s)
                        WHERE install_id = %s AND workspace = %s AND session_id = %s""",
                    (now, store.install_id, workspace, prev_sid),
                )
                _release_session_tasks(cur, store.q, store.install_id, workspace, prev_sid, now)
            heartbeat_until = now + timedelta(seconds=ttl_s)
            cur.execute(
                f"""INSERT INTO {store.q}.coord_sessions
                    (install_id, workspace, session_id, session_name, server_fingerprint, model_tag,
                     started_at, heartbeat_until, ended_at)
                    VALUES (%s, %s, %s, %s, %s, %s, %s, %s, NULL)""",
                (store.install_id, workspace, new_sid, chosen_name, server_fingerprint, clean_model, now, heartbeat_until),
            )
            other_models = _provider_contention(cur, store.q, store.install_id, server_fingerprint, clean_model, now)
            return {
                "session_id": new_sid,
                "session_name": chosen_name,
                "other_provider_models": other_models,
            }

    return _run_store(_op)


def heartbeat(
    store: postgres.Store,
    workspace: str,
    session_id: str,
    *,
    ttl_s: int = SESSION_TTL_S,
    _now: datetime | None = None,
) -> None:
    workspace = _workspace(workspace)
    _validate_session_id(session_id)

    def _op():
        with postgres._connect(store.config) as conn, conn.cursor() as cur:
            store._check_version(cur)
            now = _now_sql(cur, _now)
            _require_live_session(cur, store.q, store.install_id, workspace, session_id, now)
            cur.execute(
                f"""UPDATE {store.q}.coord_sessions
                    SET heartbeat_until = %s
                    WHERE install_id = %s AND workspace = %s AND session_id = %s
                      AND ended_at IS NULL AND heartbeat_until > %s""",
                (now + timedelta(seconds=ttl_s), store.install_id, workspace, session_id, now),
            )
            if cur.rowcount != 1:
                raise CoordError("session_expired")

    _run_store(_op)


def update_model(
    store: postgres.Store,
    workspace: str,
    session_id: str,
    *,
    server_fingerprint: str | None,
    model_tag: str | None,
    _now: datetime | None = None,
) -> list[str]:
    workspace = _workspace(workspace)
    _validate_session_id(session_id)
    clean_model = _validate_model_tag(model_tag)

    def _op():
        with postgres._connect(store.config) as conn, conn.cursor() as cur:
            store._check_version(cur)
            now = _now_sql(cur, _now)
            _require_live_session(cur, store.q, store.install_id, workspace, session_id, now)
            cur.execute(
                f"""UPDATE {store.q}.coord_sessions
                    SET server_fingerprint = %s, model_tag = %s
                    WHERE install_id = %s AND workspace = %s AND session_id = %s
                      AND ended_at IS NULL AND heartbeat_until > %s""",
                (server_fingerprint, clean_model, store.install_id, workspace, session_id, now),
            )
            if cur.rowcount != 1:
                raise CoordError("session_expired")
            return _provider_contention(cur, store.q, store.install_id, server_fingerprint, clean_model, now)

    return _run_store(_op)


def close_session(
    store: postgres.Store,
    workspace: str,
    session_id: str,
    *,
    _now: datetime | None = None,
) -> int:
    """Idempotently close a session and release its en_curso tasks back to pendiente."""
    workspace = _workspace(workspace)
    _validate_session_id(session_id)

    def _op():
        with postgres._connect(store.config) as conn, conn.cursor() as cur:
            store._check_version(cur)
            _lock_workspace(cur, store.install_id, workspace)
            now = _now_sql(cur, _now)
            cur.execute(
                f"""UPDATE {store.q}.coord_sessions
                    SET ended_at = COALESCE(ended_at, %s)
                    WHERE install_id = %s AND workspace = %s AND session_id = %s""",
                (now, store.install_id, workspace, session_id),
            )
            return _release_session_tasks(cur, store.q, store.install_id, workspace, session_id, now)

    return _run_store(_op)


def create_task(
    store: postgres.Store,
    workspace: str,
    session_id: str,
    *,
    title: str,
    description: str | None = None,
    group_ref: str | None = None,
    _now: datetime | None = None,
) -> dict[str, Any]:
    workspace = _workspace(workspace)
    _validate_session_id(session_id)
    clean_title = _validate_title(title)
    clean_desc = _validate_optional_text(description, DESCRIPTION_MAX, "invalid_description")
    clean_group = _validate_group_ref(group_ref)

    def _op():
        with postgres._connect(store.config) as conn, conn.cursor() as cur:
            store._check_version(cur)
            _lock_workspace(cur, store.install_id, workspace)
            now = _now_sql(cur, _now)
            sname = _require_live_session(cur, store.q, store.install_id, workspace, session_id, now)
            next_ord, _, _ = _lock_workspace_counters(cur, store.q, store.install_id, workspace)
            cur.execute(
                f"SELECT COALESCE(MAX(ordinal), 0) FROM {store.q}.coord_tasks WHERE install_id = %s AND workspace = %s",
                (store.install_id, workspace),
            )
            ordinal = _next_monotonic_counter(next_ord, int(cur.fetchone()[0]))
            cur.execute(
                f"UPDATE {store.q}.coord_workspace SET next_task_ordinal = %s WHERE install_id = %s AND workspace = %s",
                (ordinal + 1, store.install_id, workspace),
            )
            task_id = f"T-{ordinal:04d}"
            cur.execute(
                f"""INSERT INTO {store.q}.coord_tasks
                    (install_id, workspace, task_id, ordinal, status, title, description, note, group_ref,
                     created_by_session_id, created_by_name,
                     assigned_session_id, assigned_session_name, claim_seq, lease_expires_at,
                     created_at, updated_at)
                    VALUES (%s, %s, %s, %s, 'pendiente', %s, %s, NULL, %s, %s, %s, NULL, NULL, 0, NULL, %s, %s)""",
                (store.install_id, workspace, task_id, ordinal, clean_title, clean_desc, clean_group,
                 session_id, sname, now, now),
            )
            return _task_dict(task_id, "pendiente", None, 0, clean_group, clean_title, clean_desc, None)

    return _run_store(_op)


def list_tasks(
    store: postgres.Store,
    workspace: str,
    session_id: str | None = None,
    *,
    status: str | None = None,
    require_session: bool = True,
    _now: datetime | None = None,
) -> list[dict[str, Any]]:
    workspace = _workspace(workspace)
    wanted = _validate_status(status) if status is not None else None

    def _op():
        with postgres._connect(store.config) as conn, conn.cursor() as cur:
            store._check_version(cur)
            now = _now_sql(cur, _now)
            if require_session:
                if session_id is None:
                    raise CoordError("invalid_session")
                _require_live_session(cur, store.q, store.install_id, workspace, session_id, now)
            cur.execute(
                f"""SELECT t.task_id, t.status, t.assigned_session_id, t.assigned_session_name,
                           t.claim_seq, t.group_ref, t.title, t.description, t.note, t.lease_expires_at,
                           (s.session_id IS NOT NULL AND s.ended_at IS NULL AND s.heartbeat_until > %s) AS owner_live
                    FROM {store.q}.coord_tasks t
                    LEFT JOIN {store.q}.coord_sessions s
                      ON s.install_id = t.install_id AND s.workspace = t.workspace AND s.session_id = t.assigned_session_id
                    WHERE t.install_id = %s AND t.workspace = %s
                    ORDER BY t.ordinal""",
                (now, store.install_id, workspace),
            )
            tasks = []
            for row in cur.fetchall():
                task_id, st, owner_id, owner_name, claim_seq, group_ref, title, desc, note, lease_exp, owner_live = row
                if st == "en_curso" and (lease_exp is None or lease_exp <= now or not owner_live):
                    projected_status = "pendiente"
                    projected_name = None
                elif st == "pendiente":
                    projected_status = "pendiente"
                    projected_name = None
                else:
                    projected_status = st
                    projected_name = owner_name
                if wanted is not None and projected_status != wanted:
                    continue
                tasks.append(_task_dict(task_id, projected_status, projected_name, int(claim_seq), group_ref, title, desc, note))
            return tasks

    return _run_store(_op)


def claim_task(
    store: postgres.Store,
    workspace: str,
    session_id: str,
    *,
    task_id: str | None = None,
    lease_s: int = TASK_LEASE_S,
    _now: datetime | None = None,
) -> dict[str, Any] | None:
    workspace = _workspace(workspace)
    _validate_session_id(session_id)
    wanted_id = _validate_task_id(task_id) if task_id is not None else None

    def _op():
        with postgres._connect(store.config) as conn, conn.cursor() as cur:
            store._check_version(cur)
            _lock_workspace(cur, store.install_id, workspace)
            now = _now_sql(cur, _now)
            sname = _require_live_session(cur, store.q, store.install_id, workspace, session_id, now)
            if wanted_id is not None:
                cur.execute(
                    f"""SELECT task_id, status, assigned_session_id, claim_seq, group_ref, title, description, note, lease_expires_at
                        FROM {store.q}.coord_tasks
                        WHERE install_id = %s AND workspace = %s AND task_id = %s FOR UPDATE""",
                    (store.install_id, workspace, wanted_id),
                )
                row = cur.fetchone()
                if row is None:
                    raise CoordError("not_found")
                tid, st, owner_id, claim_seq, group_ref, title, desc, note, lease_exp = row
                if st in TERMINAL_STATUSES:
                    raise CoordError("task_terminal")
                if st == "en_curso" and lease_exp is not None and lease_exp > now:
                    if _owner_is_live(cur, store.q, store.install_id, workspace, owner_id, now) and owner_id != session_id:
                        raise CoordError("not_owner")
            else:
                cur.execute(
                    f"""SELECT t.task_id, t.status, t.assigned_session_id, t.claim_seq, t.group_ref, t.title, t.description, t.note, t.lease_expires_at
                        FROM {store.q}.coord_tasks t
                        LEFT JOIN {store.q}.coord_sessions s
                          ON s.install_id = t.install_id AND s.workspace = t.workspace AND s.session_id = t.assigned_session_id
                        WHERE t.install_id = %s AND t.workspace = %s
                          AND (t.status = 'pendiente'
                               OR (t.status = 'en_curso'
                                   AND (t.lease_expires_at IS NULL OR t.lease_expires_at <= %s
                                        OR s.session_id IS NULL OR s.ended_at IS NOT NULL OR s.heartbeat_until <= %s)))
                        ORDER BY t.ordinal
                        LIMIT 1
                        FOR UPDATE OF t""",
                    (store.install_id, workspace, now, now),
                )
                row = cur.fetchone()
                if row is None:
                    return None
                tid, st, owner_id, claim_seq, group_ref, title, desc, note, lease_exp = row
            _, next_claim, _ = _lock_workspace_counters(cur, store.q, store.install_id, workspace)
            cur.execute(
                f"SELECT COALESCE(MAX(claim_seq), 0) FROM {store.q}.coord_tasks WHERE install_id = %s AND workspace = %s",
                (store.install_id, workspace),
            )
            max_claim = max(int(claim_seq), int(cur.fetchone()[0]))
            new_seq = _next_monotonic_counter(next_claim, max_claim)
            cur.execute(
                f"UPDATE {store.q}.coord_workspace SET next_claim_seq = %s WHERE install_id = %s AND workspace = %s",
                (new_seq + 1, store.install_id, workspace),
            )
            cur.execute(
                f"""UPDATE {store.q}.coord_tasks
                    SET status = 'en_curso',
                        assigned_session_id = %s,
                        assigned_session_name = %s,
                        claim_seq = %s,
                        lease_expires_at = %s,
                        updated_at = %s
                    WHERE install_id = %s AND workspace = %s AND task_id = %s""",
                (session_id, sname, new_seq, now + timedelta(seconds=lease_s), now, store.install_id, workspace, tid),
            )
            return _task_dict(tid, "en_curso", sname, new_seq, group_ref, title, desc, note)

    return _run_store(_op)


def _check_owned_assignment(cur, q: str, install_id: str, workspace: str, task_id: str, session_id: str, claim_seq: int, now: datetime) -> tuple:
    cur.execute(
        f"""SELECT task_id, status, assigned_session_id, assigned_session_name, claim_seq,
                   group_ref, title, description, note, lease_expires_at
            FROM {q}.coord_tasks
            WHERE install_id = %s AND workspace = %s AND task_id = %s FOR UPDATE""",
        (install_id, workspace, task_id),
    )
    row = cur.fetchone()
    if row is None:
        raise CoordError("not_found")
    tid, st, owner_id, owner_name, cur_seq, group_ref, title, desc, note, lease_exp = row
    if st in TERMINAL_STATUSES:
        raise CoordError("task_terminal")
    if st != "en_curso":
        raise CoordError("stale_assignment" if claim_seq > 0 else "not_owner")
    if owner_id != session_id:
        raise CoordError("not_owner")
    if int(cur_seq) != claim_seq:
        raise CoordError("stale_assignment")
    if lease_exp is None or lease_exp <= now:
        raise CoordError("stale_assignment")
    return row


def renew_task(
    store: postgres.Store,
    workspace: str,
    session_id: str,
    task_id: str,
    claim_seq: int,
    *,
    lease_s: int = TASK_LEASE_S,
    _now: datetime | None = None,
) -> dict[str, Any]:
    workspace = _workspace(workspace)
    _validate_session_id(session_id)
    _validate_task_id(task_id)
    seq = _validate_claim_seq(claim_seq)

    def _op():
        with postgres._connect(store.config) as conn, conn.cursor() as cur:
            store._check_version(cur)
            _lock_workspace(cur, store.install_id, workspace)
            now = _now_sql(cur, _now)
            sname = _require_live_session(cur, store.q, store.install_id, workspace, session_id, now)
            tid, _, _, _, cur_seq, group_ref, title, desc, note, _ = _check_owned_assignment(
                cur, store.q, store.install_id, workspace, task_id, session_id, seq, now
            )
            cur.execute(
                f"""UPDATE {store.q}.coord_tasks
                    SET lease_expires_at = %s, updated_at = %s
                    WHERE install_id = %s AND workspace = %s AND task_id = %s""",
                (now + timedelta(seconds=lease_s), now, store.install_id, workspace, tid),
            )
            return _task_dict(tid, "en_curso", sname, int(cur_seq), group_ref, title, desc, note)

    return _run_store(_op)


def complete_task(
    store: postgres.Store,
    workspace: str,
    session_id: str,
    task_id: str,
    claim_seq: int,
    *,
    note: str | None = None,
    _now: datetime | None = None,
) -> dict[str, Any]:
    workspace = _workspace(workspace)
    _validate_session_id(session_id)
    _validate_task_id(task_id)
    seq = _validate_claim_seq(claim_seq)
    clean_note = _validate_optional_text(note, NOTE_MAX, "invalid_note")

    def _op():
        with postgres._connect(store.config) as conn, conn.cursor() as cur:
            store._check_version(cur)
            _lock_workspace(cur, store.install_id, workspace)
            now = _now_sql(cur, _now)
            sname = _require_live_session(cur, store.q, store.install_id, workspace, session_id, now)
            tid, _, _, _, cur_seq, group_ref, title, desc, old_note, _ = _check_owned_assignment(
                cur, store.q, store.install_id, workspace, task_id, session_id, seq, now
            )
            final_note = clean_note if note is not None else old_note
            cur.execute(
                f"""UPDATE {store.q}.coord_tasks
                    SET status = 'terminada', lease_expires_at = NULL, note = %s, updated_at = %s
                    WHERE install_id = %s AND workspace = %s AND task_id = %s""",
                (final_note, now, store.install_id, workspace, tid),
            )
            return _task_dict(tid, "terminada", sname, int(cur_seq), group_ref, title, desc, final_note)

    return _run_store(_op)


def release_task(
    store: postgres.Store,
    workspace: str,
    session_id: str,
    task_id: str,
    claim_seq: int,
    *,
    note: str | None = None,
    _now: datetime | None = None,
) -> dict[str, Any]:
    workspace = _workspace(workspace)
    _validate_session_id(session_id)
    _validate_task_id(task_id)
    seq = _validate_claim_seq(claim_seq)
    clean_note = _validate_optional_text(note, NOTE_MAX, "invalid_note")

    def _op():
        with postgres._connect(store.config) as conn, conn.cursor() as cur:
            store._check_version(cur)
            _lock_workspace(cur, store.install_id, workspace)
            now = _now_sql(cur, _now)
            _require_live_session(cur, store.q, store.install_id, workspace, session_id, now)
            tid, _, _, _, cur_seq, group_ref, title, desc, old_note, _ = _check_owned_assignment(
                cur, store.q, store.install_id, workspace, task_id, session_id, seq, now
            )
            final_note = clean_note if note is not None else old_note
            cur.execute(
                f"""UPDATE {store.q}.coord_tasks
                    SET status = 'pendiente',
                        assigned_session_id = NULL,
                        assigned_session_name = NULL,
                        lease_expires_at = NULL,
                        note = %s,
                        updated_at = %s
                    WHERE install_id = %s AND workspace = %s AND task_id = %s""",
                (final_note, now, store.install_id, workspace, tid),
            )
            return _task_dict(tid, "pendiente", None, int(cur_seq), group_ref, title, desc, final_note)

    return _run_store(_op)


def admin_cancel(
    store: postgres.Store,
    workspace: str,
    task_id: str,
    *,
    _now: datetime | None = None,
) -> dict[str, Any]:
    workspace = _workspace(workspace)
    _validate_task_id(task_id)

    def _op():
        with postgres._connect(store.config) as conn, conn.cursor() as cur:
            store._check_version(cur)
            _lock_workspace(cur, store.install_id, workspace)
            now = _now_sql(cur, _now)
            cur.execute(
                f"""SELECT task_id, status, claim_seq, group_ref, title, description, note
                    FROM {store.q}.coord_tasks
                    WHERE install_id = %s AND workspace = %s AND task_id = %s FOR UPDATE""",
                (store.install_id, workspace, task_id),
            )
            row = cur.fetchone()
            if row is None:
                raise CoordError("not_found")
            tid, st, cur_seq, group_ref, title, desc, note = row
            if st in TERMINAL_STATUSES:
                raise CoordError("task_terminal")
            cur.execute(
                f"""UPDATE {store.q}.coord_tasks
                    SET status = 'cancelada',
                        assigned_session_id = NULL,
                        assigned_session_name = NULL,
                        lease_expires_at = NULL,
                        updated_at = %s
                    WHERE install_id = %s AND workspace = %s AND task_id = %s""",
                (now, store.install_id, workspace, tid),
            )
            return _task_dict(tid, "cancelada", None, int(cur_seq), group_ref, title, desc, note)

    return _run_store(_op)


def send_message(
    store: postgres.Store,
    workspace: str,
    sender_session_id: str,
    *,
    to: str,
    body: str,
    _now: datetime | None = None,
) -> dict[str, Any]:
    workspace = _workspace(workspace)
    _validate_session_id(sender_session_id)
    target_kind, target_ref = _validate_recipient(to)
    clean_body = _validate_message_body(body)

    def _op():
        conn = postgres._connect(store.config)
        try:
            with conn.cursor() as cur:
                store._check_version(cur)
                _lock_workspace(cur, store.install_id, workspace)
                now = _now_sql(cur, _now)
                sender_name = _require_live_session(cur, store.q, store.install_id, workspace, sender_session_id, now)
                if target_kind == "direct":
                    if target_ref == sender_name or target_ref == sender_session_id:
                        raise CoordError("self_recipient")
                    cur.execute(
                        f"""SELECT session_id FROM {store.q}.coord_sessions
                            WHERE install_id = %s AND workspace = %s AND session_name = %s
                              AND ended_at IS NULL AND heartbeat_until > %s""",
                        (store.install_id, workspace, target_ref, now),
                    )
                    row = cur.fetchone()
                    if row is None:
                        raise CoordError("recipient_not_live")
                    recipients = [(row[0], target_ref)]
                else:
                    cur.execute(
                        f"""SELECT session_id, session_name FROM {store.q}.coord_sessions
                            WHERE install_id = %s AND workspace = %s AND session_id <> %s
                              AND ended_at IS NULL AND heartbeat_until > %s
                            ORDER BY session_id""",
                        (store.install_id, workspace, sender_session_id, now),
                    )
                    recipients = [(r[0], r[1]) for r in cur.fetchall()]
                _, _, next_msg_seq = _lock_workspace_counters(cur, store.q, store.install_id, workspace)
                cur.execute(
                    f"SELECT COALESCE(MAX(msg_seq), 0) FROM {store.q}.coord_messages WHERE install_id = %s AND workspace = %s",
                    (store.install_id, workspace),
                )
                msg_seq = _next_monotonic_counter(next_msg_seq, int(cur.fetchone()[0]))
                cur.execute(
                    f"UPDATE {store.q}.coord_workspace SET next_message_seq = %s WHERE install_id = %s AND workspace = %s",
                    (msg_seq + 1, store.install_id, workspace),
                )
                message_id = f"M-{msg_seq:04d}"
                cur.execute(
                    f"""INSERT INTO {store.q}.coord_messages
                        (install_id, workspace, message_id, msg_seq, sender_session_id, sender_name,
                         target_kind, target_ref, body, created_at)
                        VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s)""",
                    (store.install_id, workspace, message_id, msg_seq, sender_session_id, sender_name,
                     target_kind, target_ref, clean_body, now),
                )
                for rec_sid, rec_name in recipients:
                    cur.execute(
                        f"""INSERT INTO {store.q}.coord_deliveries
                            (install_id, workspace, message_id, msg_seq, recipient_session_id, recipient_name,
                             sender_session_id, sender_name, target_kind, created_at,
                             claimed_at, claim_token, turn_completed_at, uncertain_notified_at)
                            VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s, NULL, NULL, NULL, NULL)""",
                        (store.install_id, workspace, message_id, msg_seq, rec_sid, rec_name,
                         sender_session_id, sender_name, target_kind, now),
                    )
            _commit_or_indeterminate(conn)
            return {
                "message_id": message_id,
                "msg_seq": msg_seq,
                "to": target_ref,
                "target_kind": target_kind,
                "recipients": len(recipients),
            }
        except CoordError:
            if not getattr(conn, "closed", False):
                try:
                    conn.rollback()
                except Exception:
                    pass
            raise
        except Exception:
            if not getattr(conn, "closed", False):
                try:
                    conn.rollback()
                except Exception:
                    pass
            raise
        finally:
            if not getattr(conn, "closed", False):
                try:
                    conn.close()
                except Exception:
                    pass

    return _run_store(_op)


def claim_messages(
    store: postgres.Store,
    workspace: str,
    recipient_session_id: str,
    *,
    claim_token: str,
    limit: int = MAX_MESSAGES_PER_TURN,
    _now: datetime | None = None,
) -> dict[str, Any]:
    workspace = _workspace(workspace)
    _validate_session_id(recipient_session_id)
    tok = _validate_claim_token(claim_token)
    if type(limit) is not int or not 1 <= limit <= MAX_MESSAGES_PER_TURN:
        raise CoordError("invalid_args")

    def _op():
        conn = postgres._connect(store.config)
        try:
            with conn.cursor() as cur:
                store._check_version(cur)
                _lock_workspace(cur, store.install_id, workspace)
                now = _now_sql(cur, _now)
                _require_live_session(cur, store.q, store.install_id, workspace, recipient_session_id, now)
                cur.execute(
                    f"""SELECT COUNT(*) FROM {store.q}.coord_deliveries
                        WHERE install_id = %s AND workspace = %s AND recipient_session_id = %s
                          AND claimed_at IS NOT NULL AND turn_completed_at IS NULL AND uncertain_notified_at IS NULL""",
                    (store.install_id, workspace, recipient_session_id),
                )
                prior_uncertain_count = int(cur.fetchone()[0])
                cur.execute(
                    f"""SELECT d.message_id, d.msg_seq, d.sender_name, d.target_kind, m.body
                        FROM {store.q}.coord_deliveries d
                        JOIN {store.q}.coord_messages m
                          ON m.install_id = d.install_id AND m.workspace = d.workspace AND m.message_id = d.message_id
                        WHERE d.install_id = %s AND d.workspace = %s
                          AND d.recipient_session_id = %s AND d.claimed_at IS NULL
                        ORDER BY d.msg_seq ASC
                        LIMIT %s
                        FOR UPDATE OF d""",
                    (store.install_id, workspace, recipient_session_id, limit),
                )
                rows = cur.fetchall()
                if rows:
                    msg_ids = [r[0] for r in rows]
                    cur.execute(
                        f"""UPDATE {store.q}.coord_deliveries
                            SET claimed_at = %s, claim_token = %s
                            WHERE install_id = %s AND workspace = %s
                              AND recipient_session_id = %s AND message_id = ANY(%s)""",
                        (now, tok, store.install_id, workspace, recipient_session_id, msg_ids),
                    )
                cur.execute(
                    f"""SELECT COUNT(*) FROM {store.q}.coord_deliveries
                        WHERE install_id = %s AND workspace = %s
                          AND recipient_session_id = %s AND claimed_at IS NULL""",
                    (store.install_id, workspace, recipient_session_id),
                )
                remaining_pending = int(cur.fetchone()[0])
            if rows:
                _commit_or_indeterminate(conn)
            else:
                if not getattr(conn, "closed", False):
                    try:
                        conn.rollback()
                    except Exception:
                        pass
            return {
                "claim_token": tok,
                "messages": [
                    {
                        "message_id": r[0],
                        "sender_name": r[2],
                        "target_kind": r[3],
                        "body": r[4],
                    }
                    for r in rows
                ],
                "remaining_pending": remaining_pending,
                "prior_uncertain_count": prior_uncertain_count,
            }
        except Exception:
            if not getattr(conn, "closed", False):
                try:
                    conn.rollback()
                except Exception:
                    pass
            raise
        finally:
            if not getattr(conn, "closed", False):
                try:
                    conn.close()
                except Exception:
                    pass

    return _run_store(_op)


def ack_messages(
    store: postgres.Store,
    workspace: str,
    recipient_session_id: str,
    *,
    claim_token: str,
    _now: datetime | None = None,
) -> dict[str, Any]:
    workspace = _workspace(workspace)
    _validate_session_id(recipient_session_id)
    tok = _validate_claim_token(claim_token)

    def _op():
        conn = postgres._connect(store.config)
        try:
            with conn.cursor() as cur:
                store._check_version(cur)
                now = _now_sql(cur, _now)
                cur.execute(
                    f"""SELECT 1 FROM {store.q}.coord_sessions
                        WHERE install_id = %s AND workspace = %s AND session_id = %s""",
                    (store.install_id, workspace, recipient_session_id),
                )
                if cur.fetchone() is None:
                    raise CoordError("invalid_session")
                cur.execute(
                    f"""UPDATE {store.q}.coord_deliveries
                        SET turn_completed_at = COALESCE(turn_completed_at, %s)
                        WHERE install_id = %s AND workspace = %s
                          AND recipient_session_id = %s AND claim_token = %s AND claimed_at IS NOT NULL""",
                    (now, store.install_id, workspace, recipient_session_id, tok),
                )
                if cur.rowcount == 0:
                    raise CoordError("not_found")
                acknowledged = cur.rowcount
            _commit_or_indeterminate(conn)
            return {"claim_token": tok, "acknowledged": acknowledged}
        except Exception:
            if not getattr(conn, "closed", False):
                try:
                    conn.rollback()
                except Exception:
                    pass
            raise
        finally:
            if not getattr(conn, "closed", False):
                try:
                    conn.close()
                except Exception:
                    pass

    return _run_store(_op)


def reconcile_claim(
    store: postgres.Store,
    workspace: str,
    recipient_session_id: str,
    *,
    claim_token: str,
    _now: datetime | None = None,
) -> dict[str, Any]:
    workspace = _workspace(workspace)
    _validate_session_id(recipient_session_id)
    tok = _validate_claim_token(claim_token)

    def _op():
        conn = postgres._connect(store.config)
        try:
            mutated = False
            with conn.cursor() as cur:
                store._check_version(cur)
                now = _now_sql(cur, _now)
                cur.execute(
                    f"""SELECT turn_completed_at FROM {store.q}.coord_deliveries
                        WHERE install_id = %s AND workspace = %s
                          AND recipient_session_id = %s AND claim_token = %s AND claimed_at IS NOT NULL
                        FOR UPDATE""",
                    (store.install_id, workspace, recipient_session_id, tok),
                )
                rows = cur.fetchall()
                total = len(rows)
                if total == 0:
                    cur.execute(
                        f"""SELECT 1 FROM {store.q}.coord_sessions
                            WHERE install_id = %s AND workspace = %s AND session_id = %s""",
                        (store.install_id, workspace, recipient_session_id),
                    )
                    status = "not_found" if cur.fetchone() is not None else "unknown"
                    result = {"claim_token": tok, "status": status, "total": 0, "completed": 0, "uncertain": 0}
                else:
                    completed = sum(1 for r in rows if r[0] is not None)
                    if completed == total:
                        result = {"claim_token": tok, "status": "completed", "total": total, "completed": completed, "uncertain": 0}
                    else:
                        cur.execute(
                            f"""UPDATE {store.q}.coord_deliveries
                                SET uncertain_notified_at = COALESCE(uncertain_notified_at, %s)
                                WHERE install_id = %s AND workspace = %s
                                  AND recipient_session_id = %s AND claim_token = %s
                                  AND claimed_at IS NOT NULL AND turn_completed_at IS NULL""",
                            (now, store.install_id, workspace, recipient_session_id, tok),
                        )
                        mutated = cur.rowcount > 0
                        result = {"claim_token": tok, "status": "uncertain", "total": total, "completed": completed, "uncertain": total - completed}
            if mutated:
                _commit_or_indeterminate(conn)
            else:
                if not getattr(conn, "closed", False):
                    try:
                        conn.rollback()
                    except Exception:
                        pass
            return result
        except Exception:
            if not getattr(conn, "closed", False):
                try:
                    conn.rollback()
                except Exception:
                    pass
            raise
        finally:
            if not getattr(conn, "closed", False):
                try:
                    conn.close()
                except Exception:
                    pass

    return _run_store(_op)


def mark_uncertain_notified(
    store: postgres.Store,
    workspace: str,
    recipient_session_id: str,
    *,
    claim_token: str | None = None,
    prior_only: bool = False,
    exclude_claim_token: str | None = None,
    _now: datetime | None = None,
) -> dict[str, int]:
    workspace = _workspace(workspace)
    _validate_session_id(recipient_session_id)
    tok = _validate_claim_token(claim_token) if claim_token is not None else None
    excl_tok = _validate_claim_token(exclude_claim_token) if exclude_claim_token is not None else None
    if tok is None and not prior_only:
        raise CoordError("invalid_args")

    def _op():
        conn = postgres._connect(store.config)
        try:
            with conn.cursor() as cur:
                store._check_version(cur)
                now = _now_sql(cur, _now)
                if tok is not None:
                    cur.execute(
                        f"""UPDATE {store.q}.coord_deliveries
                            SET uncertain_notified_at = COALESCE(uncertain_notified_at, %s)
                            WHERE install_id = %s AND workspace = %s
                              AND recipient_session_id = %s AND claim_token = %s
                              AND claimed_at IS NOT NULL AND turn_completed_at IS NULL""",
                        (now, store.install_id, workspace, recipient_session_id, tok),
                    )
                elif excl_tok is not None:
                    cur.execute(
                        f"""UPDATE {store.q}.coord_deliveries
                            SET uncertain_notified_at = COALESCE(uncertain_notified_at, %s)
                            WHERE install_id = %s AND workspace = %s
                              AND recipient_session_id = %s
                              AND claimed_at IS NOT NULL AND turn_completed_at IS NULL
                              AND uncertain_notified_at IS NULL
                              AND (claim_token IS NULL OR claim_token <> %s)""",
                        (now, store.install_id, workspace, recipient_session_id, excl_tok),
                    )
                else:
                    cur.execute(
                        f"""UPDATE {store.q}.coord_deliveries
                            SET uncertain_notified_at = COALESCE(uncertain_notified_at, %s)
                            WHERE install_id = %s AND workspace = %s
                              AND recipient_session_id = %s
                              AND claimed_at IS NOT NULL AND turn_completed_at IS NULL
                              AND uncertain_notified_at IS NULL""",
                        (now, store.install_id, workspace, recipient_session_id),
                    )
                marked = cur.rowcount
            if marked > 0:
                _commit_or_indeterminate(conn)
            else:
                if not getattr(conn, "closed", False):
                    try:
                        conn.rollback()
                    except Exception:
                        pass
            return {"marked": marked}
        except Exception:
            if not getattr(conn, "closed", False):
                try:
                    conn.rollback()
                except Exception:
                    pass
            raise
        finally:
            if not getattr(conn, "closed", False):
                try:
                    conn.close()
                except Exception:
                    pass

    return _run_store(_op)


def admin_purge(
    store: postgres.Store,
    workspace: str,
    *,
    _now: datetime | None = None,
) -> dict[str, int]:
    """Delete closed/expired sessions, terminal tasks, and closed deliveries/messages; never touches findings history or coord_workspace."""
    workspace = _workspace(workspace)

    def _op():
        with postgres._connect(store.config) as conn, conn.cursor() as cur:
            store._check_version(cur)
            _lock_workspace(cur, store.install_id, workspace)
            now = _now_sql(cur, _now)
            cur.execute(
                f"""DELETE FROM {store.q}.coord_deliveries d
                    WHERE d.install_id = %s AND d.workspace = %s
                      AND (d.turn_completed_at IS NOT NULL
                           OR NOT EXISTS (
                               SELECT 1 FROM {store.q}.coord_sessions s
                               WHERE s.install_id = d.install_id AND s.workspace = d.workspace
                                 AND s.session_id = d.recipient_session_id
                                 AND s.ended_at IS NULL AND s.heartbeat_until > %s
                           ))""",
                (store.install_id, workspace, now),
            )
            purged_deliveries = cur.rowcount
            cur.execute(
                f"""DELETE FROM {store.q}.coord_messages m
                    WHERE m.install_id = %s AND m.workspace = %s
                      AND NOT EXISTS (
                          SELECT 1 FROM {store.q}.coord_deliveries d
                          WHERE d.install_id = m.install_id AND d.workspace = m.workspace
                            AND d.message_id = m.message_id
                      )""",
                (store.install_id, workspace),
            )
            purged_messages = cur.rowcount
            cur.execute(
                f"""DELETE FROM {store.q}.coord_sessions
                    WHERE install_id = %s AND workspace = %s
                      AND (ended_at IS NOT NULL OR heartbeat_until <= %s)""",
                (store.install_id, workspace, now),
            )
            purged_sessions = cur.rowcount
            cur.execute(
                f"""DELETE FROM {store.q}.coord_tasks
                    WHERE install_id = %s AND workspace = %s
                      AND status IN ('terminada', 'cancelada')""",
                (store.install_id, workspace),
            )
            purged_tasks = cur.rowcount
            return {
                "purged_sessions": purged_sessions,
                "purged_tasks": purged_tasks,
                "purged_deliveries": purged_deliveries,
                "purged_messages": purged_messages,
            }

    return _run_store(_op)


def admin_status(
    store: postgres.Store,
    workspace: str,
    *,
    _now: datetime | None = None,
) -> dict[str, Any]:
    workspace = _workspace(workspace)

    def _op():
        with postgres._connect(store.config) as conn, conn.cursor() as cur:
            store._check_version(cur)
            now = _now_sql(cur, _now)
            cur.execute(
                f"""SELECT session_name, model_tag, started_at, heartbeat_until
                    FROM {store.q}.coord_sessions
                    WHERE install_id = %s AND workspace = %s
                      AND ended_at IS NULL AND heartbeat_until > %s
                    ORDER BY session_name""",
                (store.install_id, workspace, now),
            )
            live_sessions = [
                {
                    "session_name": r[0],
                    "model_tag": r[1],
                    "started_at": r[2].isoformat(),
                    "heartbeat_until": r[3].isoformat(),
                }
                for r in cur.fetchall()
            ]
            cur.execute(
                f"""SELECT t.status, t.lease_expires_at,
                           (s.session_id IS NOT NULL AND s.ended_at IS NULL AND s.heartbeat_until > %s) AS owner_live
                    FROM {store.q}.coord_tasks t
                    LEFT JOIN {store.q}.coord_sessions s
                      ON s.install_id = t.install_id AND s.workspace = t.workspace AND s.session_id = t.assigned_session_id
                    WHERE t.install_id = %s AND t.workspace = %s""",
                (now, store.install_id, workspace),
            )
            counts = {st: 0 for st in TASK_STATUSES}
            for st, lease_exp, owner_live in cur.fetchall():
                if st == "en_curso" and (lease_exp is None or lease_exp <= now or not owner_live):
                    counts["pendiente"] += 1
                elif st in counts:
                    counts[st] += 1
            cur.execute(
                f"""SELECT
                        COUNT(*) FILTER (WHERE claimed_at IS NULL),
                        COUNT(*) FILTER (WHERE claimed_at IS NOT NULL AND turn_completed_at IS NULL),
                        COUNT(*) FILTER (WHERE claimed_at IS NOT NULL AND turn_completed_at IS NULL AND uncertain_notified_at IS NULL),
                        COUNT(*) FILTER (WHERE turn_completed_at IS NOT NULL)
                    FROM {store.q}.coord_deliveries
                    WHERE install_id = %s AND workspace = %s""",
                (store.install_id, workspace),
            )
            pending_del, uncertain_del, unnotified_unc, completed_del = (int(x) for x in cur.fetchone())
            return {
                "live_sessions": live_sessions,
                "task_counts": counts,
                "pending_deliveries": pending_del,
                "uncertain_deliveries": uncertain_del,
                "unnotified_uncertain": unnotified_unc,
                "completed_deliveries": completed_del,
            }

    return _run_store(_op)


def write_state_file(path: Path, data: dict[str, Any]) -> None:
    path = Path(path)
    parent = path.parent
    parent.mkdir(mode=0o700, exist_ok=True)
    if path.exists() or path.is_symlink():
        info = path.lstat()
        if not stat.S_ISREG(info.st_mode) or info.st_uid != os.getuid():
            raise CoordError("unsafe_state")
    fd, temp = tempfile.mkstemp(dir=parent, prefix=".coord-")
    try:
        os.fchmod(fd, 0o600)
        with os.fdopen(fd, "w", encoding="utf-8") as out:
            json.dump(data, out, ensure_ascii=True, separators=(",", ":"))
            out.flush()
            os.fsync(out.fileno())
        os.replace(temp, path)
        cut._sync_dir(parent)
    finally:
        Path(temp).unlink(missing_ok=True)


def read_state_file(path: Path) -> dict[str, Any]:
    path = Path(path)
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC)
    except FileNotFoundError:
        raise CoordError("coord_degraded") from None
    except OSError:
        raise CoordError("coord_degraded") from None
    try:
        info = os.fstat(fd)
        if not stat.S_ISREG(info.st_mode) or info.st_uid != os.getuid() or info.st_mode & 0o077:
            raise CoordError("coord_degraded")
        raw = os.read(fd, _STATE_MAX_BYTES + 1)
    except OSError:
        raise CoordError("coord_degraded") from None
    finally:
        os.close(fd)
    if len(raw) > _STATE_MAX_BYTES:
        raise CoordError("coord_degraded")
    try:
        obj = contract.loads_exact(raw.decode("utf-8"))
    except (UnicodeDecodeError, contract.ContractError):
        raise CoordError("coord_degraded") from None
    if not isinstance(obj, dict) or obj.get("v") != _STATE_VERSION or obj.get("state") not in _VALID_STATES:
        raise CoordError("coord_degraded")
    ws = obj.get("workspace")
    if not isinstance(ws, str) or not ws:
        raise CoordError("coord_degraded")
    state = obj["state"]
    if state == "active":
        sid = obj.get("session_id")
        sname = obj.get("session_name")
        if not isinstance(sid, str) or not SESSION_ID_RE.fullmatch(sid):
            raise CoordError("coord_degraded")
        if not isinstance(sname, str) or not SESSION_NAME_RE.fullmatch(sname):
            raise CoordError("coord_degraded")
    elif state == "degraded":
        if not isinstance(obj.get("reason"), str) or not obj["reason"]:
            raise CoordError("coord_degraded")
    return obj


def _is_pg_unconfigured(root: Path, ws: str) -> bool:
    if ws == "none":
        return True
    state = root / cut.STATE
    if cut._kind(state / "findings-installation.json") != "absent":
        return False
    if os.environ.get("GEKKO_PG_SOCKET"):
        return False
    if cut._kind(state / "findings-generation.json") != "absent":
        return False
    ledger_path = root / "engagements" / ws / cut.LEDGER
    if cut._kind(ledger_path) == "directory":
        return False
    return True
