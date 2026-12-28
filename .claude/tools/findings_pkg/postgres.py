"""Local PostgreSQL foundation for findings (spec 071).

No network endpoints are accepted. Configuration names a Unix socket directory,
database, role and private schema. Provisioning requires a separate admin role;
ordinary access uses a restricted runtime role.
"""
from __future__ import annotations

import os
import re
from hmac import compare_digest, digest
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Iterable

from findings_pkg import history
from findings_pkg.contract import ContractError, canonical, dumps_exact, loads_exact, validate_v1

_IDENT = re.compile(r"[a-z][a-z0-9_]{0,62}\Z")
_SESSION_ID_RE = re.compile(r"ses-[0-9a-f]{32}\Z")
_SESSION_NAME_RE = re.compile(r"[a-z0-9][a-z0-9_-]{0,31}\Z")
_RUNTIME_TABLES = ("findings", "workspace_state", "history", "receipts", "effects", "coord_sessions", "coord_tasks", "coord_workspace", "coord_messages", "coord_deliveries")
SCHEMA_VERSION = 3


class StoreError(RuntimeError):
    def __init__(self, code: str):
        self.code = code
        super().__init__(code)


@dataclass(frozen=True)
class Config:
    socket_dir: str
    database: str
    user: str
    schema: str = "gekko_findings"
    password_env: str | None = None

    def checked(self) -> "Config":
        if (not isinstance(self.socket_dir, str) or "," in self.socket_dir or "\0" in self.socket_dir
                or not Path(self.socket_dir).is_absolute() or not Path(self.socket_dir).is_dir()):
            raise StoreError("config_socket")
        for name, value in (("database", self.database), ("user", self.user), ("schema", self.schema)):
            if not isinstance(value, str) or not _IDENT.fullmatch(value):
                raise StoreError("config_" + name)
        if self.password_env and not re.fullmatch(r"[A-Z][A-Z0-9_]{0,63}", self.password_env):
            raise StoreError("config_password_env")
        return self

    def kwargs(self) -> dict[str, Any]:
        self.checked()
        if os.environ.get("PGSERVICE") or os.environ.get("PGHOSTADDR"):
            raise StoreError("config_libpq_override")
        result = {"host": self.socket_dir, "hostaddr": "", "port": 5432,
                  "dbname": self.database, "user": self.user,
                  "connect_timeout": 3, "sslmode": "disable", "gssencmode": "disable",
                  "application_name": "gekko-local", "passfile": "", "password": ""}
        if self.password_env:
            result["password"] = os.environ.get(self.password_env, "")
        return result


def _connect(config: Config):
    try:
        import psycopg
    except ImportError:
        raise StoreError("driver_missing") from None
    try:
        return psycopg.connect(**config.kwargs())
    except StoreError:
        raise
    except Exception as exc:
        # Classify without returning DSN, server text, user data, or credentials.
        name = type(exc).__name__
        if name in {"OperationalError", "ConnectionTimeout"}:
            raise StoreError("unavailable") from None
        if name in {"InsufficientPrivilege", "InvalidAuthorizationSpecification"}:
            raise StoreError("permission") from None
        raise StoreError("database_error") from None


def connect(config: Config):
    """Connect using local socket only; expose fixed safe error codes."""
    return _connect(config)


def schema_header(config: Config, owner: str, *, exclusive: bool = False):
    """DDL shared by the existing admin connection and local peer setup."""
    config.checked()
    if not _IDENT.fullmatch(owner):
        raise StoreError("config_user")
    conditional = "" if exclusive else "IF NOT EXISTS "
    yield f'CREATE SCHEMA {conditional}"{config.schema}" AUTHORIZATION "{owner}"'
    yield f'''CREATE TABLE IF NOT EXISTS "{config.schema}".meta (
        install_id text PRIMARY KEY, schema_version integer NOT NULL)'''


def schema_objects(config: Config):
    config.checked()
    yield f'REVOKE ALL ON SCHEMA "{config.schema}" FROM PUBLIC'
    yield f'GRANT USAGE ON SCHEMA "{config.schema}" TO "{config.user}"'
    yield f'''CREATE TABLE IF NOT EXISTS "{config.schema}".findings (
        install_id text NOT NULL, workspace text NOT NULL, finding_id text NOT NULL,
        ordinal bigint NOT NULL, revision bigint NOT NULL, payload text NOT NULL,
        head bigint NOT NULL, seal text NOT NULL, contract_generation integer NOT NULL,
        PRIMARY KEY (install_id, workspace, finding_id),
        UNIQUE (install_id, workspace, ordinal))'''
    yield f'''CREATE TABLE IF NOT EXISTS "{config.schema}".workspace_state (
        install_id text NOT NULL, workspace text NOT NULL, revision bigint NOT NULL DEFAULT 0,
        migration_id text, source_digest text,
        PRIMARY KEY (install_id, workspace))'''
    yield f'''CREATE TABLE IF NOT EXISTS "{config.schema}".history (
        install_id text NOT NULL, workspace text NOT NULL, finding_id text NOT NULL,
        seq bigint NOT NULL, occurred_at timestamptz NOT NULL DEFAULT clock_timestamp(),
        channel text NOT NULL, operation text NOT NULL, fields text NOT NULL,
        old_status text, new_status text, generation integer NOT NULL,
        previous_revision bigint, revision bigint NOT NULL,
        author_kind text, actor_session_id text, actor_session_name text,
        PRIMARY KEY (install_id, workspace, finding_id, seq))'''
    yield f'''ALTER TABLE "{config.schema}".history
        ADD COLUMN IF NOT EXISTS author_kind text,
        ADD COLUMN IF NOT EXISTS actor_session_id text,
        ADD COLUMN IF NOT EXISTS actor_session_name text'''
    yield f'''CREATE TABLE IF NOT EXISTS "{config.schema}".receipts (
        install_id text NOT NULL, workspace text NOT NULL, receipt_id text NOT NULL,
        payload text NOT NULL, PRIMARY KEY (install_id, workspace, receipt_id))'''
    yield f'''CREATE TABLE IF NOT EXISTS "{config.schema}".effects (
        install_id text NOT NULL, workspace text NOT NULL, effect_id text NOT NULL,
        payload text NOT NULL, PRIMARY KEY (install_id, workspace))'''
    yield f'''CREATE TABLE IF NOT EXISTS "{config.schema}".coord_sessions (
        install_id text NOT NULL, workspace text NOT NULL, session_id text NOT NULL,
        session_name text NOT NULL, server_fingerprint text, model_tag text,
        started_at timestamptz NOT NULL, heartbeat_until timestamptz NOT NULL,
        ended_at timestamptz,
        PRIMARY KEY (install_id, workspace, session_id))'''
    yield f'''CREATE TABLE IF NOT EXISTS "{config.schema}".coord_tasks (
        install_id text NOT NULL, workspace text NOT NULL, task_id text NOT NULL,
        ordinal bigint NOT NULL, status text NOT NULL, title text NOT NULL,
        description text, note text, group_ref text,
        created_by_session_id text, created_by_name text,
        assigned_session_id text, assigned_session_name text,
        claim_seq bigint NOT NULL DEFAULT 0, lease_expires_at timestamptz,
        created_at timestamptz NOT NULL, updated_at timestamptz NOT NULL,
        PRIMARY KEY (install_id, workspace, task_id),
        UNIQUE (install_id, workspace, ordinal))'''
    yield f'''CREATE TABLE IF NOT EXISTS "{config.schema}".coord_workspace (
        install_id text NOT NULL, workspace text NOT NULL,
        next_task_ordinal bigint NOT NULL DEFAULT 1,
        next_claim_seq bigint NOT NULL DEFAULT 1,
        next_message_seq bigint NOT NULL DEFAULT 1,
        PRIMARY KEY (install_id, workspace))'''
    yield f'''ALTER TABLE "{config.schema}".coord_workspace
        ADD COLUMN IF NOT EXISTS next_message_seq bigint NOT NULL DEFAULT 1'''
    yield f'''CREATE TABLE IF NOT EXISTS "{config.schema}".coord_messages (
        install_id text NOT NULL, workspace text NOT NULL,
        message_id text NOT NULL, msg_seq bigint NOT NULL,
        sender_session_id text NOT NULL, sender_name text NOT NULL,
        target_kind text NOT NULL, target_ref text NOT NULL,
        body text NOT NULL, created_at timestamptz NOT NULL,
        PRIMARY KEY (install_id, workspace, message_id),
        UNIQUE (install_id, workspace, msg_seq))'''
    yield f'''CREATE TABLE IF NOT EXISTS "{config.schema}".coord_deliveries (
        install_id text NOT NULL, workspace text NOT NULL,
        message_id text NOT NULL, msg_seq bigint NOT NULL,
        recipient_session_id text NOT NULL, recipient_name text NOT NULL,
        sender_session_id text NOT NULL, sender_name text NOT NULL,
        target_kind text NOT NULL, created_at timestamptz NOT NULL,
        claimed_at timestamptz, claim_token text,
        turn_completed_at timestamptz, uncertain_notified_at timestamptz,
        PRIMARY KEY (install_id, workspace, message_id, recipient_session_id))'''
    yield f'''CREATE INDEX IF NOT EXISTS coord_deliveries_pending_idx
        ON "{config.schema}".coord_deliveries
        (install_id, workspace, recipient_session_id, claimed_at, msg_seq)'''
    yield f'''CREATE INDEX IF NOT EXISTS coord_deliveries_claim_token_idx
        ON "{config.schema}".coord_deliveries
        (install_id, workspace, recipient_session_id, claim_token)'''
    yield f'REVOKE ALL ON "{config.schema}".meta FROM "{config.user}"'
    yield f'GRANT SELECT ON "{config.schema}".meta TO "{config.user}"'
    for table in _RUNTIME_TABLES:
        yield f'GRANT SELECT, INSERT, UPDATE, DELETE ON "{config.schema}".{table} TO "{config.user}"'


def provision(config: Config, *, install_id: str, admin: Config, exclusive: bool = False) -> None:
    """Create namespaced schema/tables under admin credentials and grant runtime access."""
    _key(install_id, "install_id")
    config.checked()
    admin.checked()
    if (config.socket_dir, config.database) != (admin.socket_dir, admin.database):
        raise StoreError("provision_target_mismatch")
    try:
        with _connect(admin) as conn:
            with conn.cursor() as cur:
                for statement in schema_header(config, admin.user, exclusive=exclusive):
                    cur.execute(statement)
                cur.execute(f'SELECT EXISTS(SELECT 1 FROM "{config.schema}".meta WHERE schema_version NOT IN (1, 2, %s))',
                            (SCHEMA_VERSION,))
                if cur.fetchone()[0]:
                    raise StoreError("schema_incompatible")
                for statement in schema_objects(config):
                    cur.execute(statement)
                cur.execute(f'UPDATE "{config.schema}".meta SET schema_version = %s WHERE schema_version IN (1, 2)',
                            (SCHEMA_VERSION,))
                cur.execute(f'INSERT INTO "{config.schema}".meta VALUES (%s,%s) ON CONFLICT (install_id) DO NOTHING',
                            (install_id, SCHEMA_VERSION))
    except StoreError:
        raise
    except Exception:
        raise StoreError("provision_failed") from None


def check_runtime_role(cur, config: Config) -> None:
    """Easy setup must not turn a database owner into the day-to-day account."""
    cur.execute("""
        SELECT rolname = %s AND NOT (rolsuper OR rolcreatedb OR rolcreaterole OR rolreplication OR rolbypassrls
          OR has_database_privilege(current_database(), 'CREATE')
          OR EXISTS (SELECT FROM pg_database WHERE datname = current_database() AND datdba = r.oid)
          OR EXISTS (SELECT FROM pg_auth_members WHERE member = r.oid)
          OR EXISTS (SELECT FROM pg_namespace n WHERE n.nspname IN ('public', %s)
                     AND (n.nspowner = r.oid OR has_schema_privilege(n.oid, 'CREATE')))
          OR EXISTS (SELECT FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace
                     WHERE n.nspname = %s AND c.relowner = r.oid))
        FROM pg_roles r WHERE rolname = current_user""", (config.user, config.schema, config.schema))
    if cur.fetchone() != (True,):
        raise StoreError("excess_privilege")


def _key(value: str, code: str) -> str:
    if not isinstance(value, str) or not value or len(value) > 255 or "\x00" in value:
        raise StoreError("invalid_" + code)
    return value


def _row_payload(row: dict[str, Any]) -> str:
    if not isinstance(row, dict) or not isinstance(row.get("id"), str):
        raise StoreError("invalid_row")
    try:
        if history.generation(row) != 0:
            validate_v1(row)
        return dumps_exact(row, ensure_ascii=True)
    except ContractError as exc:
        raise StoreError("invalid_contract_" + exc.code) from None


class Store:
    def __init__(self, config: Config, *, install_id: str, history_key: bytes):
        self.config = config.checked()
        self.install_id = _key(install_id, "install_id")
        self.q = f'"{self.config.schema}"'
        if len(history_key) != 32:
            raise StoreError("history_key_missing")
        self.history_key = history_key

    def _check_version(self, cur) -> None:
        cur.execute(f'SELECT schema_version FROM {self.q}.meta WHERE install_id=%s', (self.install_id,))
        meta = cur.fetchone()
        if meta is None:
            raise StoreError("not_initialized")
        if meta[0] != SCHEMA_VERSION:
            raise StoreError("schema_incompatible")

    def check(self, *, restricted: bool = False) -> None:
        try:
            with _connect(self.config) as conn, conn.cursor() as cur:
                self._check_version(cur)
                if restricted:
                    check_runtime_role(cur, self.config)
                for table in _RUNTIME_TABLES:
                    cur.execute(
                        "SELECT bool_and(has_table_privilege(%s, permission)) FROM unnest(%s::text[]) permission",
                        (f"{self.config.schema}.{table}", ["SELECT", "INSERT", "UPDATE", "DELETE"]),
                    )
                    if not cur.fetchone()[0]:
                        raise StoreError("permission")
        except StoreError:
            raise
        except Exception as exc:
            raise _query_error(exc, "read_failed") from None

    def request_signature(self, request: dict) -> str:
        return digest(self.history_key, b"receipt\0" + canonical(request), "sha256").hex()

    def _receipt(self, cur, workspace: str, key: str, signature: str) -> str | None:
        cur.execute(
            f'SELECT payload FROM {self.q}.receipts WHERE install_id=%s AND workspace=%s AND receipt_id=%s',
            (self.install_id, workspace, key),
        )
        hit = cur.fetchone()
        if hit is None:
            return None
        data = loads_exact(hit[0])
        if not isinstance(data, dict) or not isinstance(data.get("signature"), str) or not isinstance(data.get("result"), str):
            raise StoreError("receipt_inconsistent")
        if not compare_digest(data["signature"], signature):
            raise StoreError("request_key_conflict")
        return data["result"]

    def receipt(self, workspace: str, key: str, signature: str) -> str | None:
        try:
            with _connect(self.config) as conn, conn.cursor() as cur:
                self._check_version(cur)
                return self._receipt(cur, workspace, key, signature)
        except StoreError:
            raise
        except Exception as exc:
            raise _query_error(exc, "read_failed") from None

    def import_receipt(self, workspace: str) -> tuple[str, str] | None:
        workspace = _key(workspace, "workspace")
        try:
            with _connect(self.config) as conn, conn.cursor() as cur:
                self._check_version(cur)
                cur.execute(
                    f'SELECT migration_id, source_digest FROM {self.q}.workspace_state WHERE install_id=%s AND workspace=%s',
                    (self.install_id, workspace),
                )
                row = cur.fetchone()
                if row is None:
                    return None
                if None in row:
                    raise StoreError("cut_inconsistent")
                return row
        except StoreError:
            raise
        except Exception as exc:
            raise _query_error(exc, "read_failed") from None

    def _effect(self, cur, workspace: str) -> tuple[str, dict] | None:
        cur.execute(
            f'SELECT effect_id, payload FROM {self.q}.effects WHERE install_id=%s AND workspace=%s',
            (self.install_id, workspace),
        )
        hit = cur.fetchone()
        if hit is None:
            return None
        obj = loads_exact(hit[1])
        if not isinstance(obj, dict):
            raise StoreError("effects_inconsistent")
        return hit[0], obj

    def pending_effect(self, workspace: str) -> tuple[str, dict] | None:
        try:
            with _connect(self.config) as conn, conn.cursor() as cur:
                self._check_version(cur)
                return self._effect(cur, workspace)
        except StoreError:
            raise
        except Exception as exc:
            raise _query_error(exc, "effects_unavailable") from None

    def finish_effect(self, workspace: str, effect_id: str) -> None:
        try:
            with _connect(self.config) as conn, conn.cursor() as cur:
                self._check_version(cur)
                cur.execute(
                    f'DELETE FROM {self.q}.effects WHERE install_id=%s AND workspace=%s AND effect_id=%s',
                    (self.install_id, workspace, effect_id),
                )
                if cur.rowcount != 1:
                    raise StoreError("effects_inconsistent")
        except StoreError:
            raise
        except Exception as exc:
            raise _query_error(exc, "effects_unavailable") from None

    def snapshot(self, workspace: str, *, require_ready: bool = False) -> tuple[list[dict[str, Any]], int]:
        workspace = _key(workspace, "workspace")
        try:
            with _connect(self.config) as conn, conn.cursor() as cur:
                cur.execute("SET TRANSACTION ISOLATION LEVEL REPEATABLE READ READ ONLY")
                self._check_version(cur)
                if require_ready and self._effect(cur, workspace) is not None:
                    raise StoreError("effects_pending")
                cur.execute(
                    f'SELECT revision FROM {self.q}.workspace_state WHERE install_id=%s AND workspace=%s',
                    (self.install_id, workspace),
                )
                state = cur.fetchone()
                rows = [item[0] for item in self._rows(cur, workspace).values()]
                return rows, (state[0] if state else 0)
        except StoreError:
            raise
        except ContractError:
            raise StoreError("stored_payload_invalid") from None
        except Exception as exc:
            raise _query_error(exc, "read_failed") from None

    def _rows(self, cur, workspace: str) -> dict:
        cur.execute(
            f"""SELECT finding_id, payload, revision, head, seal, contract_generation FROM {self.q}.findings
                WHERE install_id=%s AND workspace=%s ORDER BY ordinal""",
            (self.install_id, workspace),
        )
        result = {}
        for fid, payload, revision, head, stored_seal, generation in cur.fetchall():
            row = StoredRow(loads_exact(payload), revision=revision, contract_generation=generation)
            if generation not in (0, 1) or (generation == 1 and not validate_v1(row)):
                raise StoreError("stored_payload_invalid")
            if row.get("id") != fid or not compare_digest(self._seal(workspace, row, revision, head), stored_seal):
                raise StoreError("history_incomplete")
            result[fid] = row, head
        return result

    def _seal(self, workspace: str, row: dict, revision: int, head: int) -> str:
        return history.seal(self.history_key, installation=self.install_id, workspace=workspace,
                            revision=revision, head=head, row=row)

    def _authorship_label(self, channel: str, author_kind: str | None, sid: str | None, sname: str | None) -> str:
        if (author_kind, sid, sname) == (None, None, None):
            return "desconocido"
        if (author_kind, sid, sname) == ("no_session", None, None) and channel == "cli":
            return "sin sesión"
        if (author_kind, sid, sname) == ("web", None, None) and channel == "web":
            return "web"
        if (author_kind == "session" and channel == "cli"
                and isinstance(sid, str) and _SESSION_ID_RE.fullmatch(sid)
                and isinstance(sname, str) and _SESSION_NAME_RE.fullmatch(sname)):
            return sname
        raise StoreError("history_incomplete")

    def _history(self, cur, workspace: str, fid: str, row: StoredRow, head: int) -> list[tuple]:
        cur.execute(
            f"""SELECT seq, occurred_at, channel, operation, fields, old_status, new_status, generation,
                       previous_revision, revision, author_kind, actor_session_id, actor_session_name
                FROM {self.q}.history WHERE install_id=%s AND workspace=%s AND finding_id=%s ORDER BY seq""",
            (self.install_id, workspace, fid),
        )
        events = cur.fetchall()
        if len(events) != head or (not events and row.revision != history.IMPORTED_REVISION):
            raise StoreError("history_incomplete")
        previous = None
        statuses = (*history.contract.STATUSES, None)
        for index, event in enumerate(events, 1):
            (seq, _, channel, operation, encoded, old_status, new_status, generation,
             before, revision, author_kind, sid, sname) = event
            if (seq != index or channel not in history.CHANNELS or operation not in history.OPERATIONS
                    or generation != history.generation(row) or old_status not in statuses
                    or new_status not in statuses or type(revision) is not int or revision <= 0
                    or (generation == 1 and (new_status is None or (before is not None and old_status is None)))):
                raise StoreError("history_incomplete")
            self._authorship_label(channel, author_kind, sid, sname)
            try:
                fields = loads_exact(encoded)
            except ContractError:
                raise StoreError("history_incomplete") from None
            if not isinstance(fields, list) or any(
                    not isinstance(f, str) or f not in history.FIELDS | {"extensiones"} for f in fields):
                raise StoreError("history_incomplete")

            creation_channel = history.CREATION_CHANNELS.get(operation)
            if before is None:
                if previous is not None or channel != creation_channel or old_status is not None or generation != 1:
                    raise StoreError("history_incomplete")
            elif (creation_channel is not None or type(before) is not int or not 0 < before < revision
                    or (previous is None and before != history.IMPORTED_REVISION)
                    or (previous is not None and (before, old_status) != previous)):
                raise StoreError("history_incomplete")
            previous = revision, new_status

        if previous is not None and previous != (row.revision, history.status(row)):
            raise StoreError("history_incomplete")
        return events

    def history(self, workspace: str, fid: str) -> dict:
        try:
            with _connect(self.config) as conn, conn.cursor() as cur:
                cur.execute("SET TRANSACTION ISOLATION LEVEL REPEATABLE READ READ ONLY")
                self._check_version(cur)
                row, head = self._rows(cur, workspace).get(fid, (None, None))
                if row is None:
                    raise StoreError("not_found")
                events = self._history(cur, workspace, fid, row, head)
                return {
                    "finding": fid,
                    "coverage": "recorded" if events and events[0][8] is None else "legacy",
                    "events": [
                        {"seq": e[0], "at": e[1].isoformat(), "channel": e[2], "operation": e[3],
                         "fields": loads_exact(e[4]), "previous_status": e[5], "status": e[6],
                         "generation": e[7], "person": None, "reason": None,
                         "author": self._authorship_label(e[2], e[10], e[11], e[12]),
                         "session_id": e[11], "session_name": e[12]}
                        for e in events
                    ],
                }
        except StoreError:
            raise
        except ContractError:
            raise StoreError("history_incomplete") from None
        except Exception as exc:
            raise _query_error(exc, "read_failed") from None

    def replace_snapshot(self, workspace: str, rows: Iterable[dict[str, Any]], *, expected_revision: int | None = None,
                         import_receipt: tuple[str, str] | None = None, channel: str = "cli", operation: str = "edit",
                         receipt: tuple[str, str, str] | None = None, effect: tuple[str, dict] | None = None,
                         session_id: str | None = None) -> int:
        """Atomically replace a workspace snapshot, rejecting stale revisions and invalid rows."""
        workspace = _key(workspace, "workspace")
        materialized = list(rows)
        payloads = [_row_payload(row) for row in materialized]
        ids = [row["id"] for row in materialized]
        if len(ids) != len(set(ids)):
            raise StoreError("duplicate_finding_id")
        if channel not in history.CHANNELS or operation not in history.OPERATIONS:
            raise StoreError("invalid_operation")
        if import_receipt is None and channel == "web" and session_id is not None:
            raise StoreError("invalid_operation")
        if import_receipt is None and channel == "cli" and session_id is not None:
            if not isinstance(session_id, str) or not _SESSION_ID_RE.fullmatch(session_id):
                raise StoreError("invalid_session")
        try:
            with _connect(self.config) as conn, conn.cursor() as cur:
                self._check_version(cur)
                cur.execute(f'INSERT INTO {self.q}.workspace_state(install_id,workspace) VALUES (%s,%s) ON CONFLICT DO NOTHING',
                            (self.install_id, workspace))
                cur.execute(f'SELECT revision, migration_id, source_digest FROM {self.q}.workspace_state WHERE install_id=%s AND workspace=%s FOR UPDATE',
                            (self.install_id, workspace))
                revision, migration_id, source_digest = cur.fetchone()
                if self._effect(cur, workspace) is not None:
                    raise StoreError("effects_pending")
                if receipt is not None and self._receipt(cur, workspace, *receipt[:2]) is not None:
                    raise StoreError("request_already_committed")
                if import_receipt is not None and revision:
                    if import_receipt != (migration_id, source_digest):
                        raise StoreError("migration_conflict")
                    return revision
                if expected_revision is not None and revision != expected_revision:
                    raise StoreError("revision_conflict")
                authorship: tuple[str | None, str | None, str | None] = (None, None, None)
                if import_receipt is None:
                    if channel == "web":
                        authorship = ("web", None, None)
                    elif session_id is None:
                        authorship = ("no_session", None, None)
                    else:
                        cur.execute(
                            f'SELECT session_name FROM {self.q}.coord_sessions WHERE install_id=%s AND workspace=%s AND session_id=%s',
                            (self.install_id, workspace, session_id),
                        )
                        found = cur.fetchone()
                        if found is None or not isinstance(found[0], str) or not _SESSION_NAME_RE.fullmatch(found[0]):
                            raise StoreError("invalid_session")
                        authorship = ("session", session_id, found[0])
                previous = self._rows(cur, workspace)
                if set(previous) - set(ids):
                    raise StoreError("row_removal_unsupported")
                updates = []
                new_revision = revision + 1
                for ordinal, (row, payload) in enumerate(zip(materialized, payloads)):
                    old, head = previous.get(row["id"], (None, 0))
                    changed = history.changes(old, row)
                    if import_receipt is None and old is not None and not changed:
                        continue
                    if import_receipt is None:
                        creation_channel = history.CREATION_CHANNELS.get(operation)
                        if old is None:
                            if creation_channel != channel or history.generation(row) != 1:
                                raise StoreError("invalid_creation_operation")
                        elif creation_channel is not None:
                            raise StoreError("invalid_creation_operation")
                    if old is not None:
                        if old["id"] != row["id"] or history.generation(old) != history.generation(row):
                            raise StoreError("immutable_identity")
                        self._history(cur, workspace, row["id"], old, head)
                    if import_receipt is None:
                        head += 1
                        cur.execute(
                            f"""INSERT INTO {self.q}.history
                                (install_id, workspace, finding_id, seq, channel, operation, fields, old_status,
                                 new_status, generation, previous_revision, revision,
                                 author_kind, actor_session_id, actor_session_name)
                                VALUES (%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s)""",
                            (self.install_id, workspace, row["id"], head, channel, operation, dumps_exact(changed),
                             history.status(old), history.status(row), history.generation(row),
                             old.revision if old is not None else None, new_revision, *authorship),
                        )
                    updates.append((self.install_id, workspace, row["id"], ordinal, new_revision, payload, head,
                                    self._seal(workspace, row, new_revision, head), history.generation(row)))
                if receipt is not None:
                    request_id, signature, outcome = receipt
                    cur.execute(
                        f'INSERT INTO {self.q}.receipts VALUES (%s,%s,%s,%s)',
                        (self.install_id, workspace, request_id, dumps_exact({"signature": signature, "result": outcome})),
                    )
                if effect is not None:
                    effect_id, effect_payload = effect
                    cur.execute(
                        f'INSERT INTO {self.q}.effects VALUES (%s,%s,%s,%s)',
                        (self.install_id, workspace, effect_id, dumps_exact(effect_payload, ensure_ascii=True)),
                    )
                if not updates and import_receipt is None:
                    return revision
                cur.executemany(
                    f"""INSERT INTO {self.q}.findings VALUES (%s,%s,%s,%s,%s,%s,%s,%s,%s)
                        ON CONFLICT (install_id, workspace, finding_id) DO UPDATE
                        SET ordinal=excluded.ordinal, revision=excluded.revision, payload=excluded.payload,
                            head=excluded.head, seal=excluded.seal, contract_generation=excluded.contract_generation""",
                    updates,
                )
                cur.execute(
                    f'UPDATE {self.q}.workspace_state SET revision=%s, migration_id=%s, source_digest=%s WHERE install_id=%s AND workspace=%s',
                    (new_revision, *(import_receipt or (migration_id, source_digest)), self.install_id, workspace),
                )
                return new_revision
        except StoreError:
            raise
        except Exception as exc:
            raise _query_error(exc, "write_failed") from None


def _query_error(exc: Exception, fallback: str) -> StoreError:
    return StoreError({
        "InsufficientPrivilege": "permission",
        "UndefinedTable": "not_initialized",
        "UndefinedColumn": "schema_incompatible",
        "OperationalError": "unavailable",
    }.get(type(exc).__name__, fallback))


class StoredRow(dict):
    """A normal row projection with a revision outside its persisted JSON."""

    def __init__(self, payload: dict, *, revision: int, contract_generation: int):
        if not isinstance(payload, dict):
            raise ContractError("row_type")
        super().__init__(payload)
        self.revision = revision
        self.contract_generation = contract_generation
