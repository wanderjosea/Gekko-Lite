"""Exact, workspace-scoped PostgreSQL backup and isolated restore primitives."""
from __future__ import annotations

from datetime import datetime
from typing import Any

from findings_pkg import postgres
from findings_pkg.contract import dumps_exact, loads_exact


class BackupStoreError(RuntimeError):
    def __init__(self, code: str):
        self.code = code
        super().__init__(code)


def export_workspace(source: postgres.Store, workspace: str) -> dict[str, Any]:
    """Export one exact workspace snapshot, including ordered history and receipts."""
    try:
        with postgres._connect(source.config) as conn, conn.cursor() as cur:
            cur.execute("SET TRANSACTION ISOLATION LEVEL REPEATABLE READ READ ONLY")
            source._check_version(cur)
            if source._effect(cur, workspace) is not None:
                raise BackupStoreError("effects_pending")
            cur.execute(f'SELECT revision,migration_id,source_digest FROM {source.q}.workspace_state WHERE install_id=%s AND workspace=%s',
                        (source.install_id, workspace))
            state = cur.fetchone()
            if state is None:
                raise BackupStoreError("workspace_not_active")
            records = []
            for fid, pair in source._rows(cur, workspace).items():
                row, head = pair
                events = source._history(cur, workspace, fid, row, head)
                records.append({"payload": dumps_exact(dict(row), ensure_ascii=True), "ordinal": len(records),
                                "revision": row.revision, "head": head, "contract_generation": row.contract_generation,
                                "history": [{"seq": e[0], "at": e[1].isoformat(), "channel": e[2], "operation": e[3],
                                             "fields": e[4], "old_status": e[5], "new_status": e[6],
                                             "generation": e[7], "previous_revision": e[8], "revision": e[9],
                                             "author_kind": e[10], "session_id": e[11], "session_name": e[12]}
                                            for e in events]})
            cur.execute(f'SELECT receipt_id,payload FROM {source.q}.receipts WHERE install_id=%s AND workspace=%s ORDER BY receipt_id',
                        (source.install_id, workspace))
            receipts = [[key, payload] for key, payload in cur.fetchall()]
            return {"format": "gekko-pg-workspace-v1", "schema": postgres.SCHEMA_VERSION,
                    "source_install": source.install_id, "source_workspace": workspace,
                    "revision": state[0] if state else 0, "migration_id": state[1] if state else None,
                    "source_digest": state[2] if state else None, "records": records, "receipts": receipts}
    except BackupStoreError:
        raise
    except postgres.StoreError as exc:
        raise BackupStoreError(exc.code) from None
    except Exception:
        raise BackupStoreError("export_failed") from None


def restore_isolated(archive: dict, target: postgres.Store, workspace: str, *, identity: tuple[str, str]) -> int:
    """Restore into a new empty installation/workspace in one transaction; never activate it."""
    schema = archive.get("schema")
    if not isinstance(archive, dict) or archive.get("format") != "gekko-pg-workspace-v1" or schema not in (1, 2, postgres.SCHEMA_VERSION):
        raise BackupStoreError("archive_incompatible")
    if archive.get("source_install") == target.install_id:
        raise BackupStoreError("same_installation")
    records = archive.get("records")
    if not isinstance(records, list) or type(archive.get("revision")) is not int or archive["revision"] < 1:
        raise BackupStoreError("archive_invalid")
    try:
        with postgres._connect(target.config) as conn, conn.cursor() as cur:
            target._check_version(cur)
            cur.execute(f"""INSERT INTO {target.q}.workspace_state(install_id,workspace,revision,migration_id,source_digest)
                            VALUES (%s,%s,%s,%s,%s) ON CONFLICT DO NOTHING RETURNING revision""",
                        (target.install_id, workspace, archive["revision"], *identity))
            if cur.fetchone() is None:
                raise BackupStoreError("destination_occupied")
            for position, rec in enumerate(records):
                if (type(rec.get("revision")) is not int or not 0 < rec["revision"] <= archive["revision"]
                        or type(rec.get("head")) is not int or rec["head"] < 0 or rec.get("ordinal") != position):
                    raise BackupStoreError("archive_invalid")
                row = postgres.StoredRow(loads_exact(rec["payload"]), revision=rec["revision"],
                                         contract_generation=rec["contract_generation"])
                cur.execute(f"""INSERT INTO {target.q}.findings
                             (install_id,workspace,finding_id,ordinal,revision,payload,head,seal,contract_generation)
                             VALUES (%s,%s,%s,%s,%s,%s,%s,%s,%s)""",
                            (target.install_id, workspace, row["id"], rec["ordinal"], rec["revision"], rec["payload"],
                             rec["head"], target._seal(workspace, row, rec["revision"], rec["head"]), rec["contract_generation"]))
                for ev in rec["history"]:
                    if schema == 1:
                        if any(k in ev for k in ("author_kind", "session_id", "session_name")):
                            raise BackupStoreError("archive_invalid")
                        author_kind, sid, sname = None, None, None
                    else:
                        if not all(k in ev for k in ("author_kind", "session_id", "session_name")):
                            raise BackupStoreError("archive_invalid")
                        author_kind, sid, sname = ev["author_kind"], ev["session_id"], ev["session_name"]
                    at = datetime.fromisoformat(ev["at"])
                    cur.execute(f'''INSERT INTO {target.q}.history
                        (install_id,workspace,finding_id,seq,occurred_at,channel,operation,fields,old_status,new_status,
                         generation,previous_revision,revision,author_kind,actor_session_id,actor_session_name)
                         VALUES (%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s)''',
                        (target.install_id, workspace, row["id"], ev["seq"], at, ev["channel"], ev["operation"], ev["fields"],
                         ev["old_status"], ev["new_status"], ev["generation"], ev["previous_revision"], ev["revision"],
                         author_kind, sid, sname))
            for key, payload in archive.get("receipts", []):
                cur.execute(f'INSERT INTO {target.q}.receipts VALUES (%s,%s,%s,%s)', (target.install_id, workspace, key, payload))
            for fid, (row, head) in target._rows(cur, workspace).items():
                target._history(cur, workspace, fid, row, head)
        return archive["revision"]
    except BackupStoreError:
        raise
    except postgres.StoreError as exc:
        raise BackupStoreError(exc.code) from None
    except Exception:
        raise BackupStoreError("restore_failed") from None
