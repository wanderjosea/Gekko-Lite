#!/usr/bin/env python3
"""Operator and Pi extension JSON-line helper for spec 073A/073B coordination."""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

_TOOLS_DIR = str(Path(__file__).resolve().parent)
if _TOOLS_DIR not in sys.path:
    sys.path.insert(0, _TOOLS_DIR)

from findings_pkg import coord, cut, io_safe, postgres


def _emit(payload: dict, *, ok: bool) -> int:
    print(json.dumps(payload, ensure_ascii=True, separators=(",", ":")))
    return 0 if ok else 1


def _err(code: str) -> int:
    return _emit({"ok": False, "code": code}, ok=False)


def _mail_err(code: str, *, committed: bool | None = False) -> int:
    payload: dict = {"ok": False, "code": code}
    if committed is not None:
        payload["committed"] = committed
    return _emit(payload, ok=False)


def _bind(root: Path, ws: str) -> tuple[postgres.Store, str]:
    bound = cut.binding(cut.workspace(root, ws) / cut.LEDGER)
    if bound is None:
        raise coord.CoordError("not_initialized")
    return bound


def _active_from_state(state_file: Path) -> tuple[str, str, str]:
    data = coord.read_state_file(state_file)
    state = data["state"]
    if state == "not_configured":
        raise coord.CoordError("not_configured")
    if state == "degraded":
        raise coord.CoordError("coord_degraded")
    if state in ("expired", "closed"):
        raise coord.CoordError("session_expired")
    return data["workspace"], data["session_id"], data["session_name"]


def _mark_expired(state_file: Path, ws: str, sid: str, sname: str) -> None:
    try:
        coord.write_state_file(state_file, {
            "v": 1,
            "state": "expired",
            "workspace": ws,
            "reason": "session_expired",
            "previous_session_id": sid,
            "session_name": sname,
        })
    except coord.CoordError:
        pass


def cmd_session_start(a: argparse.Namespace) -> int:
    root = Path(a.root)
    ws = a.workspace
    state_file = Path(a.state_file) if a.state_file else None
    try:
        if coord._is_pg_unconfigured(root, ws):
            if state_file is not None:
                coord.write_state_file(state_file, {"v": 1, "state": "not_configured", "workspace": ws})
            return _emit({"ok": True, "state": "not_configured", "other_provider_models": []}, ok=True)
        requested_name = a.name if a.name else None
        if requested_name is not None:
            coord._validate_session_name(requested_name)
        fp = coord.provider_fingerprint(a.provider, a.llm_url, a.models_file)
        try:
            repo, workspace = _bind(root, ws)
            res = coord.register_session(
                repo, workspace,
                name=requested_name,
                server_fingerprint=fp,
                model_tag=a.model,
            )
        except coord.CoordError as exc:
            if exc.code == "name_taken":
                return _err("name_taken")
            if exc.code in coord.DEGRADED_CODES:
                if state_file is not None:
                    coord.write_state_file(state_file, {
                        "v": 1, "state": "degraded", "workspace": ws,
                        "reason": exc.code, "requested_name": requested_name,
                    })
                return _emit({"ok": True, "state": "degraded", "reason": exc.code, "other_provider_models": []}, ok=True)
            return _err(exc.code)
        except (io_safe.Refusal, postgres.StoreError) as exc:
            code = exc.kind if isinstance(exc, io_safe.Refusal) else exc.code
            if code in coord.DEGRADED_CODES:
                if state_file is not None:
                    coord.write_state_file(state_file, {
                        "v": 1, "state": "degraded", "workspace": ws,
                        "reason": code, "requested_name": requested_name,
                    })
                return _emit({"ok": True, "state": "degraded", "reason": code, "other_provider_models": []}, ok=True)
            return _err(code)
        if state_file is not None:
            coord.write_state_file(state_file, {
                "v": 1, "state": "active", "workspace": workspace,
                "session_id": res["session_id"], "session_name": res["session_name"],
            })
        return _emit({
            "ok": True,
            "state": "active",
            "session_id": res["session_id"],
            "session_name": res["session_name"],
            "other_provider_models": res["other_provider_models"],
        }, ok=True)
    except coord.CoordError as exc:
        return _err(exc.code)
    except (io_safe.Refusal, postgres.StoreError) as exc:
        return _err(exc.kind if isinstance(exc, io_safe.Refusal) else exc.code)
    except OSError:
        return _err("storage_unavailable")


def cmd_session_heartbeat(a: argparse.Namespace) -> int:
    root = Path(a.root)
    state_file = Path(a.state_file)
    try:
        data = coord.read_state_file(state_file)
        st = data["state"]
        if st == "not_configured":
            return _emit({"ok": True, "state": "not_configured"}, ok=True)
        if st == "degraded":
            return _err("coord_degraded")
        if st in ("expired", "closed"):
            return _err("session_expired")
        ws, sid, sname = data["workspace"], data["session_id"], data["session_name"]
        try:
            repo, workspace = _bind(root, ws)
            coord.heartbeat(repo, workspace, sid)
        except coord.CoordError as exc:
            if exc.code in ("session_expired", "session_closed"):
                _mark_expired(state_file, ws, sid, sname)
                return _err("session_expired")
            return _err(exc.code)
        except (io_safe.Refusal, postgres.StoreError) as exc:
            return _err(exc.kind if isinstance(exc, io_safe.Refusal) else exc.code)
        return _emit({"ok": True, "state": "active"}, ok=True)
    except coord.CoordError as exc:
        return _err(exc.code)
    except OSError:
        return _err("storage_unavailable")


def cmd_session_model(a: argparse.Namespace) -> int:
    root = Path(a.root)
    state_file = Path(a.state_file)
    try:
        ws, sid, sname = _active_from_state(state_file)
        fp = coord.provider_fingerprint(a.provider, a.llm_url, a.models_file)
        try:
            repo, workspace = _bind(root, ws)
            other = coord.update_model(repo, workspace, sid, server_fingerprint=fp, model_tag=a.model)
        except coord.CoordError as exc:
            if exc.code in ("session_expired", "session_closed"):
                _mark_expired(state_file, ws, sid, sname)
                return _err("session_expired")
            return _err(exc.code)
        except (io_safe.Refusal, postgres.StoreError) as exc:
            return _err(exc.kind if isinstance(exc, io_safe.Refusal) else exc.code)
        return _emit({"ok": True, "other_provider_models": other}, ok=True)
    except coord.CoordError as exc:
        return _err(exc.code)
    except OSError:
        return _err("storage_unavailable")


def cmd_session_close(a: argparse.Namespace) -> int:
    root = Path(a.root)
    state_file = Path(a.state_file)
    try:
        data = coord.read_state_file(state_file)
    except coord.CoordError:
        return _emit({"ok": True}, ok=True)
    st = data["state"]
    if st in ("not_configured", "degraded", "closed"):
        return _emit({"ok": True}, ok=True)
    ws = data["workspace"]
    sid = data.get("session_id") or data.get("previous_session_id")
    sname = data.get("session_name")
    if isinstance(sid, str) and coord.SESSION_ID_RE.fullmatch(sid):
        try:
            repo, workspace = _bind(root, ws)
            coord.close_session(repo, workspace, sid)
            coord.write_state_file(state_file, {
                "v": 1, "state": "closed", "workspace": workspace,
                "previous_session_id": sid, "session_name": sname,
            })
        except (coord.CoordError, io_safe.Refusal, postgres.StoreError, OSError):
            pass
    return _emit({"ok": True}, ok=True)


def cmd_session_replace(a: argparse.Namespace) -> int:
    root = Path(a.root)
    state_file = Path(a.state_file)
    try:
        data = coord.read_state_file(state_file)
        st = data["state"]
        ws = data["workspace"]
        if st == "not_configured":
            return _emit({"ok": True, "state": "not_configured", "other_provider_models": []}, ok=True)
        requested_name = a.name if a.name else None
        if requested_name is not None:
            coord._validate_session_name(requested_name)
        preferred_name = data.get("session_name") or data.get("requested_name")
        prev_sid = data.get("session_id") or data.get("previous_session_id")
        fp = coord.provider_fingerprint(a.provider, a.llm_url, a.models_file)
        repo, workspace = _bind(root, ws)
        res = coord.replace_session(
            repo, workspace,
            previous_session_id=prev_sid,
            name=requested_name,
            preferred_name=preferred_name,
            server_fingerprint=fp,
            model_tag=a.model,
        )
        coord.write_state_file(state_file, {
            "v": 1, "state": "active", "workspace": workspace,
            "session_id": res["session_id"], "session_name": res["session_name"],
        })
        return _emit({
            "ok": True,
            "state": "active",
            "session_id": res["session_id"],
            "session_name": res["session_name"],
            "other_provider_models": res["other_provider_models"],
        }, ok=True)
    except coord.CoordError as exc:
        return _err(exc.code)
    except (io_safe.Refusal, postgres.StoreError) as exc:
        return _err(exc.kind if isinstance(exc, io_safe.Refusal) else exc.code)
    except OSError:
        return _err("storage_unavailable")


def _run_task_cmd(a: argparse.Namespace, fn) -> int:
    root = Path(a.root)
    state_file = Path(a.state_file)
    try:
        ws, sid, sname = _active_from_state(state_file)
        try:
            repo, workspace = _bind(root, ws)
            return fn(repo, workspace, sid)
        except coord.CoordError as exc:
            if exc.code in ("session_expired", "session_closed"):
                _mark_expired(state_file, ws, sid, sname)
                return _err("session_expired")
            return _err(exc.code)
        except (io_safe.Refusal, postgres.StoreError) as exc:
            return _err(exc.kind if isinstance(exc, io_safe.Refusal) else exc.code)
    except coord.CoordError as exc:
        return _err(exc.code)
    except OSError:
        return _err("storage_unavailable")


def cmd_task_create(a: argparse.Namespace) -> int:
    return _run_task_cmd(a, lambda repo, ws, sid: _emit({
        "ok": True,
        "kind": "tarea",
        "task": coord.create_task(repo, ws, sid, title=a.title, description=a.description, group_ref=a.group_ref),
    }, ok=True))


def cmd_task_list(a: argparse.Namespace) -> int:
    return _run_task_cmd(a, lambda repo, ws, sid: _emit({
        "ok": True,
        "kind": "lista",
        "tasks": coord.list_tasks(repo, ws, sid, status=a.status),
    }, ok=True))


def cmd_task_claim(a: argparse.Namespace) -> int:
    def _do(repo, ws, sid):
        task = coord.claim_task(repo, ws, sid, task_id=a.task_id)
        if task is None:
            return _emit({"ok": True, "kind": "sin_tareas"}, ok=True)
        return _emit({"ok": True, "kind": "tarea", "task": task}, ok=True)
    return _run_task_cmd(a, _do)


def cmd_task_renew(a: argparse.Namespace) -> int:
    return _run_task_cmd(a, lambda repo, ws, sid: _emit({
        "ok": True,
        "kind": "tarea",
        "task": coord.renew_task(repo, ws, sid, a.task_id, a.claim_seq),
    }, ok=True))


def cmd_task_complete(a: argparse.Namespace) -> int:
    return _run_task_cmd(a, lambda repo, ws, sid: _emit({
        "ok": True,
        "kind": "tarea",
        "task": coord.complete_task(repo, ws, sid, a.task_id, a.claim_seq, note=a.note),
    }, ok=True))


def cmd_task_release(a: argparse.Namespace) -> int:
    return _run_task_cmd(a, lambda repo, ws, sid: _emit({
        "ok": True,
        "kind": "tarea",
        "task": coord.release_task(repo, ws, sid, a.task_id, a.claim_seq, note=a.note),
    }, ok=True))


def _mail_settle_session(state_file: Path) -> tuple[str, str]:
    data = coord.read_state_file(state_file)
    state = data["state"]
    if state == "not_configured":
        raise coord.CoordError("not_configured")
    if state == "degraded":
        raise coord.CoordError("coord_degraded")
    if state == "active":
        return data["workspace"], data["session_id"]
    sid = data.get("session_id") or data.get("previous_session_id")
    if not isinstance(sid, str) or not coord.SESSION_ID_RE.fullmatch(sid):
        raise coord.CoordError("invalid_session")
    return data["workspace"], sid


def cmd_mail_send(a: argparse.Namespace) -> int:
    root = Path(a.root)
    state_file = Path(a.state_file)
    try:
        ws, sid, sname = _active_from_state(state_file)
        try:
            repo, workspace = _bind(root, ws)
            res = coord.send_message(repo, workspace, sid, to=a.to, body=a.body)
        except coord.CoordError as exc:
            if exc.code in ("session_expired", "session_closed"):
                _mark_expired(state_file, ws, sid, sname)
                return _mail_err("session_expired")
            return _mail_err(exc.code, committed=exc.committed)
        except (io_safe.Refusal, postgres.StoreError) as exc:
            return _mail_err(exc.kind if isinstance(exc, io_safe.Refusal) else exc.code)
        return _emit({
            "ok": True,
            "kind": "envio",
            "message_id": res["message_id"],
            "to": res["to"],
            "recipients": res["recipients"],
        }, ok=True)
    except coord.CoordError as exc:
        return _mail_err(exc.code, committed=exc.committed)
    except OSError:
        return _mail_err("storage_unavailable")


def cmd_mail_claim(a: argparse.Namespace) -> int:
    root = Path(a.root)
    state_file = Path(a.state_file)
    try:
        tok = coord._validate_claim_token(a.claim_token)
        data = coord.read_state_file(state_file)
        st = data["state"]
        if st == "not_configured":
            return _emit({
                "ok": True,
                "kind": "buzon",
                "claim_token": tok,
                "messages": [],
                "remaining_pending": 0,
                "prior_uncertain_count": 0,
            }, ok=True)
        if st == "degraded":
            reason = data["reason"]
            if reason in coord.DEGRADED_CODES:
                return _emit({"ok": False, "code": "coord_degraded", "committed": False, "reason": reason}, ok=False)
            return _mail_err("coord_degraded")
        if st in ("expired", "closed"):
            return _mail_err("session_expired")
        ws, sid, sname = data["workspace"], data["session_id"], data["session_name"]
        try:
            repo, workspace = _bind(root, ws)
            res = coord.claim_messages(repo, workspace, sid, claim_token=tok)
        except coord.CoordError as exc:
            if exc.code in ("session_expired", "session_closed"):
                _mark_expired(state_file, ws, sid, sname)
                return _mail_err("session_expired")
            return _mail_err(exc.code, committed=exc.committed)
        except (io_safe.Refusal, postgres.StoreError) as exc:
            return _mail_err(exc.kind if isinstance(exc, io_safe.Refusal) else exc.code)
        return _emit({
            "ok": True,
            "kind": "buzon",
            "claim_token": res["claim_token"],
            "messages": res["messages"],
            "remaining_pending": res["remaining_pending"],
            "prior_uncertain_count": res["prior_uncertain_count"],
        }, ok=True)
    except coord.CoordError as exc:
        return _mail_err(exc.code, committed=exc.committed)
    except OSError:
        return _mail_err("storage_unavailable")


def cmd_mail_ack(a: argparse.Namespace) -> int:
    root = Path(a.root)
    state_file = Path(a.state_file)
    try:
        tok = coord._validate_claim_token(a.claim_token)
        ws, sid = _mail_settle_session(state_file)
        repo, workspace = _bind(root, ws)
        res = coord.ack_messages(repo, workspace, sid, claim_token=tok)
        return _emit({
            "ok": True,
            "claim_token": tok,
            "acknowledged": res["acknowledged"],
        }, ok=True)
    except coord.CoordError as exc:
        return _mail_err(exc.code, committed=exc.committed)
    except (io_safe.Refusal, postgres.StoreError) as exc:
        return _mail_err(exc.kind if isinstance(exc, io_safe.Refusal) else exc.code)
    except OSError:
        return _mail_err("storage_unavailable")


def cmd_mail_reconcile(a: argparse.Namespace) -> int:
    root = Path(a.root)
    state_file = Path(a.state_file)
    try:
        tok = coord._validate_claim_token(a.claim_token)
        ws, sid = _mail_settle_session(state_file)
        target_sid = coord._validate_session_id(a.session_id) if a.session_id else sid
        repo, workspace = _bind(root, ws)
        res = coord.reconcile_claim(repo, workspace, target_sid, claim_token=tok)
        return _emit({
            "ok": True,
            "claim_token": tok,
            "status": res["status"],
            "total": res["total"],
            "completed": res["completed"],
            "uncertain": res["uncertain"],
        }, ok=True)
    except coord.CoordError as exc:
        return _mail_err(exc.code, committed=exc.committed)
    except (io_safe.Refusal, postgres.StoreError) as exc:
        return _mail_err(exc.kind if isinstance(exc, io_safe.Refusal) else exc.code)
    except OSError:
        return _mail_err("storage_unavailable")


def cmd_mail_uncertain(a: argparse.Namespace) -> int:
    root = Path(a.root)
    state_file = Path(a.state_file)
    try:
        ws, sid = _mail_settle_session(state_file)
        repo, workspace = _bind(root, ws)
        res = coord.mark_uncertain_notified(
            repo, workspace, sid,
            claim_token=a.claim_token,
            prior_only=bool(a.prior),
            exclude_claim_token=a.exclude_claim_token,
        )
        return _emit({"ok": True, "marked": res["marked"]}, ok=True)
    except coord.CoordError as exc:
        return _mail_err(exc.code, committed=exc.committed)
    except (io_safe.Refusal, postgres.StoreError) as exc:
        return _mail_err(exc.kind if isinstance(exc, io_safe.Refusal) else exc.code)
    except OSError:
        return _mail_err("storage_unavailable")


def _admin_workspace(a: argparse.Namespace) -> str:
    ws_arg = getattr(a, "workspace", None)
    sf_arg = getattr(a, "state_file", None)
    if sf_arg:
        state_ws = coord.read_state_file(Path(sf_arg))["workspace"]
        if ws_arg and ws_arg != state_ws:
            raise coord.CoordError("invalid_workspace")
        return state_ws
    if ws_arg:
        return ws_arg
    raise coord.CoordError("invalid_args")


def cmd_admin_status(a: argparse.Namespace) -> int:
    root = Path(a.root)
    session_state = None
    if a.state_file:
        try:
            session_state = coord.read_state_file(Path(a.state_file))
        except coord.CoordError as exc:
            session_state = {"state": "degraded", "reason": exc.code}
    try:
        ws = _admin_workspace(a)
        repo, workspace = _bind(root, ws)
        info = coord.admin_status(repo, workspace)
        return _emit({
            "ok": True,
            "session_state": session_state,
            "live_sessions": info["live_sessions"],
            "task_counts": info["task_counts"],
            "pending_deliveries": info["pending_deliveries"],
            "uncertain_deliveries": info["uncertain_deliveries"],
            "unnotified_uncertain": info["unnotified_uncertain"],
            "completed_deliveries": info["completed_deliveries"],
        }, ok=True)
    except coord.CoordError as exc:
        return _err(exc.code)
    except (io_safe.Refusal, postgres.StoreError) as exc:
        return _err(exc.kind if isinstance(exc, io_safe.Refusal) else exc.code)
    except OSError:
        return _err("storage_unavailable")


def cmd_admin_cancel(a: argparse.Namespace) -> int:
    try:
        ws = _admin_workspace(a)
        repo, workspace = _bind(Path(a.root), ws)
        task = coord.admin_cancel(repo, workspace, a.task_id)
        return _emit({"ok": True, "kind": "tarea", "task": task}, ok=True)
    except coord.CoordError as exc:
        return _err(exc.code)
    except (io_safe.Refusal, postgres.StoreError) as exc:
        return _err(exc.kind if isinstance(exc, io_safe.Refusal) else exc.code)
    except OSError:
        return _err("storage_unavailable")


def cmd_admin_purge(a: argparse.Namespace) -> int:
    try:
        ws = _admin_workspace(a)
        repo, workspace = _bind(Path(a.root), ws)
        res = coord.admin_purge(repo, workspace)
        return _emit({"ok": True, **res}, ok=True)
    except coord.CoordError as exc:
        return _err(exc.code)
    except (io_safe.Refusal, postgres.StoreError) as exc:
        return _err(exc.kind if isinstance(exc, io_safe.Refusal) else exc.code)
    except OSError:
        return _err("storage_unavailable")


def _parse_claim_seq(raw: str) -> int:
    if not raw.isdigit():
        raise argparse.ArgumentTypeError("invalid_claim_seq")
    return int(raw)


class _QuietParser(argparse.ArgumentParser):
    def error(self, message: str) -> None:
        raise ValueError("invalid_args")


def main() -> int:
    parser = _QuietParser(prog="coord.py")
    sub = parser.add_subparsers(dest="cmd", required=True)

    p = sub.add_parser("session-start")
    p.set_defaults(fn=cmd_session_start)
    p.add_argument("--root", required=True)
    p.add_argument("--workspace", required=True)
    p.add_argument("--name")
    p.add_argument("--provider")
    p.add_argument("--model")
    p.add_argument("--llm-url")
    p.add_argument("--models-file")
    p.add_argument("--state-file")

    p = sub.add_parser("session-heartbeat")
    p.set_defaults(fn=cmd_session_heartbeat)
    p.add_argument("--root", required=True)
    p.add_argument("--state-file", required=True)

    p = sub.add_parser("session-model")
    p.set_defaults(fn=cmd_session_model)
    p.add_argument("--root", required=True)
    p.add_argument("--state-file", required=True)
    p.add_argument("--provider", required=True)
    p.add_argument("--model", required=True)
    p.add_argument("--llm-url")
    p.add_argument("--models-file")

    p = sub.add_parser("session-close")
    p.set_defaults(fn=cmd_session_close)
    p.add_argument("--root", required=True)
    p.add_argument("--state-file", required=True)

    p = sub.add_parser("session-replace")
    p.set_defaults(fn=cmd_session_replace)
    p.add_argument("--root", required=True)
    p.add_argument("--state-file", required=True)
    p.add_argument("--name")
    p.add_argument("--provider")
    p.add_argument("--model")
    p.add_argument("--llm-url")
    p.add_argument("--models-file")

    p = sub.add_parser("task-create")
    p.set_defaults(fn=cmd_task_create)
    p.add_argument("--root", required=True)
    p.add_argument("--state-file", required=True)
    p.add_argument("--title", required=True)
    p.add_argument("--description")
    p.add_argument("--group-ref")

    p = sub.add_parser("task-list")
    p.set_defaults(fn=cmd_task_list)
    p.add_argument("--root", required=True)
    p.add_argument("--state-file", required=True)
    p.add_argument("--status")

    p = sub.add_parser("task-claim")
    p.set_defaults(fn=cmd_task_claim)
    p.add_argument("--root", required=True)
    p.add_argument("--state-file", required=True)
    p.add_argument("--task-id")

    p = sub.add_parser("task-renew")
    p.set_defaults(fn=cmd_task_renew)
    p.add_argument("--root", required=True)
    p.add_argument("--state-file", required=True)
    p.add_argument("--task-id", required=True)
    p.add_argument("--claim-seq", required=True, type=_parse_claim_seq)

    p = sub.add_parser("task-complete")
    p.set_defaults(fn=cmd_task_complete)
    p.add_argument("--root", required=True)
    p.add_argument("--state-file", required=True)
    p.add_argument("--task-id", required=True)
    p.add_argument("--claim-seq", required=True, type=_parse_claim_seq)
    p.add_argument("--note")

    p = sub.add_parser("task-release")
    p.set_defaults(fn=cmd_task_release)
    p.add_argument("--root", required=True)
    p.add_argument("--state-file", required=True)
    p.add_argument("--task-id", required=True)
    p.add_argument("--claim-seq", required=True, type=_parse_claim_seq)
    p.add_argument("--note")

    p = sub.add_parser("mail-send")
    p.set_defaults(fn=cmd_mail_send)
    p.add_argument("--root", required=True)
    p.add_argument("--state-file", required=True)
    p.add_argument("--to", required=True)
    p.add_argument("--body", required=True)

    p = sub.add_parser("mail-claim")
    p.set_defaults(fn=cmd_mail_claim)
    p.add_argument("--root", required=True)
    p.add_argument("--state-file", required=True)
    p.add_argument("--claim-token", required=True)

    p = sub.add_parser("mail-ack")
    p.set_defaults(fn=cmd_mail_ack)
    p.add_argument("--root", required=True)
    p.add_argument("--state-file", required=True)
    p.add_argument("--claim-token", required=True)

    p = sub.add_parser("mail-reconcile")
    p.set_defaults(fn=cmd_mail_reconcile)
    p.add_argument("--root", required=True)
    p.add_argument("--state-file", required=True)
    p.add_argument("--claim-token", required=True)
    p.add_argument("--session-id")

    p = sub.add_parser("mail-uncertain")
    p.set_defaults(fn=cmd_mail_uncertain)
    p.add_argument("--root", required=True)
    p.add_argument("--state-file", required=True)
    p.add_argument("--claim-token")
    p.add_argument("--prior", action="store_true")
    p.add_argument("--exclude-claim-token")

    p = sub.add_parser("admin-status")
    p.set_defaults(fn=cmd_admin_status)
    p.add_argument("--root", required=True)
    p.add_argument("--workspace")
    p.add_argument("--state-file")

    p = sub.add_parser("admin-cancel")
    p.set_defaults(fn=cmd_admin_cancel)
    p.add_argument("--root", required=True)
    p.add_argument("--workspace")
    p.add_argument("--state-file")
    p.add_argument("--task-id", required=True)

    p = sub.add_parser("admin-purge")
    p.set_defaults(fn=cmd_admin_purge)
    p.add_argument("--root", required=True)
    p.add_argument("--workspace")
    p.add_argument("--state-file")

    try:
        args = parser.parse_args()
    except (SystemExit, ValueError):
        if len(sys.argv) > 1 and sys.argv[1] in ("mail-send", "mail-claim", "mail-ack", "mail-reconcile", "mail-uncertain"):
            return _mail_err("invalid_args")
        return _err("invalid_args")
    try:
        return args.fn(args)
    except Exception:
        if args.cmd in ("mail-send", "mail-claim", "mail-ack", "mail-reconcile", "mail-uncertain"):
            return _mail_err("database_error")
        return _err("database_error")


if __name__ == "__main__":
    raise SystemExit(main())
