"""Content-minimizing history and current-state integrity for the ledger."""
from __future__ import annotations

import hashlib
import hmac

from findings_pkg import contract

OPERATIONS = frozenset({"add", "edit", "state", "library", "proposal", "undo", "references"})
CHANNELS = frozenset({"cli", "web"})
CREATION_CHANNELS = {"add": "cli", "library": "web"}
IMPORTED_REVISION = 1

FIELDS = frozenset({
    "title", "severity", "status", "target", "evidence", "repro", "kb", "derived_from",
    "summary", "impact", "remediation", "cvss", "cvss_vector", "cvss_justification", "cwe", "cve",
    "references", "remediation_term", "technique", "corroboration", "blocker", "refutation", "retest",
})
INTERNAL = frozenset({"id", "created", "updated", contract.VERSION_KEY})


def changes(before: dict | None, after: dict) -> list[str]:
    old = {} if before is None else before
    different = {key for key in (old.keys() | after.keys()) - INTERNAL
                 if key not in old or key not in after or not contract.equivalent(old[key], after[key])}
    labels = different & FIELDS
    if different - FIELDS:
        labels.add("extensiones")
    return sorted(labels)


def status(row: dict | None) -> str | None:
    current = row.get("status") if row else None
    return current if isinstance(current, str) and current in contract.STATUSES else None


def generation(row: dict) -> int:
    return getattr(row, "contract_generation", 1 if contract.VERSION_KEY in row else 0)


def seal(key: bytes, *, installation: str, workspace: str, revision: int, head: int, row: dict) -> str:
    payload = contract.canonical([installation, workspace, row["id"], generation(row), revision, head, row])
    return hmac.new(key, payload, hashlib.sha256).hexdigest()
