"""Compatibility check for an installed backend and an exact candidate code snapshot."""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import stat
import subprocess
import sys
from pathlib import Path
from typing import Iterable, Mapping


MATRIX = "tools/setup-capabilities.json"
CODE_FILES = (
    "setup.sh", "tools/setup_profile.py", "tools/setup_compat.py", "tools/setup_onboarding.py",
    "tools/setup-pi-lock.json", MATRIX,
    "tools/pi-hitl.sh", "toolbox/models.json", "toolbox/gekko-panel.ts",
    "toolbox/gekko-coord.ts",
    ".claude/tools/findings.py", ".claude/tools/findings_web.py", ".claude/tools/coord.py",
)
CODE_PACKAGES = (".claude/tools/findings_pkg", ".claude/tools/findings_web_pkg")
PANEL_DIR = "toolbox/panel"
ASSET_DIR = ".claude/tools/findings_web_pkg/static"  # served code too: every file counts
CASES = frozenset({"synthetic:unknown-versions", "synthetic:write-permissions", "synthetic:active-backend"})
CAP_KEYS = frozenset({"backend", "row_read", "row_write", "schema", "history"})
CAP = 8 * 2**20
DIRECTORY = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC
DIGEST = re.compile(r"[0-9a-f]{64}\Z")


class CompatibilityError(ValueError):
    pass


def _open(root: Path, parts: tuple[str, ...], flags: int) -> int:
    fd = os.open(root, DIRECTORY)
    try:
        for part in parts[:-1]:
            child = os.open(part, DIRECTORY, dir_fd=fd)
            os.close(fd)
            fd = child
        return os.open(parts[-1], flags | os.O_NOFOLLOW | os.O_CLOEXEC, dir_fd=fd)
    finally:
        os.close(fd)


def _read(root: Path, name: str, *, private=False) -> bytes:
    parts = Path(name).parts
    if not parts or Path(name).is_absolute() or ".." in parts:
        raise CompatibilityError("invalid_code_path")
    fd = _open(root, parts, os.O_RDONLY | os.O_NONBLOCK)
    with os.fdopen(fd, "rb") as stream:
        info = os.fstat(stream.fileno())
        if (not stat.S_ISREG(info.st_mode) or info.st_nlink != 1
                or (private and (info.st_uid != os.getuid() or info.st_mode & 0o077))):
            raise CompatibilityError("unsafe_file")
        data = stream.read(CAP + 1)
    if len(data) > CAP:
        raise CompatibilityError("file_too_large")
    return data


def _fingerprint(files: Mapping[str, bytes]) -> str:
    if not files:
        raise CompatibilityError("empty_file_set")
    digest = hashlib.sha256(b"GEKKO-CODE-FINGERPRINT-v1\0")
    for name, data in sorted(files.items()):
        digest.update(name.encode("utf-8") + b"\0")
        digest.update(len(data).to_bytes(8, "big"))
        digest.update(data)
    return digest.hexdigest()


def fingerprint(tree: str | Path, files: Iterable[str]) -> str:
    root = Path(tree).resolve(strict=True)
    return _fingerprint({name: _read(root, name) for name in set(files)})


def candidate(tree: Path) -> tuple[str, dict | None]:
    """Fingerprint fixed code locations only. Do not load code or inspect candidate data."""
    root = tree.resolve(strict=True)
    names = set(CODE_FILES)
    for directory, pattern in (*((package, r"[a-zA-Z_][a-zA-Z_0-9]*\.py") for package in CODE_PACKAGES), (PANEL_DIR, r"[a-z-]+\.ts"), (ASSET_DIR, r".+")):
        try:
            fd = _open(root, Path(directory).parts, DIRECTORY)
        except FileNotFoundError:
            continue
        try:
            names.update(f"{directory}/{name}" for name in os.listdir(fd)
                         if re.fullmatch(pattern, name))
        finally:
            os.close(fd)
    snapshot = {}
    for name in sorted(names):
        try:
            snapshot[name] = _read(root, name)
        except FileNotFoundError:
            if name == "setup.sh" or name not in CODE_FILES:
                raise
    if MATRIX not in snapshot:
        return _fingerprint(snapshot), None
    matrix = json.loads(snapshot[MATRIX])
    if not isinstance(matrix, dict) or matrix.get("format") != "gekko-capabilities-v1":
        raise CompatibilityError("matrix_invalid")
    vectors = matrix.get("backends")
    if not isinstance(vectors, dict) or not vectors:
        raise CompatibilityError("matrix_invalid")
    return _fingerprint(snapshot), {key: _caps(value, key) for key, value in vectors.items()}


def _caps(value, backend: str | None = None) -> dict:
    if not isinstance(value, Mapping) or set(value) != CAP_KEYS:
        raise CompatibilityError("invalid_capabilities")
    if value["backend"] not in ("jsonl", "postgresql") or (backend is not None and value["backend"] != backend):
        raise CompatibilityError("invalid_capabilities")
    if any(type(value[key]) is not int or value[key] < 0 for key in CAP_KEYS - {"backend"}):
        raise CompatibilityError("invalid_capabilities")
    return dict(value)


def make_evidence(*, code_fingerprint: str, capabilities: Mapping, test_ids: Iterable[str],
                  result: str, operator_confirmed: bool, installation_id: str, generation: str) -> dict:
    if not isinstance(code_fingerprint, str) or not DIGEST.fullmatch(code_fingerprint):
        raise CompatibilityError("invalid_fingerprint")
    tests = sorted(set(test_ids))
    if not CASES.issubset(tests):
        raise CompatibilityError("missing_synthetic_evidence")
    if result not in {"pass", "fail"} or type(operator_confirmed) is not bool:
        raise CompatibilityError("invalid_evidence")
    if not all(isinstance(value, str) and value for value in (installation_id, generation)):
        raise CompatibilityError("invalid_installation_binding")
    return {"format": "gekko-compat-evidence-v1", "fingerprint": code_fingerprint,
            "capabilities": _caps(capabilities), "tests": tests, "result": result,
            "operator_confirmed": operator_confirmed, "installation_id": installation_id, "generation": generation}


def _test_result(records: Iterable[dict], provenance: dict) -> str | None:
    accepted = set()
    for entry in records:
        if (not isinstance(entry, dict) or entry.get("format") != "gekko-compat-evidence-v1"
                or entry.get("operator_confirmed") is not True
                or any(entry.get(key) != value for key, value in provenance.items())):
            continue
        tests = entry.get("tests")
        outcome = entry.get("result")
        if isinstance(tests, list) and all(isinstance(test, str) for test in tests) and CASES.issubset(tests):
            if outcome in ("pass", "fail"):
                accepted.add(outcome)
    return "fail" if "fail" in accepted else "pass" if "pass" in accepted else None


def evaluate(*, candidate_fingerprint: str | None, candidate_capabilities: Mapping | None,
             installation: Mapping, evidence_records: Iterable[dict] = ()) -> dict:
    if not isinstance(candidate_fingerprint, str) or not DIGEST.fullmatch(candidate_fingerprint):
        return {"state": "unverified", "reason": "candidate_fingerprint_unknown"}
    if installation.get("state") != "ready":
        return {"state": "unverified", "reason": "installation_not_ready"}
    ident, generation = installation.get("installation_id"), installation.get("generation")
    if not all(isinstance(value, str) and value for value in (ident, generation)):
        return {"state": "unverified", "reason": "installation_identity_unknown"}
    current = _caps(installation.get("capabilities"))
    binding = {"generation": generation, "installation_id": ident,
               "fingerprint": candidate_fingerprint, "capabilities": current}
    if candidate_capabilities is not None:
        state = "compatible" if _caps(candidate_capabilities) == current else "incompatible"
        return {"state": state, "reason": "declared_matrix", **binding}
    result = _test_result(evidence_records, binding)
    return {"state": {"pass": "compatible", "fail": "incompatible", None: "unverified"}[result],
            "reason": "synthetic_evidence" if result else "exact_revision_evidence_missing", **binding}


def assessment(tree: Path, installation: Mapping, records=()) -> dict:
    fp, matrix = candidate(tree)
    if matrix is not None and installation.get("state") == "ready":
        backend = _caps(installation.get("capabilities"))["backend"]
        if backend not in matrix:
            return {"state": "incompatible", "reason": "backend_unsupported", "fingerprint": fp}
        matrix = matrix[backend]
    return evaluate(candidate_fingerprint=fp, candidate_capabilities=matrix,
                    installation=installation, evidence_records=records)


def recheck(decision: Mapping, installation: Mapping, observed_fingerprint: str | None = None) -> dict:
    if not isinstance(decision, Mapping) or decision.get("state") != "compatible":
        return {"state": "unverified", "reason": "no_compatible_decision"}
    if installation.get("state") != "ready":
        return {"state": "unverified", "reason": "installation_not_ready"}
    for field in ("installation_id", "generation", "capabilities"):
        if decision.get(field) != installation.get(field):
            return {"state": "unverified", "reason": f"{field}_changed"}
    if observed_fingerprint is not None and decision.get("fingerprint") != observed_fingerprint:
        return {"state": "unverified", "reason": "candidate_changed"}
    return dict(decision)


def evidence_records(path: Path) -> list:
    path = path.absolute()
    data = json.loads(_read(Path(path.anchor), path.relative_to(path.anchor).as_posix(), private=True))
    return data if isinstance(data, list) else [data]


def pi_version() -> str:
    """Validate raw output before a shell can discard NULs and trailing lines."""
    env = {k: os.environ[k] for k in ("PATH", "HOME", "XDG_DATA_HOME", "PI_CODING_AGENT_DIR") if k in os.environ}
    try:
        raw = subprocess.check_output(["pi", "--version"], stdin=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                                      env=dict(env, PI_OFFLINE="1", PI_TELEMETRY="0"), timeout=10)
    except (OSError, subprocess.SubprocessError):
        return ""
    match = re.fullmatch(rb"([0-9]+\.[0-9]+\.[0-9]+)(?:\r?\n)?", raw)
    return match[1].decode("ascii") if match else ""


def require_pi(expected: str) -> None:
    if not expected or pi_version() != expected:
        raise SystemExit(f"Se requiere Pi {expected} para aplicar el perfil. Revisá type -a pi y repetí la operación.")


def main():
    if sys.argv[1:] == ["--pi-version"]:
        version = pi_version()
        if not version:
            return 1
        print(version)
        return 0
    parser = argparse.ArgumentParser()
    parser.add_argument("root", type=Path)
    parser.add_argument("candidate", type=Path)
    parser.add_argument("--evidence", type=Path)
    args = parser.parse_args()
    sys.dont_write_bytecode = True
    sys.path.insert(0, str(args.root / ".claude/tools"))
    from findings_pkg import cut, io_safe

    try:
        records = evidence_records(args.evidence) if args.evidence else ()
        result = assessment(args.candidate, cut.compatibility_metadata(args.root), records)
    except (io_safe.Refusal, OSError, ValueError) as error:
        reason = str(error) if isinstance(error, CompatibilityError) else "metadata_unavailable"
        result = {"state": "unverified", "reason": reason}
    print(json.dumps(result, sort_keys=True, separators=(",", ":")))
    return 0 if result["state"] == "compatible" else 1


if __name__ == "__main__":
    raise SystemExit(main())
