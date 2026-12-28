#!/usr/bin/env python3
"""Write the KB manifest the guard uses to deliver a verified KB entry as team playbook (spec 020).

The manifest is keyed by CONTENT (sha256 of the raw bytes), not by path: the same entry under
/work/kb, /opt/gekko/kb or kb/ has one key. An entry is `flagged` (stays fenced as today) when the
sanitizer finds anything in it other than the bare placeholders <user>/<command>, or any
delimiter-shaped string. The launcher passes the sha256 of the manifest file (the pin) to Pi by
environment, so an agent that rewrites the file cannot widen what is trusted (REQ-FW-011, REQ-FW-015).

    kb_manifest.py --kb DIR --root ABS [--root ABS…] [--git-clean] --out FILE
    stdout: only the sha256 of FILE.   stderr: a one-line summary.   exit != 0: nothing written.
"""
from __future__ import annotations
import argparse, hashlib, json, os, re, subprocess, sys, tempfile
from pathlib import Path

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from sanitize_target_content import _DELIMITER_RE, _INJECTION_PATTERNS  # noqa: E402

# D0: the ONLY sanitizer hits that do not flag an entry. Widening this loosens the boundary.
_PLACEHOLDER = re.compile(r"<(?:user|command)>", re.IGNORECASE)


def flags(text: str) -> list[str]:
    """Why this entry is flagged ([] = not flagged)."""
    why = {repl for pattern, repl in _INJECTION_PATTERNS
           for m in pattern.finditer(text) if not _PLACEHOLDER.fullmatch(m.group(0))}
    if _DELIMITER_RE.search(text):
        why.add("delimiter")
    return sorted(why)


def _head_blobs(kb: Path) -> dict[Path, str]:
    """Blob hash that HEAD holds for each file under kb. Raises if git fails.

    Only what HEAD holds can be trusted: `git status` hides ignored and excluded files, so asking git
    what is dirty let a planted file in an ignored directory into the manifest (REQ-FW-015).
    """
    top = Path(subprocess.run(["git", "rev-parse", "--show-toplevel"], cwd=kb, check=True,
                              capture_output=True, text=True).stdout.strip())
    out = subprocess.run(["git", "ls-tree", "-r", "-z", "--full-name", "HEAD", "--", "."],
                         cwd=kb, check=True, capture_output=True).stdout.decode("utf-8", "surrogateescape")
    blobs: dict[Path, str] = {}
    for item in filter(None, out.split("\0")):
        meta, path = item.split("\t", 1)  # "<mode> <type> <sha>\t<path>"
        mode, kind, sha = meta.split(" ")
        if kind == "blob" and mode != "120000":
            blobs[top / path] = sha
    return blobs


def _blob_hash(raw: bytes) -> str:
    return hashlib.sha1(b"blob %d\0" % len(raw) + raw).hexdigest()


def build(kb_dir, roots, git_clean: bool = False) -> dict:
    """The manifest dict. Raises ValueError/OSError/CalledProcessError when it cannot be built."""
    kb = Path(kb_dir)
    if not kb.is_dir():
        raise ValueError(f"--kb is not a directory: {kb}")
    roots = [str(r) for r in roots]
    if not roots or not all(os.path.isabs(r) for r in roots):
        raise ValueError("every --root must be an absolute path")
    head_blobs = _head_blobs(kb) if git_clean else {}
    top = kb.resolve()
    entries: dict[str, dict] = {}
    omitted = 0
    for dirpath, dirnames, filenames in os.walk(kb):  # os.walk does not follow directory symlinks
        dirnames[:] = sorted(d for d in dirnames if d != "_graph")
        for name in sorted(filenames):
            p = Path(dirpath) / name
            if p.suffix not in (".md", ".sh") or p.is_symlink() or not p.is_file():
                continue
            raw = p.read_bytes()
            if git_clean and head_blobs.get(Path(dirpath).resolve() / name) != _blob_hash(raw):
                omitted += 1
                continue
            why = flags(raw.decode("utf-8", "replace"))
            entry = entries.setdefault(hashlib.sha256(raw).hexdigest(),
                                       {"path": (Path(dirpath).resolve() / name).relative_to(top).as_posix(), "flagged": False, "why": []})
            if why:  # same content twice: flagged if any copy is (it is the same text, so always equal)
                entry["flagged"], entry["why"] = True, why
    if not entries:
        raise ValueError(f"no KB entries under {kb}")
    return {"version": 1, "roots": roots, "entries": entries, "_omitted": omitted}


def main() -> int:
    ap = argparse.ArgumentParser(description="Write the KB manifest (spec 020)")
    ap.add_argument("--kb", required=True)
    ap.add_argument("--root", action="append", required=True)
    ap.add_argument("--git-clean", action="store_true")
    ap.add_argument("--out", required=True)
    a = ap.parse_args()
    try:
        manifest = build(a.kb, a.root, a.git_clean)
    except (ValueError, OSError, subprocess.CalledProcessError) as e:
        print(f"kb_manifest: {e}", file=sys.stderr)
        return 1
    omitted = manifest.pop("_omitted")
    data = json.dumps(manifest, sort_keys=True).encode()
    out = Path(a.out)
    try:
        fd, tmp = tempfile.mkstemp(dir=out.parent, prefix=out.name + ".")
        with os.fdopen(fd, "wb") as f:
            f.write(data)
        os.replace(tmp, out)  # atomic: a reader never sees half a manifest
    except OSError as e:
        print(f"kb_manifest: {e}", file=sys.stderr)
        return 1
    n = len(manifest["entries"])
    flagged = sum(1 for e in manifest["entries"].values() if e["flagged"])
    print(f"kb_manifest: {n} entradas, {flagged} señaladas, {omitted} omitidas", file=sys.stderr)
    print(hashlib.sha256(data).hexdigest())
    return 0


if __name__ == "__main__":
    sys.exit(main())
