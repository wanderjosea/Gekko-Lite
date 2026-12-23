"""Isolated local repositories for the knowledge pages."""
from __future__ import annotations

import os
import subprocess
from pathlib import Path


def kb_test_repo(base: Path, entries: dict[str, str]) -> Path:
    """A git repo with a kb/ of `entries` (path under kb/ -> text), committed: the shape of the module's own repo, in a temp dir."""
    base.mkdir(parents=True)
    for rel, body in entries.items():
        (base / "kb" / rel).parent.mkdir(parents=True, exist_ok=True)
        (base / "kb" / rel).write_text(body)
    # Never the caller's repo: inside a git hook GIT_DIR/GIT_INDEX_FILE point at it, and `git init`/`add -A` there rewrote its index and core.bare (2026-12-11).
    env = {k: v for k, v in os.environ.items() if not k.startswith("GIT_")} | {"GIT_CONFIG_NOSYSTEM": "1", "GIT_CEILING_DIRECTORIES": str(base.parent)}
    git = ["git", "-c", "user.name=t", "-c", "user.email=t@t", "-c", "commit.gpgsign=false", "-c", "init.defaultBranch=main", "-c", "core.hooksPath=/dev/null"]
    subprocess.run([*git, "init", "-q", str(base)], cwd=base, check=True, env=env)
    subprocess.run([*git, "-C", str(base), "add", "-A"], cwd=base, check=True, env=env)
    subprocess.run([*git, "-C", str(base), "commit", "-q", "-m", "kb"], cwd=base, check=True, env=env)
    return base
