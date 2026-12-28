"""Installer verification with an isolated backend and simulated dependencies."""
from __future__ import annotations

import json
import os
import secrets
import shutil
import subprocess
import sys
import tempfile
import time
from pathlib import Path
from unittest import mock

from findings_pg_acceptance import seed
from findings_pkg import cut, ledger, postgres
from findings_web_pkg.core import HERE
from findings_web_tests.acceptance import finding, inventory


def _copy_installer(project, tree):
    for name in ("setup.sh", "tools/setup_profile.py", "tools/setup_compat.py", "tools/setup-capabilities.json",
                 "tools/setup_onboarding.py", "tools/setup-pi-lock.json",
                 "toolbox/models.json", "toolbox/scope.txt.example", "toolbox/gekko-coord.ts",
                 ".claude/tools/findings.py", ".claude/tools/coord.py"):
        path = tree / name
        path.parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(project / name, path)
    shutil.copytree(project / ".claude/tools/findings_pkg", tree / ".claude/tools/findings_pkg",
                    ignore=shutil.ignore_patterns("__pycache__"))


def _fake_path(sandbox):
    binaries = sandbox / "bin"
    binaries.mkdir()
    for name in ("cat", "chmod", "dirname", "grep", "head", "mkdir", "sed"):
        (binaries / name).symlink_to(shutil.which(name))
    commands = {
        "node": 'if [ "$1" = -p ]; then echo strip; else echo v22.19.0; fi',
        "tmux": "echo 'tmux 3.4'",
        "git": "exit 1",
        "python3": 'exec "$FIXTURE_PYTHON" "$@"',
        "npm": (
            '[ "$#" = 4 ] && [ "$1 $2 $3 $4" = "install -g --ignore-scripts @earendil-works/pi-coding-agent@1.12.0" ] || exit 90\n'
            'cat "$FIXTURE_PI_TEMPLATE" > "$FIXTURE_BIN/pi" && chmod 700 "$FIXTURE_BIN/pi"'
        ),
        "curl": 'exec python3 -I -B "$FIXTURE_CURL"',
    }
    for name, content in commands.items():
        path = binaries / name
        path.write_text("#!/bin/sh\n" + content + "\n", encoding="utf-8")
        path.chmod(0o700)
    fake_curl = sandbox / "curl-fixture.py"
    fake_curl.write_text(
        "import os, time\n"
        "from pathlib import Path\n"
        "if os.getenv('FIXTURE_SWITCH_PI'):\n"
        "    (Path(os.environ['FIXTURE_BIN']) / 'pi').write_text('#!/bin/sh\\necho 1.10.0\\n')\n"
        "if os.getenv('FIXTURE_GATE'):\n"
        "    gate = Path(os.environ['FIXTURE_GATE'])\n"
        "    gate.with_suffix('.reached').touch()\n"
        "    deadline = time.monotonic() + 15\n"
        "    while not gate.exists():\n"
        "        if time.monotonic() > deadline:\n"
        "            raise SystemExit('fixture timeout')\n"
        "        time.sleep(0.02)\n"
        "print(200, end='')\n",
        encoding="utf-8",
    )
    pi_template = sandbox / "pi-template"
    pi_template.write_text('#!/bin/sh\nif [ "$1" = --version ]; then echo 1.12.0; else exit 91; fi\n', encoding="utf-8")
    return binaries, fake_curl, pi_template


def _prepared_database(project, scratch):
    """A prepared database needs neither role management nor a second installation."""
    sys.path.insert(0, str(project / "tools"))
    try:
        import setup_onboarding as easy
    finally:
        sys.path.pop(0)
    schema = "gekko_easy_" + secrets.token_hex(8)
    root = scratch / "prepared"
    root.mkdir()
    with mock.patch.dict(os.environ, {"GEKKO_PG_SCHEMA": schema}), \
            mock.patch.object(easy, "system", side_effect=AssertionError("unexpected elevated command")):
        config = cut.config()
        try:
            with mock.patch("builtins.input", return_value="n"):
                assert easy.database(root) == 0
            assert not (root / cut.STATE).exists()
            with postgres.connect(config) as conn:
                assert conn.execute("SELECT to_regnamespace(%s)", (schema,)).fetchone() == (None,)
            with mock.patch("builtins.input", side_effect=["s", "n", "n"]), \
                    mock.patch.object(postgres.Store, "check", side_effect=postgres.StoreError("permission")):
                assert easy.database(root) == 1
            assert cut.compatibility_metadata(root) == {"state": "pending"}
            with mock.patch.object(postgres, "provision", side_effect=AssertionError("repeated DDL")), \
                    mock.patch("builtins.input", side_effect=["s", "n"]):
                assert easy.database(root) == 0 and cut.status(root)["state"] == "ready"
                initial = inventory(root)
                assert easy.database(root) == 0 and inventory(root) == initial
                with mock.patch.dict(os.environ, {"GEKKO_PG_DB": "other"}):
                    assert easy.database(root) == 1 and inventory(root) == initial
            with postgres.connect(cut.config(admin=True)) as conn:
                assert conn.execute(f'SELECT count(*) FROM "{schema}".meta').fetchone() == (1,)
            assert not (root / "engagements").exists()
        finally:
            with postgres.connect(cut.config(admin=True)) as conn:
                conn.execute(f'DROP SCHEMA IF EXISTS "{schema}" CASCADE')


def setup_acceptance():
    project = HERE.parents[1]
    with tempfile.TemporaryDirectory(prefix="gekko-setup-db-") as directory:
        scratch = Path(directory)
        _prepared_database(project, scratch)
        tree, home, profile, older = (scratch / name for name in ("code", "home", "profile", "older"))
        home.mkdir(mode=0o700)
        _copy_installer(project, tree)
        historical_paths = ("setup.sh", "tools/pi-hitl.sh", "toolbox/models.json", "toolbox/gekko-panel.ts",
                            ".claude/tools/findings.py", ".claude/tools/findings_web.py",
                            ".claude/tools/findings_pkg", ".claude/tools/findings_web_pkg")
        previous = "699648e"
        historical = subprocess.check_output(
            ["git", "ls-tree", "-r", "--name-only", previous, "--", *historical_paths], cwd=project, text=True, timeout=15,
        )
        for name in historical.splitlines():
            if name.endswith((".py", ".json", ".sh", ".ts")):
                path = older / name
                path.parent.mkdir(parents=True, exist_ok=True)
                path.write_bytes(subprocess.check_output(["git", "show", f"{previous}:{name}"], cwd=project, timeout=15))
        binaries, fake_curl, pi_template = _fake_path(scratch)
        env = {key: value for key, value in os.environ.items() if key.startswith("GEKKO_PG_")}
        env.update(PATH=str(binaries), HOME=str(home), PI_CODING_AGENT_DIR=str(profile),
                   FIXTURE_CURL=str(fake_curl), FIXTURE_PYTHON=sys.executable, FIXTURE_BIN=str(binaries),
                   FIXTURE_PI_TEMPLATE=str(pi_template), GEKKO_LLM_URL="http://127.0.0.1:9/v1",
                   GEKKO_LLM_KEY="synthetic-fixture-private-value",
                   GEKKO_PROVIDER_KEY="synthetic-fixture-other-value")
        command = ["/bin/bash", str(tree / "setup.sh")]

        def run(*args, code=0, **overrides):
            result = subprocess.run([*command, *args], cwd=tree, env={**env, **overrides},
                                    input="", capture_output=True, text=True, timeout=24)
            assert result.returncode == code, (args, result.returncode, result.stdout, result.stderr)
            assert "synthetic-fixture-private" not in result.stdout + result.stderr
            return result.stdout

        cut.init(tree)
        assert json.loads(run("--postgres-status"))["state"] == "ready"
        assert json.loads(run("--compat-check"))["state"] == "compatible"
        initial = cut.compatibility_metadata(tree)
        repo = cut.store(tree)
        repo.check(restricted=True)
        with postgres.connect(cut.config(admin=True)) as admin:
            admin.execute(f'GRANT CREATE ON SCHEMA {repo.q} TO "{repo.config.user}"')
        try:
            try:
                repo.check(restricted=True)
            except postgres.StoreError as exc:
                assert exc.code == "excess_privilege"
            else:
                raise AssertionError("operational role can change the schema")
        finally:
            with postgres.connect(cut.config(admin=True)) as admin:
                admin.execute(f'REVOKE CREATE ON SCHEMA {repo.q} FROM "{repo.config.user}"')
        cut.init(tree)
        assert cut.compatibility_metadata(tree) == initial
        assert not (binaries / "pi").exists()
        assert "check-only" in run("--check-only") and not profile.exists() and not (binaries / "pi").exists()
        installed = run()
        assert "detected missing" in installed and "Profile and Pi version verified" in installed
        assert "pi-subagents · skipped" in installed and "modealias · skipped" in installed and "Herdr not found" in installed
        assert (binaries / "pi").is_file()
        current_profile = inventory(profile)
        previous_state = inventory(tree / ".gekko-state")
        run("--update", "--yes", code=1, GEKKO_MODEL="switched", FIXTURE_SWITCH_PI="1")
        assert inventory(profile) == current_profile and inventory(tree / ".gekko-state") == previous_state
        (binaries / "pi").write_bytes(pi_template.read_bytes())
        assert "unchanged" in run("--update", "--yes")
        assert not (tree / "engagements").exists() and inventory(profile) == current_profile
        space = tree / "engagements" / "setup-empty"
        space.mkdir(parents=True)
        empty = space / cut.LEDGER
        empty.touch(mode=0o600)
        old = inventory(space)
        assert json.loads(run("--postgres-status", "--workspace", space.name))["state"] == "migration_pending"
        assert "unchanged" in run("--update", "--yes") and inventory(space) == old
        with mock.patch.object(cut, "_exchange", side_effect=cut.io_safe.Refusal("exchange_unavailable", "fixture")):
            try:
                cut.activate(tree, space.name, cut.check(tree, space.name)["source"])
            except cut.io_safe.Refusal as exc:
                assert exc.kind == "exchange_unavailable"
            else:
                raise AssertionError("unsupported exchange was accepted")
        assert cut.compatibility_metadata(tree) == initial and empty.read_bytes() == b""
        assert cut.store(tree).import_receipt(space.name) is None
        active = seed(tree, "setup-existing", [finding("F-0001", "Existing database fixture")])
        (active.parent / "private-fixture.txt").write_text("synthetic-inventory-marker", encoding="utf-8")
        private = inventory(active.parent)
        assert json.loads(run("--postgres-status", "--workspace", active.parent.name))["state"] == "ready"
        run()
        assert current_profile and inventory(active.parent) == private
        assert json.loads(run("--compat-check"))["state"] == "compatible"
        old_check = json.loads(run("--compat-check", str(older), code=1))
        assert old_check["state"] == "unverified" and old_check["reason"] == "exact_revision_evidence_missing"
        assert inventory(profile) == current_profile and inventory(active.parent) == private

        workspace = tree / "engagements" / "setup-pending"
        workspace.mkdir()
        gate = scratch / "allow-curl"
        update_env = {**env, "FIXTURE_GATE": str(gate), "GEKKO_MODEL": "fixture-updated-model"}
        with subprocess.Popen([*command, "--update", "--yes"], cwd=tree, env=update_env, stdin=subprocess.DEVNULL,
                              stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True) as process:
            try:
                deadline = time.monotonic() + 10
                while not gate.with_suffix(".reached").exists():
                    assert process.poll() is None and time.monotonic() < deadline, "setup did not reach activation gate"
                    time.sleep(0.02)

                publish = cut._write_state

                def interrupt(path, value):
                    if path.name == "findings-generation.json" and value.get("state") == "ready":
                        raise InterruptedError("synthetic cutoff after commit")
                    publish(path, value)

                with mock.patch.object(cut, "_write_state", side_effect=interrupt):
                    try:
                        cut.activate(tree, workspace.name, "new")
                    except InterruptedError:
                        pass
                    else:
                        raise AssertionError("cut did not stop after commit")
                assert cut.store(tree).import_receipt(workspace.name) is not None
                assert cut.compatibility_metadata(tree) == {"state": "pending"}
                gate.touch()
                stdout, stderr = process.communicate(timeout=15)
                assert process.returncode == 1 and "compatibility_unverified" in stderr, (stdout, stderr)
                assert "synthetic-fixture-private" not in stdout + stderr
                assert inventory(profile) == current_profile and inventory(active.parent) == private
                assert ledger._load(active)[0]["title"] == "Existing database fixture"
            finally:
                if process.poll() is None:
                    gate.touch()
                    process.kill()
                    process.wait()

        cut.activate(tree, workspace.name, "new")
        assert "profile updated" in run("--update", "--yes", GEKKO_MODEL="fixture-updated-model")
        assert inventory(profile) != current_profile and inventory(active.parent) == private
        assert "fixture-updated-model" in (profile / "models.json").read_text()
        print("acceptance OK: installer with existing PostgreSQL; old candidate and interrupted cut cannot activate")
