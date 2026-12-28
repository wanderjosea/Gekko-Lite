"""Synthetic checks for the optional installer. --pi also exercises real Pi offline."""
import json
import os
from pathlib import Path
import pty
import select
import subprocess
import sys
import tempfile
import time
import unittest
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parent))
import setup_onboarding as easy
from setup_compat import pi_version


class ExtensionTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.profile = Path(tmp.name)

    def test_reject_preserves_sources_and_filters(self):
        entries = ["npm:unrelated", {"source": "npm:@tintinweb/pi-subagents@0.21.0", "extensions": []},
                   "git:github.com/other/pi-modealias@v1"]
        settings = {"packages": entries.copy()}
        with mock.patch("builtins.input", return_value="") as ask, mock.patch.object(easy, "acquire") as download:
            result = easy.extensions(self.profile, settings, "test")
        self.assertEqual(result, {"pi-subagents": "omitido", "modealias": "omitido"})
        self.assertEqual(ask.call_count, 2)
        self.assertEqual(settings["packages"], entries)
        download.assert_not_called()
        self.assertFalse(list(self.profile.iterdir()))

    def test_broken_package_not_published_and_skills_filter_preserved(self):
        settings = {"packages": ["npm:own", {"source": "npm:@tintinweb/pi-subagents", "extensions": [], "skills": []}]}
        with mock.patch("builtins.input", return_value="s"), \
                mock.patch.object(easy, "acquire", side_effect=lambda root, name: root / name), \
                mock.patch.object(easy, "probe", return_value={"pi-subagents"}) as probe:
            result = easy.extensions(self.profile, settings, "test")
        self.assertEqual(result, {"pi-subagents": "listo", "modealias": "error"})
        self.assertEqual(settings["packages"], ["npm:own", {"source": str(self.profile / "pi-subagents"), "skills": []}])
        self.assertEqual(probe.call_count, 1)

    def test_download_integrity_and_retry(self):
        name = "modealias"
        def install(root, name):
            (root / "index.ts").write_text("package")
        with mock.patch.object(easy, "download", side_effect=[subprocess.TimeoutExpired("git", 1)]):
            with self.assertRaises(subprocess.TimeoutExpired):
                easy.acquire(self.profile, name)
        with mock.patch.object(easy, "download", side_effect=install) as download:
            with self.assertRaisesRegex(ValueError, "integridad"):
                easy.acquire(self.profile, name)
            with mock.patch.object(easy, "verified", return_value=True):
                first = easy.acquire(self.profile, name)
                self.assertEqual(easy.acquire(self.profile, name), first)
            self.assertEqual(download.call_count, 2)
            self.assertEqual(first.parent.stat().st_mode & 0o777, 0o700)
            self.assertEqual((first / "index.ts").read_text(), "package")
            with self.assertRaisesRegex(ValueError, "integridad"):
                easy.acquire(self.profile, name)
            self.assertEqual((first / "index.ts").read_text(), "package")

    def test_probe_limited_to_offline_metadata(self):
        with mock.patch.dict(os.environ, {"GEKKO_PG_ADMIN_PASSWORD": "canary", "GEKKO_PROVIDER_KEY": "canary"}), \
                mock.patch.object(subprocess, "run", side_effect=subprocess.TimeoutExpired("pi", 1)) as run:
            self.assertEqual(easy.probe({"modealias": "/tmp/fixture"}, "test"), set())
        args, kwargs = run.call_args
        self.assertIn("--offline", args[0])
        self.assertNotIn("canary", str(kwargs))
        self.assertEqual([json.loads(line)["type"] for line in kwargs["input"].splitlines()],
                         ["get_commands", "get_available_models"])


class DatabaseTests(unittest.TestCase):
    def test_interpreter_order(self):
        with tempfile.TemporaryDirectory() as td, mock.patch.dict(os.environ, {"HOME": td}, clear=True):
            venv = Path(td) / ".local/share/gekko/venv/bin/python3"
            venv.parent.mkdir(parents=True)
            venv.symlink_to(sys.executable)
            os.environ["GEKKO_PYTHON"] = "not-an-absolute-path"
            self.assertEqual(easy.python_bin(), str(venv))
            os.environ["GEKKO_PYTHON"] = sys.executable
            self.assertEqual(easy.python_bin(), sys.executable)

    def test_cluster_selection_never_falls_back(self):
        rows = ["17 main 5432 online postgres", "16 other 5433 down postgres"]
        with mock.patch("builtins.input", return_value=""):
            self.assertRaises(ValueError, easy.choose_cluster, rows, "17")
        with mock.patch("builtins.input", return_value="2"):
            self.assertRaises(ValueError, easy.choose_cluster, rows, "17")
        with mock.patch("builtins.input", return_value="1"):
            self.assertEqual(easy.choose_cluster(rows, "17"), ("main", "online"))
        self.assertRaises(ValueError, easy.choose_cluster, ["17 ../x 5432 online postgres"], "17")

    def test_never_installs_into_an_unrelated_interpreter(self):
        with tempfile.TemporaryDirectory() as td, mock.patch.dict(os.environ, {"HOME": td, "PATH": os.defpath}, clear=True), \
                mock.patch("builtins.input", return_value="s"), mock.patch.object(subprocess, "run") as external:
            venv = Path(td) / ".local/share/gekko/venv"
            (venv / "bin").mkdir(parents=True)
            (venv / "bin/python3").symlink_to(sys.executable)
            with self.assertRaisesRegex(ValueError, "entorno"):
                easy.install_driver()
            external.assert_not_called()

    def test_manual_init_must_be_resumed_by_its_original_command(self):
        with tempfile.TemporaryDirectory() as td, mock.patch.dict(os.environ, {"GEKKO_PG_SOCKET": td}, clear=True), \
                mock.patch.object(easy.postgres, "provision", side_effect=InterruptedError):
            with self.assertRaises(InterruptedError):
                easy.cut.init(Path(td))
            self.assertRaisesRegex(ValueError, "migration init", easy.pending, Path(td))

    def test_invalid_socket_does_not_offer_a_different_database(self):
        with tempfile.TemporaryDirectory() as td, mock.patch.dict(os.environ, {"GEKKO_PG_SOCKET": "invalid"}, clear=True), \
                mock.patch("builtins.input", side_effect=AssertionError), mock.patch.object(subprocess, "run") as external:
            self.assertEqual(easy.database(Path(td)), 1)
            external.assert_not_called()
            self.assertFalse(list(Path(td).iterdir()))

    def test_database_errors_use_fixed_messages(self):
        import contextlib
        import io
        with tempfile.TemporaryDirectory() as td, mock.patch.dict(os.environ, {"GEKKO_PG_SOCKET": td}, clear=True), \
                mock.patch.object(Path, "is_socket", return_value=True), \
                mock.patch.object(easy, "driver_ready", return_value=True), \
                mock.patch("builtins.input", side_effect=["s", "n"]), \
                mock.patch.object(easy.postgres, "connect"), \
                mock.patch.object(easy.postgres, "check_runtime_role", side_effect=RuntimeError("synthetic-canary")), \
                contextlib.redirect_stdout(io.StringIO()) as output:
            self.assertEqual(easy.database(Path(td)), 1)
            self.assertNotIn("synthetic-canary", output.getvalue())
            self.assertIn("esquema · error", output.getvalue())
            self.assertFalse(list(Path(td).iterdir()))

    def test_decline_installation_preserves_machine(self):
        with tempfile.TemporaryDirectory() as td, mock.patch.dict(os.environ, {"HOME": td}, clear=True), \
                mock.patch.object(easy, "platform_version", return_value="17"), \
                mock.patch.object(easy, "clusters", return_value=[]), \
                mock.patch.object(easy, "driver_ready", return_value=True), \
                mock.patch("builtins.input", return_value="n"), mock.patch.object(subprocess, "run") as external:
            self.assertEqual(easy.database(Path(td)), 0)
            external.assert_not_called()
            self.assertFalse(list(Path(td).iterdir()))

    def test_peer_retry_refuses_replaced_objects_with_the_same_names(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            state = root / easy.cut.STATE
            state.mkdir(mode=0o700)
            identity = "a" * 32
            target = {"owner": "gekko_owner", "cluster": "100"}
            repo = easy.postgres.Store(easy.postgres.Config(td, "gekko", "operator"),
                                       install_id=identity, history_key=bytes(32))
            progress = state / "findings-provision.json"
            recorded = {"installation": identity, "phase": "database", "cluster": "100",
                        "owner": 11, "role": 12, "database": 13}
            easy.cut._write_state(progress, recorded)
            for role, database in ((99, [13, 11]), (12, [99, 11]), (12, [13, 99])):
                roles = {"gekko_owner": [11, "gekko-" + identity, False, False],
                         "operator": [role, "gekko-" + identity, True, False]}
                server = {"cluster": "100", "peer": True, "roles": roles, "database": database}
                with self.subTest(role=role, database=database), \
                        mock.patch.object(easy, "inspect_server", return_value=server), \
                        mock.patch.object(easy, "psql", side_effect=AssertionError("unexpected SQL")):
                    self.assertRaisesRegex(ValueError, "identidad", easy.provision_peer, root, repo, target)
                    self.assertEqual(easy.cut._read_state(progress), recorded)


def pi_test():
    version = pi_version()
    if version != "1.12.0":
        raise SystemExit("Se requiere Pi 1.12.0 en PATH")
    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp)
        entries = {"pi-subagents": str(root / "agents"), "modealias": str(root / "alias")}
        for name, source in entries.items():
            folder = Path(source)
            folder.mkdir()
            path = "src/index.ts" if name == "pi-subagents" else "index.ts"
            (folder / "package.json").write_text(json.dumps({"name": name, "pi": {"extensions": ["./" + path]}}))
            (folder / path).parent.mkdir(exist_ok=True)
            (folder / path).write_text(
                'export default pi => pi.registerCommand("agents", {handler: async () => {}})' if name == "pi-subagents" else
                'export default pi => pi.registerProvider("modealias", {baseUrl:"http://127.0.0.1:1",apiKey:"fixture",'
                'api:"openai-completions",models:[{id:"sub-128k",name:"test",contextWindow:262144,maxTokens:32768,'
                'input:["text"],reasoning:false,cost:{input:0,output:0,cacheRead:0,cacheWrite:0}}]})')
        for enabled in (set(), {"pi-subagents"}, {"modealias"}, set(entries)):
            selected = {k: v for k, v in entries.items() if k in enabled}
            assert easy.probe(selected, "test") == enabled
            filtered = {k: v if k in enabled else {"source": v, "extensions": []} for k, v in entries.items()}
            assert easy.probe(filtered, "test") == enabled
        (root / "agents/src/index.ts").rename(root / "agents/wrong.ts")
        (root / "agents/package.json").write_text('{"pi":{"extensions":["./wrong.ts"]}}')
        assert easy.probe(entries, "test") == {"modealias"}
        (root / "agents/wrong.ts").write_text('throw new Error("load failed")')
        assert easy.probe(entries, "test") == {"modealias"}
        print(f"Pi {version} offline OK · carga, filtros, origen y fallo independiente")


def installer_test():
    project = Path(__file__).resolve().parents[1]
    sys.path.insert(0, str(project / ".claude/tools"))
    from findings_pg_setup_acceptance import _copy_installer, _fake_path
    with tempfile.TemporaryDirectory() as tmp:
        home = Path(tmp)
        tree, profile = home / "code", home / "profile"
        _copy_installer(project, tree)
        bins, curl, pi = _fake_path(home)
        (tree / "toolbox/pdf").mkdir()
        (tree / "toolbox/pdf/install.py").touch()
        pi.chmod(0o700)
        (bins / "pi").symlink_to(pi)
        profile.mkdir()
        (profile / "settings.json").write_text('{"packages":["npm:unrelated"],"theme":"vintage"}')
        env = dict(HOME=tmp, PATH=str(bins), PI_CODING_AGENT_DIR=str(profile),
                   FIXTURE_CURL=str(curl), FIXTURE_PYTHON=sys.executable, GEKKO_LLM_URL="http://127.0.0.1:1/v1",
                   GEKKO_PROVIDER_KEY="canary-provider", GEKKO_LLM_KEY="canary-key", GEKKO_PG_ADMIN_PASSWORD="canary-db")
        curl.write_text("import os,sys\nassert 'canary-db' not in os.environ.values()\nprint(200,end='')\n")

        def run(answers, code=0, **extra):
            master, slave = pty.openpty()
            with subprocess.Popen(["/bin/bash", "setup.sh"], cwd=tree, env={**env, **extra},
                                  stdin=slave, stdout=slave, stderr=slave) as proc:
                try:
                    os.write(master, answers.encode())
                    output = b""
                    deadline = time.monotonic() + 15
                    while proc.poll() is None or select.select([master], [], [], 0)[0]:
                        assert time.monotonic() < deadline, "timeout de instalación"
                        if select.select([master], [], [], 0.05)[0]:
                            output += os.read(master, 8192)
                    text = output.decode()
                    assert "canary-" not in text and proc.returncode == code, text
                    return text
                finally:
                    if proc.poll() is None:
                        proc.kill()
                    os.close(slave)
                    os.close(master)

        # No own server: Enter at the endpoint prompt. Nothing of a provider is written.
        bare = home / "bare"
        bare.mkdir()
        optional = run("\n1\n", GEKKO_LLM_URL="", GEKKO_LLM_KEY="", GEKKO_PROVIDER_KEY="", PI_CODING_AGENT_DIR=str(bare))
        assert "no own server" in optional and "/login" in optional and "/gekko-endpoint" in optional, optional
        assert not (bare / "models.json").exists() and not (tree / ".gekko-state/env").exists()
        assert json.loads((bare / "modealias.json").read_text()) == {"aliases": []}
        assert json.loads((bare / "subagents.json").read_text())["maxConcurrent"] == 1
        first = run("1\n", GEKKO_MODEL="saved-model")
        assert "pi-subagents · skipped" in first and "schema · skipped" in first
        receipt = profile / ".gekko-profile"
        before = receipt.read_bytes(), receipt.stat().st_mtime_ns
        rejected = run("2\nn\nn\n")
        assert "pi-subagents · skipped" in rejected and "modealias · skipped" in rejected
        assert "saved-model" in (profile / "modealias.json").read_text()
        failed = run("2\ns\nn\n", code=1)
        assert "pi-subagents · error" in failed and "modealias · skipped" in failed
        settings = json.loads((profile / "settings.json").read_text())
        assert settings["packages"] == ["npm:unrelated"] and settings["theme"] == "vintage"
        assert (receipt.read_bytes(), receipt.stat().st_mtime_ns) == before
        wrapper = home / "python-wrapper"
        wrapper.write_text('#!/bin/sh\nif [ "$3" = database ]; then\n'
                           '  [ ! -e "$HOME/called" ] || exit 87\n  : > "$HOME/called"\nfi\n'
                           'exec "$FIXTURE_PYTHON" "$@"\n')
        wrapper.chmod(0o700)
        invalid = run("3\n", code=1, GEKKO_PYTHON=str(wrapper), GEKKO_PG_SOCKET="bad")
        assert (home / "called").exists() and "socket inválido" in invalid
        assert not (tree / "engagements").exists() and "canary-db" not in receipt.read_text()
        print("Instalador en terminal OK · sin servidor propio, Pi solo, cancelación, fallo parcial y repetición")


if __name__ == "__main__":
    if sys.argv[1:] == ["--pi"]:
        pi_test()
    elif sys.argv[1:] == ["--installer"]:
        installer_test()
    else:
        unittest.main()
