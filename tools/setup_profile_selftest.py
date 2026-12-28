"""Focused synthetic tests for setup_profile's journal protocol."""
from pathlib import Path
import json
import multiprocessing
import os
import shutil
import signal
import subprocess
import sys
import tempfile
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parent))
from setup_profile import EnvError, Profile, ProfileError, parse_env_files


class Cut(Exception): pass


class ProfileTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name)
        self.root.joinpath("a").write_bytes(b"old")
        self.root.joinpath("a").chmod(0o640)
        self.p = Profile(self.root, {"a", "b", "c"})

    def tearDown(self): self.tmp.cleanup()

    def test_cut_apply_then_recover_and_rollback(self):
        plan = self.p.plan({"a": b"new", "b": b"created", "c": None})
        def cut(phase, i):
            if phase == "replaced" and i == 0: raise Cut()
        with self.assertRaises(Cut): self.p.apply(plan, cut=cut)
        self.assertEqual(self.p.recover(), "complete")
        self.assertEqual((self.root / "a").read_bytes(), b"new")
        self.assertFalse((self.root / "c").exists())
        self.p.rollback()
        self.assertEqual((self.root / "a").read_bytes(), b"old")
        self.assertEqual((self.root / "a").stat().st_mode & 0o777, 0o640)
        self.assertFalse((self.root / "b").exists())

    def test_resume_rechecks_pi_only_for_pending_writes(self):
        source = Path(__file__).resolve().parents[1]
        tree = self.root / "copy"
        (tree / "tools").mkdir(parents=True)
        for name in ("setup.sh", "tools/setup_profile.py", "tools/setup_compat.py", "tools/setup-capabilities.json"):
            shutil.copyfile(source / name, tree / name)
        package = ".claude/tools/findings_pkg"
        shutil.copytree(source / package, tree / package, ignore=shutil.ignore_patterns("__pycache__"))
        profile = Profile(self.root, {"settings.json"})
        (self.root / "python3").symlink_to(sys.executable)
        (self.root / "dirname").symlink_to(shutil.which("dirname"))

        def setup(*args, code=0):
            env = dict.fromkeys(("HOME", "PATH", "PI_CODING_AGENT_DIR"), str(self.root))
            result = subprocess.run(["/bin/bash", tree / "setup.sh", *args], env=env, capture_output=True,
                                    text=True, timeout=15)
            self.assertEqual(result.returncode, code, result.stderr)
            return result

        decision = json.loads(setup("--compat-check").stdout)
        plan = profile.plan({"settings.json": b"{}"}, tree_id=str(tree), compatibility=decision)

        def interrupt(phase, index):
            if phase == "intent":
                raise Cut()

        with self.assertRaises(Cut):
            profile.apply(plan, cut=interrupt)
        operation = plan["operation_id"]
        journal = profile.meta.read_bytes()
        pi = self.root / "pi"
        pi.write_text("#!/bin/sh\necho 1.10.0\n")
        pi.chmod(0o700)
        failed = setup("--resume-profile", operation, code=1)
        self.assertIn("type -a pi", failed.stderr)
        self.assertEqual(profile.meta.read_bytes(), journal)
        self.assertFalse((self.root / "settings.json").exists())
        pi.write_text("#!/bin/sh\necho 1.12.0\n")
        setup("--resume-profile", operation)
        self.assertEqual((self.root / "settings.json").read_bytes(), b"{}")
        pi.unlink()
        self.assertEqual(json.loads(setup("--profile-status").stdout)["phase"], "done")
        setup("--recover-profile", operation)
        self.assertFalse((self.root / "settings.json").exists())

    def test_edit_after_durable_intent(self):
        for phase in ("intent", "rollback_intent"):
            for original in (True, False):
                with self.subTest(phase=phase, original=original), tempfile.TemporaryDirectory() as td:
                    target = Path(td) / "a"
                    if original:
                        target.write_bytes(b"original")
                    profile = Profile(td, {"a"})
                    plan = profile.plan({"a": b"updated"})

                    def edit(current, index):
                        if current == phase:
                            target.write_bytes(b"external")

                    if phase == "rollback_intent":
                        profile.apply(plan)
                    with self.assertRaisesRegex(ProfileError, "profile_conflict"):
                        if phase == "intent":
                            profile.apply(plan, cut=edit)
                        else:
                            profile.rollback(cut=edit)
                    with self.assertRaisesRegex(ProfileError, "profile_conflict"):
                        profile.recover()
                    self.assertEqual(target.read_bytes(), b"external")

    def test_external_edit_blocks_before_rollback_mutation(self):
        plan = self.p.plan({"a": b"new", "b": b"created"})
        self.p.apply(plan)
        (self.root / "a").write_bytes(b"other")
        with self.assertRaises(ProfileError): self.p.rollback()
        self.assertEqual((self.root / "b").read_bytes(), b"created")

    def test_stale_plan_and_old_generation_receipt(self):
        plan = self.p.plan({"a": b"new"})
        self.p.apply(plan)
        with self.assertRaises(ProfileError): self.p.apply(plan)
        self.p.rollback()
        second = self.p.plan({"a": b"old"})
        self.p.apply(second)
        with self.assertRaises(ProfileError): self.p.apply(plan)

    def test_cut_during_partial_reversal(self):
        names = {"a", "b", "c", "d", "e"}
        profile = Profile(self.root, names)
        plan = profile.plan({name: name.encode() for name in sorted(names)}, tree_id="tree-one")

        def apply_cut(phase, index):
            if phase == "replaced" and index == 1:
                raise Cut()

        def reverse_cut(phase, index):
            if phase == "rollback_replaced" and index == 1:
                raise Cut()

        with self.assertRaises(Cut):
            profile.apply(plan, cut=apply_cut)
        self.assertEqual(sorted(p.name for p in self.root.iterdir() if not p.name.startswith(".")), ["a", "b"])
        with self.assertRaises(Cut):
            profile.rollback(operation_id=plan["operation_id"], tree_id="tree-one", cut=reverse_cut)
        self.assertEqual(profile.recover(operation_id=plan["operation_id"], tree_id="tree-one"), "complete")
        self.assertEqual((self.root / "a").read_bytes(), b"old")
        self.assertTrue(all(not (self.root / name).exists() for name in names - {"a"}))

    def test_each_durable_cut_resumes(self):
        names = ["a", "b", "c", "d", "e"]
        steps = {
            "apply": ("published", "intent", "replaced", "advanced"),
            "rollback": ("rollback_published", "rollback_intent", "rollback_replaced", "rollback_advanced"),
        }
        original = {"a": (b"before", 0o640), "c": (b"removed", 0o600)}
        updated = {"a": (b"after", 0o640), "b": (b"new", 0o600), "d": (b"four", 0o600), "e": (b"five", 0o600)}

        for operation, phases in steps.items():
            for phase in phases:
                with self.subTest(phase=phase), tempfile.TemporaryDirectory() as td:
                    root = Path(td)
                    for name, (data, mode) in original.items():
                        (root / name).write_bytes(data)
                        (root / name).chmod(mode)
                    profile = Profile(root, names)
                    plan = profile.plan({name: updated[name][0] if name in updated else None for name in names})

                    def interrupt(current, index):
                        point = 0 if phase == "published" else 4 if phase == "rollback_published" else 1
                        if current == phase and index == point:
                            raise Cut()

                    if operation == "rollback":
                        profile.apply(plan)
                        with self.assertRaises(Cut):
                            profile.rollback(cut=interrupt)
                    else:
                        with self.assertRaises(Cut):
                            profile.apply(plan, cut=interrupt)
                    self.assertEqual(profile.recover(), "complete")
                    expected = original if operation == "rollback" else updated
                    actual = {name: ((root / name).read_bytes(), (root / name).stat().st_mode & 0o777)
                              for name in names if (root / name).exists()}
                    self.assertEqual(actual, expected)
                    self.assertEqual(profile._read_meta()["generation"], 2 if operation == "rollback" else 1)

    def test_sigkill_during_apply_and_rollback_preserves_preimages(self):
        names = ["a", "b", "c", "d", "e"]
        plan = Profile(self.root, names).plan({name: name.encode() for name in names}, tree_id="synthetic")
        ctx = multiprocessing.get_context("fork")

        def terminate_at(boundary):
            def cut(phase, index):
                if phase == boundary and index == 1:
                    os.kill(os.getpid(), signal.SIGKILL)
            return cut

        def use_profile(phase):
            profile = Profile(self.root, names)
            if phase == "apply":
                profile.apply(plan, cut=terminate_at("replaced"))
            else:
                profile.rollback(operation_id=plan["operation_id"], tree_id="synthetic",
                                 cut=terminate_at("rollback_replaced"))

        for phase in ("apply", "rollback"):
            process = ctx.Process(target=use_profile, args=(phase,))
            process.start()
            try:
                process.join(10)
                self.assertEqual(process.exitcode, -signal.SIGKILL)
            finally:
                if process.is_alive():
                    process.kill()
                    process.join()
        reopened = Profile(self.root, names)
        self.assertEqual(reopened.recover(operation_id=plan["operation_id"], tree_id="synthetic"), "complete")
        self.assertEqual((self.root / "a").read_bytes(), b"old")
        self.assertEqual((self.root / "a").stat().st_mode & 0o777, 0o640)
        self.assertTrue(all(not (self.root / name).exists() for name in names[1:]))

    def test_stale_rollback_with_same_bytes(self):
        first = self.p.plan({"a": b"next"}, tree_id="tree-one")
        self.p.apply(first)
        other = Profile(self.root, {"a", "b", "c"})
        other.apply(other.plan({"a": b"different"}, tree_id="tree-two"))
        other.apply(other.plan({"a": b"next"}, tree_id="tree-two"))
        with self.assertRaisesRegex(ProfileError, "stale_receipt"):
            self.p.rollback(operation_id=first["operation_id"], tree_id="tree-one")
        self.assertEqual((self.root / "a").read_bytes(), b"next")

    def test_absent_and_symlink_protection(self):
        p = self.p.plan({"b": b"x"}); self.p.apply(p); self.p.rollback()
        self.assertFalse((self.root / "b").exists())
        (self.root / "b").symlink_to(self.root / "a")
        with self.assertRaises(ProfileError): self.p.plan({"b": b"bad"})

class EndpointTests(unittest.TestCase):
    TOOL = str(Path(__file__).resolve().parent / "setup_profile.py")

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        base = Path(self.tmp.name)
        self.profile, self.state = base / "agent", base / "state"
        self.profile.mkdir(mode=0o700); self.state.mkdir(mode=0o700)
        self.cred, self.hitl = self.state / "env", self.state / "pi-hitl.env"
        self.models = self.profile / "models.json"
        self.models.write_text(json.dumps({"providers": {"provider": {
            "api": "openai-completions", "baseUrl": "http://127.0.0.1:9/v1",
            "apiKey": "${GEKKO_LLM_KEY}", "models": [{"id": "m0"}]}}}))
        self.cred.write_text("# creds\nGEKKO_LLM_URL=http://127.0.0.1:9/v1\nGEKKO_LLM_KEY=provider-token-1\n")
        self.cred.chmod(0o600)
        self.hitl.write_text("# hitl\nexport GEKKO_OVPN=/tmp/a.ovpn\n  GEKKO_OVPN_EXTRA=1\nGEKKO_OVPN=/tmp/b.ovpn\n")
        self.hitl.chmod(0o600)

    def tearDown(self): self.tmp.cleanup()

    def run_op(self, op, payload, code=0):
        result = subprocess.run([sys.executable, "-I", "-B", self.TOOL, op, str(self.profile), str(self.cred), str(self.hitl)],
                                input=json.dumps(payload), capture_output=True, text=True, timeout=30)
        self.assertEqual(result.returncode, code, result.stderr)
        return result

    def apply(self, **extra):
        payload = {"provider": "basalt", "baseUrl": "http://192.0.2.27:8081/v1",
                   "models": [{"id": "qwen3-32b", "name": "qwen3-32b"}]}
        payload.update(extra)
        return payload

    def providers(self): return json.loads(self.models.read_text())["providers"]

    def test_apply_preserves_provider_and_llm_env(self):
        r = self.run_op("endpoint-apply", self.apply(secret="test-token-alpha-1"))
        self.assertEqual(json.loads(r.stdout), {"ok": True, "provider": "basalt", "keyVar": "GEKKO_BASALT_KEY", "modelsCount": 1})
        self.assertNotIn("test-token-alpha-1", r.stdout + r.stderr)
        prov = self.providers()
        self.assertEqual(prov["basalt"]["apiKey"], "${GEKKO_BASALT_KEY}")
        self.assertEqual(prov["provider"]["apiKey"], "${GEKKO_LLM_KEY}")
        text = self.cred.read_text()
        self.assertTrue(text.startswith("# creds\nGEKKO_LLM_URL=http://127.0.0.1:9/v1\nGEKKO_LLM_KEY=provider-token-1\n"))
        self.assertIn("GEKKO_BASALT_KEY='test-token-alpha-1'", text)
        self.assertEqual(self.cred.stat().st_mode & 0o777, 0o600)
        values, _, _ = parse_env_files("", str(self.cred), str(self.cred), {})
        self.assertEqual(values["GEKKO_BASALT_KEY"], "test-token-alpha-1")

    def test_no_auth_writes_local(self):
        self.run_op("endpoint-apply", self.apply(noAuth=True, secret=None))
        self.assertIn("GEKKO_BASALT_KEY='local'", self.cred.read_text())
        self.assertEqual(self.providers()["basalt"]["apiKey"], "${GEKKO_BASALT_KEY}")

    def test_operation_pending_rejected(self):
        meta = self.profile / ".gekko-profile"
        meta.write_text(json.dumps({"generation": 1, "receipt": {"phase": "apply"}})); meta.chmod(0o600)
        before = self.models.read_bytes()
        r = self.run_op("endpoint-apply", self.apply(secret="test-token-alpha-1"), code=1)
        self.assertIn("operation_pending", r.stderr)
        self.assertEqual(self.models.read_bytes(), before)
        self.assertNotIn("basalt", self.cred.read_text().lower())

    def test_reserved_key_var_rejected(self):
        r = self.run_op("endpoint-apply", self.apply(keyVar="GEKKO_LLM_KEY", secret="test-token-alpha-1"), code=1)
        self.assertIn("reserved_key_var", r.stderr)
        self.run_op("endpoint-apply", self.apply(keyVar="GEKKO_OVPN_SOURCE"), code=1)
        self.assertNotIn("basalt", self.providers())

    def test_key_var_collision(self):
        self.run_op("endpoint-apply", self.apply(provider="foo_bar", secret="test-token-alpha-1"))
        r = self.run_op("endpoint-apply", self.apply(provider="foo-bar", secret="test-token-beta-2"), code=1)
        self.assertIn("key_var_collision foo_bar", r.stderr)
        self.assertNotIn("foo-bar", self.providers())
        self.assertNotIn("test-token-beta-2", self.cred.read_text())

    def test_defaults_subagent_and_special_chars_roundtrip(self):
        self.models.parent.joinpath("modealias.json").write_text(json.dumps({"aliases": [{"id": "other", "target": "x/y"}]}))
        for secret, expected in (("tok$1_2", "tok$1_2"), ("a`b'c", None), ("it's\\ok", "it's\\ok")):
            payload = self.apply(secret=secret, setDefault=True, defaultModel="qwen3-32b", setSubagent=True)
            if expected is None:
                self.run_op("endpoint-apply", payload, code=1); continue
            self.run_op("endpoint-apply", payload)
            values, _, _ = parse_env_files(str(self.hitl), str(self.cred), str(self.cred), {})
            self.assertEqual(values["GEKKO_BASALT_KEY"], expected)
            self.assertEqual((values["GEKKO_PROVIDER"], values["GEKKO_MODEL"]), ("basalt", "qwen3-32b"))
        aliases = json.loads((self.profile / "modealias.json").read_text())["aliases"]
        self.assertEqual([a["id"] for a in aliases], ["other", "sub-128k"])
        self.assertEqual(aliases[1]["model"], "qwen3-32b")
        self.assertEqual(self.hitl.read_text().count("GEKKO_PROVIDER="), 1)

    def test_select_sets_default_or_subagent_and_nothing_else(self):
        alias_path = self.profile / "modealias.json"
        alias_path.write_text(json.dumps({"aliases": [{"id": "sub-128k", "target": "provider/m0", "contextWindow": 262144, "maxTokens": 32768,
                                                       "enforceContextWindow": False, "reasoning": True, "input": ["text", "image"]}]}))
        model = {"id": "big-pro", "contextWindow": 200000, "maxTokens": 64000, "reasoning": False, "input": ["text"]}
        select = {"provider": "opencode", "select": True, "models": [model]}
        untouched = lambda: (self.models.read_bytes(), self.cred.read_bytes())
        before, alias_before = untouched(), alias_path.read_bytes()
        r = self.run_op("endpoint-apply", {**select, "setDefault": True, "defaultModel": "big-pro"})
        self.assertEqual(json.loads(r.stdout), {"ok": True, "provider": "opencode", "keyVar": None, "modelsCount": 1})
        values, _, _ = parse_env_files(str(self.hitl), str(self.cred), str(self.cred), {})
        self.assertEqual((values["GEKKO_PROVIDER"], values["GEKKO_MODEL"]), ("opencode", "big-pro"))
        self.assertEqual((untouched(), alias_path.read_bytes()), (before, alias_before))  # D-3: the default never moves the subagent alias
        hitl_before = self.hitl.read_bytes()
        self.run_op("endpoint-apply", {**select, "setSubagent": True})
        alias = json.loads(alias_path.read_text())["aliases"][0]
        self.assertEqual(alias, {"id": "sub-128k", "target": "opencode/big-pro", "provider": "opencode", "model": "big-pro", "contextWindow": 200000,
                                 "maxTokens": 64000, "enforceContextWindow": False, "reasoning": False, "input": ["text"]})
        self.assertEqual((untouched(), self.hitl.read_bytes()), (before, hitl_before))
        for bad in (select, {**select, "setDefault": True, "defaultModel": "other"}, {**select, "select": "yes", "setDefault": True, "defaultModel": "big-pro"},
                    {**select, "models": [{"id": "@cf/meta/llama"}], "setDefault": True, "defaultModel": "@cf/meta/llama"}):
            self.run_op("endpoint-apply", bad, code=1)
        self.assertEqual((untouched(), self.hitl.read_bytes()), (before, hitl_before))

    def test_kept_key_never_follows_a_new_url_unconfirmed(self):
        self.run_op("endpoint-apply", self.apply(secret="test-token-alpha-1"))
        moved = self.apply(baseUrl="http://203.0.113.9:8081/v1")
        before = (self.models.read_bytes(), self.cred.read_bytes())
        r = self.run_op("endpoint-apply", moved, code=1)
        self.assertIn("key_url_changed", r.stderr)
        self.assertEqual((self.models.read_bytes(), self.cred.read_bytes()), before)
        self.run_op("endpoint-apply", self.apply(baseUrl="http://192.0.2.27:8081/v1/"))  # the same URL keeps its key without asking
        for allowed in ({"keepKeyForNewUrl": True}, {"secret": "test-token-beta-2"}, {"noAuth": True}):
            self.run_op("endpoint-apply", self.apply(secret="test-token-alpha-1"))
            self.run_op("endpoint-apply", {**moved, **allowed})
            self.assertEqual(self.providers()["basalt"]["baseUrl"], "http://203.0.113.9:8081/v1")

    def test_new_provider_never_takes_a_name_pi_holds_a_login_for(self):
        auth = self.profile / "auth.json"
        login = json.dumps({"openai": {"type": "api_key", "key": "stored-login-demo"}})
        auth.write_text(login)
        before = (self.models.read_bytes(), self.cred.read_bytes())
        taken = self.apply(provider="openai", secret="test-token-alpha-1")
        r = self.run_op("endpoint-apply", taken, code=1)   # Pi would send the stored login key to this URL
        self.assertIn("login_name_taken", r.stderr)
        self.assertNotIn("stored-login-demo", r.stdout + r.stderr)
        for broken in ("{", "[]"):
            auth.write_text(broken)
            self.assertIn("auth_unreadable", self.run_op("endpoint-apply", taken, code=1).stderr)
        auth.unlink(); auth.symlink_to(self.models)
        self.assertIn("auth_unreadable", self.run_op("endpoint-apply", taken, code=1).stderr)
        self.assertEqual((self.models.read_bytes(), self.cred.read_bytes()), before)
        auth.unlink(); auth.write_text(login)
        self.run_op("endpoint-apply", self.apply(secret="test-token-alpha-1"))   # any other name stays free
        models = json.loads(self.models.read_text())
        models["providers"]["openai"] = dict(models["providers"]["basalt"], apiKey="${GEKKO_OPENAI_KEY}")
        self.models.write_text(json.dumps(models))
        self.run_op("endpoint-apply", taken)   # an own provider that already has the name keeps working

    def test_subagent_alias_never_promises_limits_pi_did_not_report(self):
        alias_path = self.profile / "modealias.json"
        select = {"provider": "opencode", "select": True, "setSubagent": True}
        r = self.run_op("endpoint-apply", {**select, "models": [{"id": "m2", "maxTokens": 4096}]}, code=1)
        self.assertIn("subagent_context_unknown", r.stderr)
        self.run_op("endpoint-apply", {**select, "models": [{"id": "m2", "contextWindow": 0}]}, code=1)
        self.assertFalse(alias_path.exists())
        for given, written in (({"contextWindow": 8000}, 8000), ({"contextWindow": 900000}, 16384), ({"contextWindow": 900000, "maxTokens": 1000000}, 900000)):
            self.run_op("endpoint-apply", {**select, "models": [{"id": "m2", **given}]})
            alias = json.loads(alias_path.read_text())["aliases"][0]
            self.assertEqual((alias["contextWindow"], alias["maxTokens"]), (given["contextWindow"], written))

    def test_remove_and_symlink_rejection(self):
        self.run_op("endpoint-apply", self.apply(secret="test-token-alpha-1", setDefault=True, defaultModel=self.apply()["models"][0]["id"]))
        self.assertIn("GEKKO_PROVIDER", self.hitl.read_text())
        self.run_op("endpoint-remove", {"provider": "basalt", "removeKey": True})
        self.assertNotIn("GEKKO_PROVIDER", self.hitl.read_text())
        self.assertNotIn("GEKKO_MODEL", self.hitl.read_text())
        self.assertEqual(list(self.providers()), ["provider"])
        self.assertNotIn("GEKKO_BASALT_KEY", self.cred.read_text())
        self.assertIn("GEKKO_LLM_KEY=provider-token-1", self.cred.read_text())
        self.assertIn("last_provider", self.run_op("endpoint-remove", {"provider": "provider"}, code=1).stderr)
        self.assertIn("provider_not_found", self.run_op("endpoint-remove", {"provider": "nada"}, code=1).stderr)
        real = self.profile / "real.json"
        real.write_bytes(self.models.read_bytes()); self.models.unlink(); self.models.symlink_to(real)
        self.assertIn("unsafe_destination", self.run_op("endpoint-apply", self.apply(), code=1).stderr)
        self.models.unlink(); real.rename(self.models)
        other = self.state / "other"; other.write_text(self.cred.read_text()); self.cred.unlink(); self.cred.symlink_to(other)
        self.assertIn("unsafe_destination", self.run_op("endpoint-apply", self.apply(secret="test-token-alpha-1"), code=1).stderr)

    def test_endpoint_apply_rejects_missing_secret_for_new_provider(self):
        before = self.models.read_bytes()
        r = self.run_op("endpoint-apply", self.apply(secret=None), code=1)
        self.assertIn("missing_secret", r.stderr)
        self.assertEqual(self.models.read_bytes(), before)
        self.assertNotIn("GEKKO_BASALT_KEY", self.cred.read_text())
        self.run_op("endpoint-apply", self.apply(secret=""), code=1)
        self.run_op("endpoint-apply", self.apply(secret="test-token-alpha-1"))
        self.run_op("endpoint-apply", self.apply(secret=None, noAuth=False))  # conservar clave existente
        self.assertIn("GEKKO_BASALT_KEY='test-token-alpha-1'", self.cred.read_text())

    def test_comment_hitl_ovpn_and_forbidden_source(self):
        r = self.run_op("comment-hitl-ovpn", {})
        self.assertEqual(json.loads(r.stdout), {"ok": True, "changed": True})
        self.assertEqual(self.hitl.read_text(),
                         "# hitl\n# export GEKKO_OVPN=/tmp/a.ovpn\n  GEKKO_OVPN_EXTRA=1\n# GEKKO_OVPN=/tmp/b.ovpn\n")
        self.assertEqual(self.hitl.stat().st_mode & 0o777, 0o600)
        self.assertEqual(json.loads(self.run_op("comment-hitl-ovpn", {}).stdout)["changed"], False)
        self.hitl.unlink()
        self.assertEqual(json.loads(self.run_op("comment-hitl-ovpn", {}).stdout), {"ok": True, "changed": False})
        self.assertFalse(self.hitl.exists())
        self.hitl.write_text("GEKKO_OVPN_SOURCE=/tmp/x.ovpn\n"); self.hitl.chmod(0o600)
        with self.assertRaises(EnvError):
            parse_env_files(str(self.hitl), "", str(self.cred), {})

    def test_doctor_does_not_require_an_own_server(self):
        def doctor():
            env = {"PATH": os.environ["PATH"], "HOME": self.tmp.name}   # no GEKKO_* inherited from the caller
            return subprocess.run([sys.executable, "-I", "-B", self.TOOL, "doctor", "1.12.0", str(Path(self.TOOL).parents[1]),
                                   str(self.profile), str(self.state / "absent.env"), "", str(self.cred)],
                                  env=env, capture_output=True, text=True, timeout=60).stdout
        own = doctor()   # saved URL and key: the own server is checked, and its alias is required
        self.assertIn("[OK] GEKKO_LLM_URL disponible y válida", own)
        self.assertIn("[FAIL] modealias.json contiene sub-128k", own)
        self.cred.unlink(); self.models.unlink()
        bare = doctor()  # nothing saved: no failure for the missing server, provider file or alias
        self.assertIn("[OK] sin servidor propio", bare)
        self.assertIn("[OK] models.json válido", bare)
        self.assertIn("[WARN] modealias.json sin sub-128k", bare)
        self.assertNotIn("GEKKO_LLM_", bare)


if __name__ == "__main__": unittest.main()
