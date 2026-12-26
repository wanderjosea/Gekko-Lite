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

from setup_profile import Profile, ProfileError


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


if __name__ == "__main__": unittest.main()
