import os
import sys
import tempfile
import unittest
from pathlib import Path
import sys
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parent))
from setup_compat import CASES, CompatibilityError, candidate, evaluate, fingerprint, make_evidence, recheck

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / ".claude/tools"))
from findings_pkg import cut, io_safe, postgres


class CompatibilityTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory(); self.root = Path(self.tmp.name)
        (self.root / "a.py").write_text("pass\n")
        self.caps = {"backend":"postgresql", "row_read":1, "row_write":1, "schema":3, "history":1}
        self.marker = {"state":"ready", "installation_id":"opaque-install", "generation":"opaque-gen-1", "capabilities":self.caps}
        self.fp = fingerprint(self.root, ["a.py"])

    def tearDown(self): self.tmp.cleanup()

    def test_exact_fingerprint_and_matrix(self):
        self.assertEqual(evaluate(candidate_fingerprint=self.fp, candidate_capabilities=self.caps,
                                  installation=self.marker)["state"], "compatible")
        changed = dict(self.caps, schema=4)
        self.assertEqual(evaluate(candidate_fingerprint=self.fp, candidate_capabilities=changed,
                                  installation=self.marker)["state"], "incompatible")
        (self.root / "a.py").write_text("pass # changed\n")
        self.assertNotEqual(fingerprint(self.root, ["a.py"]), self.fp)

    def test_candidate_fingerprint_covers_installer_panel_and_served_assets(self):
        (self.root / "setup.sh").write_text("#!/bin/sh\n")
        for name in ("tools/setup_onboarding.py", "tools/setup-pi-lock.json",
                     "toolbox/panel/overlay.ts", ".claude/tools/findings_web_pkg/static/page.js"):
            with self.subTest(name=name):
                asset = self.root / name
                asset.parent.mkdir(parents=True, exist_ok=True)
                asset.write_text("a")
                before = candidate(self.root)[0]
                asset.write_text("b")
                self.assertNotEqual(candidate(self.root)[0], before)

    def test_old_revision_requires_exact_confirmed_evidence(self):
        base = dict(candidate_fingerprint=self.fp, candidate_capabilities=None, installation=self.marker)
        self.assertEqual(evaluate(**base)["state"], "unverified")
        evidence = make_evidence(code_fingerprint=self.fp, capabilities=self.caps,
                                 test_ids=CASES, result="pass", operator_confirmed=True,
                                 installation_id="opaque-install", generation="opaque-gen-1")
        self.assertEqual(evaluate(**base, evidence_records=[evidence])["state"], "compatible")
        self.assertEqual(evaluate(**base, evidence_records=[dict(evidence, fingerprint="0" * 64)])["state"], "unverified")

        self.assertEqual(evaluate(**base, evidence_records=[dict(evidence, generation="old")])["state"], "unverified")
        self.assertEqual(evaluate(**base, evidence_records=[dict(evidence, tests=["synthetic:active-backend"])])["state"], "unverified")
        self.assertEqual(evaluate(**base, evidence_records=[evidence, dict(evidence, result="fail")])["state"], "incompatible")

    def test_stale_generation_and_pending_marker(self):
        decision = evaluate(candidate_fingerprint=self.fp, candidate_capabilities=self.caps, installation=self.marker)
        changed = dict(self.marker, generation="opaque-gen-2")
        self.assertEqual(recheck(decision, changed)["reason"], "generation_changed")
        self.assertEqual(evaluate(candidate_fingerprint=self.fp, candidate_capabilities=self.caps,
                                  installation=dict(self.marker, state="pending"))["state"], "unverified")

        self.assertEqual(recheck(decision, self.marker, "0" * 64)["reason"], "candidate_changed")

    def test_paths_are_allowlisted_inputs(self):
        with self.assertRaises(CompatibilityError):
            fingerprint(self.root, ["../outside"])
        (self.root / "alias").symlink_to(self.root, target_is_directory=True)
        with self.assertRaises(OSError):
            fingerprint(self.root, ["alias/a.py"])

    def test_initial_generation_requires_verified_installation(self):
        for point in ("before_marker", "after_marker", "before_ready"):
            with self.subTest(point=point), tempfile.TemporaryDirectory() as td, \
                    mock.patch.dict(os.environ, {"GEKKO_PG_SOCKET": td}, clear=True), \
                    mock.patch.object(postgres, "provision"), mock.patch.object(postgres.Store, "check") as check:
                root = Path(td)
                write = cut._write_state

                def stop(path, obj):
                    marker = path.name == "findings-installation.json"
                    if (point == "before_marker" and marker) or (point == "before_ready" and obj.get("state") == "ready"):
                        raise InterruptedError
                    write(path, obj)
                    if point == "after_marker" and marker:
                        raise InterruptedError

                with mock.patch.object(cut, "_write_state", side_effect=stop), self.assertRaises(InterruptedError):
                    cut.init(root)
                self.assertEqual(cut.compatibility_metadata(root), {"state": "pending"})
                with mock.patch.dict(os.environ, {"GEKKO_PG_DB": "other"}), self.assertRaises(io_safe.Refusal):
                    cut.init(root)
                check.side_effect = postgres.StoreError("permission")
                with self.assertRaisesRegex(postgres.StoreError, "permission"):
                    cut.init(root)
                self.assertEqual(cut.compatibility_metadata(root), {"state": "pending"})
                check.side_effect = None
                cut.init(root)
                self.assertEqual(cut.compatibility_metadata(root)["capabilities"], self.caps)
                self.assertFalse((root / "engagements").exists())

    def test_ambiguous_marker_or_cut_cannot_be_repaired_by_init(self):
        with mock.patch.dict(os.environ, {"GEKKO_PG_SOCKET": str(self.root)}, clear=True), \
                mock.patch.object(postgres, "provision") as provision, mock.patch.object(postgres.Store, "check"):
            cut.init(self.root)
            provision.reset_mock()
            generation = self.root / cut.STATE / "findings-generation.json"
            generation.unlink(missing_ok=True)
            for pending in (None, {"state": "pending", "cut": "a" * 32}):
                if pending:
                    cut._write_state(generation, pending)
                with self.assertRaises(io_safe.Refusal):
                    cut.init(self.root)
                self.assertEqual(cut.compatibility_metadata(self.root), {"state": "pending"})
            provision.assert_not_called()


if __name__ == "__main__": unittest.main()
