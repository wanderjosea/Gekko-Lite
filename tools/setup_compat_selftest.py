import tempfile
import unittest
from pathlib import Path

from setup_compat import CASES, CompatibilityError, evaluate, fingerprint, make_evidence, recheck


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


if __name__ == "__main__": unittest.main()
