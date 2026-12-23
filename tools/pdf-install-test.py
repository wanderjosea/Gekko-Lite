"""I1 offline checks. Only synthetic files and a scripted Popen double."""
import hashlib
import io
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch

sys.dont_write_bytecode = True
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "toolbox/pdf"))
import install as i1

pdf = i1.pdf
OCI = b"synthetic OCI bytes"
IMAGE = "sha256:" + "1" * 64
DIGEST = "sha256:" + "2" * 64
NAME = "gekko-pdf-" + "a" * 32
CID = "b" * 64
PENDING = b"P" + b"a" * 32 + b"\n"
INFO = ("info", "--format", "json")
EXISTS = ("image", "exists", IMAGE)
IMAGE_CHECK = (("image", "inspect", IMAGE), [{"Id": IMAGE, "Digest": DIGEST}])
LIST = ("ps", "--all", "--no-trunc", "--filter", "name=^gekko-pdf-", "--format", "json")
INSPECT = ("container", "inspect", NAME)
ROW = {"Names": [NAME], "Id": CID, "State": "exited"}
STATE = {"Status": "exited", "Running": False, "Paused": False, "Restarting": False, "Pid": 0}
DETAIL = {"Id": CID, "Name": NAME, "Image": IMAGE, "ImageDigest": DIGEST, "State": STATE}
RESIDUAL = [(LIST, [ROW]), (INSPECT, [DETAIL])]
REMOVE = (("rm", NAME), CID)
EMPTY = (LIST, [])
STOPPED = "DETENIDOS"


class InstallerTests(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(tempfile.TemporaryDirectory(prefix="pdf-i1-")))
        self.lock = self.root / "gekko-pdf.lock"
        self.archive = self.root / ".pdf-release/render.oci.tar"
        self.archive.parent.mkdir(0o700)
        self.archive.write_bytes(OCI)
        self.archive.chmod(0o600)
        graph, run = self.root / "graph", self.root / "run"
        graph.mkdir(0o700)
        run.mkdir(0o700)
        self.info = {"host": {"security": {"rootless": True, "seccompEnabled": True}, "cgroupVersion": "v2",
                              "cgroupManager": "systemd",
                              "idMappings": {name: [{"container_id": 0, "host_id": uid, "size": 1},
                                                    {"container_id": 1, "host_id": 100000, "size": 65536}]
                                             for name, uid in (("uidmap", os.geteuid()), ("gidmap", os.getegid()))},
                              "cgroupControllers": ["cpu", "memory", "pids"]},
                     "store": {"graphRoot": str(graph), "runRoot": str(run)}}
        self.store = (INFO, self.info)
        release = SimpleNamespace(IMAGE_ID=IMAGE, IMAGE_DIGEST=DIGEST, BUDGET=i1.release.BUDGET,
                                  TOTAL_SECONDS=i1.release.TOTAL_SECONDS, ARCHIVE_SIZE=len(OCI),
                                  ARCHIVE_SHA256=hashlib.sha256(OCI).hexdigest(),
                                  runtime_paths=lambda: (graph, run))
        self.enterContext(patch.multiple(i1, release=release, ARCHIVE=self.archive, ROOT=self.root))
        self.bin = self.root / "synthetic-cli"
        self.bin.write_bytes(b"fake")
        self.bin.chmod(0o700)
        (self.root / "containers.conf").write_bytes(b"fake")
        self.fips = self.root / "fips"
        self.fips.write_bytes(b"0\n")
        pin = hashlib.sha256(b"fake").hexdigest()
        self.enterContext(patch.multiple(
            pdf, runtime_dir=lambda uid: self.root, CONFIG_HOME=self.root, CONFIG_SHA256=pin,
            PODMAN=str(self.bin), PODMAN_OWNER=os.geteuid(), PODMAN_SHA256=pin, FIPS_PATH=self.fips,
            KALI_PODMAN_SHA256=pin, kali_amd64=lambda: False,
            pwd=SimpleNamespace(getpwuid=lambda uid: SimpleNamespace(pw_dir=str(self.root)))))
        self.processes = self.enterContext(patch.object(subprocess, "Popen", side_effect=self.spawn))
        self.confirmed = [self.store, *RESIDUAL, self.store, IMAGE_CHECK]
        self.steps = []

    def spawn(self, argv, *, executable, pass_fds, env, cwd, shell, stdin, stdout, stderr):
        with self.assertRaises(pdf.TurnBusy), pdf.turn():
            self.fail("CLI called outside the turn")
        expected, result = self.steps.pop(0)
        policy = self.root / "gekko-pdf-policy/empty"
        self.assertEqual(argv, (str(self.bin), f"--default-mounts-file={policy}", *expected))
        (fd,) = pass_fds
        self.assertTrue(os.path.samestat(os.fstat(fd), self.bin.stat()))
        self.assertEqual(executable, f"/proc/self/fd/{fd}")
        self.assertEqual(env, {"PATH": "/usr/bin:/bin", "LC_ALL": "C", "HOME": str(self.root),
                               "XDG_RUNTIME_DIR": str(self.root), "XDG_CONFIG_HOME": str(self.root),
                               "CONTAINERS_CONF": str(self.root / "containers.conf")})
        self.assertEqual((cwd, shell, stdout, stderr), ("/", False, subprocess.PIPE, subprocess.DEVNULL))
        if expected == ("load",):
            self.archive.write_bytes(b"changed after verification")
            with self.assertRaises(PermissionError):
                os.pwrite(stdin, b"x", 0)
            self.assertEqual(os.read(stdin, 4096), OCI)
        else:
            self.assertEqual(stdin, subprocess.DEVNULL)
        if callable(result):
            result = result()
        reader, writer = os.pipe()
        with os.fdopen(writer, "wb") as stream:
            stream.write(json.dumps(result).encode())
        rc = result if expected == EXISTS else int(result is None)
        return SimpleNamespace(stdin=None, stdout=os.fdopen(reader, "rb"), wait=lambda timeout: rc)

    def invoke(self, action, rc, steps=(), answers=(), tty=True):
        self.processes.reset_mock()
        self.steps = list(steps)
        console = io.StringIO()
        console.isatty = lambda: tty
        with patch.multiple(sys, stdin=console, stdout=console, stderr=console), \
                patch("builtins.input", side_effect=answers) as prompt:
            self.assertEqual(i1.main([action] if isinstance(action, str) else action), rc, console.getvalue())
            self.assertEqual(prompt.call_count, 1 if callable(answers) else len(answers))
        self.assertEqual(self.steps, [])
        self.assertEqual(self.processes.call_count, len(steps))
        return console.getvalue()

    def mark(self, record=PENDING):
        pdf.provision_policy()
        self.lock.write_bytes(record)
        self.lock.chmod(0o600)

    def test_reject_untrusted_archive_before_cli(self):
        self.archive.parent.chmod(0o770)
        self.invoke("install", 1)
        self.archive.parent.chmod(0o700)
        self.archive.write_bytes(b"other")
        self.invoke("install", 1)
        target = self.archive.rename(self.root / "other")
        target.write_bytes(OCI)
        self.archive.symlink_to(target)
        self.invoke("install", 1)

    def test_install_provisions_and_loads_only_verified_bytes(self):
        self.invoke("install", 0, [self.store, (("load",), IMAGE), self.store, IMAGE_CHECK])
        pdf.check_policy(os.geteuid())

    def test_setup_offline_consent_before_packages(self):
        self.bin.unlink()
        self.archive.unlink()
        with patch.object(subprocess, "run", side_effect=AssertionError("unexpected package manager")), \
                patch.object(pdf, "kali_amd64", return_value=True):
            self.invoke("setup", 1, tty=False)
            for answer in ("", "n", EOFError()):
                self.invoke("setup", 0, answers=[answer])
            self.invoke("setup", 0, answers=["s", ""])
            other = self.root / "external.tar"
            other.write_bytes(b"x" * len(OCI))
            self.invoke(["setup", str(other)], 1, answers=["s"])
            other.write_bytes(OCI)
            link = self.root / "link.tar"
            link.symlink_to(other)
            self.invoke(["setup", str(link)], 1, answers=["s"])
            self.fips.write_bytes(b"1\n")
            self.invoke(["setup", str(other)], 1, answers=["s"])
        self.assertFalse(self.lock.exists())

    def test_setup_initial_store_and_repeat(self):
        (self.root / "render.oci.tar").write_bytes(OCI)
        self.archive.unlink()
        self.bin.unlink()
        graph, _ = i1.release.runtime_paths()
        graph.rmdir()
        def apt(argv, **kwargs):
            self.assertEqual(argv[:3], ["/usr/bin/sudo", "--", "/usr/bin/apt-get"])
            self.assertNotIn(str(self.root), str(argv))
            self.assertTrue(kwargs["check"])
            if "install" in argv:
                self.assertIn("podman=5.8.10+ds1-1", argv)
                self.assertIn("--no-remove", argv)
                self.bin.write_bytes(b"fake")
                self.bin.chmod(0o700)
        def create_store():
            graph.mkdir(0o700)
            return self.info
        with patch.object(subprocess, "run", side_effect=apt) as packages, \
                patch.object(pdf, "kali_amd64", return_value=True), patch.object(pdf, "run_pdf") as smoke:
            steps = [(INFO, create_store), (EXISTS, 1), EMPTY, (("load",), IMAGE)]
            self.invoke("setup", 0, steps, ["sí"])
            self.assertEqual(packages.call_count, 2)
            self.assertIn(b"<nav>", smoke.call_args.args[2])
            (self.root / "render.oci.tar").unlink()
            self.invoke("setup", 0, [self.store, (EXISTS, 0)], ["s"])
            self.assertEqual((packages.call_count, smoke.call_count), (2, 2))
            smoke.side_effect = pdf.LimitsFailed
            self.assertIn("Exportar PDF", self.invoke("setup", 1, [self.store, (EXISTS, 0)], ["s"]))

    def test_offer_skips_noninteractive_or_missing_package(self):
        self.assertEqual(self.invoke("offer", 0, tty=False), "")
        self.archive.unlink()
        self.assertEqual(self.invoke("offer", 0), "")
        self.assertFalse(self.lock.exists())

    def test_offer_distinguishes_present_absent_and_failure(self):
        with patch.object(i1, "verified_archive", side_effect=AssertionError("unexpected OCI copy")):
            self.assertEqual(self.invoke("offer", 0, [self.store, (EXISTS, 0)]), "")
            self.invoke("offer", 1, [self.store, (EXISTS, 125)])
            for reply in ("", "n", "sin confirmar", EOFError()):
                self.assertNotIn("verificada", self.invoke("offer", 0, [self.store, (EXISTS, 1)], [reply]))

    def test_offer_accepts_outside_lock_then_rechecks_and_installs_once(self):
        missing = [self.store, (EXISTS, 1)]

        def answer():
            with pdf.turn():  # waiting for the operator must not block an existing report
                return " Sí "

        steps = [*missing, *missing, EMPTY, (("load",), IMAGE), self.store, IMAGE_CHECK]
        output = self.invoke("offer", 0, steps, answer)
        self.assertIn("[s/N]", output)
        self.assertIn("verificada", output)
        self.assertEqual(self.invoke("offer", 0, [self.store, (EXISTS, 0)]), "")

    def test_offer_refuses_pending_busy_and_residual_or_concurrent_install(self):
        missing = [self.store, (EXISTS, 1)]
        with pdf.turn():
            self.invoke("offer", 1)
        with patch.object(i1, "verified_archive", side_effect=AssertionError("unnecessary OCI copy")):
            output = self.invoke("offer", 0, [*missing, self.store, (EXISTS, 0)], ["s"])
            self.assertNotIn("verificada", output)
            self.invoke("offer", 1, [*missing, *missing, (LIST, [ROW])], ["s"])
        self.mark()
        self.invoke("offer", 1)
        self.assertEqual(self.lock.read_bytes(), PENDING)

    def test_no_load_before_preflight(self):
        with patch.object(pdf, "kali_amd64", return_value=True):
            for key, value in (("security", {"rootless": True, "seccompEnabled": False}),
                               ("security", {"rootless": True}), ("cgroupManager", "cgroupfs")):
                with patch.dict(self.info["host"], {key: value}):
                    self.invoke("install", 1, [self.store])
            maps = self.info["host"]["idMappings"]
            for key in ("uidmap", "gidmap"):
                with patch.dict(maps[key][1], size=10000):
                    self.invoke("install", 1, [self.store])
        for key, value in (("security", {"rootless": False}), ("cgroupVersion", "v1"),
                           ("cgroupControllers", ["cpu", "memory"])):
            with patch.dict(self.info["host"], {key: value}):
                self.invoke("install", 1, [self.store])
        with patch.dict(self.info["store"], runRoot="/wrong"):
            self.invoke("install", 1, [self.store])
        self.fips.write_bytes(b"1\n")
        self.invoke("install", 1)

    def test_missing_store_is_not_initialized(self):
        graph, _ = i1.release.runtime_paths()
        graph.rmdir()
        self.invoke("install", 1)
        self.assertFalse(graph.exists())

    def test_runtime_store_can_be_recreated_by_info_after_logout(self):
        _, run = i1.release.runtime_paths()
        run.rmdir()
        self.invoke("install", 1, [(INFO, self.info)])
        def recreate():
            run.mkdir(0o700)
            return self.info
        self.invoke("install", 0, [(INFO, recreate), (("load",), IMAGE), self.store, IMAGE_CHECK])

    def test_failed_load_or_wrong_post_load_identity(self):
        self.invoke("install", 1, [self.store, (("load",), None)])
        for key in ("Id", "Digest"):
            self.archive.write_bytes(OCI)
            wrong = {"Id": IMAGE, "Digest": DIGEST, key: "sha256:" + "f" * 64}
            self.invoke("install", 1, [self.store, (("load",), IMAGE), self.store,
                                      (("image", "inspect", IMAGE), [wrong])])

    def test_install_never_recovers_or_rewrites_pending(self):
        self.mark()
        self.invoke("install", 1)
        self.assertEqual(self.lock.read_bytes(), PENDING)

    def test_explicit_exclusive_recovery(self):
        self.mark()
        self.invoke("recover", 1, tty=False)
        self.invoke("recover", 1, answers=[""])
        with pdf.turn():
            self.invoke("recover", 1, answers=[STOPPED])
        self.invoke("recover", 1, [self.store, *RESIDUAL], [STOPPED, "other"])
        self.invoke("recover", 1, [self.store, EMPTY], [STOPPED, ""])
        self.assertEqual(self.lock.read_bytes(), PENDING)
        self.invoke("recover", 0, [self.store, EMPTY, self.store, EMPTY], [STOPPED, "LIBERAR"])
        self.assertFalse(self.lock.exists())

    def test_manual_name_from_listing_only(self):
        for marker in (PENDING, pdf.FREE_RECORD, b"truncated"):
            self.mark(marker)
            self.invoke("recover", 0, [*self.confirmed, *RESIDUAL, REMOVE, EMPTY, self.store, EMPTY],
                        [STOPPED, NAME, "LIBERAR"])
            self.assertFalse(self.lock.exists())

    def test_mismatch_multiple_malformed_and_transitional(self):
        self.mark()
        for rows in ([dict(ROW, Names=["gekko-pdf-" + "f" * 32])], [ROW, ROW],
                     [dict(ROW, Names=[NAME + "-other"])], [dict(ROW, State="created")]):
            self.invoke("recover", 1, [self.store, (LIST, rows)], [STOPPED])
            self.assertEqual(self.lock.read_bytes(), PENDING)

    def test_ownership_and_active_race(self):
        self.mark(b"bad")
        for change in ({"Id": "f" * 64}, {"Name": NAME + "0"}, {"Image": DIGEST},
                       {"ImageDigest": IMAGE}, {"State": dict(STATE, Status="running", Running=True)},
                       {"State": dict(STATE, Pid=1)}, {"State": dict(STATE, Dead=True)}):
            self.invoke("recover", 1, [*self.confirmed, (LIST, [ROW]),
                                       (INSPECT, [DETAIL | change])], [STOPPED, NAME])
            self.assertEqual(self.lock.read_bytes(), b"bad")

    def test_id_replaced_between_two_consistent_inspections(self):
        self.mark()
        replacement = "e" * 64
        self.invoke("recover", 1, [*self.confirmed, (LIST, [dict(ROW, Id=replacement)]),
                                   (INSPECT, [dict(DETAIL, Id=replacement)])], [STOPPED, NAME])
        self.assertEqual(self.lock.read_bytes(), PENDING)

    def test_failed_removal_or_absence_keeps_lock(self):
        self.mark()
        for tail in ([(("rm", NAME), None)], [REMOVE, (LIST, [ROW])], [REMOVE, (LIST, None)]):
            self.invoke("recover", 1, [*self.confirmed, *RESIDUAL, *tail], [STOPPED, NAME])
            self.assertEqual(self.lock.read_bytes(), PENDING)

    def test_replaced_lock_blocks_both_removals(self):
        for before_rm in (True, False):
            self.mark()
            old = self.root / f"original-{before_rm}"

            def replace():
                self.lock.rename(old)
                self.mark(pdf.FREE_RECORD)
                return [DETAIL] if before_rm else []

            if before_rm:
                self.invoke("recover", 1, [*self.confirmed, (LIST, [ROW]), (INSPECT, replace)],
                            [STOPPED, NAME])
            else:
                self.invoke("recover", 1, [self.store, EMPTY, self.store, (LIST, replace)],
                            [STOPPED, "LIBERAR"])
            self.assertEqual(self.lock.read_bytes(), pdf.FREE_RECORD)
            self.assertEqual(old.read_bytes(), PENDING)

    def test_automatic_recovery_still_requires_pending_and_proof_of_exit(self):
        for record in (b"bad", pdf.FREE_RECORD, PENDING):
            self.mark(record)
            self.steps = [] if record == b"bad" else [self.store, IMAGE_CHECK, *RESIDUAL]
            with pdf.turn() as (fd, created), self.assertRaises(pdf.ManualRecovery):
                pdf.attest_turn(fd, created, IMAGE, DIGEST, *i1.release.runtime_paths(),
                                deadline=i1.deadline())
            self.assertEqual(self.steps, [])
            self.assertEqual(self.lock.read_bytes(), record)


if __name__ == "__main__":
    if sys.argv[1:] not in ([], ["selftest"]):
        sys.exit("Usage: pdf-install-test.py [selftest]")
    suite = unittest.defaultTestLoader.loadTestsFromTestCase(InstallerTests)
    result = unittest.TextTestRunner().run(suite)
    if not result.wasSuccessful() or not result.testsRun:
        sys.exit(1)
    print(f"ok REQ-RPT-110 I1 ({result.testsRun} synthetic tests)")
