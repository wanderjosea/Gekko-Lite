#!/usr/bin/env python3
"""Test-only process-boundary double for spec 066 (C1-v1-r2 -> W1/W5/W8).

Never imported by production code and never packaged into the PDF image.
Installs in-process before findings_web.main() (for W) or inside WS selftest,
intercepts subprocess.Popen and os.execv, isolates the per-UID runtime base,
records every attempt before deciding, and writes persistent harness failures
even if the server catches the raised exception.
"""
from __future__ import annotations

import base64
import contextlib
import fcntl
from types import SimpleNamespace
from unittest.mock import patch
import hashlib
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import tempfile
import threading
import time
from typing import Any

C1_MANIFEST_SHA256 = "bf727f798f804a50d6214f5db533a4c087fd187cfb75d0657fce4d27c61da47c"
C1_DOUBLE_F_SHA256 = "b6bd4752561e2505f1701244188993c479f359b9b441b416b014fe780fce90f4"

C1_SAMPLES: dict[str, tuple[bytes, str]] = {
    "input.html": (
        b'<!doctype html><html lang="es"><p>Solo datos sinteticos</p></html>',
        "e33767da1047613745a9c715c2a5a7ca872caf828e44d5de9c72953ec75b5448",
    ),
    "input-rejected.txt": (
        b"incompatible",
        "62a8b13dcc5471418358086b4a60ef38dd3c269976f5e8339c77e3afdb1a324a",
    ),
    "output-shape.pdf": (
        b"%PDF-1.7\n%%EOF\n",
        "1e7313ace78f0fb481a486939b4885902663102818090805515553d84e0bbfd3",
    ),
    "output-truncated.txt": (
        b"%PDF-1.7\n",
        "0716f9264c9fe19f5d7455276107f3ddcc1d3497f63d60689a73558ae8a1bf5e",
    ),
    "turn-free.txt": (
        b"L" + b"0" * 32 + b"\n",
        "a3acb1ed82bfda03aa97a00a2117d9fd976a8d59668305d41451452043d418e9",
    ),
    "turn-pending.txt": (
        b"P" + b"a" * 32 + b"\n",
        "545478d3118201a9f8ba28899ad291d12c28225357d8c617aeb820e8544b2b54",
    ),
}

EXPECTED_ENV_KEYS = frozenset({
    "PATH", "HOME", "XDG_RUNTIME_DIR", "CONTAINERS_CONF", "LC_ALL", "XDG_CONFIG_HOME",
})
PDF_NAME_RE = re.compile(r"^gekko-pdf-([0-9a-f]{32})$")
QUERY_VERBS = frozenset({"info", "image", "ps", "container"})
CLEANUP_VERBS = frozenset({"rm", "kill"})


class UnexpectedProcessError(RuntimeError):
    """Raised when an unexpected process creation or forbidden runtime access occurs."""


@contextlib.contextmanager
def forbid_host_pdf():
    """WS must fail on a missing double, even if the request catches the exception."""
    from findings_web_pkg import pdf
    attempts = []

    def denied(*args, **kwargs):
        attempts.append("PDF runtime without a test double")
        raise UnexpectedProcessError(attempts[-1])

    with patch.multiple(pdf, runtime_dir=denied, verified_podman=denied):
        try:
            yield
        finally:
            if attempts:
                raise AssertionError(attempts)


class FakePdfProcess:
    """Pipe-backed fake Popen handle compatible with select-based transfer and finish_run."""

    def __init__(
        self,
        args: list[str],
        *,
        body: bytes = b"",
        rc: int = 0,
        stall: float = 0.0,
        stdin_enabled: bool = False,
        on_stdin: Any = None,
    ) -> None:
        self.args = list(args)
        self.pid = os.getpid()
        self._body = body
        self._rc = rc
        self._stall = stall
        self._on_stdin = on_stdin
        self._done = threading.Event()
        self._killed = threading.Event()
        self.returncode: int | None = None

        out_r, out_w = os.pipe()
        os.set_inheritable(out_r, False)
        os.set_inheritable(out_w, False)
        self.stdout = os.fdopen(out_r, "rb", buffering=0)
        self._out_w = os.fdopen(out_w, "wb", buffering=0)
        self.stderr = None

        if stdin_enabled:
            in_r, in_w = os.pipe()
            os.set_inheritable(in_r, False)
            os.set_inheritable(in_w, False)
            self.stdin = os.fdopen(in_w, "wb", buffering=0)
            self._in_r = os.fdopen(in_r, "rb", buffering=0)
        else:
            self.stdin = None
            self._in_r = None

        self._worker = threading.Thread(target=self._run, daemon=True)
        self._worker.start()

    def _run(self) -> None:
        collected = b""
        try:
            if self._in_r is not None:
                chunks: list[bytes] = []
                while not self._killed.is_set():
                    chunk = self._in_r.read(65536)
                    if not chunk:
                        break
                    chunks.append(chunk)
                collected = b"".join(chunks)
                if self._on_stdin is not None:
                    self._on_stdin(collected)
            if self._body and not self._killed.is_set():
                try:
                    self._out_w.write(self._body)
                    self._out_w.flush()
                except BrokenPipeError:
                    pass
            if self._stall > 0 and not self._killed.is_set():
                self._killed.wait(timeout=self._stall)
        finally:
            for stream in (self._in_r, self._out_w):
                if stream is not None:
                    try:
                        stream.close()
                    except OSError:
                        pass
            self.returncode = -9 if self._killed.is_set() else self._rc
            self._done.set()

    def poll(self) -> int | None:
        return self.returncode

    def wait(self, timeout: float | None = None) -> int:
        if not self._done.wait(timeout=timeout):
            raise subprocess.TimeoutExpired(self.args, timeout or 0)
        assert self.returncode is not None
        return self.returncode

    def communicate(self, input: bytes | None = None, timeout: float | None = None) -> tuple[bytes, None]:
        if input is not None and self.stdin is not None:
            try:
                self.stdin.write(input)
            except BrokenPipeError:
                pass
            try:
                self.stdin.close()
            except OSError:
                pass
        elif self.stdin is not None:
            try:
                self.stdin.close()
            except OSError:
                pass
        deadline = None if timeout is None else time.monotonic() + timeout
        data = self.stdout.read()
        remaining = None if deadline is None else max(0.0, deadline - time.monotonic())
        self.wait(timeout=remaining)
        return data, None

    def kill(self) -> None:
        self._killed.set()
        for stream in (self.stdin, self._in_r, self._out_w):
            if stream is not None:
                try:
                    stream.close()
                except OSError:
                    pass

    def terminate(self) -> None:
        self.kill()

    def __enter__(self) -> "FakePdfProcess":
        return self

    def __exit__(self, *_exc: object) -> None:
        for stream in (self.stdin, self.stdout):
            if stream is not None:
                try:
                    stream.close()
                except OSError:
                    pass
        if self.returncode is None:
            self.kill()
            self.wait(timeout=2)


def verify_c1_samples() -> bool:
    """Confirm every C1-v1-r2 synthetic sample matches its pinned SHA-256."""
    for name, (data, expected) in C1_SAMPLES.items():
        if hashlib.sha256(data).hexdigest() != expected:
            raise AssertionError(f"C1 sample digest mismatch: {name}")
    return True


def _valid_pdf_name(name: str) -> bool:
    m = PDF_NAME_RE.match(name)
    return bool(m and m.group(1) != "0" * 32)


class PdfTestDouble:
    """Process-boundary double installed in WS and W before serving."""

    def __init__(
        self,
        state_dir: Path,
        *,
        runtime_root: Path | None = None,
        responses: list[dict[str, Any]] | None = None,
        successor: tuple[str, list[str], list[str]] | None = None,
        synthetic_roots: list[Path] | None = None,
    ) -> None:
        self.state_dir = Path(state_dir)
        self.state_dir.mkdir(parents=True, exist_ok=True)
        os.chmod(self.state_dir, 0o700)
        self.runtime_root = Path(runtime_root) if runtime_root else (self.state_dir / "runtime")
        self.runtime_root.mkdir(parents=True, exist_ok=True)
        os.chmod(self.runtime_root, 0o700)
        self.seal_path = self.state_dir / "installed.seal"
        self.events_path = self.state_dir / "events.jsonl"
        self.failures_path = self.state_dir / "failures.jsonl"
        self.responses = list(responses or [])
        self.successor = successor
        self._scope = contextlib.ExitStack()
        self.runtime_present = False
        self._lock = threading.Lock()
        self._installed = False
        self._orig_popen: Any = None
        self._orig_execv: Any = None
        # Raíces sintéticas declaradas por el arnés: fuera de ellas el entorno del `run` es inesperado y no se registran sus valores.
        self.synthetic_roots = tuple(Path(r).resolve(strict=False) for r in (synthetic_roots or [])) + (self.state_dir.resolve(), self.runtime_root.resolve())
        self._real_uid = os.geteuid()
        self._real_runtime = Path(f"/run/user/{self._real_uid}")

    @property
    def policy_path(self) -> Path:
        return self.runtime_root / "gekko-pdf-policy" / "empty"

    def _append_jsonl(self, path: Path, row: dict[str, Any]) -> None:
        line = json.dumps(row, ensure_ascii=False, sort_keys=True) + "\n"
        with self._lock:
            with path.open("a", encoding="utf-8") as fh:
                fh.write(line)
                fh.flush()

    def _record_event(self, kind: str, payload: dict[str, Any]) -> None:
        row = {"ts": round(time.time(), 6), "pid": os.getpid(), "kind": kind, **payload}
        self._append_jsonl(self.events_path, row)

    def _record_failure(self, reason: str, detail: dict[str, Any]) -> None:
        row = {"ts": round(time.time(), 6), "pid": os.getpid(), "reason": reason, **detail}
        self._append_jsonl(self.failures_path, row)

    def guard_runtime_path(self, candidate: Path | str) -> Path:
        """Fail persistently if any code attempts to touch the real /run/user/<uid> base."""
        raw = Path(candidate)
        try:
            resolved = raw if self._real_runtime in (raw, *raw.parents) else raw.resolve(strict=False)
        except OSError:
            resolved = raw
        if resolved == self._real_runtime or self._real_runtime in resolved.parents:
            self._record_failure("real_runtime_base_access", {"path": str(raw), "resolved": str(resolved)})
            raise UnexpectedProcessError(f"forbidden real runtime base access: {raw}")
        return raw

    def simulate_preflight(self, *, mode: str = "ok", runtime_path: Path | None = None) -> None:
        """Simulate preflight checks separately from Popen (missing binary leaves 0 CLI calls)."""
        if runtime_path is not None:
            self.guard_runtime_path(runtime_path)
        if mode == "missing_binary":
            raise FileNotFoundError("simulated missing podman binary")
        if mode == "forbidden_binary":
            raise PermissionError("simulated forbidden podman binary")
        if mode == "bad_fips":
            raise ValueError("simulated non-zero fips_enabled")
        if mode == "bad_policy":
            raise ValueError("simulated invalid empty policy file")
        if mode != "ok":
            raise ValueError(f"unknown preflight mode: {mode}")

    def _classify_pdf_args(self, argv: list[str]) -> tuple[str, list[str]]:
        if len(argv) < 3 or argv[0] != "/usr/bin/podman":
            return "unexpected", []
        expected_prefix = f"--default-mounts-file={self.policy_path}"
        if argv[1] != expected_prefix:
            return "unexpected", []
        rest = argv[2:]
        verb = rest[0]
        if verb in QUERY_VERBS:
            return "query", rest
        if verb == "run":
            return "run", rest
        if verb in CLEANUP_VERBS:
            return "cleanup", rest
        return "unexpected", rest

    def expected_env(self):
        return {
            "PATH": "/usr/bin:/bin", "LC_ALL": "C", "HOME": str(self.state_dir / "home"),
            "XDG_RUNTIME_DIR": str(self.runtime_root), "XDG_CONFIG_HOME": str(self.state_dir / "cfg"),
            "CONTAINERS_CONF": str(self.state_dir / "cfg/containers.conf"),
        }

    def _validate_contract(self, kind: str, rest: list[str], kwargs: dict[str, Any]) -> str | None:
        if kwargs.get("shell") or kwargs.get("cwd") != "/":
            return "unexpected_shell_or_cwd"
        if kwargs.get("env") != self.expected_env():
            return "env_mismatch"
        if kind == "run":
            if len(rest) <= 4 or not _valid_pdf_name(rest[4]) or rest != expected_run(rest[4]):
                return "unexpected_run"
        elif kind == "cleanup":
            if len(rest) != 2 or not _valid_pdf_name(rest[1]):
                return "unexpected_cleanup"
        elif rest not in (["info", "--format", "json"], ["image", "inspect", PDF43_IMAGE_ID],
                          ["ps", "--all", "--no-trunc", "--filter", "name=^gekko-pdf-", "--format", "json"]):
            if len(rest) != 3 or rest[:2] != ["container", "inspect"] or not _valid_pdf_name(rest[2]):
                return "unexpected_query"
        return None

    def _env_sintetico(self, env: dict[str, Any]) -> bool:
        """True sólo si las cuatro rutas del entorno del `run` viven dentro del árbol sintético del doble.

        Es la lista cerrada de valores admisibles para registrar: fuera de ella el entorno es inesperado y sus valores no se anotan."""
        raices = self.synthetic_roots
        for clave in ("HOME", "XDG_RUNTIME_DIR", "CONTAINERS_CONF", "XDG_CONFIG_HOME"):
            try:
                ruta = Path(str(env.get(clave, ""))).resolve(strict=False)
            except OSError:
                return False
            if not any(ruta == raiz or raiz in ruta.parents for raiz in raices):
                return False
        return True

    def _intercept_popen(self, args: Any, *pargs: Any, **kwargs: Any) -> Any:
        argv = [str(x) for x in args] if isinstance(args, (list, tuple)) else [str(args)]
        if (self.successor and self.successor[:2] == ("ensure", argv) and not pargs
                and kwargs.get("start_new_session") is True and kwargs.get("cwd") == "/"
                and kwargs.get("stdin") == kwargs.get("stdout") == subprocess.DEVNULL
                and not kwargs.get("shell") and "executable" not in kwargs):
            return self._orig_popen(self._successor("ensure"), **kwargs)
        kind, rest = self._classify_pdf_args(argv)
        env = kwargs.get("env")
        registro = {
            "op": "popen",
            "class": kind,
            "argv": argv,
            "shell": bool(kwargs.get("shell", False)),
            "cwd": str(kwargs.get("cwd")) if kwargs.get("cwd") is not None else None,
            "env_keys": sorted(env.keys()) if isinstance(env, dict) else None,
        }
        # W5 necesita el entorno EXACTO del `run`: se registran los valores sólo cuando son las seis claves
        # permitidas y las cuatro rutas caen en el árbol sintético del arnés. Un entorno inesperado deja claves, nunca valores.
        if kind == "run" and isinstance(env, dict) and set(env.keys()) == EXPECTED_ENV_KEYS and self._env_sintetico(env):
            registro["env"] = {str(k): str(v) for k, v in env.items()}
        else:
            registro["env_values_withheld"] = True
        self._record_event("attempt", registro)
        if kind == "unexpected":
            self._record_failure("unexpected_popen", {"argv": argv, "shell": bool(kwargs.get("shell", False))})
            raise UnexpectedProcessError(f"unexpected subprocess.Popen intercepted: {argv!r}")
        violation = self._validate_contract(kind, rest, kwargs)
        if violation is not None:
            self._record_failure("contract_violation", {"violation": violation, "argv": argv})
            raise UnexpectedProcessError(f"PDF CLI contract violation ({violation}): {argv!r}")
        if self.runtime_present:
            fds = kwargs.get("pass_fds", ())
            if (len(fds) != 1 or kwargs.get("executable") != f"/proc/self/fd/{fds[0]}"
                    or not os.path.samestat(os.fstat(fds[0]), os.stat(os.devnull))
                    or kwargs.get("stderr") != subprocess.DEVNULL):
                self._record_failure("unexpected_executable", {})
                raise UnexpectedProcessError("executable was not the dummy descriptor")
        if not self.responses:
            self._record_failure("unscheduled_pdf_call", {"class": kind, "argv": argv})
            raise UnexpectedProcessError(f"unscheduled PDF CLI call: {argv!r}")
        spec = self.responses.pop(0)
        exp_verb = spec.get("verb")
        if exp_verb and rest[0] != exp_verb:
            self._record_failure("unexpected_verb", {"expected": exp_verb, "got": rest[0], "argv": argv})
            raise UnexpectedProcessError(f"unexpected PDF CLI verb {rest[0]!r}, expected {exp_verb!r}")
        body_raw = spec.get("body", b"")
        body = body_raw.encode("utf-8") if isinstance(body_raw, str) else bytes(body_raw)
        rc = int(spec.get("rc", 0))
        if "stderr" in spec:
            # W5 scripts a diagnostic on the same discarded channel requested by the invoker.
            if kwargs.get("stderr") != subprocess.DEVNULL:
                self._record_failure("stderr_not_discarded", {"class": kind})
                raise UnexpectedProcessError("expected stderr=DEVNULL")
            diagnostic = spec["stderr"].encode("utf-8")
            with open(os.devnull, "wb") as sink:
                sink.write(diagnostic)
            self._record_event("stderr_discarded", {"rc": rc, "sha256": hashlib.sha256(diagnostic).hexdigest()})
        stall = float(spec.get("stall", 0.0))
        stdin_enabled = kwargs.get("stdin") == subprocess.PIPE

        def record_stdin(data: bytes) -> None:
            self._record_event("stdin_consumed", {
                "class": kind,
                "argv": argv,
                "stdin_bytes": len(data),
                "stdin_sha256": hashlib.sha256(data).hexdigest(),
                "stdin_b64": base64.b64encode(data).decode("ascii"),
            })

        return FakePdfProcess(
            argv,
            body=body,
            rc=rc,
            stall=stall,
            stdin_enabled=stdin_enabled,
            on_stdin=record_stdin if stdin_enabled else None,
        )

    def _successor(self, mode):
        _, _, argv = self.successor
        self.successor = None
        self._record_event("successor", {"mode": mode, "argv": argv})
        return argv

    def _intercept_execv(self, path: Any, argv: Any) -> None:
        if path == sys.executable and self.successor and self.successor[:2] == ("reload", list(argv)):
            self._orig_execv(path, self._successor("reload"))
        self._record_failure("unexpected_execv", {"path": str(path), "argv": list(argv)})
        raise UnexpectedProcessError("unexpected re-exec")

    def inventory(self):
        """Synthetic answers, kept independent from production argv construction."""
        store = {"graphRoot": str(self.state_dir / "home/.local/share/containers/storage"),
                 "runRoot": str(self.runtime_root / "containers")}
        info = {"host": {"security": {"rootless": True, "seccompEnabled": True}, "cgroupManager": "systemd",
                         "cgroupVersion": "v2", "cgroupControllers": ["memory", "cpu", "pids"]},
                "store": store}
        return [{"verb": "info", "body": json.dumps(info)},
                {"verb": "image", "body": json.dumps([{"Id": PDF43_IMAGE_ID, "Digest": PDF43_DIGEST}])},
                {"verb": "ps", "body": "[]"}]

    def schedule(self, *runs):
        self.runtime_present = True
        for run in runs:
            self.responses.extend([*self.inventory(), run, {"verb": "ps", "body": "[]"}])

    @contextlib.contextmanager
    def _verified(self, deadline):
        if not self.runtime_present:
            raise FileNotFoundError("simulated missing Podman")
        from findings_web_pkg import pdf
        pdf.check_fips(False)
        with open(os.devnull, "rb") as dummy:
            yield dummy.fileno()

    def install(self) -> "PdfTestDouble":
        if self._installed:
            return self
        from findings_web_pkg import pdf
        root = self.guard_runtime_path(self.runtime_root)
        cfg = self.state_dir / "cfg"
        cfg.mkdir(exist_ok=True)
        conf = Path(__file__).resolve().parents[2] / "toolbox/pdf/config/containers.conf"
        (cfg / "containers.conf").write_bytes(conf.read_bytes())
        fips = self.state_dir / "fips"
        fips.write_bytes(b"0\n")
        home = self.state_dir / "home"
        home.mkdir(exist_ok=True)
        original_dir = pdf.open_directory

        def checked(path):
            return original_dir(self.guard_runtime_path(path))

        self._scope.enter_context(patch.multiple(
            pdf, runtime_dir=lambda uid: root, open_directory=checked,
            pwd=SimpleNamespace(getpwuid=lambda uid: SimpleNamespace(pw_dir=str(home))),
            CONFIG_HOME=cfg, FIPS_PATH=fips, verified_podman=self._verified, kali_amd64=lambda: False,
        ))
        pdf.provision_policy()
        self._orig_popen = subprocess.Popen
        self._orig_execv = os.execv
        subprocess.Popen = self._intercept_popen  # type: ignore[assignment]
        os.execv = self._intercept_execv  # type: ignore[assignment]
        self._installed = True
        seal = {
            "pid": os.getpid(),
            "runtime_root": str(self.runtime_root),
            "c1_manifest_sha256": C1_MANIFEST_SHA256,
            "c1_double_f_sha256": C1_DOUBLE_F_SHA256,
            "installed_at": round(time.time(), 6),
        }
        self._append_jsonl(self.state_dir / "installs.jsonl", seal)
        # Concurrent ensure processes share this file. Verify our own seal
        # before the next process replaces it, without serializing ensure.
        with self.seal_path.open("a+", encoding="utf-8") as installed:
            fcntl.flock(installed, fcntl.LOCK_EX)
            installed.truncate(0)
            installed.write(json.dumps(seal, sort_keys=True) + "\n")
            installed.seek(0)
            loaded = json.load(installed)
        if loaded.get("pid") != os.getpid() or loaded.get("c1_manifest_sha256") != C1_MANIFEST_SHA256:
            self.uninstall()
            raise RuntimeError("failed to confirm PdfTestDouble installation seal")
        return self

    def uninstall(self) -> None:
        if not self._installed:
            return
        subprocess.Popen = self._orig_popen  # type: ignore[assignment]
        os.execv = self._orig_execv  # type: ignore[assignment]
        self._scope.close()
        self._installed = False

    def __enter__(self) -> "PdfTestDouble":
        return self.install()

    def __exit__(self, *_exc: object) -> None:
        self.uninstall()

    def summary(self) -> dict[str, Any]:
        events = []
        if self.events_path.exists():
            events = [json.loads(l) for l in self.events_path.read_text(encoding="utf-8").splitlines() if l.strip()]
        failures = []
        if self.failures_path.exists():
            failures = [json.loads(l) for l in self.failures_path.read_text(encoding="utf-8").splitlines() if l.strip()]
        attempts = [e for e in events if e.get("kind") == "attempt"]
        return {
            "sealed": self.seal_path.exists(),
            "queries": sum(1 for e in attempts if e.get("class") == "query"),
            "runs": sum(1 for e in attempts if e.get("class") == "run"),
            "cleanups": sum(1 for e in attempts if e.get("class") == "cleanup"),
            "unexpected": sum(1 for e in attempts if e.get("class") in ("unexpected", "execv")),
            "stdin_events": [e for e in events if e.get("kind") == "stdin_consumed"],
            "failures": failures,
        }

    def assert_clean(self) -> dict[str, Any]:
        info = self.summary()
        if not info["sealed"]:
            raise AssertionError("PdfTestDouble seal missing")
        if info["failures"]:
            raise AssertionError(f"PdfTestDouble recorded persistent failures: {info['failures']}")
        return info


PDF43_ARGV_TAIL = [
    "run", "--rm", "-i", "--name", "{name}", "--pull", "never", "--network", "none", "--ipc", "none",
    "--read-only", "--read-only-tmpfs=false", "--tmpfs", "/tmp:rw,noexec,nosuid,nodev,size=33554432",
    "--user", "10001:10001", "--cap-drop", "ALL", "--security-opt", "no-new-privileges",
    "--security-opt", "mask=/run/secrets", "--pids-limit", "64", "--cpus", "1", "--memory", "536870912",
    "--memory-swap", "536870912", "--ulimit", "core=0", "--log-driver", "none", "--timeout", "30",
    "--no-hosts", "--http-proxy=false", "{image}",
]
PDF43_IMAGE_ID = "sha256:be267583624585052ec0c5eecb90ad931072976b781a13b2a5cf9da603c2dee2"
PDF43_DIGEST = "sha256:967ba2c839870e5545189fe62b43c1cfe116d5050fd756bd37d6b5266e0a6959"
PDF43_RUN_NAME = "gekko-pdf-" + "a" * 32


def expected_run(name):
    return [item.format(name=name, image=PDF43_IMAGE_ID) for item in PDF43_ARGV_TAIL]


def run_w1_selftest() -> None:
    """Self-contained W1 negative & positive checks (zero Podman, zero real runtime)."""
    verify_c1_samples()
    with tempfile.TemporaryDirectory(prefix="gekko-066-w1-self-") as td:
        root = Path(td)
        # 1. Missing binary preflight -> 0 CLI attempts
        d1 = PdfTestDouble(root / "d1")
        with d1:
            try:
                d1.simulate_preflight(mode="missing_binary", runtime_path=d1.runtime_root)
            except FileNotFoundError:
                pass
            else:
                raise AssertionError("missing_binary did not raise")
            s1 = d1.assert_clean()
            assert s1["queries"] == 0 and s1["runs"] == 0 and s1["cleanups"] == 0

        # 2. Expected query + run + cleanup -> positive counters + stdin preserved
        html_bytes = C1_SAMPLES["input.html"][0]
        pdf_bytes = C1_SAMPLES["output-shape.pdf"][0]
        d2 = PdfTestDouble(
            root / "d2",
            responses=[
                {"verb": "info", "body": '{"rootless":true}', "rc": 0},
                {"verb": "run", "body": pdf_bytes, "rc": 0},
                {"verb": "rm", "body": b"", "rc": 0},
            ],
        )
        prefix = f"--default-mounts-file={d2.policy_path}"
        env = d2.expected_env()
        name = "gekko-pdf-" + "a" * 32
        with d2:
            p_info = subprocess.Popen(["/usr/bin/podman", prefix, "info", "--format", "json"], cwd="/", env=env, stdout=subprocess.PIPE)
            out_info, _ = p_info.communicate(timeout=3)
            assert p_info.returncode == 0 and b"rootless" in out_info
            p_run = subprocess.Popen(
                ["/usr/bin/podman", prefix, *expected_run(name)],
                cwd="/", env=env, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
            )
            out_pdf, _ = p_run.communicate(html_bytes, timeout=3)
            assert p_run.returncode == 0 and out_pdf == pdf_bytes
            p_rm = subprocess.Popen(["/usr/bin/podman", prefix, "rm", name], cwd="/", env=env, stdout=subprocess.PIPE)
            p_rm.communicate(timeout=3)
            assert p_rm.returncode == 0
            s2 = d2.assert_clean()
            assert s2["queries"] == 1 and s2["runs"] == 1 and s2["cleanups"] == 1
            assert len(s2["stdin_events"]) == 1
            assert s2["stdin_events"][0]["stdin_sha256"] == C1_SAMPLES["input.html"][1]

        # 3. Unexpected process intercepted -> persistent failure even if exception is swallowed
        d3 = PdfTestDouble(root / "d3")
        with d3:
            try:
                subprocess.Popen(["/usr/bin/podman", "run", "real"])
            except UnexpectedProcessError:
                pass  # swallowed on purpose
            else:
                raise AssertionError("unexpected Popen was not intercepted")
        s3 = d3.summary()
        assert len(s3["failures"]) == 1 and s3["failures"][0]["reason"] == "unexpected_popen"

        # 4. Unexpected os.execv intercepted -> persistent failure even if swallowed
        d4 = PdfTestDouble(root / "d4")
        with d4:
            try:
                os.execv("/usr/bin/true", ["true"])
            except UnexpectedProcessError:
                pass
            else:
                raise AssertionError("unexpected os.execv was not intercepted")
        s4 = d4.summary()
        assert len(s4["failures"]) == 1 and s4["failures"][0]["reason"] == "unexpected_execv"

        # 5. Real /run/user/<uid> access -> persistent failure
        d5 = PdfTestDouble(root / "d5")
        with d5:
            try:
                d5.guard_runtime_path(f"/run/user/{os.geteuid()}/gekko-pdf.lock")
            except UnexpectedProcessError:
                pass
            else:
                raise AssertionError("real /run/user/<uid> access was not blocked")
        s5 = d5.summary()
        assert len(s5["failures"]) == 1 and s5["failures"][0]["reason"] == "real_runtime_base_access"

    print("ok REQ-RPT-110 W1 double selftest (5/5)")


if __name__ == "__main__":
    if sys.argv[1:] == ["--selftest"]:
        sys.path.insert(0, str(Path(__file__).resolve().parent))
        run_w1_selftest()
    else:
        raise SystemExit(2)
