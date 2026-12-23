"""Read-only diagnostics for the PDF image, before enabling the renderer."""
import hashlib
import json
import os
import resource
import runpy
import signal
import stat
import sys
import time
from pathlib import Path


def mounts():
    for line in Path("/proc/self/mountinfo").read_text(encoding="utf-8").splitlines():
        left, right = line.split(" - ", 1)
        fields = left.split()
        yield {"path": fields[4], "options": fields[5], "type": right.split()[0]}


def sha_if_present(path):
    return hashlib.sha256(path.read_bytes()).hexdigest() if path.is_file() else None


def probe(path):
    directory = Path(path)
    try:
        kind = directory.lstat().st_mode
    except FileNotFoundError:
        return {"kind": "absent"}
    if not stat.S_ISDIR(kind):
        return {"kind": "other"}
    return {"kind": "dir", "marker": sha_if_present(directory / "synthetic-m3")}


def abort_witness(_signum, _frame):
    # In the synthetic PID 1, abort from the handler exercises the guest's no-core proof.
    os.abort()


def main():
    guard = runpy.run_path("/usr/lib/gekko-pdf/render.py")
    proof = {"pid": os.getpid(), "nspid": next(
        line.split()[1:] for line in Path("/proc/self/status").read_text().splitlines()
        if line.startswith("NSpid:")),
        "pid_namespace": os.readlink("/proc/self/ns/pid"),
        "cgroup_namespace": os.readlink("/proc/self/ns/cgroup"),
        "start_ticks": Path("/proc/self/stat").read_text().rsplit(") ", 1)[1].split()[19]}
    try:
        guard["preflight"](proof)
    except (OSError, ValueError, KeyError) as error:
        proof["failure"] = str(error)
        proof["rlimit_core"] = resource.getrlimit(resource.RLIMIT_CORE)
        rc = guard["CONFIG_ERROR"]
    else:
        signal.signal(signal.SIGABRT, abort_witness)
        rc = 0
    # M3 checks the view while the container still exists. Never read report input.
    proof["probes"] = [probe(path) for path in ("/run/secrets", "/opt/gekko-probe")]
    if "limits" not in proof:
        proof["mountinfo"] = Path("/proc/self/mountinfo").read_text().splitlines()
    proof["rc"] = rc
    print("M4 " + json.dumps(proof, sort_keys=True), file=sys.stderr, flush=True)
    # The bounded witness window is only in the no-render diagnostic entry point.
    time.sleep(6)
    if rc:
        return rc
    print(json.dumps({
        "uid": os.geteuid(),
        "gid": os.getegid(),
        "mounts": list(mounts()),
        "hosts_sha256": sha_if_present(Path("/etc/hosts")),
        "resolv_conf_sha256": sha_if_present(Path("/etc/resolv.conf")),
        "proxy_keys": sorted(key for key in os.environ if key.lower().endswith("_proxy")),
    }, sort_keys=True))
    return 0


if __name__ == "__main__":
    sys.exit(main())
