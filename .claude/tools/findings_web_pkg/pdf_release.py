"""Reviewed offline release. Never infer the renderer from a mutable tag."""
import os
from pathlib import Path
from . import pdf

IMAGE_ID = "sha256:be267583624585052ec0c5eecb90ad931072976b781a13b2a5cf9da603c2dee2"
IMAGE_DIGEST = "sha256:967ba2c839870e5545189fe62b43c1cfe116d5050fd756bd37d6b5266e0a6959"
ARCHIVE_SHA256 = "c82453f63d0b635cbda02aba459ea7062117b8cc5fcd8b2dbee311174af97eba"
ARCHIVE_SIZE = 359851008

# The transfer deadline expires before Podman's autonomous 30 s cutoff.
BUDGET = pdf.RunBudget(checks=4, launch=4, transfer=29, cleanup=5, pdf_bytes=32 * 2**20)
TOTAL_SECONDS = 45
HTML_MAX_BYTES = 64 * 2**20


def runtime_paths() -> tuple[Path, Path]:
    uid = os.geteuid()
    return (Path(pdf.pwd.getpwuid(uid).pw_dir) / ".local/share/containers/storage",
            pdf.runtime_dir(uid) / "containers")
