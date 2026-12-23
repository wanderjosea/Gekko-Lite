"""Build the renderer from the signed Debian package stage, without a pull or RUN."""
import hashlib
import json
from pathlib import Path
import runpy
import shutil
import tarfile

# The first uncompressed layer is COPY --from=packages / / in Dockerfile.pdf.
# The previous diagnostic entry and scripts are in other layers and never imported.
PACKAGES = "e753586951c5473dbb9916a9bb389a1e884550ecd9feeae730ea5fa63d0bf136"
SOURCE = "92b4083dc5803297ce27d6849e5daeedd94b9eaa7bb4fdbb171ddf4d1f7bd8d8"
HERE = Path(__file__).resolve().parent


def sha(path):
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def context(source, dest):
    dest.mkdir(mode=0o700)
    if sha(source) != SOURCE:
        raise ValueError("unexpected package archive")
    layer = dest / "packages.tar"
    with tarfile.open(source, "r:") as archive, layer.open("xb") as out:
        member = archive.getmember("blobs/sha256/" + PACKAGES)
        if not member.isfile() or member.size != 359816192:
            raise ValueError("unexpected package layer")
        with archive.extractfile(member) as stream:
            shutil.copyfileobj(stream, out)
    if sha(layer) != PACKAGES:
        raise ValueError("package layer digest mismatch")
    with tarfile.open(layer, "r:") as packages:
        for name in ("packages.sha256", "fonts.sha256", "packages.txt"):
            with packages.extractfile("usr/share/gekko-pdf/" + name) as data:
                (dest.parent / name).write_bytes(data.read())
    for name in ("hosts", "diagnostic.py", "render.py", "resources.py"):
        shutil.copyfile(HERE / name, dest / name)
    (dest / "empty").touch(mode=0o600)
    _, stage = (HERE.parent / "Dockerfile.pdf").read_text().split("FROM scratch\nCOPY --from=packages / /\n")
    (dest / "Dockerfile").write_text("FROM scratch\nADD packages.tar /\n" + stage)


def build(cli, root):
    ctx = root / "context"
    context(root / "source.tar", ctx)
    cli("build", ["build", "--timestamp=1797638400", "--no-cache", "--pull=never", "--network=none", "--no-hosts",
                  "--http-proxy=false", "--iidfile", str(root / "image.id"),
                  "--tag", "localhost/gekko-pdf:066", str(ctx)])
    image_id = "sha256:" + (root / "image.id").read_text().strip().removeprefix("sha256:")
    info, = json.loads(cli("inspect", ["image", "inspect", image_id]))
    config = info["Config"]
    if (info["Id"].removeprefix("sha256:") != image_id[7:] or config.get("Volumes")
            or config.get("Cmd") or config["User"] != "10001:10001"):
        raise ValueError("unexpected image metadata")
    output = root / "render.oci.tar"
    cli("save", ["save", "--format", "oci-archive", "--uncompressed", "--output", str(output), image_id])
    archive_sha = sha(output)
    verifier = runpy.run_path(str(HERE / "check-diagnostic-oci.py"))
    evidence = verifier["inspect_archive"](output, archive_sha=archive_sha, manifest_digest=info["Digest"],
                                           image_id=image_id)
    verifier["validate"](evidence, "render")
    (root / "build.json").write_text(json.dumps(evidence, sort_keys=True) + "\n")
    print(image_id, info["Digest"], archive_sha)
