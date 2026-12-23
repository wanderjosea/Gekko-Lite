"""Offline promotion check for the exact diagnostic OCI archive. Does not extract files."""
import argparse
import hashlib
import json
from pathlib import PurePosixPath
import re
import sys
import tarfile

PARENTS = {"usr", "usr/lib", "usr/lib/gekko-pdf"}
# Entrada de diagnóstico aprobada (M3/M4) y entrada de render de la imagen final (§4.4).
# La de diagnóstico conserva su contrato byte a byte; la final añade resources.py y cambia sólo la entrada.
SCRIPTS_DIAGNOSTICO = {"usr/lib/gekko-pdf/diagnostic.py", "usr/lib/gekko-pdf/render.py"}
SCRIPTS_RENDER = SCRIPTS_DIAGNOSTICO | {"usr/lib/gekko-pdf/resources.py"}
ENTRADAS = {
    "diagnostic": ["/usr/bin/python3", "-IB", "/usr/lib/gekko-pdf/diagnostic.py"],
    "render": ["/usr/bin/python3", "-IB", "/usr/lib/gekko-pdf/render.py"],
}
SCRIPTS = SCRIPTS_DIAGNOSTICO
TRACKED = PARENTS | SCRIPTS_RENDER | {"."}
ENTRY = ENTRADAS["diagnostic"]


def require(condition, message):
    if not condition:
        raise ValueError(message)


def blob(archive, members, descriptor):
    digest = descriptor["digest"]
    require(re.fullmatch(r"sha256:[0-9a-f]{64}", digest) is not None, "invalid OCI descriptor digest")
    member = members["blobs/sha256/" + digest[7:]]
    require(member.isfile() and member.size == descriptor["size"], "wrong OCI blob type or size")
    stream = archive.extractfile(member)
    require(hashlib.file_digest(stream, "sha256").hexdigest() == digest[7:], f"blob digest mismatch: {digest}")
    stream.seek(0)
    return stream


def layer_modes(stream, active):
    current, removed = {}, set()
    with tarfile.open(fileobj=stream, mode="r|*") as layer:
        for member in layer:
            path = PurePosixPath(member.name)
            require(not path.is_absolute() and ".." not in path.parts, "invalid layer path")
            name = path.as_posix()
            if name in TRACKED:
                require(name not in current, f"ambiguous repeated entry: {name}")
                kind = "dir" if member.isdir() else "file" if member.isfile() else "other"
                current[name] = {"type": kind, "mode": oct(member.mode), "uid": member.uid, "gid": member.gid}
                if name not in SCRIPTS and kind != "dir":
                    removed.update(key for key in TRACKED if PurePosixPath(key).is_relative_to(path))
            elif path.name == ".wh..wh..opq":
                removed.update(key for key in TRACKED if PurePosixPath(key).is_relative_to(path.parent)
                               and PurePosixPath(key) != path.parent)
            elif path.name.startswith(".wh."):
                target = path.with_name(path.name[4:])
                removed.update(key for key in TRACKED if PurePosixPath(key).is_relative_to(target))
    for name in removed:
        active.pop(name, None)
    active.update(current)


def inspect_archive(path, *, archive_sha, manifest_digest, image_id):
    with open(path, "rb") as data:
        require(hashlib.file_digest(data, "sha256").hexdigest() == archive_sha, "archive SHA-256 mismatch")
        data.seek(0)
        with tarfile.open(fileobj=data, mode="r:") as archive:
            members = {}
            for member in archive:
                name = member.name.removeprefix("./")
                require(name not in members, f"ambiguous OCI member: {name}")
                members[name] = member
            index_member = members["index.json"]
            require(index_member.isfile(), "invalid OCI index")
            with archive.extractfile(index_member) as index_file:
                descriptor, = json.load(index_file)["manifests"]
            require(descriptor["digest"] == manifest_digest, "manifest digest mismatch")
            with blob(archive, members, descriptor) as manifest_file:
                manifest = json.load(manifest_file)
            require(manifest["config"]["digest"] == image_id, "image config ID mismatch")
            with blob(archive, members, manifest["config"]) as config_file:
                config = json.load(config_file)["config"]
            modes = {}
            for descriptor in manifest["layers"]:
                with blob(archive, members, descriptor) as layer_file:
                    layer_modes(layer_file, modes)
    return {"archive_sha": archive_sha, "manifest": manifest_digest, "image_id": image_id,
            "user": config.get("User"), "entrypoint": config.get("Entrypoint"),
            "paths": {name: modes.get(name) for name in sorted(TRACKED)}}


def validate(evidence, entrada="diagnostic"):
    errors = []
    require(entrada in ENTRADAS, "unknown image entry")
    scripts = SCRIPTS_DIAGNOSTICO if entrada == "diagnostic" else SCRIPTS_RENDER
    if evidence["user"] != "10001:10001":
        errors.append("image User must equal 10001:10001")
    if evidence["entrypoint"] != ENTRADAS[entrada]:
        errors.append(f"unexpected {entrada} entrypoint")
    parents = PARENTS | ({"."} if evidence["paths"]["."] is not None else set())
    for name in sorted(parents):
        item = evidence["paths"][name]
        if (not item or item["type"] != "dir" or (item["uid"], item["gid"]) != (0, 0)
                or not int(item["mode"], 8) & 0o001 or int(item["mode"], 8) & 0o022):
            errors.append(f"{name} must be a searchable root-owned directory without group/other write")
    dedicated = evidence["paths"]["usr/lib/gekko-pdf"]
    if dedicated and int(dedicated["mode"], 8) != 0o755:
        errors.append("usr/lib/gekko-pdf must have mode 0755")
    for name in sorted(scripts):
        if evidence["paths"][name] != {"type": "file", "mode": "0o644", "uid": 0, "gid": 0}:
            errors.append(f"{name} must be a regular 0644 file owned by 0:0")
    require(not errors, "\n".join(errors))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("archive")
    parser.add_argument("--archive-sha", required=True)
    parser.add_argument("--manifest-digest", required=True)
    parser.add_argument("--image-id", required=True)
    parser.add_argument("--entry", choices=sorted(ENTRADAS), default="diagnostic",
                        help="contrato a validar: diagnóstico aprobado (por defecto) o imagen final de render")
    args = parser.parse_args()
    evidence = inspect_archive(args.archive, archive_sha=args.archive_sha,
                               manifest_digest=args.manifest_digest, image_id=args.image_id)
    print(json.dumps(evidence, sort_keys=True), flush=True)
    validate(evidence, args.entry)
    return 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    except (KeyError, ValueError, OSError, tarfile.TarError) as error:
        print(error, file=sys.stderr)
        sys.exit(1)
