#!/usr/bin/env python3
"""Build and verify a deterministic Puppet Forge release tarball for paymoslabs-paymos.

Produces `pkg/<name>-<version>.tar.gz` with:
  - Top-level directory `<name>-<version>/`
  - Clean Puppet Forge `checksums.json` MD5 digest map for all packaged files
  - Deterministic gzip header (fixed mtime, empty filename) and sorted POSIX tar entries
  - Exclusion of `.git`, `.github`, `pkg`, `scripts`, `spec`, `Gemfile`, `.bundle`, `vendor`, and lock/cache files.
"""

from __future__ import annotations

import gzip
import hashlib
import io
import json
import pathlib
import sys
import tarfile

EXCLUDED_DIRS = {
    ".git",
    ".github",
    "pkg",
    "scripts",
    "spec",
    ".bundle",
    "vendor",
    "__pycache__",
    "coverage",
}

EXCLUDED_FILES = {
    ".gitignore",
    "Gemfile",
    "Gemfile.lock",
    ".DS_Store",
}

REQUIRED_ENTRIES = (
    "metadata.json",
    "README.md",
    "LICENSE",
    "CHANGELOG.md",
    "SECURITY.md",
    "manifests/init.pp",
    "manifests/webhook_health.pp",
    "templates/paymos.env.epp",
    "templates/webhook_health.conf.epp",
    "lib/paymos.rb",
    "checksums.json",
)


def should_include(root: pathlib.Path, path: pathlib.Path) -> bool:
    rel = path.relative_to(root)
    if any(part in EXCLUDED_DIRS for part in rel.parts):
        return False
    if path.name in EXCLUDED_FILES:
        return False
    if path.suffix == ".gz" or path.name.endswith(".tar.gz"):
        return False
    return True


def build_tarball(module_root: pathlib.Path) -> pathlib.Path:
    metadata_path = module_root / "metadata.json"
    if not metadata_path.is_file():
        raise FileNotFoundError(f"metadata.json not found in {module_root}")

    metadata = json.loads(metadata_path.read_text(encoding="utf-8"))
    name = metadata["name"]
    version = metadata["version"]
    release_name = f"{name}-{version}"

    pkg_dir = module_root / "pkg"
    pkg_dir.mkdir(parents=True, exist_ok=True)
    out_path = pkg_dir / f"{release_name}.tar.gz"

    files = sorted(
        p
        for p in module_root.rglob("*")
        if p.is_file() and should_include(module_root, p)
    )

    checksums: dict[str, str] = {}
    file_blobs: list[tuple[str, bytes, int]] = []
    for path in files:
        rel_posix = path.relative_to(module_root).as_posix()
        data = path.read_bytes()
        checksums[rel_posix] = hashlib.md5(data).hexdigest()
        mode = 0o755 if rel_posix.startswith("tasks/") and rel_posix.endswith(".rb") else 0o644
        file_blobs.append((rel_posix, data, mode))

    checksums_bytes = (
        json.dumps(checksums, indent=2, sort_keys=True) + "\n"
    ).encode("utf-8")

    fixed_mtime = 1700000000

    with out_path.open("wb") as raw_fp:
        with gzip.GzipFile(filename="", mode="wb", fileobj=raw_fp, mtime=fixed_mtime) as gz_fp:
            with tarfile.open(fileobj=gz_fp, mode="w", format=tarfile.GNU_FORMAT) as tf:
                root_info = tarfile.TarInfo(name=release_name)
                root_info.type = tarfile.DIRTYPE
                root_info.mode = 0o755
                root_info.mtime = fixed_mtime
                root_info.uid = 0
                root_info.gid = 0
                root_info.uname = ""
                root_info.gname = ""
                tf.addfile(root_info)

                created_dirs: set[str] = {release_name}
                all_entries = file_blobs + [("checksums.json", checksums_bytes, 0o644)]

                for rel_posix, data, mode in sorted(all_entries, key=lambda item: item[0]):
                    parts = rel_posix.split("/")
                    for idx in range(1, len(parts)):
                        dir_path = f"{release_name}/{'/'.join(parts[:idx])}"
                        if dir_path not in created_dirs:
                            dinfo = tarfile.TarInfo(name=dir_path)
                            dinfo.type = tarfile.DIRTYPE
                            dinfo.mode = 0o755
                            dinfo.mtime = fixed_mtime
                            dinfo.uid = 0
                            dinfo.gid = 0
                            dinfo.uname = ""
                            dinfo.gname = ""
                            tf.addfile(dinfo)
                            created_dirs.add(dir_path)

                    finfo = tarfile.TarInfo(name=f"{release_name}/{rel_posix}")
                    finfo.type = tarfile.REGTYPE
                    finfo.mode = mode
                    finfo.size = len(data)
                    finfo.mtime = fixed_mtime
                    finfo.uid = 0
                    finfo.gid = 0
                    finfo.uname = ""
                    finfo.gname = ""
                    tf.addfile(finfo, io.BytesIO(data))

    verify_tarball(out_path, release_name)
    return out_path


def verify_tarball(tarball_path: pathlib.Path, expected_root: str) -> None:
    with tarfile.open(tarball_path, "r:gz") as tf:
        members = tf.getmembers()
        if not members:
            raise RuntimeError("Tarball is empty")

        extracted_files: dict[str, bytes] = {}
        for m in members:
            if m.name != expected_root and not m.name.startswith(f"{expected_root}/"):
                raise RuntimeError(f"Tarball entry outside release root: {m.name}")
            rel = m.name[len(expected_root) + 1 :] if m.name.startswith(f"{expected_root}/") else ""
            if rel:
                first_part = rel.split("/", 1)[0]
                if first_part in EXCLUDED_DIRS or rel in EXCLUDED_FILES:
                    raise RuntimeError(f"Excluded path leaked into tarball: {m.name}")
            if m.isfile():
                extracted = tf.extractfile(m)
                if extracted is None:
                    raise RuntimeError(f"Could not read tarball member: {m.name}")
                extracted_files[rel] = extracted.read()

        for req in REQUIRED_ENTRIES:
            if req not in extracted_files:
                raise RuntimeError(f"Required Puppet Forge entry missing: {req}")

        meta = json.loads(extracted_files["metadata.json"].decode("utf-8"))
        actual_root = f"{meta['name']}-{meta['version']}"
        if actual_root != expected_root:
            raise RuntimeError(f"Tarball metadata mismatch: {actual_root} != {expected_root}")

        checksums = json.loads(extracted_files["checksums.json"].decode("utf-8"))
        non_checksum_files = {k for k in extracted_files if k != "checksums.json"}
        if set(checksums.keys()) != non_checksum_files:
            raise RuntimeError("checksums.json keys do not match packaged file set")

        for rel_path, expected_md5 in checksums.items():
            actual_md5 = hashlib.md5(extracted_files[rel_path]).hexdigest()
            if actual_md5 != expected_md5:
                raise RuntimeError(f"MD5 mismatch for {rel_path}: {actual_md5} != {expected_md5}")


def main() -> int:
    module_root = pathlib.Path(__file__).resolve().parent.parent
    out_path = build_tarball(module_root)
    print(f"Built and verified Puppet Forge tarball: {out_path}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
