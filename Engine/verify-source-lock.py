#!/usr/bin/env python3
"""Verify the pinned Asahi Git graph and every downstream engine input."""

from __future__ import annotations

import argparse
import hashlib
import importlib.util
import json
from pathlib import Path, PurePosixPath
import posixpath
import re
import subprocess
import tarfile


COMMIT = re.compile(r"[0-9a-f]{40}")
SHA256 = re.compile(r"[0-9a-f]{64}")
M1N1_BRANDING_OVERLAY = {
    "m1n1/data/bootlogo_48.bin": (
        "overlay/m1n1/data/bootlogo_48.bin",
        "6668050653645711ad7523fe2abeb4cbe85a92c875f3eec754b6db23cea2191c",
    ),
    "m1n1/data/bootlogo_128.bin": (
        "overlay/m1n1/data/bootlogo_128.bin",
        "b19cb017645c7a9068ea0be9b6bb394131d7ca11b28093cf6caa1ffca74b0a4e",
    ),
    "m1n1/data/bootlogo_256.bin": (
        "overlay/m1n1/data/bootlogo_256.bin",
        "9c659b392aacfa31c62c638003d2257abfdbe17919b5c90cde4c4e62f87addab",
    ),
}


def run(checkout: Path, *arguments: str) -> str:
    result = subprocess.run(
        ["git", "-C", str(checkout), *arguments],
        check=True,
        text=True,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
    )
    return result.stdout.rstrip()


def digest(path: Path) -> str:
    value = hashlib.sha256(path.read_bytes()).hexdigest()
    if not SHA256.fullmatch(value):
        raise ValueError(f"invalid SHA-256 result: {path}")
    return value


def require_digest(engine_root: Path, record: dict, role: str) -> None:
    if set(record) < {"path", "sha256"}:
        raise ValueError(f"invalid {role} lock record")
    path = engine_root / record["path"]
    if not path.is_file() or digest(path) != record["sha256"]:
        raise ValueError(f"{role} digest does not match source lock: {path}")


def require_validation_artifact(record: dict) -> None:
    if not SHA256.fullmatch(str(record.get("metadata_sha256", ""))):
        raise ValueError("invalid validation artifact metadata digest")
    required = {
        "filename",
        "metadata_sha256",
        "size_bytes",
        "sha256",
        "reproducibility_scope",
        "signature",
    }
    if set(record) != required:
        raise ValueError("invalid validation artifact lock record")
    if not isinstance(record["filename"], str) or not record["filename"]:
        raise ValueError("invalid validation artifact filename")
    if not isinstance(record["size_bytes"], int) or record["size_bytes"] <= 0:
        raise ValueError("invalid validation artifact size")
    if not SHA256.fullmatch(record["sha256"]):
        raise ValueError("invalid validation artifact SHA-256")
    if (
        record["reproducibility_scope"]
        not in {"two-clean-builds-same-host-pinned-toolchain",
                "two-identical-python-overlay-repacks-authenticated-base"}
    ):
        raise ValueError("invalid validation artifact reproducibility scope")
    if record["signature"] != "absent":
        raise ValueError("invalid validation artifact signature declaration")


def require_m1n1_branding_overlay(records: list[dict]) -> None:
    observed = {}
    for record in records:
        destination = record.get("destination")
        if destination in M1N1_BRANDING_OVERLAY:
            if destination in observed:
                raise ValueError("invalid m1n1 branding overlay")
            observed[destination] = (record.get("path"), record.get("sha256"))
    if observed != M1N1_BRANDING_OVERLAY:
        raise ValueError("invalid m1n1 branding overlay")


def patched_paths(patch: str) -> set[str]:
    return set(re.findall(r"^diff --git a/(\S+) b/\S+$", patch, re.MULTILINE))


def require_upstream_delta(delta: dict, patch: str, base_patch: str) -> None:
    required = {
        "path",
        "downstream_patched",
        "upstream_base_sha256",
        "upstream_sha256",
        "base_sha256",
        "sha256",
    }
    if set(delta) != {"base_commit", "files"} or not COMMIT.fullmatch(
        str(delta["base_commit"])
    ):
        raise ValueError("invalid upstream delta lock record")
    if not isinstance(delta["files"], list) or not delta["files"]:
        raise ValueError("invalid upstream delta lock record")
    patched = patched_paths(patch)
    base_patched = patched_paths(base_patch)
    seen = set()
    for record in delta["files"]:
        if (
            not isinstance(record, dict)
            or set(record) != required
            or not isinstance(record["downstream_patched"], bool)
        ):
            raise ValueError("invalid upstream delta file record")
        path = record["path"]
        if (
            not isinstance(path, str)
            or path in seen
            or path.startswith("/")
            or ".." in path.split("/")
        ):
            raise ValueError("invalid upstream delta path")
        seen.add(path)
        if not path.endswith(".py"):
            raise ValueError("upstream delta must be Python only: " + path)
        if not all(
            isinstance(record[key], str) and SHA256.fullmatch(record[key])
            for key in required - {"path", "downstream_patched"}
        ):
            raise ValueError("invalid upstream delta digest: " + path)
        if record["downstream_patched"] is not (path in patched):
            raise ValueError(
                "downstream patch coverage differs from source lock: " + path
            )
        if record["downstream_patched"] and path not in base_patched:
            raise ValueError("base patch coverage differs from source lock: " + path)
        if not record["downstream_patched"] and (
            record["base_sha256"] != record["upstream_base_sha256"]
            or record["sha256"] != record["upstream_sha256"]
        ):
            raise ValueError("unpatched upstream delta digests differ: " + path)


PROTECTED_BASE_MEMBERS = frozenset(
    {
        "stub.py",
        "diskutil.py",
        "system.py",
        "util.py",
        "urlcache.py",
        "m1n1.py",
        "osinstall.py",
        "osenum.py",
        "installer_data.json",
        "logo.icns",
        "version.tag",
        "engine-capabilities.json",
    }
)
PROTECTED_EXCLUDE_PREFIXES = (
    "asahi_firmware/",
    "Frameworks/",
    "step2/",
    "m1n1/",
    "boot/",
    "bin/",
)


def load_runtime_macho_paths(engine_root: Path) -> set[str]:
    macho_path = engine_root / "runtime-macho.json"
    document = json.loads(macho_path.read_text(encoding="utf-8"))
    files = document.get("files")
    if not isinstance(files, dict) or not files:
        raise ValueError("invalid runtime Mach-O inventory")
    return set(files)


def canonicalize_archive_member(raw_name: str) -> str:
    """Normalize a tar member path to a canonical relative POSIX path without './'."""
    if not isinstance(raw_name, str) or not raw_name or "\x00" in raw_name or "\\" in raw_name:
        raise ValueError(f"invalid archive member path: {raw_name!r}")
    if raw_name.startswith("/"):
        raise ValueError(f"absolute archive member path: {raw_name!r}")
    if ".." in PurePosixPath(raw_name).parts:
        raise ValueError(f"escaping archive member path: {raw_name!r}")
    normalized = posixpath.normpath(raw_name)
    if normalized == ".":
        return ""
    if normalized == ".." or normalized.startswith("../") or normalized.startswith("/"):
        raise ValueError(f"escaping archive member path: {raw_name!r}")
    return normalized


def _matches_excluded_path(name: str, excluded_set: frozenset[str] | set[str]) -> bool:
    if not name:
        return False
    if name in excluded_set:
        return True
    candidate = PurePosixPath(name)
    for excl in excluded_set:
        if not excl.endswith(".py"):
            continue
        ep = PurePosixPath(excl)
        parent = ep.parent
        stem = ep.stem
        if parent == PurePosixPath("."):
            legacy = (f"{stem}.pyc", f"{stem}.pyo")
            cache_dir = PurePosixPath("__pycache__")
        else:
            legacy = (f"{parent}/{stem}.pyc", f"{parent}/{stem}.pyo")
            cache_dir = parent / "__pycache__"
        if name in legacy:
            return True
        if candidate.parent == cache_dir and re.fullmatch(
            re.escape(stem) + r"\.[A-Za-z0-9_-]+(?:\.opt-\d+)?\.py[co]",
            candidate.name,
        ):
            return True
    return False


def should_exclude_member(
    member_name: str,
    excluded_members: frozenset[str] | set[str] | tuple[str, ...] | list[str],
) -> bool:
    """Return True if MEMBER_NAME (including aliases, bytecode, or ._ sidecars) is excluded."""
    if not excluded_members:
        return False
    excluded_set = (
        excluded_members
        if isinstance(excluded_members, (set, frozenset))
        else frozenset(excluded_members)
    )
    name = canonicalize_archive_member(member_name)
    if not name:
        return False
    if _matches_excluded_path(name, excluded_set):
        return True
    candidate = PurePosixPath(name)
    if candidate.name.startswith("._") and len(candidate.name) > 2:
        companion_name = candidate.name[2:]
        if companion_name not in (".", ".."):
            companion = (
                companion_name
                if candidate.parent == PurePosixPath(".")
                else f"{candidate.parent}/{companion_name}"
            )
            if _matches_excluded_path(companion, excluded_set):
                return True
    return False


def resolve_link_target(member: tarfile.TarInfo) -> str:
    """Resolve and validate a tar hardlink/symlink target inside the archive root.

    Raises ValueError (fail-closed) on empty, absolute, backslash/NUL, or escaping targets.
    """
    if not (member.islnk() or member.issym()):
        raise ValueError(f"archive member is not a link: {member.name!r}")
    member_canon = canonicalize_archive_member(member.name)
    if not member_canon:
        raise ValueError(f"invalid link member at archive root: {member.name!r}")
    linkname = member.linkname
    if (
        not isinstance(linkname, str)
        or not linkname
        or "\x00" in linkname
        or "\\" in linkname
    ):
        raise ValueError(
            f"invalid link target in archive: {member.name!r} -> {linkname!r}"
        )
    if linkname.startswith("/"):
        raise ValueError(
            f"absolute link target in archive: {member.name!r} -> {linkname!r}"
        )
    if member.islnk():
        resolved = posixpath.normpath(linkname)
    else:
        resolved = posixpath.normpath(
            posixpath.join(posixpath.dirname(member_canon), linkname)
        )
    if resolved in ("", ".", "..") or resolved.startswith("../") or resolved.startswith("/"):
        raise ValueError(
            f"escaping link target in archive: {member.name!r} -> {linkname!r}"
        )
    return resolved


def link_targets_excluded(
    member: tarfile.TarInfo,
    excluded_members: frozenset[str] | set[str] | tuple[str, ...] | list[str],
) -> bool:
    """Return True if a tar hardlink or symlink targets any excluded member.

    Raises ValueError on invalid/escaping link targets (fail-closed).
    """
    if not excluded_members or not (member.islnk() or member.issym()):
        return False
    target = resolve_link_target(member)
    return should_exclude_member(target, excluded_members)


def _companion_canonical_name(canon: str) -> str | None:
    if not canon:
        return None
    candidate = PurePosixPath(canon)
    if candidate.name.startswith("._") and len(candidate.name) > 2:
        companion_name = candidate.name[2:]
        if companion_name not in (".", ".."):
            return (
                companion_name
                if candidate.parent == PurePosixPath(".")
                else f"{candidate.parent}/{companion_name}"
            )
    return None


def collect_excluded_member_indices(
    members: list[tarfile.TarInfo],
    excluded_members: frozenset[str] | set[str] | tuple[str, ...] | list[str],
) -> set[int]:
    """Return indices of all archive members excluded directly or transitively via links.

    Fails closed (raises ValueError) on invalid member names or invalid/escaping link targets.
    """
    if not excluded_members:
        return set()
    excluded_set = (
        excluded_members
        if isinstance(excluded_members, (set, frozenset))
        else frozenset(excluded_members)
    )
    excluded_indices: set[int] = set()
    excluded_canon: set[str] = set()
    canon_by_idx: list[str] = []
    link_entries: list[tuple[int, str, str]] = []

    for idx, member in enumerate(members):
        canon = canonicalize_archive_member(member.name)
        canon_by_idx.append(canon)
        if not canon:
            if member.islnk() or member.issym():
                raise ValueError(f"invalid link member at archive root: {member.name!r}")
            continue
        if should_exclude_member(member.name, excluded_set):
            excluded_indices.add(idx)
            excluded_canon.add(canon)
        if member.islnk() or member.issym():
            target = resolve_link_target(member)
            link_entries.append((idx, canon, target))
            if should_exclude_member(target, excluded_set):
                excluded_indices.add(idx)
                excluded_canon.add(canon)

    # Fixed-point transitive closure over indirect link chains (e.g. C -> B -> A -> excluded)
    # and ._ AppleDouble companions of excluded link members.
    changed = True
    while changed:
        changed = False
        for idx, canon, target in link_entries:
            if idx not in excluded_indices and target in excluded_canon:
                excluded_indices.add(idx)
                if canon not in excluded_canon:
                    excluded_canon.add(canon)
                changed = True
        for idx, canon in enumerate(canon_by_idx):
            if idx not in excluded_indices and canon:
                companion = _companion_canonical_name(canon)
                if companion is not None and companion in excluded_canon:
                    excluded_indices.add(idx)
                    if canon not in excluded_canon:
                        excluded_canon.add(canon)
                    changed = True
    return excluded_indices


def validate_exclude_member_paths(
    paths: object,
    *,
    macho_paths: set[str] | frozenset[str] | None = None,
) -> tuple[str, ...]:
    if not isinstance(paths, list):
        raise ValueError("exclude_members must be a list of canonical relative paths")
    seen: set[str] = set()
    validated: list[str] = []
    for raw in paths:
        if not isinstance(raw, str) or not raw:
            raise ValueError("invalid exclude_members path")
        if (
            raw.startswith("/")
            or raw.endswith("/")
            or "\\" in raw
            or "\x00" in raw
            or any(ord(ch) < 32 or ord(ch) == 127 for ch in raw)
        ):
            raise ValueError(f"invalid exclude_members path: {raw!r}")
        parts = raw.split("/")
        if any(part in ("", ".", "..") for part in parts):
            raise ValueError(f"non-canonical exclude_members path: {raw!r}")
        if raw in seen:
            raise ValueError(f"duplicate exclude_members path: {raw}")
        if macho_paths is not None and raw in macho_paths:
            raise ValueError(f"exclude_members cannot exclude native Mach-O: {raw}")
        if raw in PROTECTED_BASE_MEMBERS:
            raise ValueError(f"exclude_members cannot exclude protected runtime member: {raw}")
        if any(raw.startswith(prefix) for prefix in PROTECTED_EXCLUDE_PREFIXES):
            raise ValueError(f"exclude_members cannot exclude protected runtime path: {raw}")
        if not raw.endswith(".py"):
            raise ValueError(f"exclude_members must name Python (.py) modules only: {raw}")
        seen.add(raw)
        validated.append(raw)
    return tuple(validated)


def require_exclude_members(
    lock: dict,
    *,
    macho_paths: set[str] | frozenset[str] | None = None,
) -> tuple[str, ...]:
    build = lock.get("incremental_build", {})
    if not isinstance(build, dict):
        raise ValueError("invalid incremental_build lock record")
    if "exclude_members" not in build:
        return ()
    excluded = validate_exclude_member_paths(
        build["exclude_members"], macho_paths=macho_paths
    )
    overlay_names: set[str] = set()
    for item in lock.get("downstream_overlay", {}).get("files", []):
        destination = item.get("destination", "")
        if isinstance(destination, str) and destination:
            overlay_names.add(destination)
            if destination.startswith("src/"):
                overlay_names.add(destination.removeprefix("src/"))
    delta_names: set[str] = set()
    for item in build.get("upstream_delta", {}).get("files", []):
        path = item.get("path", "")
        if isinstance(path, str) and path:
            delta_names.add(path.removeprefix("src/"))
    excluded_set = set(excluded)
    overlay_conflict = sorted(excluded_set & overlay_names)
    if overlay_conflict:
        raise ValueError(
            "exclude_members overlaps downstream_overlay: "
            + ", ".join(overlay_conflict)
        )
    delta_conflict = sorted(excluded_set & delta_names)
    if delta_conflict:
        raise ValueError(
            "exclude_members overlaps upstream_delta: " + ", ".join(delta_conflict)
        )
    return excluded


def verify_archive_exclusions(
    archive_path: Path,
    exclude_members: tuple[str, ...] | list[str] | frozenset[str],
) -> list[str]:
    """Return findings if ARCHIVE_PATH still contains any excluded member, bytecode, or link."""
    excluded = frozenset(validate_exclude_member_paths(list(exclude_members)))
    if not excluded:
        return []
    findings: list[str] = []
    with tarfile.open(archive_path, mode="r:*") as archive:
        members = archive.getmembers()
        valid_members: list[tarfile.TarInfo] = []
        for member in members:
            try:
                canon = canonicalize_archive_member(member.name)
                if member.islnk() or member.issym():
                    if not canon:
                        raise ValueError(f"invalid link member at archive root: {member.name!r}")
                    resolve_link_target(member)
            except ValueError as error:
                findings.append(str(error))
                continue
            valid_members.append(member)
        excluded_indices = collect_excluded_member_indices(valid_members, excluded)
        for idx in sorted(excluded_indices):
            member = valid_members[idx]
            if should_exclude_member(member.name, excluded):
                findings.append(f"excluded member survived in archive: {member.name}")
            elif member.islnk() or member.issym():
                findings.append(
                    f"link targeting excluded member survived in archive: {member.name} -> {member.linkname}"
                )
            else:
                findings.append(
                    f"companion of excluded member survived in archive: {member.name}"
                )
    return findings


def verify_upstream(engine_root: Path, lock: dict, checkout: Path) -> None:
    upstream = lock["upstream_installer"]
    expected_head = upstream["commit"]
    if (
        not COMMIT.fullmatch(expected_head)
        or run(checkout, "rev-parse", "HEAD") != expected_head
    ):
        raise ValueError("upstream installer commit does not match source lock")
    if run(checkout, "status", "--porcelain", "--untracked-files=all"):
        raise ValueError("upstream installer checkout is not clean")

    expected_submodules = {}
    for item in upstream["submodules"]:
        expected_submodules[item["name"]] = item["commit"]
        for nested in item.get("submodules", []):
            expected_submodules[
                f"{item['name']}/{nested['name']}"
            ] = nested["commit"]
    observed_submodules = {}
    for line in run(
        checkout,
        "submodule",
        "status",
        "--recursive",
    ).splitlines():
        if not line or line[0] != " ":
            raise ValueError(
                "submodule is missing, dirty, or at the wrong commit"
            )
        commit, path, *_ = line[1:].split()
        observed_submodules[path] = commit
    if observed_submodules != expected_submodules:
        raise ValueError("submodule object graph does not match source lock")

    subprocess.run(
        [
            "git",
            "-C",
            str(checkout),
            "apply",
            "--check",
            str(engine_root / lock["downstream_overlay"]["patch"]["path"]),
        ],
        check=True,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.PIPE,
    )


def require_restore_image(engine_root: Path) -> None:
    identity = json.loads((engine_root / 'source-lock.json').read_text()).get('restore_image_source', {})
    if (set(identity) != {'repository', 'commit', 'path', 'build_record'}
            or identity['repository'] != 'https://github.com/aurora-silicon/omarchy-mac'
            or not COMMIT.fullmatch(identity['commit'])
            or identity['path'] != 'Engine/RestoreImage'
            or identity['build_record'] != 'RestoreImage/build-record.json'):
        raise ValueError('invalid Swift restore-image source identity')
    spec = importlib.util.spec_from_file_location(
        'restore_image_provenance', engine_root / 'verify-restore-image.py')
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    module.verify(engine_root)


def verify(engine_root: Path, checkout: Path) -> None:
    lock = json.loads(
        (engine_root / "source-lock.json").read_text(encoding="utf-8")
    )
    if lock.get("schema_version") != 2:
        raise ValueError("unsupported source lock schema")
    if lock.get("source_acquisition") != "verified-git-object-graph":
        raise ValueError("source lock must require verified Git objects")
    require_validation_artifact(lock.get("validation_artifact", {}))
    require_restore_image(engine_root)
    verify_upstream(engine_root, lock, checkout)

    overlay = lock["downstream_overlay"]
    require_digest(engine_root, overlay["patch"], "downstream patch")
    if "metadata" in overlay:
        raise ValueError(
            "the engine metadata is pinned by validation_artifact.metadata_sha256, "
            "not by the per-payload Engine/installer_data.json copy"
        )
    require_m1n1_branding_overlay(overlay["files"])
    for item in overlay["files"]:
        require_digest(engine_root, item, "overlay file")
        destination = item.get("destination")
        if not isinstance(destination, str) or not destination:
            raise ValueError("overlay destination is invalid")
    for item in lock["build_recipe"]:
        require_digest(engine_root, item, "build recipe")
    base_patch = lock["incremental_build"]["base_patch"]
    require_digest(engine_root, base_patch, "base patch")
    require_upstream_delta(
        lock["incremental_build"]["upstream_delta"],
        (engine_root / overlay["patch"]["path"]).read_text(encoding="utf-8"),
        (engine_root / base_patch["path"]).read_text(encoding="utf-8"),
    )
    require_exclude_members(lock, macho_paths=load_runtime_macho_paths(engine_root))


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("checkout", type=Path)
    args = parser.parse_args()
    verify(Path(__file__).resolve().parent, args.checkout.resolve())
    print("Locked Asahi source graph and downstream overlay verified")


if __name__ == "__main__":
    main()
