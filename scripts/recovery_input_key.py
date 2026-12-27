#!/usr/bin/env python3
"""Deterministic fingerprint of every repository input that builds the native
Recovery app (`Recovery/build-recovery.sh` via `.github/workflows/recovery-app.yml`).

Used by `recovery-app-publish.yml` to tag pre-built attested Recovery artifacts
and by `mac-image.yml` to verify whether a pre-built artifact matches the
current `main` checkout without acquiring a macOS runner.
"""
from __future__ import annotations

import argparse
import hashlib
import re
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
RECOVERY_WORKFLOW = ROOT / ".github" / "workflows" / "recovery-app.yml"

# Every repository path whose contents influence `Recovery/build-app.sh recovery`:
# - `Recovery`: the Recovery Swift package, native auth C code, resources, build scripts
# - `Packaging/identity.conf`: INSTALLER_RECOVERY_APP_NAME used when tarring the bundle
# - `Development/RecoveryAccountQualification`: generates omarchy-recovery-app.json
# - `Package.swift`: defines RecoveryAccountCore and RecoveryAccountQualification
INPUT_PATHS = (
    "Recovery",
    "Packaging/identity.conf",
    "Development/RecoveryAccountQualification",
    "Package.swift",
    "scripts/stage1-execute-window.json",
    ".github/workflows/recovery-app.yml",
)

DEVELOPER_DIR_RE = re.compile(r"^\s*DEVELOPER_DIR:\s*(.+?)\s*$", re.M)


def _parse_yaml_scalar(raw: str) -> str:
    value = raw.strip()
    if not value:
        return ""
    if value[0] in ("'", '"'):
        quote = value[0]
        end = value.find(quote, 1)
        if end == -1:
            raise RuntimeError(f"unterminated quoted DEVELOPER_DIR scalar: {raw!r}")
        trailing = value[end + 1:].strip()
        if trailing and not trailing.startswith("#"):
            raise RuntimeError(f"unexpected trailing content in DEVELOPER_DIR: {raw!r}")
        return value[1:end]
    # Unquoted YAML scalar: strip inline comment preceded by whitespace.
    value = re.split(r"\s+#", value, maxsplit=1)[0].strip()
    return value


def workflow_text_at_ref(repo: Path, ref: str) -> str:
    result = subprocess.run(
        ["git", "-C", str(repo), "show", f"{ref}:.github/workflows/recovery-app.yml"],
        capture_output=True,
        text=True,
    )
    if result.returncode != 0:
        raise RuntimeError(f"git show {ref}:.github/workflows/recovery-app.yml failed: {result.stderr.strip()}")
    return result.stdout


def default_developer_dir(repo: Path = ROOT, ref: str = "HEAD") -> str:
    match = DEVELOPER_DIR_RE.search(workflow_text_at_ref(repo, ref))
    if match is None:
        raise RuntimeError(f"could not find DEVELOPER_DIR in {ref}:.github/workflows/recovery-app.yml")
    return _parse_yaml_scalar(match.group(1))


def git_object_id(repo: Path, ref: str, path: str) -> str:
    result = subprocess.run(
        ["git", "-C", str(repo), "rev-parse", "--verify", f"{ref}:{path}"],
        capture_output=True,
        text=True,
    )
    if result.returncode != 0:
        raise RuntimeError(f"git rev-parse {ref}:{path} failed: {result.stderr.strip()}")
    oid = result.stdout.strip()
    if not re.fullmatch(r"[0-9a-f]{40}", oid):
        raise RuntimeError(f"unexpected git object id for {ref}:{path}: {oid!r}")
    return oid


def compute_key(repo: Path = ROOT, ref: str = "HEAD", developer_dir: str | None = None) -> tuple[str, dict[str, str]]:
    dev_dir = developer_dir if developer_dir is not None else default_developer_dir(repo, ref)
    if not dev_dir or any(ch.isspace() for ch in dev_dir):
        raise RuntimeError(f"invalid DEVELOPER_DIR: {dev_dir!r}")
    entries: dict[str, str] = {"developer_dir": dev_dir}
    for path in INPUT_PATHS:
        entries[path] = git_object_id(repo, ref, path)
    payload = "".join(f"{key}={entries[key]}\n" for key in sorted(entries)).encode()
    return hashlib.sha256(payload).hexdigest(), entries


def release_tag(key: str) -> str:
    if not re.fullmatch(r"[0-9a-f]{64}", key):
        raise ValueError(f"invalid recovery input key: {key!r}")
    return f"recovery-{key[:16]}"


def main(argv: list[str]) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--repo", type=Path, default=ROOT)
    parser.add_argument("--ref", default="HEAD")
    parser.add_argument("--developer-dir", default=None)
    parser.add_argument("--tag", action="store_true", help="Print release tag recovery-<key[:16]>")
    parser.add_argument("--github-output", action="store_true", help="Print key=... and tag=... lines")
    args = parser.parse_args(argv)
    try:
        key, _ = compute_key(args.repo, args.ref, args.developer_dir)
    except RuntimeError as error:
        print(f"recovery_input_key: {error}", file=sys.stderr)
        return 1
    if args.github_output:
        print(f"key={key}")
        print(f"tag={release_tag(key)}")
    elif args.tag:
        print(release_tag(key))
    else:
        print(key)
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
