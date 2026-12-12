#!/usr/bin/env python3
"""Assemble and verify a developer disk image of an explicitly marked developer app.

Usage (through Packaging/build-developer-dmg.sh):

  developer_dmg.py build  --app APP --output DIRECTORY [--provenance FILE] [--allow-adhoc]
  developer_dmg.py verify --dmg DMG [--manifest FILE] [--provenance FILE] [--allow-adhoc]

`build` accepts only an app that build-app.sh assembled with
OMARCHY_DEVELOPER_BUILD=1 (Info.plist `OmarchyDeveloperBuild` true), carrying
its sealed developer catalog, whose signature verifies with
`codesign --verify --deep --strict`. It copies the app with ditto beside an
/Applications link into a UDZO image named `<file stem>-<version>-<build>-
Developer.dmg` (`-Developer-AdHoc.dmg` for an ad hoc signature, which needs
--allow-adhoc), never signs or re-signs anything, checks the app inside the
mounted image against the source (cdhash, identifier, team, authorities,
designated requirement and every recorded field) and writes
`<dmg>.manifest.json`. An optional provenance file is copied byte for byte to
`<dmg>.provenance.json` and recorded by its SHA-256 only; its contents are the
caller's and are not interpreted.

`verify` checks a DMG against its manifest: name, SHA-256 and size,
`hdiutil verify`, a read-only mount, the volume layout, the app's signature and
every manifest field derivable from the mounted app, and the provenance copy.

Neither command uploads, notarizes, staples or publishes: the result is a
developer artifact, never a public release (Packaging/release is the only
public path).

Tool paths come from OMARCHY_DEVELOPER_DMG_CODESIGN, _HDIUTIL and _DITTO, and
the engine source lock from OMARCHY_DEVELOPER_DMG_SOURCE_LOCK, so the portable
tests can substitute fixtures; the defaults are /usr/bin's tools and
Engine/source-lock.json. Every value the manifest records is public.
"""
from __future__ import annotations

import argparse
import datetime
import hashlib
import json
import os
from pathlib import Path
import plistlib
import re
import shutil
import signal
import subprocess
import sys
import tempfile
import time

ROOT = Path(__file__).resolve().parents[1]
IDENTITY = ROOT / "Packaging" / "identity.conf"
CATALOG_RELEASE = ROOT / "scripts" / "catalog_release.py"
DEFAULT_SOURCE_LOCK = ROOT / "Engine" / "source-lock.json"
PROG = "build-developer-dmg"

MANIFEST_SCHEMA = "omarchy-developer-dmg-manifest/1"
PUBLICATION = "not-for-publication"
LABELS = {
    "identity": "Developer build for local testing: not notarized, not stapled, not for publication",
    "adhoc": ("Ad hoc signed developer build (no signing identity, not identity-signed) for local testing: "
              "not notarized, not stapled, not for publication"),
}
MANIFEST_KEYS = frozenset(
    {"schema", "developer", "publication", "label", "notarized", "stapled", "created_utc",
     "dmg", "app", "signature", "release", "engine", "provenance", "tool"}
)
RELEASE_LIMIT = 65536
CATALOG_LIMIT = 1048576
HEX_DIGEST = re.compile(r"[0-9a-f]{64}")
CDHASH = re.compile(r"[0-9a-f]{40,64}")
TEAM = re.compile(r"[A-Z0-9]{10}")
VERSION = re.compile(r"[0-9]+\.[0-9]+\.[0-9]+([.-][A-Za-z0-9]+)*")
BUILD = re.compile(r"[1-9][0-9]*")


class Refusal(Exception):
    """A check failed; the message says which."""


def tool(name: str) -> str:
    return os.environ.get(f"OMARCHY_DEVELOPER_DMG_{name.upper()}") or f"/usr/bin/{name}"


def run(command: list[str]) -> subprocess.CompletedProcess:
    try:
        return subprocess.run(command, capture_output=True, text=True)
    except OSError as error:
        raise Refusal(f"cannot run {command[0]}: {error.strerror}") from None


def last_line(result: subprocess.CompletedProcess) -> str:
    lines = (result.stderr or result.stdout or "").strip().splitlines()
    return lines[-1] if lines else f"exit status {result.returncode}"


def read_identity(path: Path = IDENTITY) -> dict[str, str]:
    values = {}
    for line in path.read_text().splitlines():
        match = re.fullmatch(r'(INSTALLER_[A-Z0-9_]+)="([^"]*)"', line)
        if match:
            values[match.group(1)] = match.group(2)
    for name in ("INSTALLER_APP_NAME", "INSTALLER_FILE_STEM", "INSTALLER_APP_IDENTIFIER",
                 "INSTALLER_HELPER_IDENTIFIER"):
        if not values.get(name):
            raise Refusal(f"identity.conf does not set {name}")
    return values


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        for block in iter(lambda: stream.read(1 << 20), b""):
            digest.update(block)
    return digest.hexdigest()


def regular_file(path: Path, what: str) -> Path:
    if path.is_symlink() or not path.is_file():
        raise Refusal(f"{what} is missing or not a regular file: {path}")
    return path


def file_identity(path: Path) -> dict:
    return {"file_name": path.name, "sha256": sha256_file(path), "size_bytes": path.stat().st_size}


def app_section(app: Path, identity: dict[str, str]) -> dict:
    """The developer marker and bundle facts, refusing anything else."""
    if app.is_symlink() or not app.is_dir():
        raise Refusal(f"the app is missing or not a real bundle: {app}")
    expected_name = identity["INSTALLER_APP_NAME"] + ".app"
    if app.name != expected_name:
        raise Refusal(f"the app must be named {expected_name}")
    info_path = regular_file(app / "Contents" / "Info.plist", "the app's Info.plist")
    try:
        info = plistlib.loads(info_path.read_bytes())
    except Exception:
        raise Refusal("the app's Info.plist cannot be read") from None
    if not isinstance(info, dict) or info.get("OmarchyDeveloperBuild") is not True:
        raise Refusal("the app is not an explicit developer build (OmarchyDeveloperBuild is not true)")
    for flag in ("OmarchyPrivatePlainTest", "OmarchyPrivateLimineTest"):
        if flag in info:
            raise Refusal(f"the app carries the private test profile {flag}")
    if info.get("CFBundleIdentifier") != identity["INSTALLER_APP_IDENTIFIER"]:
        raise Refusal("unexpected app bundle identifier")
    version, build = info.get("CFBundleShortVersionString"), info.get("CFBundleVersion")
    if not isinstance(version, str) or not VERSION.fullmatch(version):
        raise Refusal("the app's CFBundleShortVersionString is missing or malformed")
    if not isinstance(build, str) or not BUILD.fullmatch(build):
        raise Refusal("the app's CFBundleVersion is missing or malformed")
    return {
        "bundle_name": app.name,
        "bundle_identifier": info["CFBundleIdentifier"],
        "version": version,
        "build": build,
        "developer_build": True,
        "offline_bundle": info.get("OmarchyOfflineBundle") is True,
        "info_plist_sha256": sha256_file(info_path),
    }


def signature_section(app: Path, identity: dict[str, str], allow_adhoc: bool) -> dict:
    """The app's verified signature, as codesign reports it; never changes it."""
    codesign = tool("codesign")
    result = run([codesign, "--verify", "--deep", "--strict", str(app)])
    if result.returncode != 0:
        raise Refusal(f"the app's signature does not verify (unsigned or invalid): {last_line(result)}")
    result = run([codesign, "--display", "--verbose=4", str(app)])
    if result.returncode != 0:
        raise Refusal(f"cannot read the app's signature: {last_line(result)}")
    details = result.stdout + result.stderr

    def field(name: str) -> str | None:
        match = re.search(rf"^{name}=(.*)$", details, re.MULTILINE)
        return match.group(1).strip() if match else None

    identifier, cdhash, team = field("Identifier"), field("CDHash"), field("TeamIdentifier")
    authorities = re.findall(r"^Authority=(.*)$", details, re.MULTILINE)
    adhoc = field("Signature") == "adhoc"
    flags = re.search(r"flags=0x[0-9a-f]+\(([^)]*)\)", details)
    runtime = bool(flags and "runtime" in flags.group(1).split(","))
    if identifier != identity["INSTALLER_APP_IDENTIFIER"]:
        raise Refusal("the app is signed under another identifier")
    if not cdhash or not CDHASH.fullmatch(cdhash):
        raise Refusal("cannot read the app's code directory hash")
    if adhoc:
        if not allow_adhoc:
            raise Refusal("the app is ad hoc signed; pass --allow-adhoc to package it as an ad hoc developer image")
        if authorities:
            raise Refusal("an ad hoc signature lists certificate authorities")
        team = None
        client_requirement = f'identifier "{identity["INSTALLER_APP_IDENTIFIER"]}"'
    else:
        if not team or not TEAM.fullmatch(team):
            raise Refusal("the app's signature names no team")
        if not authorities:
            raise Refusal("the app's signature names no certificate authority")
        client_requirement = (f'anchor apple generic and identifier "{identity["INSTALLER_APP_IDENTIFIER"]}" '
                              f'and certificate leaf[subject.OU] = "{team}"')
    result = run([codesign, "--display", "--requirements", "-", str(app)])
    if result.returncode != 0:
        raise Refusal(f"cannot read the app's designated requirement: {last_line(result)}")
    match = re.search(r"^#?\s*designated => (.+)$", result.stdout + result.stderr, re.MULTILINE)
    designated = match.group(1).strip() if match else None
    if not designated and not adhoc:
        raise Refusal("the app's signature has no designated requirement")
    result = run([codesign, "--verify", "--strict", f"-R={client_requirement}", str(app)])
    if result.returncode != 0:
        raise Refusal(f"the app does not satisfy its client requirement: {last_line(result)}")
    return {
        "kind": "adhoc" if adhoc else "identity",
        "identifier": identifier,
        "cdhash": cdhash,
        "team_identifier": team,
        "authorities": authorities,
        "designated_requirement": designated,
        "client_requirement": client_requirement,
        "hardened_runtime": runtime,
    }


def verify_catalog_signature(trust_root: Path, catalog: Path, signature: Path) -> None:
    result = run([sys.executable, "-I", str(CATALOG_RELEASE), "verify", str(trust_root), str(catalog), str(signature)])
    if result.returncode != 0 or "catalog_signature=passed" not in result.stdout:
        raise Refusal(f"the sealed developer catalog does not verify with the bundled trust root: {last_line(result)}")


def release_section(app: Path, identity: dict[str, str], signature: dict) -> dict:
    """The release descriptor, trust root and sealed developer catalog, each checked."""
    release = app / "Contents" / "Resources" / "Release"
    descriptor_path = regular_file(release / "release.json", "the bundled release.json")
    trust_root = regular_file(release / "trust-root.ed25519.pub", "the bundled trust root")
    catalog = regular_file(release / "catalog.json", "the sealed developer catalog")
    catalog_signature = regular_file(release / "catalog.json.sig", "the sealed developer catalog signature")
    if descriptor_path.stat().st_size > RELEASE_LIMIT:
        raise Refusal("the bundled release.json is too large")
    if trust_root.stat().st_size != 32:
        raise Refusal("the bundled trust root is not a 32-byte public key")
    if not 0 < catalog.stat().st_size <= CATALOG_LIMIT:
        raise Refusal("the sealed developer catalog is empty or too large")
    if catalog_signature.stat().st_size != 64:
        raise Refusal("the sealed developer catalog signature is not 64 bytes")
    try:
        descriptor = json.loads(descriptor_path.read_text())
    except ValueError:
        raise Refusal("the bundled release.json is not JSON") from None
    if not isinstance(descriptor, dict) or descriptor.get("schema_version") != 3:
        raise Refusal("the bundled release.json is not schema 3")
    fingerprint = "sha256:" + sha256_file(trust_root)
    if descriptor.get("trust_root_fingerprint") != fingerprint:
        raise Refusal("the bundled release.json trust root fingerprint does not match the bundled trust root")
    helper = identity["INSTALLER_HELPER_IDENTIFIER"]
    if descriptor.get("helper_mach_service_name") != helper:
        raise Refusal("the bundled release.json names another helper")
    if signature["kind"] == "adhoc":
        helper_requirement = f'identifier "{helper}"'
    else:
        helper_requirement = (f'anchor apple generic and identifier "{helper}" '
                              f'and certificate leaf[subject.OU] = "{signature["team_identifier"]}"')
    if descriptor.get("helper_code_signing_requirement") != helper_requirement:
        raise Refusal("the bundled release.json helper requirement does not match the app's signature")
    verify_catalog_signature(trust_root, catalog, catalog_signature)
    return {
        "release_json_sha256": sha256_file(descriptor_path),
        "default_channel": descriptor.get("default_channel"),
        "trust_root_fingerprint": fingerprint,
        "catalog_sha256": sha256_file(catalog),
        "catalog_size_bytes": catalog.stat().st_size,
        "catalog_signature_sha256": sha256_file(catalog_signature),
        "catalog_signature_verified": True,
    }


def bundled_engines(app: Path) -> list[dict]:
    directory = app / "Contents" / "Resources" / "Engine" / "artifacts"
    if directory.is_symlink() or not directory.is_dir():
        raise Refusal("the app carries no engine artifacts directory")
    artifacts = []
    for entry in sorted(directory.iterdir()):
        artifacts.append(file_identity(regular_file(entry, "a bundled engine artifact")))
    if not artifacts:
        raise Refusal("the app carries no engine artifact")
    return artifacts


def source_lock_engine(app_engines: list[dict]) -> dict:
    """The engine Engine/source-lock.json pins, which the app must bundle."""
    lock_path = Path(os.environ.get("OMARCHY_DEVELOPER_DMG_SOURCE_LOCK") or DEFAULT_SOURCE_LOCK)
    regular_file(lock_path, "the engine source lock")
    try:
        lock = json.loads(lock_path.read_text())
        version = lock["downstream_overlay"]["version"]
        artifact = lock["validation_artifact"]
        pinned = {"file_name": artifact["filename"], "sha256": artifact["sha256"], "size_bytes": artifact["size_bytes"]}
        upstream = lock["upstream_installer"]
    except (ValueError, KeyError, TypeError):
        raise Refusal("cannot read the inspection engine pin from the source lock") from None
    if (not isinstance(version, str) or pinned["file_name"] != f"installer-{version}.tar.gz"
            or not isinstance(pinned["sha256"], str) or not HEX_DIGEST.fullmatch(pinned["sha256"])
            or type(pinned["size_bytes"]) is not int or pinned["size_bytes"] <= 0):
        raise Refusal("cannot read the inspection engine pin from the source lock")
    if pinned not in app_engines:
        raise Refusal("the app does not bundle the inspection engine the source lock pins "
                      "(build the DMG from the checkout that built the app)")
    return {
        "source_lock_sha256": sha256_file(lock_path),
        "overlay_version": version,
        "upstream_tag": upstream.get("tag"),
        "upstream_commit": upstream.get("commit"),
        "validation_artifact": pinned,
        "bundled_artifacts": app_engines,
    }


def inspect_app(app: Path, identity: dict[str, str], allow_adhoc: bool) -> dict:
    app_facts = app_section(app, identity)
    signature = signature_section(app, identity, allow_adhoc)
    release = release_section(app, identity, signature)
    return {"app": app_facts, "signature": signature, "release": release, "engines": bundled_engines(app)}


class Interrupted(Exception):
    pass


def on_signal(number, _frame):
    raise Interrupted(f"interrupted by signal {number}")


def detach(mountpoint: Path) -> bool:
    hdiutil = tool("hdiutil")
    for attempt in range(3):
        if run([hdiutil, "detach", str(mountpoint)]).returncode == 0:
            return True
        if not os.path.ismount(mountpoint) and not any(mountpoint.iterdir()):
            return True
        time.sleep(1 + attempt)
    return run([hdiutil, "detach", "-force", str(mountpoint)]).returncode == 0


class Mounted:
    """The image attached read-only at a private mount point, always detached."""

    def __init__(self, dmg: Path):
        self.dmg = dmg
        self.mountpoint: Path | None = None

    def __enter__(self) -> Path:
        self.mountpoint = Path(tempfile.mkdtemp(prefix="omarchy-developer-dmg-mount."))
        result = run([tool("hdiutil"), "attach", "-readonly", "-nobrowse", "-noautoopen",
                      "-mountpoint", str(self.mountpoint), str(self.dmg)])
        if result.returncode != 0:
            self.__exit__(None, None, None)
            raise Refusal(f"cannot attach {self.dmg.name} read-only: {last_line(result)}")
        return self.mountpoint

    def __exit__(self, *_exception) -> None:
        if self.mountpoint is None:
            return
        mountpoint, self.mountpoint = self.mountpoint, None
        if not detach(mountpoint):
            raise Refusal(f"could not detach {mountpoint}; detach it with hdiutil detach")
        try:
            mountpoint.rmdir()
        except OSError:
            pass


def check_volume(root: Path, identity: dict[str, str]) -> Path:
    app_name = identity["INSTALLER_APP_NAME"] + ".app"
    visible = sorted(entry.name for entry in root.iterdir() if not entry.name.startswith("."))
    if visible != sorted([app_name, "Applications"]):
        raise Refusal(f"the image must hold exactly {app_name} and an Applications link (found: {', '.join(visible)})")
    link = root / "Applications"
    if not link.is_symlink() or os.readlink(link) != "/Applications":
        raise Refusal("the image's Applications entry is not a link to /Applications")
    return root / app_name


def hdiutil_verify(dmg: Path) -> None:
    result = run([tool("hdiutil"), "verify", str(dmg)])
    if result.returncode != 0:
        raise Refusal(f"hdiutil verify rejects {dmg.name}: {last_line(result)}")


def dmg_name(identity: dict[str, str], facts: dict) -> str:
    suffix = "Developer-AdHoc" if facts["signature"]["kind"] == "adhoc" else "Developer"
    return f"{identity['INSTALLER_FILE_STEM']}-{facts['app']['version']}-{facts['app']['build']}-{suffix}.dmg"


def volume_name(identity: dict[str, str]) -> str:
    return f"{identity['INSTALLER_APP_NAME']} Developer"


def compare(expected: dict, actual: dict, where: str) -> None:
    for section in ("app", "signature", "release"):
        if expected[section] != actual[section]:
            keys = sorted(key for key in set(expected[section]) | set(actual[section])
                          if expected[section].get(key) != actual[section].get(key))
            raise Refusal(f"{where}: {section} differs ({', '.join(keys)})")


def source_commit() -> dict:
    """The checkout that ran this tool, read without taking git's index lock."""
    try:
        head = run(["git", "--no-optional-locks", "-C", str(ROOT), "rev-parse", "HEAD"])
        status = run(["git", "--no-optional-locks", "-C", str(ROOT), "status", "--porcelain",
                      "--untracked-files=no"])
    except Refusal:
        head = status = None
    return {
        "name": "Packaging/build-developer-dmg.sh",
        "source_commit": head.stdout.strip() if head and head.returncode == 0 else None,
        "source_tree_modified": bool(status.stdout.strip()) if status and status.returncode == 0 else None,
        "tool_paths": {name: tool(name) for name in ("codesign", "hdiutil", "ditto")},
    }


def read_provenance(path: Path) -> bytes:
    regular_file(path, "the provenance file")
    data = path.read_bytes()
    try:
        json.loads(data)
    except ValueError:
        raise Refusal(f"the provenance file is not JSON: {path}") from None
    return data


def build(arguments) -> None:
    identity = read_identity()
    app = Path(os.path.abspath(arguments.app))
    output = Path(os.path.abspath(arguments.output))
    if output.exists() and (output.is_symlink() or not output.is_dir()):
        raise Refusal(f"the output must be a directory: {output}")
    provenance = read_provenance(Path(arguments.provenance)) if arguments.provenance else None

    facts = inspect_app(app, identity, arguments.allow_adhoc)
    engine = source_lock_engine(facts["engines"])
    output.mkdir(parents=True, exist_ok=True)
    dmg = output / dmg_name(identity, facts)
    manifest_path = dmg.with_name(dmg.name + ".manifest.json")
    provenance_path = dmg.with_name(dmg.name + ".provenance.json")
    for path in (dmg, manifest_path, provenance_path):
        if path.exists() or path.is_symlink():
            raise Refusal(f"refusing to overwrite {path}")

    work = Path(tempfile.mkdtemp(prefix=".omarchy-developer-dmg.", dir=output))
    try:
        stage = work / "stage"
        stage.mkdir()
        result = run([tool("ditto"), str(app), str(stage / app.name)])
        if result.returncode != 0:
            raise Refusal(f"ditto could not copy the app: {last_line(result)}")
        (stage / "Applications").symlink_to("/Applications")
        image = work / "developer.dmg"
        result = run([tool("hdiutil"), "create", "-volname", volume_name(identity), "-srcfolder", str(stage),
                      "-fs", "HFS+", "-format", "UDZO", "-imagekey", "zlib-level=9", str(image)])
        if result.returncode != 0:
            raise Refusal(f"hdiutil create failed: {last_line(result)}")
        hdiutil_verify(image)
        with Mounted(image) as mountpoint:
            inner = inspect_app(check_volume(mountpoint, identity), identity, arguments.allow_adhoc)
            compare(facts, inner, "the app inside the image differs from the source app")
            if inner["engines"] != facts["engines"]:
                raise Refusal("the app inside the image carries different engine artifacts")
        image.rename(dmg)
    finally:
        shutil.rmtree(work, ignore_errors=True)

    manifest = {
        "schema": MANIFEST_SCHEMA,
        "developer": True,
        "publication": PUBLICATION,
        "label": LABELS[facts["signature"]["kind"]],
        "notarized": False,
        "stapled": False,
        "created_utc": datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "dmg": {**file_identity(dmg), "volume_name": volume_name(identity), "format": "UDZO",
                "filesystem": "HFS+", "signed": False},
        "app": facts["app"],
        "signature": facts["signature"],
        "release": facts["release"],
        "engine": engine,
        "provenance": None,
        "tool": source_commit(),
    }
    if provenance is not None:
        with provenance_path.open("xb") as stream:
            stream.write(provenance)
        manifest["provenance"] = {
            "source_file_name": Path(arguments.provenance).name,
            "file_name": provenance_path.name,
            "sha256": hashlib.sha256(provenance).hexdigest(),
            "size_bytes": len(provenance),
        }
    with manifest_path.open("x", encoding="utf-8") as stream:
        json.dump(manifest, stream, indent=2, sort_keys=True)
        stream.write("\n")
    kind = "ad hoc signed" if facts["signature"]["kind"] == "adhoc" else "signed"
    print(f"{PROG}: built {dmg} ({kind} developer app; not notarized, not for publication)")
    print(f"{PROG}: manifest {manifest_path}")
    print(f"sha256: {manifest['dmg']['sha256']}")


def load_manifest(path: Path) -> dict:
    regular_file(path, "the manifest")
    try:
        manifest = json.loads(path.read_text())
    except ValueError:
        raise Refusal("the manifest is not JSON") from None
    if not isinstance(manifest, dict) or set(manifest) != MANIFEST_KEYS:
        raise Refusal("the manifest does not have the developer image schema's fields")
    if manifest["schema"] != MANIFEST_SCHEMA:
        raise Refusal("the manifest has another schema")
    for section in ("dmg", "app", "signature", "release", "engine"):
        if not isinstance(manifest[section], dict):
            raise Refusal(f"the manifest's {section} section is malformed")
    kind = manifest["signature"].get("kind")
    if (manifest["developer"] is not True or manifest["publication"] != PUBLICATION
            or kind not in LABELS or manifest["label"] != LABELS[kind]
            or manifest["notarized"] is not False or manifest["stapled"] is not False
            or manifest["dmg"].get("signed") is not False):
        raise Refusal("the manifest does not describe an unpublished developer image")
    return manifest


def verify(arguments) -> None:
    identity = read_identity()
    dmg = Path(os.path.abspath(arguments.dmg))
    regular_file(dmg, "the image")
    manifest_path = Path(arguments.manifest) if arguments.manifest else dmg.with_name(dmg.name + ".manifest.json")
    manifest = load_manifest(manifest_path)
    recorded = manifest["dmg"]
    if recorded.get("file_name") != dmg.name:
        raise Refusal("the manifest names another image")
    if dmg.stat().st_size != recorded.get("size_bytes"):
        raise Refusal("the image's size differs from the manifest")
    if sha256_file(dmg) != recorded.get("sha256"):
        raise Refusal("the image's SHA-256 differs from the manifest")

    recorded_provenance = manifest["provenance"]
    if recorded_provenance is None:
        if arguments.provenance:
            raise Refusal("the manifest records no provenance file")
    else:
        if not isinstance(recorded_provenance, dict):
            raise Refusal("the manifest's provenance section is malformed")
        path = Path(arguments.provenance) if arguments.provenance else dmg.with_name(dmg.name + ".provenance.json")
        data = read_provenance(path)
        if (hashlib.sha256(data).hexdigest() != recorded_provenance.get("sha256")
                or len(data) != recorded_provenance.get("size_bytes")):
            raise Refusal("the provenance file differs from the manifest")

    adhoc = manifest["signature"].get("kind") == "adhoc"
    if adhoc and not arguments.allow_adhoc:
        raise Refusal("the manifest describes an ad hoc signed app; pass --allow-adhoc to verify it")
    hdiutil_verify(dmg)
    with Mounted(dmg) as mountpoint:
        inner = inspect_app(check_volume(mountpoint, identity), identity, arguments.allow_adhoc)
        expected = {section: manifest[section] for section in ("app", "signature", "release")}
        compare(expected, inner, "the app inside the image differs from the manifest")
        engine = manifest["engine"]
        if inner["engines"] != engine.get("bundled_artifacts") or engine.get("validation_artifact") not in inner["engines"]:
            raise Refusal("the app inside the image carries engine artifacts the manifest does not record")
    if dmg_name(identity, inner) != dmg.name:
        raise Refusal("the image's name does not match the app it holds")
    kind = "ad hoc signed" if adhoc else f"signed by team {inner['signature']['team_identifier']}"
    print(f"{PROG}: verified {dmg.name} against its manifest ({kind} developer app; "
          f"cdhash {inner['signature']['cdhash']}; not notarized, not for publication)")


def main(argv: list[str]) -> int:
    parser = argparse.ArgumentParser(prog=PROG, description="Assemble or verify a developer DMG; never publishes.")
    commands = parser.add_subparsers(dest="command", required=True)
    build_parser = commands.add_parser("build", help="assemble a developer DMG and its manifest")
    build_parser.add_argument("--app", required=True)
    build_parser.add_argument("--output", required=True)
    build_parser.add_argument("--provenance")
    build_parser.add_argument("--allow-adhoc", action="store_true")
    verify_parser = commands.add_parser("verify", help="check a developer DMG against its manifest")
    verify_parser.add_argument("--dmg", required=True)
    verify_parser.add_argument("--manifest")
    verify_parser.add_argument("--provenance")
    verify_parser.add_argument("--allow-adhoc", action="store_true")
    arguments = parser.parse_args(argv)
    if os.geteuid() == 0:
        print(f"{PROG}: never run as root", file=sys.stderr)
        return 1
    for number in (signal.SIGINT, signal.SIGTERM, signal.SIGHUP):
        signal.signal(number, on_signal)
    try:
        (build if arguments.command == "build" else verify)(arguments)
    except (Refusal, Interrupted) as error:
        print(f"{PROG}: {error}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
