#!/usr/bin/env python3
"""Build, gate, sign and publish an Omarchy Mac channel catalog.

The Mac catalog workflow (.github/workflows/mac-catalog.yml) runs each stage
as its own job, so the job that holds the catalog key does nothing but sign:

  prepare         validate the inputs, refuse an image without a passing VM
                  evidence record for its exact sha256, optionally check that
                  every artifact URL serves the pinned bytes, and write the
                  unsigned catalog-<channel>.json
  check-evidence  re-check a built catalog's payload digest against the
                  evidence record (the signing job runs it again)
  check-engine    refuse an rc or stable catalog whose engine is not the one
                  Engine/source-lock.json pins, unless the owner allows that
                  digest (edge is exempt; the signing job runs it)
  sign          sign a catalog with the Ed25519 key in an environment
                  variable or file, wrap it in the channel envelope and verify
                  the result against the trust root
  verify-envelope verify a signed envelope against the trust root
  show-channels   compare the app and engine versions in all three signed
                  catalogs, optionally showing the image offered to one Mac
  verify          `verify PUBLIC_KEY CATALOG SIGNATURE`, the portable form of
                  `catalog-signing.swift verify`
  promote         build an rc or stable catalog from a published (or named)
                  channel's signed catalog: verify its signature, keep every
                  pinned artifact and digest, bump only the sequence. Real
                  promotion is parked and needs --real --confirm
  check-promotion re-check a promoted catalog against its signed source (the
                  signing job runs it again)
  publish         publish a verified envelope to the catalog host, refusing a
                  sequence that does not move forward
  tombstone       build a channel-bound Schema-4 stopgap upgrade tombstone from
                  a verified signed catalog (preserving its last valid model
                  list, never models: [])
  public-key      write the public key of a signing key (a setup check)

Signing uses OpenSSL 3 (`pkeyutl -rawin`), so it runs on a Linux or macOS
runner. The signature is the same raw 64-byte Ed25519 signature that
`catalog-signing.swift sign-keychain` makes, and the envelope is the one
`publish-channels envelope` writes; `catalog-signing.swift verify` and the
app's verifier accept both.

The key is the 32 raw Ed25519 private-key bytes (`catalog-signing.swift
generate` writes them), carried in an environment variable as base64. It goes
to OpenSSL on stdin, never on a command line or on disk, and is dropped from
the environment before any child process starts.

The input, evidence and host formats are documented in
docs/catalog-release.md.
"""
from __future__ import annotations

import argparse
import base64
import binascii
import datetime
import hashlib
import http.client
import io
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import time
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))
import supported_models  # noqa: E402
import r2_s3  # noqa: E402

IDENTITY = ROOT / "Packaging" / "identity.conf"
DEFAULT_TRUST_ROOT = ROOT / "Release" / "trust-root.ed25519.pub"
SOURCE_LOCK = ROOT / "Engine" / "source-lock.json"
PUBLISH_CHANNELS = ROOT / "scripts" / "publish-channels"

SCHEMA_VERSION = 4
SCHEMA_5 = 5
SUPPORTED_SCHEMA_VERSIONS = (SCHEMA_VERSION, SCHEMA_5)
# Minimum installer version a Schema-4 stopgap upgrade tombstone must enforce
# so pre-cutover apps (<= v2.4.x) cannot install from a retired stopgap host.
TOMBSTONE_MINIMUM_VERSION = "2.5.0"
# Channels a catalog is built for from an image and its VM evidence: edge from
# an edge image, rc and stable from an image of that lane (built from the
# channel for a release tag, image-builder/bin/mac-image-check name). Promotion
# (parked) re-signs a published catalog's exact pins instead.
CHANNELS = ("edge", "rc", "stable")
RELEASE_CHANNELS = ("rc", "stable")
PROMOTED_CHANNELS = ("rc", "stable")
SIGNED_CHANNELS = ("edge", "rc", "stable")
# A catalog is promoted only forward along this order: edge to rc or
# stable, rc to stable.
CHANNEL_ORDER = ("edge", "rc", "stable")
# The only catalog keys a promotion changes outright. `channel` is among them
# because a promoted catalog is served at the target channel's URL and must say
# so; its new value is checked against the target, not left free. `models` is
# compared on its own: a promotion may drop a Mac the target has not qualified
# for, but never change what a surviving one pins.
PROMOTION_FIELDS = ("sequence", "issuedAt", "channel")
PROMOTION_COMPARED_SEPARATELY = ("models",)
# The harness's fresh-install scenarios (omarchy-mac-pkgs
# tools/acceptance/mac-image): every one must pass for the image's sha256.
REQUIRED_SCENARIOS = ("first-boot", "conversion", "second-boot")
SCENARIO_RESULTS = ("pass", "fail", "skip")
MAXIMUM_PART_COUNT = 16
MAXIMUM_CATALOG_BYTES = 1_048_576

SHA256 = re.compile(r"^[0-9a-f]{64}\Z")
ENGINE_DIGEST = re.compile(r"^sha256:[0-9a-f]{64}\Z")
REVISION = re.compile(r"^[0-9a-f]{40}\Z")
ASAHI_TAG = re.compile(r"^v[0-9]+\.[0-9]+\.[0-9]+\Z")
ENGINE_VERSION = re.compile(r"^v[0-9A-Za-z+._-]{1,127}\Z")
EVIDENCE_REVISION = re.compile(r"^[0-9a-z.-]{1,128}\Z")
INSTALLER_VERSION = re.compile(r"^(?:0|[1-9][0-9]*)\.(?:0|[1-9][0-9]*)\.(?:0|[1-9][0-9]*)\Z")
ISO_UTC_TIMESTAMP = re.compile(r"^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z\Z")
URL_EMBEDDED_VERSION = re.compile(
    r"(?:^|[^0-9])v?((?:0|[1-9][0-9]*)\.(?:0|[1-9][0-9]*)\.(?:0|[1-9][0-9]*))(?![0-9])"
)

SWIFT_UINT64_MAX = supported_models.SWIFT_UINT64_MAX


def _is_uint64_positive(value: object) -> bool:
    return supported_models.is_valid_uint64_positive(value)


def _is_supported_schema(value: object) -> bool:
    return type(value) is int and value in SUPPORTED_SCHEMA_VERSIONS


# An image name (image-builder/bin/mac-image-check name):
# omarchy-mac-<channel>-<YYYY.MM.DD>-<package set id>-<image id>, the image id
# being the first 12 hex digits of the payload's sha256. Images built before
# the image id was added (their releases, and the catalogs that pin them, are
# live) are named without it, and a catalog may still be prepared for one.
IMAGE_NAME = re.compile(r"^omarchy-mac-([a-z]+)-[0-9]{4}\.[0-9]{2}\.[0-9]{2}-[0-9a-f]{12}(?:-([0-9a-f]{12}))?\Z")
# An rc or stable image is named from its release tag (without the v) and Mac
# revision; its payload's sha256 stays its identity, and a respin takes the
# next revision rather than replacing a published release.
_RELEASE_VERSION = r"^omarchy-mac-(?:0|[1-9][0-9]*)\.(?:0|[1-9][0-9]*)\.(?:0|[1-9][0-9]*)"
_RELEASE_SUFFIX = r"-r[1-9][0-9]{0,2}-[0-9]{4}\.[0-9]{2}\.[0-9]{2}-[0-9a-f]{12}\Z"
RELEASE_IMAGE_NAMES = {
    # A bare -rc is a final tag built on the rc lane (channel_set.release_image_label).
    "rc": re.compile(_RELEASE_VERSION + r"-rc(?:[1-9][0-9]*)?" + _RELEASE_SUFFIX),
    "stable": re.compile(_RELEASE_VERSION + _RELEASE_SUFFIX),
}
FINAL_TAG_ON_RC = re.compile(_RELEASE_VERSION + r"-rc" + _RELEASE_SUFFIX)
FILE_NAME = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._+-]{0,254}\Z")

# PKCS#8 and SubjectPublicKeyInfo prefixes of an Ed25519 key (RFC 8410).
PRIVATE_KEY_DER_PREFIX = bytes.fromhex("302e020100300506032b657004220420")
PUBLIC_KEY_DER_PREFIX = bytes.fromhex("302a300506032b6570032100")


class Refusal(Exception):
    """An input, evidence record or host state the release must not accept."""


# ── identity and inputs ──────────────────────────────────────────────────────


def identity() -> dict[str, str]:
    values = {}
    for line in IDENTITY.read_text().splitlines():
        match = re.fullmatch(r'(INSTALLER_[A-Z0-9_]+)="([^"]*)"', line.strip())
        if match:
            values[match.group(1)] = match.group(2)
    return values


def stopgap_repo() -> str:
    repo = identity()["INSTALLER_CATALOG_STOPGAP_REPO"]
    if not re.fullmatch(r"[A-Za-z0-9-]+/[A-Za-z0-9._-]+", repo):
        raise Refusal(f"invalid stopgap repository: {repo}")
    return repo


def artifact_bases() -> list[str]:
    """Where a catalog may point: immutable release paths only."""
    catalog_base = identity()["INSTALLER_CATALOG_BASE"]
    return [
        f"{catalog_base}/releases/",
        f"{catalog_base}/engine/",
        f"https://github.com/{stopgap_repo()}/releases/download/",
    ]


def installer_bases() -> list[str]:
    catalog_base = identity()["INSTALLER_CATALOG_BASE"]
    return [
        f"{catalog_base}/installer/",
        f"https://github.com/{stopgap_repo()}/releases/download/",
    ]


def check_url(url: object, field: str, bases: list[str], file_name: str | None = None) -> str:
    if (
        not isinstance(url, str)
        or len(url) > 2048
        or any(ord(ch) <= 0x20 or ord(ch) == 0x7F for ch in url)
    ):
        raise Refusal(f"{field} must be a URL string")
    try:
        parsed = urllib.parse.urlsplit(url)
        _ = parsed.port
    except ValueError:
        raise Refusal(f"{field} is not a valid https URL: {url}") from None
    if parsed.scheme != "https" or not parsed.hostname:
        raise Refusal(f"{field} must be https: {url}")
    if (
        parsed.username is not None
        or parsed.password is not None
        or parsed.query
        or parsed.fragment
        or "?" in url
        or "#" in url
        or "%" in url
    ):
        raise Refusal(f"{field} must be a plain https URL without credentials, query or escapes: {url}")
    segments = parsed.path.split("/")
    if any(segment in ("", ".", "..") for segment in segments[1:]):
        raise Refusal(f"{field} has an empty or relative path segment: {url}")
    if not any(url.startswith(base) for base in bases):
        raise Refusal(f"{field} is not under an allowed release location ({', '.join(bases)}): {url}")
    github_prefix = f"https://github.com/{stopgap_repo()}/releases/download/"
    if url.startswith(github_prefix):
        rest = url[len(github_prefix):].split("/")
        # Catalog tags are the only mutable releases; nothing a catalog pins
        # may live there, and an asset sits directly under its tag.
        if len(rest) != 2 or rest[0].startswith("catalog-"):
            raise Refusal(f"{field} must name an asset of an immutable release tag: {url}")
    if file_name is not None and segments[-1] != file_name:
        raise Refusal(f"{field} must end with its fileName {file_name}: {url}")
    return url


def check_keys(document: object, field: str, required: set[str], optional: set[str] = frozenset()) -> dict:
    if not isinstance(document, dict):
        raise Refusal(f"{field} must be a JSON object")
    keys = set(document)
    missing = required - keys
    if missing:
        raise Refusal(f"{field} is missing {', '.join(sorted(missing))}")
    unknown = keys - required - optional
    if unknown:
        raise Refusal(f"{field} has unknown keys {', '.join(sorted(unknown))}")
    return document


def check_artifact(document: object, field: str, allow_parts: bool = False) -> dict:
    optional = {"parts"} if allow_parts else set()
    document = check_keys(document, field, {"url", "fileName", "sizeBytes", "sha256"}, optional)
    name = document["fileName"]
    if not isinstance(name, str) or not FILE_NAME.fullmatch(name):
        raise Refusal(f"{field}.fileName must be a plain file name: {name}")
    size = document["sizeBytes"]
    if not _is_uint64_positive(size):
        raise Refusal(f"{field}.sizeBytes must be a positive integer within uint64 range")
    if not isinstance(document["sha256"], str) or not SHA256.fullmatch(document["sha256"]):
        raise Refusal(f"{field}.sha256 must be 64 lowercase hex digits")
    check_url(document["url"], f"{field}.url", artifact_bases(), name)
    if "parts" in document:
        parts = document["parts"]
        if not isinstance(parts, list) or not 2 <= len(parts) <= MAXIMUM_PART_COUNT:
            raise Refusal(f"{field}.parts must list 2 to {MAXIMUM_PART_COUNT} parts")
        names = set()
        total = 0
        for index, part in enumerate(parts):
            part = check_artifact(part, f"{field}.parts[{index}]")
            if part["fileName"] == name or part["fileName"] in names:
                raise Refusal(f"{field}.parts[{index}].fileName must be distinct: {part['fileName']}")
            names.add(part["fileName"])
            total += part["sizeBytes"]
        if total != size:
            raise Refusal(f"{field}.parts sum to {total} bytes but sizeBytes is {size}")
    return document


def check_engine(document: object, source_lock: Path = SOURCE_LOCK) -> dict:
    fields = {"version", "downstreamRevision"}
    asahi = {"asahiInstallerTag", "asahiInstallerRevision", "asahiInstallerDataRevision"}
    document = check_keys(document, "engine", {"url", "fileName", "sizeBytes", "sha256"} | fields, asahi)
    artifact = check_artifact({key: document[key] for key in ("url", "fileName", "sizeBytes", "sha256")}, "engine")
    if not isinstance(document["version"], str) or not ENGINE_VERSION.fullmatch(document["version"]):
        raise Refusal(f"engine.version is not an engine version: {document['version']}")
    lock = json.loads(source_lock.read_text())
    resolved = {
        "version": document["version"],
        "downstreamRevision": document["downstreamRevision"],
        "asahiInstallerTag": document.get("asahiInstallerTag", lock["upstream_installer"]["tag"]),
        "asahiInstallerRevision": document.get("asahiInstallerRevision", lock["upstream_installer"]["commit"]),
        "asahiInstallerDataRevision": document.get(
            "asahiInstallerDataRevision", lock["upstream_metadata"]["commit"]
        ),
        "artifact": artifact,
    }
    if not isinstance(resolved["asahiInstallerTag"], str) or not ASAHI_TAG.fullmatch(resolved["asahiInstallerTag"]):
        raise Refusal("engine.asahiInstallerTag must look like vX.Y.Z")
    for key in ("downstreamRevision", "asahiInstallerRevision", "asahiInstallerDataRevision"):
        if not isinstance(resolved[key], str) or not REVISION.fullmatch(resolved[key]):
            raise Refusal(f"engine.{key} must be a 40-character lowercase hex revision")
    return resolved


def pipeline_engine(document: object, source_lock: Path = SOURCE_LOCK) -> dict:
    """The engine block for .github/mac-release-pipeline.json's run: the pin
    from Engine/source-lock.json, the only place the engine is pinned, plus the
    config's downstreamRevision. The archive is served from the catalog base's
    engine/<version>/, where mac-mirror.yml copies it from its published
    engine-<version> release; --verify-remote refuses a catalog whose engine
    was never mirrored."""
    document = check_keys(document, "engine", {"downstreamRevision"})
    lock = json.loads(source_lock.read_text())
    version = lock["downstream_overlay"]["version"]
    artifact = lock["validation_artifact"]
    engine = {
        "version": version,
        "url": f"{identity()['INSTALLER_CATALOG_BASE']}/engine/{version}/{artifact['filename']}",
        "fileName": artifact["filename"],
        "sizeBytes": artifact["size_bytes"],
        "sha256": artifact["sha256"],
        "downstreamRevision": document["downstreamRevision"],
    }
    check_engine(engine, source_lock=source_lock)
    return engine


def version_tuple(value: str) -> tuple[int, ...]:
    return tuple(int(part) for part in value.split("."))


def engine_app_floor(engine: dict | None, source_lock: Path = SOURCE_LOCK) -> tuple[int, ...]:
    """The oldest app ENGINE runs under. Engine/source-lock.json records it for
    the engine it pins (downstream_overlay.minimum_app_version), matched by the
    archive's digest, not its name: engines from that pin on carry no decoder
    and run the app's signed Contents/Helpers copy, which older apps lack.
    Every other engine needs app 2.1.0, the floor of every catalog."""
    lock = json.loads(source_lock.read_text())
    # A raw engine block carries its digest at the top; check_engine moves it under artifact.
    digest = None if engine is None else engine.get("sha256", engine.get("artifact", {}).get("sha256"))
    if digest == lock["validation_artifact"]["sha256"]:
        return version_tuple(lock["downstream_overlay"].get("minimum_app_version", "2.1.0"))
    return (2, 1, 0)


def check_installer(document: object, engine: dict | None = None, source_lock: Path = SOURCE_LOCK) -> dict:
    document = check_keys(document, "installer", {"minimumVersion", "latestVersion", "downloadURL"})
    for key in ("minimumVersion", "latestVersion"):
        if not supported_models.is_valid_installer_version(document[key]):
            raise Refusal(f"installer.{key} must look like X.Y.Z")
    if version_tuple(document["minimumVersion"]) > version_tuple(document["latestVersion"]):
        raise Refusal("installer.minimumVersion is newer than installer.latestVersion")
    # Every engine since .18 sends recommendation fields that only app 2.1.0
    # and later decode, so every catalog turns older apps away.
    if version_tuple(document["minimumVersion"]) < (2, 1, 0):
        raise Refusal("every catalog needs app 2.1.0 or later: installer.minimumVersion must be at least 2.1.0")
    floor = engine_app_floor(engine, source_lock=source_lock)
    if version_tuple(document["minimumVersion"]) < floor:
        wanted = ".".join(map(str, floor))
        raise Refusal(f"this engine needs app {wanted} or later: installer.minimumVersion must be at least {wanted}")
    check_url(document["downloadURL"], "installer.downloadURL", installer_bases())
    return document


def check_channel_minimum_versions(document: object, installer: dict) -> dict[str, str]:
    """Validate optional per-channel app floor overrides in
    .github/mac-release-pipeline.json. Overrides may only raise a lane's
    minimumVersion above installer.minimumVersion (never weaken the shared or
    engine floor) and may never exceed installer.latestVersion."""
    if not isinstance(document, dict):
        raise Refusal("channelMinimumVersions must be a JSON object")
    base_min = version_tuple(installer["minimumVersion"])
    latest = version_tuple(installer["latestVersion"])
    validated: dict[str, str] = {}
    for lane, minimum in document.items():
        if lane not in CHANNELS:
            raise Refusal(
                f"channelMinimumVersions has unknown channel {lane!r} "
                f"(expected {', '.join(CHANNELS)})"
            )
        if not supported_models.is_valid_installer_version(minimum):
            raise Refusal(f"channelMinimumVersions.{lane} must look like X.Y.Z")
        parsed = version_tuple(minimum)
        if parsed < base_min:
            raise Refusal(
                f"channelMinimumVersions.{lane} ({minimum}) is older than "
                f"installer.minimumVersion ({installer['minimumVersion']})"
            )
        if parsed > latest:
            raise Refusal(
                f"channelMinimumVersions.{lane} ({minimum}) is newer than "
                f"installer.latestVersion ({installer['latestVersion']})"
            )
        validated[lane] = minimum
    return validated


def check_pipeline_config(
    config: object,
    engine: dict | None = None,
    *,
    source_lock: Path = SOURCE_LOCK,
    allow_null_installer: bool = False,
) -> tuple[dict | None, dict[str, str]]:
    """Validate .github/mac-release-pipeline.json's top-level keys, installer
    block, and optional channelMinimumVersions overrides."""
    config = check_keys(
        config,
        "pipeline config",
        {"engine", "installer"},
        {"channelMinimumVersions"},
    )
    raw_installer = config["installer"]
    if raw_installer is None:
        if not allow_null_installer:
            raise Refusal("pipeline config names no app release (installer); set it before running a real release")
        if "channelMinimumVersions" in config:
            raise Refusal("channelMinimumVersions requires an installer block")
        return None, {}
    base = check_installer(raw_installer, engine, source_lock=source_lock)
    overrides = (
        check_channel_minimum_versions(config["channelMinimumVersions"], base)
        if "channelMinimumVersions" in config
        else {}
    )
    return base, overrides


def pipeline_installer(
    config: object,
    channel: str,
    engine: dict | None = None,
    source_lock: Path = SOURCE_LOCK,
) -> dict:
    """Resolve the 3-key installer block for CHANNEL from
    .github/mac-release-pipeline.json, applying channelMinimumVersions[CHANNEL]
    when configured."""
    check_channel(channel)
    base, overrides = check_pipeline_config(config, engine, source_lock=source_lock)
    assert base is not None
    resolved = dict(base)
    if channel in overrides:
        resolved["minimumVersion"] = overrides[channel]
    return check_installer(resolved, engine, source_lock=source_lock)


def check_app_floor(installer: dict, channel: str, schema_version: int = SCHEMA_VERSION) -> None:
    """Refuse, before anything is uploaded, an app floor below what a Mac
    CHANNEL offers needs (supported_models.catalog_errors refuses the catalog
    itself later)."""
    offered = supported_models.boards_for(channel)
    if schema_version >= SCHEMA_5:
        minimums = supported_models.app_minimums()
        model_minimums = {
            identifier: minimums[identifier]
            for identifier in offered
            if identifier in minimums
        }
        errors = supported_models.app_minimum_errors(
            installer["minimumVersion"],
            offered,
            model_minimums=model_minimums,
            schema_version=schema_version,
            latest_version=installer.get("latestVersion"),
        )
    else:
        errors = supported_models.app_minimum_errors(
            installer["minimumVersion"], offered)
    if errors:
        raise Refusal("; ".join(errors))


def check_image_name(name: object, channel: str, payload_sha256: str | None = None) -> str:
    """NAME, an image built for CHANNEL. A name with an image id must name
    PAYLOAD_SHA256 when given; an older name without one is accepted as is.
    An rc or stable catalog takes only an image of that lane, named from its release tag."""
    if channel in RELEASE_CHANNELS:
        if not isinstance(name, str) or RELEASE_IMAGE_NAMES[channel].fullmatch(name) is None:
            shape = "X.Y.Z-rc[N]" if channel == "rc" else "X.Y.Z"
            raise Refusal(f"image must be omarchy-mac-<{shape}>-r<revision>-<YYYY.MM.DD>-<12 hex package set id>,"
                          f" not built for the {channel} lane: {name}")
        return name
    match = IMAGE_NAME.fullmatch(name) if isinstance(name, str) else None
    if match is None:
        raise Refusal("image must be omarchy-mac-<channel>-<YYYY.MM.DD>-<12 hex package set id>-<12 hex image id>"
                      f" (or, for an image built before image ids, without the image id): {name}")
    if match.group(1) != channel:
        raise Refusal(f"image {name} was not built for the {channel} channel")
    if match.group(2) is not None and payload_sha256 is not None and match.group(2) != payload_sha256[:12]:
        raise Refusal(f"image {name} names image id {match.group(2)}, not the payload's sha256 {payload_sha256}")
    return name


def check_release_image(image: str, channel: str, payload: dict, metadata: dict, evidence: dict) -> None:
    """catalog-rc and catalog-stable take only the image of that lane that
    passed VM acceptance. Such a name carries no image id, so it is tied to the
    image three ways: the evidence records that image
    (mac-acceptance-record.py --image, the build's artifact name), the payload
    is that image's zip for the lane (the lane and date mac-image.yml stages),
    and every artifact is in the image's own release (as mac-upload.py publishes
    it). A payload of another lane and its evidence under this name fail all three."""
    recorded = evidence.get("image")
    if recorded is None:
        raise Refusal(f"the VM evidence names no image: catalog-{channel} takes only the {channel} image {image} that passed acceptance")
    if recorded != image:
        raise Refusal(f"the VM evidence is for {recorded}, not {image}")
    date = re.search(r"-r[1-9][0-9]{0,2}-([0-9]{4}\.[0-9]{2}\.[0-9]{2})-[0-9a-f]{12}\Z", image).group(1)
    expected = f"omarchy-{date}-aarch64-apple-silicon-mac-{channel}-os-package.zip"
    if payload["fileName"] != expected:
        raise Refusal(f"the payload {payload['fileName']} is not {image}'s {channel} zip ({expected})")
    urls = [("payload", payload["url"]), *(("payload part", part["url"]) for part in payload.get("parts", [])),
            ("installer_data", metadata["url"])]
    for field, url in urls:
        try:
            segments = urllib.parse.urlsplit(url).path.split("/")
        except ValueError:
            raise Refusal(f"{field} has an invalid URL: {url}") from None
        if len(segments) < 2 or segments[-2] != image:
            raise Refusal(f"{field} {url} is not in {image}'s release")


def check_channel(channel: str) -> str:
    if channel not in CHANNELS:
        raise Refusal(f"channel must be one of {', '.join(CHANNELS)} {channel}")
    return channel


def check_signed_channel(channel: str) -> str:
    if channel not in SIGNED_CHANNELS:
        raise Refusal(f"channel must be one of {', '.join(SIGNED_CHANNELS)}: {channel}")
    return channel


def check_promotion_channels(source: str, channel: str) -> tuple[str, str]:
    if channel not in PROMOTED_CHANNELS:
        raise Refusal(f"a promotion writes {' or '.join(PROMOTED_CHANNELS)}, not {channel}")
    if source not in CHANNEL_ORDER or CHANNEL_ORDER.index(source) >= CHANNEL_ORDER.index(channel):
        raise Refusal(f"{channel} cannot be promoted from {source}: promotion goes edge to rc or stable, rc to stable")
    return source, channel


def check_evidence(document: object, image_sha256: str) -> dict:
    """Refuse unless the VM evidence record passed for exactly IMAGE_SHA256."""
    if document is None:
        raise Refusal("no VM evidence record: an image is published only after it passes VM acceptance")
    if not isinstance(document, dict):
        raise Refusal("the VM evidence record must be a JSON object")
    # Extra keys are allowed so the acceptance job can record more; these
    # are the ones a publish depends on.
    for key in ("image_sha256", "result", "scenarios", "harness_commit", "runner", "run_url"):
        if key not in document:
            raise Refusal(f"the VM evidence record has no {key}")
    recorded = document["image_sha256"]
    if not isinstance(recorded, str) or not SHA256.fullmatch(recorded):
        raise Refusal("the VM evidence record's image_sha256 must be 64 lowercase hex digits")
    if recorded != image_sha256:
        raise Refusal(f"the VM evidence is for image sha256 {recorded}, not {image_sha256}")
    if document["result"] != "pass":
        raise Refusal(f"the VM evidence for {image_sha256} did not pass (result: {document['result']!r})")
    scenarios = document["scenarios"]
    if not isinstance(scenarios, list) or not scenarios:
        raise Refusal("the VM evidence record lists no scenarios")
    results = {}
    for index, scenario in enumerate(scenarios):
        if not isinstance(scenario, dict) or not isinstance(scenario.get("name"), str):
            raise Refusal(f"VM evidence scenarios[{index}] must be an object with a name")
        if scenario.get("result") not in SCENARIO_RESULTS:
            raise Refusal(f"VM evidence scenario {scenario['name']} has no pass, fail or skip result")
        if scenario["name"] in results:
            raise Refusal(f"VM evidence lists scenario {scenario['name']} twice")
        results[scenario["name"]] = scenario["result"]
    failed = [name for name, result in results.items() if result == "fail"]
    if failed:
        raise Refusal(f"the VM evidence says pass but scenarios failed: {', '.join(failed)}")
    for name in REQUIRED_SCENARIOS:
        if results.get(name) != "pass":
            raise Refusal(f"the VM evidence has no passing {name} scenario")
    if not isinstance(document["harness_commit"], str) or not REVISION.fullmatch(document["harness_commit"]):
        raise Refusal("the VM evidence record's harness_commit must be a 40-character hex revision")
    if not isinstance(document["runner"], str) or not 0 < len(document["runner"]) <= 200:
        raise Refusal("the VM evidence record must name its runner")
    run_url = document["run_url"]
    try:
        parsed_run_url = urllib.parse.urlsplit(run_url) if isinstance(run_url, str) else None
        if parsed_run_url is not None:
            _ = parsed_run_url.port
    except ValueError:
        parsed_run_url = None
    if parsed_run_url is None or parsed_run_url.scheme != "https":
        raise Refusal("the VM evidence record's run_url must be https")
    return document


def load_json(path: Path | None, field: str) -> object:
    if path is None:
        return None
    if not path.is_file() or path.is_symlink():
        raise Refusal(f"{field}: missing or unsafe file {path}")
    try:
        return supported_models.read_json(path.read_text())
    except ValueError as error:
        raise Refusal(f"{field} is not valid JSON: {error}") from error


# ── catalog ──────────────────────────────────────────────────────────────────


def build_catalog(
    channel: str,
    image: str,
    payload: dict,
    engine: dict,
    metadata: dict,
    evidence: object,
    installer: dict,
    now: datetime.datetime,
    sequence: int | None = None,
    schema_version: int = SCHEMA_VERSION,
) -> dict:
    if not _is_supported_schema(schema_version):
        raise Refusal(
            f"unsupported schema version: {schema_version!r} "
            f"(expected {', '.join(str(v) for v in SUPPORTED_SCHEMA_VERSIONS)})"
        )
    check_channel(channel)
    check_image_name(image, channel)
    payload = check_artifact(payload, "payload", allow_parts=True)
    check_image_name(image, channel, payload["sha256"])
    metadata = check_artifact(metadata, "installer_data")
    engine = check_engine(engine)
    check_evidence(evidence, payload["sha256"])
    if channel in RELEASE_CHANNELS:
        check_release_image(image, channel, payload, metadata, evidence)
    installer = check_installer(installer, engine)

    def plain(artifact: dict) -> dict:
        return {"sourceURL": artifact["url"], "fileName": artifact["fileName"], "sizeBytes": artifact["sizeBytes"]}

    payload_artifact = plain(payload)
    if "parts" in payload:
        payload_artifact["parts"] = [
            dict(plain(part), sha256=f"sha256:{part['sha256']}") for part in payload["parts"]
        ]
    offered = supported_models.boards_for(channel)
    notes = supported_models.notes()
    minimums = supported_models.app_minimums()
    models = []
    for identifier in offered:
        model = {
            "deviceIdentifier": identifier,
            "status": "enabled",
            "asahiInstallerTag": engine["asahiInstallerTag"],
            "asahiInstallerRevision": engine["asahiInstallerRevision"],
            "asahiInstallerDataRevision": engine["asahiInstallerDataRevision"],
            "downstreamRevision": engine["downstreamRevision"],
            "engineVersion": engine["version"],
            "engineDigest": f"sha256:{engine['artifact']['sha256']}",
            "metadataDigest": f"sha256:{metadata['sha256']}",
            "payloadDigest": f"sha256:{payload['sha256']}",
            "evidenceRevision": image,
            "engineArtifact": plain(engine["artifact"]),
            "metadataArtifact": plain(metadata),
            "payloadArtifact": payload_artifact,
        }
        if schema_version >= SCHEMA_5 and identifier in minimums:
            model["minimumInstallerVersion"] = minimums[identifier]
        if identifier in notes:
            # An app that does not show notes ignores the key.
            model["previewNote"] = notes[identifier]
        models.append(model)
    now_sequence = int(now.timestamp())
    if not _is_uint64_positive(now_sequence):
        raise Refusal(f"sequence {now_sequence} is not a positive integer within uint64 range")
    if sequence is not None:
        if not _is_uint64_positive(sequence):
            raise Refusal(f"sequence must be a positive integer within uint64 range, not {sequence!r}")
        if sequence > now_sequence + 60:
            raise Refusal(f"sequence {sequence} is ahead of current UTC time {now_sequence}")
        catalog_sequence = sequence
    else:
        catalog_sequence = now_sequence
    catalog = {
        "schemaVersion": schema_version,
        # The channel this catalog is signed for. The app checks it against the
        # channel URL it fetched from, so an envelope published to the wrong
        # channel is refused rather than installed.
        "channel": channel,
        "sequence": catalog_sequence,
        "issuedAt": now.strftime("%Y-%m-%dT%H:%M:%SZ"),
    }
    catalog["installer"] = installer
    catalog["models"] = models
    errors = supported_models.catalog_errors(catalog)
    if errors:
        raise Refusal("; ".join(errors))
    return catalog


def _check_source_channel(source: dict, source_channel: str | None) -> None:
    """Enforce source channel isolation. Schema-5+ sources must always declare a
    non-None channel; Schema-4 sources keep pre-fcd92f0 compatibility."""
    declared = source.get("channel")
    schema = source.get("schemaVersion")
    if not _is_supported_schema(schema):
        raise Refusal("the source catalog is not a schema 4 or 5 catalog")
    if schema >= SCHEMA_5:
        if declared is None:
            raise Refusal(f"a schema {schema} source catalog must declare its channel")
        if source_channel is not None and declared != source_channel:
            raise Refusal(f"the {source_channel} catalog is signed for {declared!r}")
    elif source_channel is not None and declared not in (None, source_channel):
        raise Refusal(f"the {source_channel} catalog is signed for {declared!r}")


def _check_tombstone_installer(installer: object, source: dict | None = None) -> dict:
    """Validate a Schema-4 stopgap tombstone's installer block: must enforce at
    least TOMBSTONE_MINIMUM_VERSION, never downgrade any global or per-board
    floor from SOURCE, strictly exceed a Schema-4 SOURCE floor, and keep any
    version embedded in downloadURL consistent with latestVersion."""
    installer = check_installer(installer)
    minimum = installer["minimumVersion"]
    latest = installer["latestVersion"]
    if version_tuple(minimum) < version_tuple(TOMBSTONE_MINIMUM_VERSION):
        raise Refusal(
            f"a stopgap tombstone must require at least installer {TOMBSTONE_MINIMUM_VERSION} "
            f"(got {minimum})"
        )
    try:
        url_path = urllib.parse.urlsplit(installer["downloadURL"]).path
    except ValueError:
        raise Refusal(f"installer.downloadURL is not a valid https URL: {installer['downloadURL']}") from None
    embedded_versions = URL_EMBEDDED_VERSION.findall(url_path)
    mismatched = [version for version in embedded_versions if version != latest]
    if mismatched:
        raise Refusal(
            f"tombstone installer.downloadURL embeds version {', '.join(mismatched)}, "
            f"which does not match installer.latestVersion {latest}"
        )
    if source is not None:
        source_floors: list[str] = []
        source_installer = source.get("installer")
        if isinstance(source_installer, dict):
            previous_minimum = source_installer.get("minimumVersion")
            if supported_models.is_valid_installer_version(previous_minimum):
                source_floors.append(previous_minimum)
        for model in source.get("models", []):
            if not isinstance(model, dict) or "minimumInstallerVersion" not in model:
                continue
            model_min = model["minimumInstallerVersion"]
            if not supported_models.is_valid_installer_version(model_min):
                raise Refusal(
                    f"source model {model.get('deviceIdentifier')} has malformed "
                    f"minimumInstallerVersion {model_min!r}"
                )
            source_floors.append(model_min)
        if source_floors:
            highest_source = max(source_floors, key=version_tuple)
            if version_tuple(minimum) < version_tuple(highest_source):
                raise Refusal(
                    f"tombstone installer.minimumVersion {minimum} is older than the source "
                    f"catalog's highest floor {highest_source}"
                )
            if (
                type(source.get("schemaVersion")) is int
                and source.get("schemaVersion") == SCHEMA_VERSION
                and version_tuple(minimum) <= version_tuple(highest_source)
            ):
                raise Refusal(
                    f"tombstone installer.minimumVersion {minimum} must strictly exceed the "
                    f"source schema-4 catalog's floor {highest_source}"
                )
    return installer


def _check_optional_repair_manifest(model: dict, identifier: str, context: str) -> None:
    has_digest = "repairManifestDigest" in model and model["repairManifestDigest"] is not None
    has_artifact = "repairManifestArtifact" in model and model["repairManifestArtifact"] is not None
    if has_digest != has_artifact:
        present = "repairManifestArtifact" if has_artifact else "repairManifestDigest"
        missing = "repairManifestDigest" if has_artifact else "repairManifestArtifact"
        raise Refusal(f"{context} model {identifier} carries {present} without {missing}")
    if has_digest:
        digest = model["repairManifestDigest"]
        if not isinstance(digest, str) or not ENGINE_DIGEST.fullmatch(digest):
            raise Refusal(f"{context} model {identifier} has invalid repairManifestDigest")
        check_artifact(
            from_catalog(
                f"{context} model {identifier} repairManifestArtifact",
                model["repairManifestArtifact"],
                digest,
            ),
            f"{context} model {identifier} repairManifestArtifact",
        )


def check_catalog_models(
    models: list[dict],
    *,
    context: str,
    allow_minimum_installer_version: bool,
) -> None:
    """Validate every required Schema 4/5 model field (operation, tags,
    revisions, engineVersion, evidenceRevision) plus optional
    repairManifestDigest/repairManifestArtifact."""
    for model in models:
        identifier = model["deviceIdentifier"]
        operation = model.get("operation")
        if operation is not None and (not isinstance(operation, str) or operation != "install"):
            raise Refusal(f"{context} model {identifier} has unsupported operation {operation!r}")
        if not isinstance(model.get("asahiInstallerTag"), str) or not ASAHI_TAG.fullmatch(model["asahiInstallerTag"]):
            raise Refusal(f"{context} model {identifier} has missing or invalid asahiInstallerTag")
        for revision_field in ("asahiInstallerRevision", "asahiInstallerDataRevision", "downstreamRevision"):
            value = model.get(revision_field)
            if not isinstance(value, str) or not REVISION.fullmatch(value):
                raise Refusal(f"{context} model {identifier} has missing or invalid {revision_field}")
        engine_version = model.get("engineVersion")
        if not isinstance(engine_version, str) or not ENGINE_VERSION.fullmatch(engine_version):
            raise Refusal(f"{context} model {identifier} has missing or invalid engineVersion")
        evidence_revision = model.get("evidenceRevision")
        if not isinstance(evidence_revision, str) or not EVIDENCE_REVISION.fullmatch(evidence_revision):
            raise Refusal(f"{context} model {identifier} has missing or invalid evidenceRevision")
        if not allow_minimum_installer_version and "minimumInstallerVersion" in model:
            raise Refusal(f"{context} model {identifier} must not carry Schema-5 minimumInstallerVersion")
        _check_optional_repair_manifest(model, identifier, context)


def check_tombstone_models(catalog: dict) -> None:
    """Validate that a Schema-4 tombstone carries every required model field
    that Swift `SignedSupportCatalogVerifier.verify` requires on Schema 4, so
    older apps decode the tombstone cleanly and reach the upgrade prompt rather
    than failing with `.invalidField` or `.invalidPayload`."""
    if not isinstance(catalog, dict):
        raise Refusal("the tombstone catalog is not a JSON object")
    if type(catalog.get("schemaVersion")) is not int or catalog["schemaVersion"] != SCHEMA_VERSION:
        raise Refusal(f"a tombstone must be a schema {SCHEMA_VERSION} catalog")
    if not _is_uint64_positive(catalog.get("sequence")):
        raise Refusal("the tombstone catalog has no positive integer sequence within uint64 range")
    issued_at = catalog.get("issuedAt")
    if not isinstance(issued_at, str) or not ISO_UTC_TIMESTAMP.fullmatch(issued_at):
        raise Refusal(f"the tombstone catalog has invalid issuedAt: {issued_at!r}")
    try:
        datetime.datetime.strptime(issued_at, "%Y-%m-%dT%H:%M:%SZ")
    except ValueError:
        raise Refusal(f"the tombstone catalog has invalid issuedAt: {issued_at!r}") from None
    malformed = supported_models.model_errors(catalog.get("models"))
    if malformed:
        raise Refusal("the tombstone catalog: " + "; ".join(malformed))
    models = catalog.get("models")
    if not models:
        raise Refusal("a tombstone must preserve the last valid model list, never models: []")
    promotion_artifacts(catalog)
    check_catalog_models(models, context="tombstone", allow_minimum_installer_version=False)


def validate_tombstone_catalog(catalog: object, channel: str) -> None:
    """Complete fail-closed validation of a Schema-4 stopgap tombstone for
    CHANNEL, shared by `build_tombstone_catalog`, `sign --tombstone`,
    `publish --tombstone`, and `publish-channels envelope --tombstone`."""
    channel = check_signed_channel(channel)
    if not isinstance(catalog, dict) or catalog.get("channel") != channel:
        declared = catalog.get("channel") if isinstance(catalog, dict) else None
        raise Refusal(f"tombstone catalog says it is for {declared!r}, not {channel}")
    check_tombstone_models(catalog)
    _check_tombstone_installer(catalog.get("installer"))
    errors = supported_models.destination_errors(catalog, channel)
    if errors:
        raise Refusal(f"the {channel} tombstone catalog is invalid: " + "; ".join(errors))


def build_tombstone_catalog(
    source: dict,
    channel: str,
    installer: dict,
    now: datetime.datetime,
    source_channel: str | None = None,
    sequence: int | None = None,
) -> dict:
    """Build a channel-bound Schema-4 stopgap upgrade tombstone from a verified
    signed catalog.

    Preserves the last valid model list (never `models: []`) — including using
    the last valid `stable` model list across `edge`, `rc`, and `stable` or
    preserving stopgap models after `supported-models.json` moves forward for
    `/v1` — so pre-Ticket-13 apps show "This installer is out of date" with the
    download button rather than "No Mac release yet" or `channelMismatch`.
    """
    channel = check_signed_channel(channel)
    if not isinstance(source, dict) or not _is_supported_schema(source.get("schemaVersion")):
        raise Refusal("the source catalog is not a schema 4 or 5 catalog")
    _check_source_channel(source, source_channel)
    declared_source = source.get("channel") or source_channel
    if declared_source is not None and declared_source not in CHANNEL_ORDER:
        raise Refusal(f"the source catalog names an unknown channel {declared_source!r}")
    malformed = supported_models.model_errors(source.get("models"))
    if malformed:
        raise Refusal("the source catalog: " + "; ".join(malformed))
    source_models = source.get("models")
    if not source_models:
        raise Refusal("a tombstone must preserve the last valid model list, never models: []")
    promotion_artifacts(source)
    check_catalog_models(
        source_models,
        context="source",
        allow_minimum_installer_version=(source["schemaVersion"] >= SCHEMA_5),
    )
    installer = _check_tombstone_installer(installer, source=source)
    source_sequence = source.get("sequence")
    if not _is_uint64_positive(source_sequence):
        raise Refusal("the source catalog has no positive sequence within uint64 range")
    now_sequence = int(now.timestamp())
    if not _is_uint64_positive(now_sequence):
        raise Refusal(f"sequence {now_sequence} is not a positive integer within uint64 range")
    if sequence is not None:
        if not _is_uint64_positive(sequence):
            raise Refusal(f"sequence must be a positive integer within uint64 range, not {sequence!r}")
        if sequence > now_sequence + 60:
            raise Refusal(f"sequence {sequence} is ahead of current UTC time {now_sequence}")
        if sequence <= source_sequence:
            raise Refusal(f"sequence {sequence} does not follow the source catalog's {source_sequence}")
        catalog_sequence = sequence
    else:
        if now_sequence <= source_sequence:
            raise Refusal(f"sequence {now_sequence} does not follow the source catalog's {source_sequence}")
        catalog_sequence = now_sequence
    offered = set(supported_models.boards_for(channel))
    edge_notes = supported_models.notes() if channel == "edge" else {}
    models = []
    for model in json.loads(json.dumps(source_models)):
        identifier = model.get("deviceIdentifier")
        if identifier not in offered:
            continue
        cleaned = {key: value for key, value in model.items() if key != "minimumInstallerVersion"}
        if channel != "edge":
            cleaned = without_note(cleaned)
        elif identifier in edge_notes and "previewNote" not in cleaned:
            cleaned["previewNote"] = edge_notes[identifier]
        models.append(cleaned)
    if not models:
        raise Refusal("a tombstone must preserve the last valid model list, never models: []")
    tombstone = {
        "schemaVersion": SCHEMA_VERSION,
        "channel": channel,
        "sequence": catalog_sequence,
        "issuedAt": now.strftime("%Y-%m-%dT%H:%M:%SZ"),
        "installer": installer,
        "models": models,
    }
    validate_tombstone_catalog(tombstone, channel)
    return tombstone


def catalog_engine_digest(catalog: dict) -> str:
    models = catalog.get("models") if isinstance(catalog, dict) else None
    if not isinstance(models, list) or not models:
        raise Refusal("the catalog lists no models")
    digests = [model.get("engineDigest") if isinstance(model, dict) else None for model in models]
    for digest in digests:
        if not isinstance(digest, str) or not ENGINE_DIGEST.fullmatch(digest):
            raise Refusal(f"the catalog has a model whose engine digest is missing or malformed: {digest!r}")
    if len(set(digests)) != 1:
        raise Refusal("the catalog's models pin different engines; a catalog pins exactly one engine")
    return digests[0]


def check_engine_pin(channel: str, catalog: dict, allowed: str | None) -> str:
    """An rc or stable catalog runs the engine Engine/source-lock.json pins
    (on main, in the signing job): the app installs with the catalog's engine,
    not the one it bundles, so a catalog left on an older engine ships that
    engine's bugs with every new app. ALLOWED, the owner's explicit
    allow-engine-digest, admits one other digest: a rollback or a recorded
    lane hold (docs/catalog-release.md, "Lane holds"). Edge is exempt."""
    channel = check_signed_channel(channel)
    if allowed and not ENGINE_DIGEST.fullmatch(allowed):
        raise Refusal(f"allow-engine-digest must be sha256:<64 lowercase hex>, not {allowed}")
    if channel not in RELEASE_CHANNELS:
        if allowed:
            raise Refusal(f"allow-engine-digest is for rc and stable; catalog-{channel} is not engine-gated")
        return f"engine_gate=exempt channel={channel} engine={catalog_engine_digest(catalog)}"
    digest = catalog_engine_digest(catalog)
    try:
        locked = json.loads(SOURCE_LOCK.read_text())["validation_artifact"]["sha256"]
    except (OSError, ValueError, KeyError, TypeError):
        locked = None
    if not isinstance(locked, str) or not SHA256.fullmatch(locked):
        raise Refusal(f"{SOURCE_LOCK.name} pins no readable validation_artifact.sha256")
    pinned = f"sha256:{locked}"
    if allowed:
        if digest != allowed:
            raise Refusal(f"catalog-{channel} pins engine {digest}, not the allowed {allowed}")
        status = "held" if digest != pinned else "lock"
        return f"engine_gate={status} channel={channel} engine={digest} lock={pinned} allowed={allowed}"
    if digest != pinned:
        raise Refusal(
            f"catalog-{channel} pins engine {digest}, but Engine/source-lock.json pins {pinned}: regenerate the "
            f"catalog with the locked engine, or, to keep this engine for an owner-approved rollback or lane hold "
            f"(docs/catalog-release.md, \"Lane holds\"), pass allow-engine-digest={digest}"
        )
    return f"engine_gate=lock channel={channel} engine={digest} lock={pinned}"


def catalog_bytes(catalog: dict) -> bytes:
    data = (json.dumps(catalog, indent=2) + "\n").encode()
    if len(data) > MAXIMUM_CATALOG_BYTES:
        raise Refusal(f"the catalog is {len(data)} bytes; the app reads at most {MAXIMUM_CATALOG_BYTES}")
    return data


def catalog_payload_digest(catalog: dict) -> str:
    digests = {model.get("payloadDigest") for model in catalog.get("models", [])}
    if len(digests) != 1:
        raise Refusal("the catalog must pin exactly one payload digest")
    digest = digests.pop()
    if not isinstance(digest, str) or not digest.startswith("sha256:") or not SHA256.fullmatch(digest[7:]):
        raise Refusal(f"the catalog's payload digest is malformed: {digest}")
    return digest[7:]


# ── promotion ────────────────────────────────────────────────────────────────


def promotion_artifacts(catalog: dict) -> list[tuple[str, dict]]:
    """The payload, engine and installer_data a signed catalog pins, as
    check_artifact documents, refusing a catalog whose models disagree on
    them or point outside the immutable release locations."""
    models = catalog.get("models")
    if not isinstance(models, list) or not models:
        raise Refusal("the source catalog lists no models")
    pins = set()
    for model in models:
        if not isinstance(model, dict):
            raise Refusal("the source catalog has a model that is not an object")
        try:
            pins.add(json.dumps({key: model[key] for key in (
                "payloadDigest", "engineDigest", "metadataDigest",
                "payloadArtifact", "engineArtifact", "metadataArtifact",
            )}, sort_keys=True))
        except KeyError as error:
            raise Refusal(f"model {model.get('deviceIdentifier')} pins no {error.args[0]}") from None
    if len(pins) != 1:
        raise Refusal("the source catalog's models pin different artifacts; a promotion needs exactly one image")
    pin = json.loads(pins.pop())
    return [
        ("payload", check_artifact(
            from_catalog("payload", pin["payloadArtifact"], pin["payloadDigest"], True), "payload", True)),
        ("engine", check_artifact(from_catalog("engine", pin["engineArtifact"], pin["engineDigest"]), "engine")),
        ("installer_data", check_artifact(
            from_catalog("installer_data", pin["metadataArtifact"], pin["metadataDigest"]), "installer_data")),
    ]


def from_catalog(field: str, artifact: object, digest: object, allow_parts: bool = False) -> dict:
    """A catalog artifact ({sourceURL, fileName, sizeBytes, parts?}) and its
    sha256:<hex> digest as the input document check_artifact takes."""
    if not isinstance(artifact, dict) or not isinstance(digest, str) or not digest.startswith("sha256:"):
        raise Refusal(f"the source catalog's {field} pin is malformed")
    unknown = set(artifact) - {"sourceURL", "fileName", "sizeBytes"} - ({"parts"} if allow_parts else set())
    if unknown:
        raise Refusal(f"the source catalog's {field} has unknown keys {', '.join(sorted(unknown))}")
    document = {"url": artifact.get("sourceURL"), "fileName": artifact.get("fileName"),
                "sizeBytes": artifact.get("sizeBytes"), "sha256": digest[7:]}
    if "parts" in artifact:
        parts = artifact["parts"]
        if not isinstance(parts, list) or not all(isinstance(part, dict) for part in parts):
            raise Refusal(f"the source catalog's {field}.parts must be a list of objects")
        document["parts"] = [
            from_catalog(f"{field}.parts[{index}]", {k: v for k, v in part.items() if k != "sha256"},
                         part.get("sha256"))
            for index, part in enumerate(parts)
        ]
    return document


def check_promotion_source(source: dict) -> None:
    """An image of a final tag built on the rc lane stays on rc: stable builds its own."""
    malformed = supported_models.model_errors(source.get("models"))
    if malformed:
        raise Refusal("the source catalog: " + "; ".join(malformed))
    for model in source.get("models", []):
        image = model.get("evidenceRevision")
        if isinstance(image, str) and FINAL_TAG_ON_RC.fullmatch(image):
            raise Refusal(f"{image} is a final tag built on the rc lane: it is never promoted")


def promote_catalog(source: dict, now: datetime.datetime, channel: str,
                    source_channel: str | None = None) -> dict:
    """SOURCE with its sequence, issue time and channel replaced and any Mac
    the target has not qualified for dropped: every surviving model, pin,
    digest and the installer block keep exactly the source's values, less the
    preview note edge shows and no other channel does. CHANNEL is the
    destination; SOURCE_CHANNEL is the channel SOURCE was read from. SOURCE is
    not held to today's set for its own channel, so a Mac that joined edge
    since it was signed does not stop it being promoted; the result is held to
    exactly CHANNEL's."""
    check_channel(channel)
    if not _is_supported_schema(source.get("schemaVersion")):
        raise Refusal("the source catalog is not a schema 4 or 5 catalog")
    check_promotion_source(source)
    promotion_artifacts(source)
    check_catalog_models(
        source["models"],
        context="source",
        allow_minimum_installer_version=(source["schemaVersion"] >= SCHEMA_5),
    )
    _check_source_channel(source, source_channel)
    source_sequence = source.get("sequence")
    if not _is_uint64_positive(source_sequence):
        raise Refusal("the source catalog has no positive sequence within uint64 range")
    sequence = int(now.timestamp())
    if not _is_uint64_positive(sequence):
        raise Refusal(f"sequence {sequence} is not a positive integer within uint64 range")
    if sequence <= source_sequence:
        raise Refusal(f"sequence {sequence} does not follow the source catalog's {source_sequence}")
    promoted = json.loads(json.dumps(source))
    promoted["sequence"] = sequence
    promoted["issuedAt"] = now.strftime("%Y-%m-%dT%H:%M:%SZ")
    promoted["channel"] = channel
    offered = set(supported_models.boards_for(channel))
    promoted["models"] = [
        without_note(model) for model in promoted["models"] if model.get("deviceIdentifier") in offered
    ]
    check_same_pins(source, promoted, channel)
    return promoted


def without_note(model: dict) -> dict:
    return {key: value for key, value in model.items() if key != "previewNote"}


def check_same_pins(source: dict, promoted: dict, channel: str) -> None:
    """Refuse unless PROMOTED differs from SOURCE only in its sequence, issue
    time and channel, carries exactly CHANNEL's Macs with every surviving model
    unchanged, and names a CHANNEL reached forward along CHANNEL_ORDER from the
    source's."""
    skipped = PROMOTION_FIELDS + PROMOTION_COMPARED_SEPARATELY

    def rest(document: dict) -> dict:
        return {key: value for key, value in document.items() if key not in skipped}

    if not isinstance(source, dict) or not _is_supported_schema(source.get("schemaVersion")):
        raise Refusal("the source catalog is not a schema 4 or 5 catalog")
    if not isinstance(promoted, dict):
        raise Refusal("the promoted catalog is not a JSON object")
    before, after = rest(source), rest(promoted)
    if before != after:
        changed = sorted(key for key in before.keys() | after.keys() if before.get(key) != after.get(key))
        allowed = f"{', '.join(PROMOTION_FIELDS[:-1])} and {PROMOTION_FIELDS[-1]}"
        raise Refusal(f"the promoted catalog changes more than {allowed}: {', '.join(changed)}")
    source_sequence = source.get("sequence")
    if not _is_uint64_positive(source_sequence):
        raise Refusal("the source catalog has no positive sequence within uint64 range")
    promoted_sequence = promoted.get("sequence")
    if not _is_uint64_positive(promoted_sequence) or promoted_sequence <= source_sequence:
        raise Refusal("the promoted catalog's sequence does not follow its source's")
    source_malformed = supported_models.model_errors(source.get("models"))
    if source_malformed:
        raise Refusal("the source catalog: " + "; ".join(source_malformed))
    check_catalog_models(
        source["models"],
        context="source",
        allow_minimum_installer_version=(source["schemaVersion"] >= SCHEMA_5),
    )
    check_promoted_models(source, promoted, channel)
    check_catalog_models(
        promoted["models"],
        context="promoted",
        allow_minimum_installer_version=(
            type(promoted.get("schemaVersion")) is int and promoted["schemaVersion"] >= SCHEMA_5
        ),
    )
    if promoted.get("channel") != channel:
        raise Refusal(f"the promoted catalog is for {promoted.get('channel')!r}, not the {channel} it is published to")

    declared = source.get("channel")
    if type(source.get("schemaVersion")) is int and source["schemaVersion"] >= SCHEMA_5 and declared is None:
        raise Refusal(f"a schema {source['schemaVersion']} source catalog must declare its channel")
    if declared is not None:
        if declared not in CHANNEL_ORDER:
            raise Refusal(f"the source catalog names an unknown channel {declared!r}")
        if CHANNEL_ORDER.index(declared) >= CHANNEL_ORDER.index(channel):
            raise Refusal(f"{declared} is not promoted to {channel}: promotion only moves forward along "
                          f"{' to '.join(CHANNEL_ORDER)}")


def check_promoted_models(source: dict, promoted: dict, channel: str) -> None:
    """A promotion carries exactly CHANNEL's Macs, without preview notes. It
    may drop a Mac the target has not qualified for; it may never add one or
    change what one pins."""
    malformed = supported_models.model_errors(promoted.get("models"))
    if malformed:
        raise Refusal("the promoted catalog: " + "; ".join(malformed))
    before = {model.get("deviceIdentifier"): model for model in source.get("models", [])}
    after = {model.get("deviceIdentifier"): model for model in promoted.get("models", [])}
    if len(after) != len(promoted.get("models", [])):
        raise Refusal("the promoted catalog lists a Mac twice")
    added = sorted(identifier for identifier in after if identifier not in before)
    if added:
        raise Refusal(f"a promotion cannot add a Mac the source does not carry: {', '.join(added)}")
    changed = sorted(
        identifier for identifier, model in after.items()
        if without_note(before[identifier]) != without_note(model)
    )
    if changed:
        raise Refusal(f"the promoted catalog changes what a Mac pins: {', '.join(changed)}")
    offered = set(supported_models.boards_for(channel))
    missing = sorted(offered - set(after))
    if missing:
        raise Refusal(f"the promoted {channel} catalog is missing Macs it must offer: {', '.join(missing)}")
    stray = sorted(set(after) - offered)
    if stray:
        raise Refusal(f"the promoted {channel} catalog offers Macs {channel} has not qualified: "
                      f"{', '.join(stray)}")
    if not after:
        # The coverage check accepts an empty catalog (it means "no release on
        # this channel yet"), but reaching that by withdrawing the last Mac from
        # a channel that has one is a mistake, not a withdrawal.
        raise Refusal(f"{channel} would offer no Mac at all: close the channel rather than "
                      "withdraw its last Mac")
    errors = supported_models.catalog_errors(promoted, channel)
    if errors:
        raise Refusal(f"the promoted catalog is not what {channel} offers: " + "; ".join(errors))
    dropped = sorted(set(before) - set(after))
    if dropped:
        print(f"promotion_dropped={','.join(dropped)}", file=sys.stderr)


def check_promotion_mode(channel: str, real: bool, confirm: str | None, source_sha256: str | None) -> None:
    """Promotion is parked: a real run needs the owner to type the channel and
    pin the exact source catalog. A dry run needs neither."""
    if not real:
        return
    if confirm != f"promote-{channel}":
        raise Refusal(f"promotion is parked until the kernel work lands; a real promotion needs "
                      f"--confirm promote-{channel} (the workflow's confirm input) and the owner's approval")
    if not source_sha256:
        raise Refusal("a real promotion must pin the source catalog's sha256 (--source-sha256)")


# ── remote verification ──────────────────────────────────────────────────────


class HttpsOnlyRedirects(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, request, fp, code, message, headers, new_url):
        try:
            parsed = urllib.parse.urlsplit(new_url)
            _ = parsed.port
        except ValueError:
            raise Refusal(f"refusing a redirect to a malformed URL: {new_url}") from None
        if parsed.scheme != "https":
            raise Refusal(f"refusing a redirect to a non-https URL: {new_url}")
        return super().redirect_request(request, fp, code, message, headers, new_url)


def open_url(url: str, timeout: float = 60, headers: dict[str, str] | None = None, method: str = "GET"):
    opener = urllib.request.build_opener(HttpsOnlyRedirects())
    request = urllib.request.Request(
        url,
        headers={"User-Agent": "omarchy-mac-catalog", **(headers or {})},
        method=method,
    )
    return opener.open(request, timeout=timeout)


RETRYABLE_HTTP_STATUS = r2_s3.RETRYABLE_HTTP_STATUS
HTTP_RETRY_DELAYS = r2_s3.RETRY_DELAYS
REMOTE_READ_ATTEMPTS = 8


def retry_http(url: str, operation, *, timeout: float = 60, deadline: float | None = None, retry: bool = True):
    """Retry the entire operation, including any reads, within one budget."""
    attempts = len(HTTP_RETRY_DELAYS) + 1 if retry else 1
    for attempt in range(attempts):
        if deadline is not None:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise TimeoutError(f"deadline exceeded before requesting {url}")
            timeout = min(timeout, remaining)
        try:
            return operation(timeout)
        except urllib.error.HTTPError as error:
            if error.code not in RETRYABLE_HTTP_STATUS or attempt + 1 == attempts:
                raise
            retry_after = error.headers.get("Retry-After") if error.headers else None
            error.close()
            delay = r2_s3._retry_delay(attempt, retry_after)
            reason = f"HTTP {error.code}"
        except (http.client.HTTPException, OSError) as error:
            if attempt + 1 == attempts:
                raise
            delay = HTTP_RETRY_DELAYS[attempt]
            reason = type(error).__name__
        if deadline is not None:
            delay = min(delay, max(0, deadline - time.monotonic()))
        print(f"{url}: {reason}, retrying ({attempt + 1}/{attempts - 1})", file=sys.stderr)
        time.sleep(delay)
    raise AssertionError("unreachable")


def read_url_bytes_with_retry(
    url: str,
    max_bytes: int,
    *,
    timeout: float = 60,
    headers: dict[str, str] | None = None,
    retry: bool = True,
) -> bytes:
    def read(timeout):
        with open_url(url, timeout=timeout, headers=headers) as response:
            data = response.read(max_bytes + 1)
            length = (getattr(response, "headers", None) or {}).get("Content-Length")
            if length and length.strip().isdigit():
                declared = int(length)
                if len(data) < declared <= max_bytes:
                    raise http.client.IncompleteRead(data, declared - len(data))
            return data

    return retry_http(url, read, timeout=timeout, retry=retry)


def remote_digest(url: str, expected_size: int, whole=None, exact: bool = True) -> tuple[str, int]:
    # A multi-gigabyte read through the CDN can stall or close early; resume
    # from the bytes already hashed instead of failing the catalog. With exact,
    # expected_size is the pinned length; otherwise it is only an upper bound.
    digest = hashlib.sha256()
    size = 0
    for attempt in range(REMOTE_READ_ATTEMPTS):
        headers = {"Range": f"bytes={size}-"} if size else None
        try:
            with (open_url(url, headers=headers) if headers else open_url(url)) as response:
                if size and response.status != 206:
                    raise Refusal(f"{url} ignored a resume request (HTTP {response.status})")
                while block := response.read(8 * 1024 * 1024):
                    size += len(block)
                    if size > expected_size:
                        raise Refusal(f"{url} serves more than its pinned {expected_size} bytes")
                    digest.update(block)
                    if whole is not None:
                        whole.update(block)
            if exact and size < expected_size:
                raise http.client.IncompleteRead(b"", expected_size - size)
            return digest.hexdigest(), size
        except urllib.error.HTTPError as error:
            if error.code not in RETRYABLE_HTTP_STATUS or attempt + 1 == REMOTE_READ_ATTEMPTS:
                raise
            retry_after = error.headers.get("Retry-After") if error.headers else None
            error.close()
            print(f"{url}: HTTP {error.code} at {size} bytes; resuming", file=sys.stderr)
            time.sleep(max(5.0, r2_s3._retry_delay(attempt, retry_after)))
        except (TimeoutError, ConnectionError, http.client.IncompleteRead, http.client.HTTPException, urllib.error.URLError) as error:
            if exact and size == expected_size:
                return digest.hexdigest(), size
            if attempt + 1 == REMOTE_READ_ATTEMPTS:
                raise
            print(f"{url}: read stopped at {size} bytes ({error!r}); resuming", file=sys.stderr)
            time.sleep(5)
    raise AssertionError("unreachable")


# The installer dmg is not pinned by size in the catalog; this bounds the read.
MAXIMUM_INSTALLER_BYTES = 1024 ** 3


def verify_remote_installer(installer: dict) -> None:
    """Download the app the catalog offers and check it against the .sha256
    published beside it (publish-app writes it; mac-mirror.yml copies both),
    so a catalog never names a dmg that isn't there or isn't what was released."""
    url = installer["downloadURL"]
    name = url.rsplit("/", 1)[1]
    try:
        line = read_url_bytes_with_retry(f"{url}.sha256", 1024).decode(errors="replace")
    except urllib.error.HTTPError as error:
        raise Refusal(f"installer.downloadURL: {url}.sha256 answers HTTP {error.code}; mirror the app first") from None
    match = re.fullmatch(r"([0-9a-f]{64})  (\S+)\n?", line)
    if match is None or match.group(2) != name:
        raise Refusal(f"installer.downloadURL: {url}.sha256 does not read '<sha256>  {name}'")
    try:
        digest, size = remote_digest(url, MAXIMUM_INSTALLER_BYTES, exact=False)
    except urllib.error.HTTPError as error:
        raise Refusal(f"installer.downloadURL: {url} answers HTTP {error.code}; mirror the app first") from None
    if digest != match.group(1):
        raise Refusal(f"installer.downloadURL: {url} serves sha256 {digest} ({size} bytes), not its .sha256's {match.group(1)}")
    print(f"remote_verified=installer {digest}")


def _probe_range_get(url: str, label: str, deadline: float | None = None) -> int | None:
    """1-byte Range GET fallback for origins answering 405 to HEAD. Retries
    both opening and reading the sample byte under DEADLINE, validates the
    Content-Range offset/total on 206, and refuses empty files."""
    headers = {**NO_CACHE, "Range": "bytes=0-0"}

    def read(timeout):
        with open_url(url, timeout=timeout, headers=headers) as response:
            status = getattr(response, "status", 206)
            sample = response.read(1)
            if not sample:
                raise Refusal(f"{label}: {url} returned an empty body on Range GET")
            resp_headers = getattr(response, "headers", None)
            if status == 206:
                content_range = resp_headers.get("Content-Range") if resp_headers else None
                match = re.fullmatch(r"bytes 0-0/([1-9][0-9]*)", (content_range or "").strip())
                if match is None:
                    raise Refusal(
                        f"{label}: {url} returned HTTP 206 with invalid Content-Range {content_range!r}"
                    )
                return int(match.group(1))
            content_length = resp_headers.get("Content-Length") if resp_headers else None
            if status == 200 and content_length and content_length.strip().isdigit():
                total = int(content_length.strip())
                if total == 0:
                    raise Refusal(f"{label}: {url} reports empty Content-Length 0")
                return total
            return None

    return retry_http(url, read, timeout=30, deadline=deadline)


def _probe_once(url: str, label: str, deadline: float | None = None) -> int | None:
    """Single reachability probe (HEAD, falling back to 1-byte Range GET on 405).
    Returns the declared total byte size if available (never 0), or None."""
    def head(timeout):
        with open_url(url, timeout=timeout, headers=NO_CACHE, method="HEAD") as response:
            return response.headers.get("Content-Length") if response.headers else None

    try:
        length = retry_http(url, head, timeout=30, deadline=deadline)
        if length and length.strip().isdigit():
            total = int(length.strip())
            if total == 0:
                raise Refusal(f"{label}: {url} reports empty Content-Length 0")
            return total
        return None
    except urllib.error.HTTPError as error:
        if error.code != 405:
            raise
        error.close()
        return _probe_range_get(url, label, deadline=deadline)


def probe_remote_url(
    url: str,
    label: str,
    expected_size: int | None = None,
    wait_seconds: int = 0,
    deadline: float | None = None,
) -> None:
    """Fast pre-flight reachability check so missing R2 mirrors fail in seconds
    before building. When DEADLINE (or WAIT_SECONDS) is set, polls on HTTP 404
    until that shared deadline expires."""
    effective_deadline = deadline if deadline is not None else (
        time.monotonic() + wait_seconds if wait_seconds > 0 else None
    )
    while True:
        try:
            reported_size = _probe_once(url, label, deadline=effective_deadline)
            break
        except urllib.error.HTTPError as error:
            code = error.code
            error.close()
            if code == 404 and effective_deadline is not None:
                remaining = effective_deadline - time.monotonic()
                if remaining > 0:
                    print(f"{label}: {url} answered HTTP 404; waiting for mirror", file=sys.stderr)
                    time.sleep(min(15.0, remaining))
                    if effective_deadline - time.monotonic() > 0:
                        continue
            raise Refusal(f"{label}: {url} answers HTTP {code}; mirror it first") from None
        except (TimeoutError, ConnectionError, http.client.HTTPException, urllib.error.URLError, OSError) as error:
            raise Refusal(f"{label}: {url} could not be reached ({type(error).__name__})") from None
    if expected_size is not None and reported_size is not None and reported_size != expected_size:
        raise Refusal(f"{label}: {url} reports Content-Length {reported_size}, not pinned {expected_size}")
    print(f"mirrored_ok={label} {url}")


def check_mirrored_config(config_path: Path, wait_seconds: int = 0, *, skip_engine: bool = False) -> None:
    """Verify the engine and installer artifacts named by the pipeline config
    are already mirrored and reachable before spending CI compute, sharing one
    monotonic deadline across all probes."""
    config = load_json(config_path, str(config_path))
    if not isinstance(config, dict) or "engine" not in config:
        raise Refusal(f"{config_path} must be a pipeline config object with an engine block")
    deadline = time.monotonic() + wait_seconds if wait_seconds > 0 else None
    engine = pipeline_engine(config["engine"])
    if not skip_engine:
        probe_remote_url(engine["url"], "engine", expected_size=engine["sizeBytes"], deadline=deadline)
    installer, _ = check_pipeline_config(config, engine)
    assert installer is not None
    probe_remote_url(installer["downloadURL"], "installer", deadline=deadline)
    probe_remote_url(f"{installer['downloadURL']}.sha256", "installer.sha256", deadline=deadline)


def verify_remote_artifact(artifact: dict, field: str) -> None:
    """Download ARTIFACT (or its parts) and check every pinned size and digest."""
    whole = hashlib.sha256()
    pieces = artifact.get("parts") or [artifact]
    for piece in pieces:
        digest, size = remote_digest(piece["url"], piece["sizeBytes"], whole)
        if (digest, size) != (piece["sha256"], piece["sizeBytes"]):
            raise Refusal(
                f"{field}: {piece['url']} serves sha256 {digest} ({size} bytes), "
                f"not the pinned {piece['sha256']} ({piece['sizeBytes']} bytes)"
            )
    if whole.hexdigest() != artifact["sha256"]:
        raise Refusal(f"{field}: the parts do not join into the pinned sha256 {artifact['sha256']}")
    print(f"remote_verified={field} {artifact['sha256']}")


# ── signing ──────────────────────────────────────────────────────────────────


def find_openssl() -> str:
    candidates = [os.environ.get("OMARCHY_OPENSSL"), shutil.which("openssl"),
                  "/opt/homebrew/opt/openssl@3/bin/openssl", "/usr/local/opt/openssl@3/bin/openssl"]
    for candidate in candidates:
        if not candidate or not os.access(candidate, os.X_OK):
            continue
        result = subprocess.run([candidate, "version"], capture_output=True, text=True)
        if result.returncode == 0 and re.match(r"OpenSSL [3-9]\.", result.stdout):
            return candidate
    raise Refusal("OpenSSL 3 or newer is required for Ed25519 raw signing (set OMARCHY_OPENSSL)")


def decode_private_key(text: bytes, source: str, raw_allowed: bool) -> bytes:
    if raw_allowed and len(text) == 32:
        return text
    try:
        seed = base64.b64decode(text.strip(), validate=True)
    except (binascii.Error, ValueError):
        raise Refusal(f"the signing key in {source} is not base64 (or, in a file, 32 raw bytes)") from None
    if len(seed) != 32:
        raise Refusal(f"the signing key in {source} is not a 32-byte Ed25519 key")
    return seed


def load_private_key(key_env: str | None, key_file: Path | None) -> bytes:
    if (key_env is None) == (key_file is None):
        raise Refusal("pass exactly one of --key-env or --key-file")
    if key_env is not None:
        value = os.environ.pop(key_env, None)
        if not value:
            raise Refusal(f"the signing key variable {key_env} is empty or unset")
        return decode_private_key(value.encode(), key_env, raw_allowed=False)
    if not key_file.is_file() or key_file.is_symlink():
        raise Refusal(f"missing or unsafe key file: {key_file}")
    return decode_private_key(key_file.read_bytes(), str(key_file), raw_allowed=True)


def openssl_public_key(openssl: str, seed: bytes) -> bytes:
    result = subprocess.run(
        [openssl, "pkey", "-inform", "DER", "-in", "/dev/stdin", "-pubout", "-outform", "DER"],
        input=PRIVATE_KEY_DER_PREFIX + seed, capture_output=True,
    )
    if result.returncode != 0 or len(result.stdout) != 44 or not result.stdout.startswith(PUBLIC_KEY_DER_PREFIX):
        raise Refusal("OpenSSL could not derive the public key from the signing key")
    return result.stdout[-32:]


def openssl_sign(openssl: str, seed: bytes, message: Path) -> bytes:
    with tempfile.TemporaryDirectory() as directory:
        signature = Path(directory) / "signature"
        result = subprocess.run(
            [openssl, "pkeyutl", "-sign", "-keyform", "DER", "-inkey", "/dev/stdin",
             "-rawin", "-in", str(message), "-out", str(signature)],
            input=PRIVATE_KEY_DER_PREFIX + seed, capture_output=True,
        )
        if result.returncode != 0 or not signature.is_file() or signature.stat().st_size != 64:
            raise Refusal("OpenSSL failed to sign the catalog")
        return signature.read_bytes()


def openssl_verify(openssl: str, public_key: bytes, message: bytes, signature: bytes) -> bool:
    if len(public_key) != 32 or len(signature) != 64:
        return False
    with tempfile.TemporaryDirectory() as directory:
        files = {"key": PUBLIC_KEY_DER_PREFIX + public_key, "message": message, "signature": signature}
        for name, data in files.items():
            (Path(directory) / name).write_bytes(data)
        result = subprocess.run(
            [openssl, "pkeyutl", "-verify", "-pubin", "-keyform", "DER", "-inkey", f"{directory}/key",
             "-rawin", "-in", f"{directory}/message", "-sigfile", f"{directory}/signature"],
            capture_output=True,
        )
        return result.returncode == 0


def read_trust_root(path: Path) -> bytes:
    if not path.is_file() or path.is_symlink() or path.stat().st_size != 32:
        raise Refusal(f"the trust root must be a 32-byte public key file: {path}")
    return path.read_bytes()


def fingerprint(public_key: bytes) -> str:
    return "sha256:" + hashlib.sha256(public_key).hexdigest()


def make_envelope(
    catalog: Path,
    signature: Path,
    output: Path,
    trust_root: Path,
    tombstone: bool = False,
) -> None:
    """The channel envelope, through the one tool that defines it. Its own
    signature check runs this script's `verify`, the portable equivalent of
    `catalog-signing.swift verify`."""
    tool = [sys.executable, str(Path(__file__).resolve())]
    if any(any(character.isspace() for character in part) for part in tool):
        raise Refusal("the envelope step needs a Python and checkout path without whitespace")
    environment = {key: value for key, value in os.environ.items() if not key.startswith("CATALOG_SIGNING")}
    environment["OMARCHY_TRUST_ROOT"] = str(trust_root)
    environment["OMARCHY_CATALOG_SIGNING_TOOL"] = " ".join(tool)
    command = [
        "bash", str(PUBLISH_CHANNELS), "envelope", "--catalog", str(catalog),
        "--signature", str(signature), "--output", str(output),
    ]
    if tombstone:
        command.append("--tombstone")
    result = subprocess.run(command, capture_output=True, text=True, env=environment)
    if result.returncode != 0:
        raise Refusal(f"publish-channels envelope failed: {result.stderr.strip()}")


def decode_envelope(data: bytes) -> tuple[bytes, bytes]:
    try:
        document = supported_models.read_json(data)
    except ValueError as error:
        raise Refusal(f"the envelope is not JSON: {error}") from None
    if not isinstance(document, dict) or set(document) != {"schema_version", "catalog", "signature"}:
        raise Refusal("the envelope must have exactly schema_version, catalog and signature")
    if document["schema_version"] != 1:
        raise Refusal("unsupported envelope schema")
    try:
        catalog = base64.b64decode(document["catalog"], validate=True)
        signature = base64.b64decode(document["signature"], validate=True)
    except (binascii.Error, ValueError, TypeError):
        raise Refusal("the envelope's catalog or signature is not base64") from None
    if not catalog or len(catalog) > MAXIMUM_CATALOG_BYTES or len(signature) != 64:
        raise Refusal("the envelope's catalog or signature has the wrong size")
    return catalog, signature


def verify_envelope(data: bytes, trust_root: bytes, openssl: str | None = None) -> dict:
    catalog, signature = decode_envelope(data)
    if not openssl_verify(openssl or find_openssl(), trust_root, catalog, signature):
        raise Refusal(f"the catalog signature does not verify against the trust root {fingerprint(trust_root)}")
    try:
        document = supported_models.read_json(catalog)
    except ValueError as error:
        raise Refusal(f"the signed catalog is not JSON: {error}") from None
    if not isinstance(document, dict) or not _is_supported_schema(document.get("schemaVersion")):
        raise Refusal("the signed catalog is not a schema 4 or 5 catalog")
    if not _is_uint64_positive(document.get("sequence")):
        raise Refusal("the signed catalog has no positive sequence within uint64 range")
    return document


# ── hosts ────────────────────────────────────────────────────────────────────


class ScratchHost:
    """A directory standing in for the host: dry runs and tests."""

    def __init__(self, directory: Path):
        self.directory = directory

    def describe(self, channel: str) -> str:
        return str(self.directory / f"catalog-{channel}.signed.json")

    def fetch(self, channel: str, timeout: float = 60, retry: bool = True) -> bytes | None:
        path = self.directory / f"catalog-{channel}.signed.json"
        return path.read_bytes() if path.is_file() else None

    def preflight(self, channel: str) -> None:
        pass

    def publish(self, channel: str, envelope: Path) -> None:
        self.directory.mkdir(parents=True, exist_ok=True)
        target = self.directory / f"catalog-{channel}.signed.json"
        temporary = target.with_suffix(".tmp")
        shutil.copyfile(envelope, temporary)
        os.replace(temporary, target)


class GitHubReleaseHost:
    """The stopgap host: one prerelease per channel, tag catalog-<channel>,
    whose catalog-<channel>.signed.json asset is replaced in place. Catalogs
    are the only mutable objects; images and engines live in immutable
    releases. Ticket 13 adds the catalog base host (INSTALLER_CATALOG_BASE)
    beside this one."""

    def __init__(self, repo: str):
        self.repo = repo

    def describe(self, channel: str) -> str:
        return f"https://github.com/{self.repo}/releases/download/catalog-{channel}/catalog-{channel}.signed.json"

    def fetch(self, channel: str, timeout: float = 60, retry: bool = True) -> bytes | None:
        try:
            data = read_url_bytes_with_retry(
                self.describe(channel), MAXIMUM_CATALOG_BYTES * 2, timeout=timeout, headers=NO_CACHE, retry=retry
            )
        except urllib.error.HTTPError as error:
            if error.code == 404:
                return None
            raise
        if len(data) > MAXIMUM_CATALOG_BYTES * 2:
            raise Refusal("the published catalog envelope is oversized")
        return data

    TRANSIENT_GH_ERRORS = (
        "HTTP 429", "HTTP 500", "HTTP 502", "HTTP 503", "HTTP 504",
        "Internal Server Error", "Bad Gateway", "Service Unavailable", "Gateway Timeout",
        "connection reset", "i/o timeout", "TLS handshake timeout", "unexpected EOF",
    )
    GH_TIMEOUT_SECONDS = 120

    def gh(self, *arguments: str, check: bool = True, retry: bool = False) -> subprocess.CompletedProcess:
        attempts = len(HTTP_RETRY_DELAYS) + 1 if retry else 1
        result = None
        for attempt in range(attempts):
            try:
                result = subprocess.run(
                    ["gh", *arguments], capture_output=True, text=True, timeout=self.GH_TIMEOUT_SECONDS
                )
            except subprocess.TimeoutExpired:
                result = subprocess.CompletedProcess(["gh", *arguments], 124, "", "i/o timeout")
            if result.returncode == 0:
                return result
            if retry and attempt + 1 < attempts and any(token in result.stderr for token in self.TRANSIENT_GH_ERRORS):
                delay = HTTP_RETRY_DELAYS[attempt]
                print(
                    f"gh {' '.join(arguments[:2])} hit a transient error; retrying ({attempt + 1}/{attempts - 1})",
                    file=sys.stderr,
                )
                time.sleep(delay)
                continue
            break
        assert result is not None
        if check and result.returncode != 0:
            raise Refusal(f"gh {' '.join(arguments[:2])} failed: {result.stderr.strip()}")
        return result

    def release(self, tag: str) -> dict | None:
        result = self.gh("api", f"repos/{self.repo}/releases/tags/{tag}", check=False, retry=True)
        if result.returncode != 0:
            if "Not Found" in result.stderr or "404" in result.stderr:
                return None
            raise Refusal(f"reading the {tag} release failed: {result.stderr.strip()}")
        return json.loads(result.stdout)

    def asset_records(self, tag: str) -> dict[str, dict]:
        release = self.release(tag)
        return {asset["name"]: asset for asset in (release or {}).get("assets", [])}

    def asset_ids(self, tag: str) -> dict[str, int]:
        return {name: asset["id"] for name, asset in self.asset_records(tag).items()}

    def preflight(self, channel: str) -> None:
        """Refuse while an earlier publish left its staged catalog behind: it
        may be newer than whatever is (or is not) served, so nothing may be
        published over it until someone resolves it by hand."""
        release = self.release(f"catalog-{channel}")
        if release is not None and (release.get("draft") or not release.get("prerelease")):
            raise Refusal(f"the catalog-{channel} release must be a published prerelease")
        staged = f"catalog-{channel}.signed.json.next"
        if staged in self.asset_ids(f"catalog-{channel}"):
            raise Refusal(f"an earlier publish left {staged} on the catalog-{channel} release; "
                          "check it, then rename it into place or delete it by hand")

    def publish(self, channel: str, envelope: Path) -> None:
        """Upload under a staging name, then swap it in: the old asset is
        deleted only once the new bytes are on the release, and the window
        without a catalog is one rename."""
        tag = f"catalog-{channel}"
        name = f"catalog-{channel}.signed.json"
        staged = f"{name}.next"
        release = self.release(tag)
        if release is None:
            target = os.environ.get("GITHUB_SHA", "main")
            self.gh("release", "create", tag, "--repo", self.repo, "--prerelease", "--latest=false",
                    "--target", target, "--title", f"Omarchy Mac {channel} catalog",
                    "--notes", f"The signed {channel} channel catalog, replaced in place by the Mac catalog "
                    "workflow. Not a release: images and engines live in their own immutable releases.")
        elif release.get("draft") or not release.get("prerelease"):
            raise Refusal(f"the {tag} release must be a published prerelease")
        self.preflight(channel)
        envelope_bytes = envelope.read_bytes()
        expected_size = len(envelope_bytes)
        expected_digest = f"sha256:{hashlib.sha256(envelope_bytes).hexdigest()}"
        with tempfile.TemporaryDirectory() as directory:
            upload = Path(directory) / staged
            shutil.copyfile(envelope, upload)
            for attempt in range(len(HTTP_RETRY_DELAYS) + 1):
                uploaded = self.gh("release", "upload", tag, str(upload), "--repo", self.repo, check=False)
                if uploaded.returncode == 0:
                    break
                if any(token in uploaded.stderr for token in self.TRANSIENT_GH_ERRORS):
                    current = self.asset_records(tag).get(staged)
                    if current is not None:
                        if (
                            current.get("state") == "uploaded"
                            and current.get("size") == expected_size
                            and current.get("digest") == expected_digest
                        ):
                            # GitHub stored the exact staged asset before the HTTP response dropped.
                            break
                        if current.get("state") != "starter":
                            raise Refusal(f"cannot verify the staged {staged} on {tag}; check it by hand")
                        self.gh(
                            "api", "-X", "DELETE", f"repos/{self.repo}/releases/assets/{current['id']}",
                            check=False, retry=True,
                        )
                        current = self.asset_records(tag).get(staged)
                    if current is None and attempt < len(HTTP_RETRY_DELAYS):
                        time.sleep(HTTP_RETRY_DELAYS[attempt])
                        continue
                raise Refusal(f"gh release upload failed: {uploaded.stderr.strip()}")
        assets = self.asset_ids(tag)
        if staged not in assets:
            raise Refusal(f"the staged {staged} is not on the {tag} release after upload")
        if name in assets:
            deleted = self.gh("api", "-X", "DELETE", f"repos/{self.repo}/releases/assets/{assets[name]}",
                              check=False, retry=True)
            if deleted.returncode != 0 and name in self.asset_ids(tag):
                raise Refusal(f"gh api -X DELETE failed: {deleted.stderr.strip()}")
        for attempt in range(3):
            renamed = self.gh("api", "-X", "PATCH", f"repos/{self.repo}/releases/assets/{assets[staged]}",
                              "-f", f"name={name}", check=False)
            if renamed.returncode == 0:
                return
            time.sleep(5)
        raise Refusal(f"could not rename {staged} to {name} on {tag}: {renamed.stderr.strip()}; "
                      "rename it by hand to restore the channel")


class R2CatalogReader:
    """The public catalog URLs are readable without an R2 publishing endpoint."""

    def __init__(self, base: str):
        try:
            parsed = urllib.parse.urlsplit(base)
            _ = parsed.port
        except ValueError:
            raise Refusal(f"invalid catalog base: {base}") from None
        if parsed.scheme != "https" or not parsed.hostname or parsed.query or not parsed.path.strip("/"):
            raise Refusal(f"invalid catalog base: {base}")
        self.base = base.rstrip("/")
        self.prefix = parsed.path.strip("/") + "/"

    def describe(self, channel: str) -> str:
        return f"{self.base}/catalog-{channel}.signed.json"

    def fetch(self, channel: str, timeout: float = 60, retry: bool = True) -> bytes | None:
        """What an app is served: the URL it fetches, unchanged."""
        try:
            data = read_url_bytes_with_retry(
                self.describe(channel), MAXIMUM_CATALOG_BYTES * 2, timeout=timeout, headers=NO_CACHE, retry=retry
            )
        except urllib.error.HTTPError as error:
            if error.code == 404:
                return None
            raise
        if len(data) > MAXIMUM_CATALOG_BYTES * 2:
            raise Refusal("the published catalog envelope is oversized")
        return data


class R2CatalogHost(R2CatalogReader):
    """The catalog base (INSTALLER_CATALOG_BASE) on R2: catalog-<channel>.signed.json
    under the base's path in the bucket, replaced in place by one PUT, as the
    x86 side replaces its latest.json and omarchy.db. The publish job's
    per-channel concurrency group keeps two publishes apart; a PUT that timed
    out and lands after a newer one leaves an older sequence served, which the
    next publish of the newer catalog repairs. The bucket's lock must not cover
    these keys (only images, engines and apps are immutable)."""

    def __init__(self, endpoint: r2_s3.Endpoint, base: str):
        super().__init__(base)
        self.endpoint = endpoint

    @classmethod
    def from_environment(cls) -> "R2CatalogHost":
        try:
            endpoint = r2_s3.Endpoint.parse(os.environ.get("R2_BUCKET", "") or "omarchy-mac",
                                            os.environ.get("R2_ENDPOINT", ""), os.environ.get("R2_ACCESS_KEY_ID", ""),
                                            os.environ.get("R2_SECRET_ACCESS_KEY", ""))
        except r2_s3.R2Error as error:
            raise Refusal(str(error)) from None
        return cls(endpoint, identity()["INSTALLER_CATALOG_BASE"])

    def preflight(self, channel: str) -> None:
        pass

    def publish(self, channel: str, envelope: Path) -> None:
        data = envelope.read_bytes()
        key = f"{self.prefix}catalog-{channel}.signed.json"
        try:
            with self.endpoint.request("PUT", key, headers={"Content-Type": "application/json"},
                                       body=io.BytesIO(data), size=len(data),
                                       payload_sha256=hashlib.sha256(data).hexdigest(), timeout=60) as response:
                response.read()
        except urllib.error.HTTPError as error:
            text = r2_s3.refusal_text(f"store {key}", error)
            if "ObjectLockedByBucketPolicy" in text:
                text += "; the bucket lock covers the catalogs, which must stay replaceable"
            raise Refusal(text) from None
        except r2_s3.R2Error as error:
            raise Refusal(str(error)) from None


def catalog_host(spec: str):
    if spec.startswith("scratch:"):
        return ScratchHost(Path(spec[len("scratch:"):]))
    if spec == "github-release":
        return GitHubReleaseHost(stopgap_repo())
    if spec == "r2":
        return R2CatalogHost.from_environment()
    raise Refusal(f"unknown catalog host {spec!r} (r2, github-release or scratch:DIR)")


def catalog_hosts(spec: str) -> list:
    """A comma list of hosts, written in order: the first is the catalog base,
    the rest mirror it (the GitHub stopgap, for apps that read it)."""
    names = [name.strip() for name in spec.split(",")]
    if "" in names or len(set(names)) != len(names):
        raise Refusal(f"invalid catalog host list: {spec!r}")
    return [catalog_host(name) for name in names]


def live_sequence(host, channel: str, trust_root: bytes, openssl: str) -> int:
    """The published catalog's sequence, or 0 when the channel has none."""
    data = host.fetch(channel)
    if data is None:
        return 0
    try:
        return verify_envelope(data, trust_root, openssl)["sequence"]
    except Refusal as error:
        raise Refusal(
            f"the catalog published at {host.describe(channel)} does not verify ({error}); "
            "remove it by hand before publishing over it"
        ) from None


# ── commands ─────────────────────────────────────────────────────────────────


def check_repository() -> None:
    """Only this repository's own runs publish its catalogs: a workflow_call
    from elsewhere would check out the caller's code with the caller's token."""
    repository = os.environ.get("GITHUB_REPOSITORY")
    if repository is not None and repository != stopgap_repo():
        raise Refusal(f"catalogs are released from {stopgap_repo()}, not {repository}")


def command_prepare(arguments) -> None:
    check_repository()
    channel = check_channel(arguments.channel)
    now = (
        datetime.datetime.strptime(arguments.now, "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=datetime.timezone.utc)
        if arguments.now
        else datetime.datetime.now(datetime.timezone.utc).replace(microsecond=0)
    )
    payload = load_json(arguments.payload, "payload")
    engine = load_json(arguments.engine, "engine")
    metadata = load_json(arguments.installer_data, "installer_data")
    evidence = load_json(arguments.evidence, "evidence") if arguments.evidence else None
    installer = load_json(arguments.installer, "installer")
    sequence = None
    if arguments.sequence:
        if len(arguments.sequence) > 20 or not re.fullmatch(r"[1-9][0-9]*\Z", arguments.sequence):
            raise Refusal(f"--sequence must be a positive integer within uint64 range, not {arguments.sequence!r}")
        sequence = int(arguments.sequence)
        if not _is_uint64_positive(sequence):
            raise Refusal(f"--sequence must be a positive integer within uint64 range, not {arguments.sequence!r}")
    catalog = build_catalog(
        channel,
        arguments.image,
        payload,
        engine,
        metadata,
        evidence,
        installer,
        now,
        sequence=sequence,
        schema_version=arguments.schema,
    )
    if arguments.verify_remote:
        verify_remote_artifact(check_artifact(payload, "payload", True), "payload")
        verify_remote_artifact(check_engine(engine)["artifact"], "engine")
        verify_remote_artifact(check_artifact(metadata, "installer_data"), "installer_data")
        verify_remote_installer(catalog["installer"])
    if arguments.check_live:
        trust_root = read_trust_root(arguments.trust_root)
        live = live_sequence(catalog_host(arguments.host), channel, trust_root, find_openssl())
        if catalog["sequence"] <= live:
            if arguments.allow_superseded and channel == "edge":
                print("superseded=true")
                print(f"sequence={catalog['sequence']}")
                print(f"live_sequence={live}")
                return
            raise Refusal(f"sequence {catalog['sequence']} does not follow the published {live}")
    data = catalog_bytes(catalog)
    arguments.out.mkdir(parents=True, exist_ok=True)
    output = arguments.out / f"catalog-{channel}.json"
    output.write_bytes(data)
    print("superseded=false")
    print(f"catalog={output}")
    print(f"catalog_sha256={hashlib.sha256(data).hexdigest()}")
    print(f"sequence={catalog['sequence']}")
    print(f"image={arguments.image}")
    print(f"payload_sha256={payload['sha256']}")
    print(f"models={len(catalog['models'])} untested={sum('previewNote' in m for m in catalog['models'])}")


def command_check_evidence(arguments) -> None:
    # Evidence gates only the catalogs built from an image.
    channel = check_channel(arguments.catalog.name.removeprefix("catalog-").removesuffix(".json"))
    catalog = load_json(arguments.catalog, "catalog")
    digest = catalog_payload_digest(catalog)
    evidence = check_evidence(load_json(arguments.evidence, "evidence") if arguments.evidence else None, digest)
    if channel in RELEASE_CHANNELS:
        images = {model.get("evidenceRevision") for model in catalog["models"]}
        if len(images) != 1:
            raise Refusal(f"catalog-{channel} must name exactly one image")
        image = check_image_name(images.pop(), channel)
        pin = catalog["models"][0]
        check_release_image(image, channel, from_catalog("payload", pin["payloadArtifact"], pin["payloadDigest"], True),
                       from_catalog("installer_data", pin["metadataArtifact"], pin["metadataDigest"]), evidence)
    print(f"evidence=passed {digest}")


def command_check_engine(arguments) -> None:
    channel = arguments.catalog.name.removeprefix("catalog-").removesuffix(".json")
    print(check_engine_pin(channel, load_json(arguments.catalog, "catalog"), arguments.allow_engine_digest or None))


def command_sign(arguments) -> None:
    # Read (and drop from the environment) the key before anything else runs.
    seed = load_private_key(arguments.key_env, arguments.key_file)
    openssl = find_openssl()
    trust_root = read_trust_root(arguments.trust_root)
    if openssl_public_key(openssl, seed) != trust_root:
        raise Refusal(f"the signing key does not match the trust root {fingerprint(trust_root)}")
    catalog_path = arguments.catalog
    if not catalog_path.is_file() or catalog_path.is_symlink():
        raise Refusal(f"missing or unsafe catalog: {catalog_path}")
    catalog = catalog_path.read_bytes()
    if len(catalog) > MAXIMUM_CATALOG_BYTES:
        raise Refusal("the catalog is too large for the app")
    channel = check_signed_channel(catalog_path.name.removeprefix("catalog-").removesuffix(".json"))
    document = load_json(catalog_path, "catalog")
    if not isinstance(document, dict) or document.get("channel") != channel:
        declared = document.get("channel") if isinstance(document, dict) else None
        raise Refusal(f"{catalog_path.name} says it is for {declared!r}")
    if getattr(arguments, "tombstone", False):
        validate_tombstone_catalog(document, channel)
    else:
        errors = supported_models.catalog_errors(document, channel)
        if errors:
            raise Refusal(f"{catalog_path.name} is not what {channel} offers: " + "; ".join(errors))
    signature = openssl_sign(openssl, seed, catalog_path)
    del seed
    if not openssl_verify(openssl, trust_root, catalog, signature):
        raise Refusal("the new signature does not verify against the trust root")
    arguments.out.mkdir(parents=True, exist_ok=True)
    signature_path = arguments.out / f"catalog-{channel}.json.sig"
    signature_path.write_bytes(signature)
    envelope = arguments.out / f"catalog-{channel}.signed.json"
    make_envelope(
        catalog_path,
        signature_path,
        envelope,
        arguments.trust_root,
        tombstone=getattr(arguments, "tombstone", False),
    )
    signed, _ = decode_envelope(envelope.read_bytes())
    if signed != catalog:
        raise Refusal("the envelope does not carry the catalog that was signed")
    verify_envelope(envelope.read_bytes(), trust_root, openssl)
    print(f"envelope={envelope}")
    print(f"catalog_sha256={hashlib.sha256(catalog).hexdigest()}")
    print(f"trust_root_fingerprint={fingerprint(trust_root)}")
    print("catalog_signature=passed")


def command_verify(arguments) -> None:
    """`verify PUBLIC_KEY CATALOG SIGNATURE`, as catalog-signing.swift takes it."""
    public_key = read_trust_root(arguments.public_key)
    if not openssl_verify(find_openssl(), public_key, arguments.catalog.read_bytes(), arguments.signature.read_bytes()):
        raise Refusal("the catalog signature does not verify")
    print("catalog_signature=passed")


def command_verify_envelope(arguments) -> None:
    trust_root = read_trust_root(arguments.trust_root)
    data = arguments.envelope.read_bytes()
    document = verify_envelope(data, trust_root)
    catalog, _ = decode_envelope(data)
    if arguments.expect_sha256 and hashlib.sha256(catalog).hexdigest() != arguments.expect_sha256:
        raise Refusal("the signed catalog is not the one this run prepared")
    print(f"catalog_sha256={hashlib.sha256(catalog).hexdigest()}")
    print(f"sequence={document['sequence']}")
    print(f"trust_root_fingerprint={fingerprint(trust_root)}")
    print("catalog_signature=passed")


def read_source(host, source: str, trust_root: bytes, openssl: str) -> tuple[bytes, bytes, dict]:
    """The source channel's published envelope, its signed catalog bytes and
    the catalog, refusing anything the trust root did not sign."""
    data = host.fetch(source)
    if data is None:
        raise Refusal(f"no {source} catalog is published at {host.describe(source)}")
    try:
        document = verify_envelope(data, trust_root, openssl)
    except Refusal as error:
        raise Refusal(f"the {source} catalog at {host.describe(source)} is refused: {error}") from None
    catalog, _ = decode_envelope(data)
    return data, catalog, document


def check_empty_catalog(catalog: dict, channel: str, context: str = "the empty catalog") -> None:
    """An invalid empty catalog must never mean that a channel has no release yet."""
    if not _is_supported_schema(catalog.get("schemaVersion")):
        raise Refusal(f"{context} has missing or unsupported schemaVersion")
    if not _is_uint64_positive(catalog.get("sequence")):
        raise Refusal(f"{context} has missing or invalid sequence")

    def timestamp(field: str) -> datetime.datetime:
        value = catalog.get(field)
        if not isinstance(value, str) or not ISO_UTC_TIMESTAMP.fullmatch(value):
            raise Refusal(f"{context} has missing or invalid {field}: {value!r}")
        try:
            return datetime.datetime.strptime(value, "%Y-%m-%dT%H:%M:%SZ")
        except ValueError:
            raise Refusal(f"{context} has invalid {field}: {value!r}") from None

    issued_at = timestamp("issuedAt")
    if catalog.get("expiresAt") is not None and timestamp("expiresAt") <= issued_at:
        raise Refusal(f"{context} has expiresAt ({catalog['expiresAt']!r}) not after issuedAt ({catalog['issuedAt']!r})")
    errors = supported_models.catalog_errors(catalog, channel)
    if errors:
        raise Refusal(f"{context} is invalid: {'; '.join(errors)}")


def channel_summary(channel: str, catalog: dict, board: str | None) -> str:
    """Report the signed pins even when they differ from this checkout's."""
    _check_source_channel(catalog, channel)
    if "channel" in catalog and catalog["channel"] is None:
        raise Refusal("the catalog declares a null channel")
    label = channel if "channel" in catalog else f"{channel} [no signed channel]"
    models = catalog.get("models")
    errors = supported_models.model_errors(models)
    if errors:
        raise Refusal("; ".join(errors))
    if not models:
        check_empty_catalog(catalog, channel)
        return f"{label} {board} not listed" if board else f"{label} no Mac release"
    check_catalog_models(models, context=channel,
                         allow_minimum_installer_version=catalog["schemaVersion"] >= SCHEMA_5)
    catalog_engine_digest(catalog)
    payload = catalog_payload_digest(catalog)
    latest = check_installer(catalog.get("installer"))["latestVersion"]
    if board is None:
        engines = sorted({model["engineVersion"] for model in models})
        return f"{label} app {latest} engine {','.join(engines)}"
    for model in models:
        if model["deviceIdentifier"] == board:
            return (f"{label} {board} app {latest} engine {model['engineVersion']} "
                    f"image {model['evidenceRevision']} payload sha256:{payload}")
    return f"{label} {board} not listed"


def command_show_channels(arguments) -> None:
    if arguments.board is not None and not supported_models.DEVICE_IDENTIFIER.fullmatch(arguments.board):
        raise Refusal("--board needs an apple,<board> identifier")
    if arguments.host == "r2":
        host = R2CatalogReader(identity()["INSTALLER_CATALOG_BASE"])
    else:
        host = catalog_host(arguments.host)
    trust_root = read_trust_root(arguments.trust_root)
    openssl = find_openssl()
    rows = []
    for channel in CHANNELS:
        try:
            _, _, catalog = read_source(host, channel, trust_root, openssl)
            rows.append(channel_summary(channel, catalog, arguments.board))
        except (Refusal, OSError, http.client.HTTPException) as error:
            raise Refusal(f"catalog-{channel}: {error}") from None
    print("\n".join(rows))


def command_promote(arguments) -> None:
    check_repository()
    source_channel, channel = check_promotion_channels(arguments.source, arguments.channel)
    expected = arguments.source_sha256 or None
    if expected is not None and not SHA256.fullmatch(expected):
        raise Refusal("--source-sha256 must be 64 lowercase hex digits")
    check_promotion_mode(channel, arguments.real, arguments.confirm, expected)
    now = (
        datetime.datetime.strptime(arguments.now, "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=datetime.timezone.utc)
        if arguments.now
        else datetime.datetime.now(datetime.timezone.utc).replace(microsecond=0)
    )
    openssl = find_openssl()
    trust_root = read_trust_root(arguments.trust_root)
    host = catalog_host(arguments.host)
    envelope, source_bytes, source = read_source(host, source_channel, trust_root, openssl)
    source_sha256 = hashlib.sha256(source_bytes).hexdigest()
    if expected is not None and source_sha256 != expected:
        raise Refusal(f"the published {source_channel} catalog is sha256 {source_sha256}, not the pinned {expected}")
    promoted = promote_catalog(source, now, channel, source_channel=source_channel)
    artifacts = promotion_artifacts(promoted)
    if arguments.verify_remote:
        # Read back what the catalog pins; nothing is built or uploaded.
        for field, artifact in artifacts:
            verify_remote_artifact(artifact, field)
    if arguments.check_live:
        live = live_sequence(host, channel, trust_root, openssl)
        if promoted["sequence"] <= live:
            raise Refusal(f"sequence {promoted['sequence']} does not follow the published {channel} {live}")
    data = catalog_bytes(promoted)
    arguments.out.mkdir(parents=True, exist_ok=True)
    (arguments.out / "channel").write_text(f"{channel}\n")
    (arguments.out / "source-channel").write_text(f"{source_channel}\n")
    (arguments.out / "source.signed.json").write_bytes(envelope)
    output = arguments.out / f"catalog-{channel}.json"
    output.write_bytes(data)
    payload = dict(artifacts)["payload"]
    print(f"mode={'real' if arguments.real else 'dry-run'}")
    print(f"source={host.describe(source_channel)}")
    print(f"source_catalog_sha256={source_sha256}")
    print(f"source_sequence={source['sequence']}")
    print(f"catalog={output}")
    print(f"catalog_sha256={hashlib.sha256(data).hexdigest()}")
    print(f"sequence={promoted['sequence']}")
    print(f"image={promoted['models'][0].get('evidenceRevision')}")
    print(f"payload_sha256={payload['sha256']}")
    print(f"engine_sha256={dict(artifacts)['engine']['sha256']}")
    print(f"installer_data_sha256={dict(artifacts)['installer_data']['sha256']}")
    print(f"models={len(promoted['models'])}")


def command_check_promotion(arguments) -> None:
    source_channel, channel = check_promotion_channels(arguments.source_channel, arguments.channel)
    if arguments.catalog.name != f"catalog-{channel}.json":
        raise Refusal(f"the promoted catalog must be catalog-{channel}.json, not {arguments.catalog.name}")
    trust_root = read_trust_root(arguments.trust_root)
    envelope = arguments.source.read_bytes()
    source = verify_envelope(envelope, trust_root)
    if arguments.source_sha256:
        source_sha256 = hashlib.sha256(decode_envelope(envelope)[0]).hexdigest()
        if source_sha256 != arguments.source_sha256:
            raise Refusal(f"the source catalog is sha256 {source_sha256}, not the pinned {arguments.source_sha256}")
    check_promotion_source(source)
    _check_source_channel(source, source_channel)
    promoted = load_json(arguments.catalog, "catalog")
    check_same_pins(source, promoted, channel)
    promotion_artifacts(promoted)
    print(f"promotion=checked {source_channel} to {channel}, sequence {source['sequence']} to {promoted['sequence']}")


# GitHub can keep serving a replaced release asset's old bytes for minutes
# (2026-10-21: stale 61 s after the upload; 2026-10-24: about 120 s).
READBACK_DELAYS = (5, 5, 10, 10, 15, 15, 20, 30, 30, 30, 30, 30, 30, 30)
# Each readback fetch is bounded so that every attempt timing out, plus the
# delays, still ends inside the publish job's 15 minutes.
READBACK_TIMEOUT = 20
NO_CACHE = {"Cache-Control": "no-cache", "Pragma": "no-cache"}


def read_back(host, channel: str, data: bytes, sleep=time.sleep) -> None:
    """Read the published catalog back as a client would, riding out
    transient errors and a stale cache, and refuse if it never appears."""
    for attempt, delay in enumerate((0, *READBACK_DELAYS), start=1):
        if delay:
            sleep(delay)
        try:
            served = host.fetch(channel, timeout=READBACK_TIMEOUT, retry=False)
        except (OSError, http.client.HTTPException, urllib.error.URLError) as error:
            print(f"readback attempt {attempt}: {error}", file=sys.stderr)
            continue
        if served == data:
            return
        found = "nothing" if served is None else f"{len(served)} other bytes (sha256 {hashlib.sha256(served).hexdigest()[:12]})"
        print(f"readback attempt {attempt}: {host.describe(channel)} serves {found}, not the new catalog", file=sys.stderr)
    raise Refusal(f"{host.describe(channel)} does not serve the catalog just published")


def command_publish(arguments) -> None:
    check_repository()
    channel = check_signed_channel(arguments.channel)
    openssl = find_openssl()
    trust_root = read_trust_root(arguments.trust_root)
    data = arguments.envelope.read_bytes()
    document = verify_envelope(data, trust_root, openssl)
    if document.get("channel") != channel:
        raise Refusal(f"the catalog is signed for {document.get('channel')!r}, not the {channel} it would be published to")
    if getattr(arguments, "tombstone", False):
        validate_tombstone_catalog(document, channel)
    else:
        errors = supported_models.catalog_errors(document, channel)
        if errors:
            raise Refusal(f"{channel} may not serve this catalog: " + "; ".join(errors))
    # Every host is checked before any is written, so a refusal on the
    # second never leaves the first ahead.
    pending = []
    for host in catalog_hosts(arguments.host):
        if host.fetch(channel) == data:
            # A retry after a publish whose readback failed: already live.
            print(f"published={host.describe(channel)} (already live)")
            continue
        host.preflight(channel)
        live = live_sequence(host, channel, trust_root, openssl)
        if document["sequence"] < live and getattr(arguments, "allow_superseded", False) and channel == "edge":
            print("superseded=true")
            print(f"sequence={document['sequence']}")
            print(f"live_sequence={live}")
            return
        if document["sequence"] <= live:
            raise Refusal(f"sequence {document['sequence']} does not follow the published {live} at {host.describe(channel)}")
        pending.append((host, live))
    for host, live in pending:
        host.publish(channel, arguments.envelope)
        read_back(host, channel, data)
        print(f"published={host.describe(channel)}")
        print(f"sequence={document['sequence']} (was {live})")


def command_tombstone(arguments) -> None:
    check_repository()
    channel = check_signed_channel(arguments.channel)
    source_channel = (
        check_signed_channel(arguments.source_channel)
        if arguments.source_channel
        else channel
    )
    expected = arguments.source_sha256 or None
    if expected is not None and not SHA256.fullmatch(expected):
        raise Refusal("--source-sha256 must be 64 lowercase hex digits")
    now = (
        datetime.datetime.strptime(arguments.now, "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=datetime.timezone.utc)
        if arguments.now
        else datetime.datetime.now(datetime.timezone.utc).replace(microsecond=0)
    )
    installer = load_json(arguments.installer, "installer")
    openssl = find_openssl()
    trust_root = read_trust_root(arguments.trust_root)
    if arguments.source_envelope is not None:
        source_path = arguments.source_envelope
        if not source_path.is_file() or source_path.is_symlink():
            raise Refusal(f"missing or unsafe source envelope: {source_path}")
        envelope_bytes = source_path.read_bytes()
        source = verify_envelope(envelope_bytes, trust_root, openssl)
        source_bytes, _ = decode_envelope(envelope_bytes)
        source_description = str(source_path)
    else:
        host = catalog_host(arguments.host)
        _, source_bytes, source = read_source(host, source_channel, trust_root, openssl)
        source_description = host.describe(source_channel)
    source_sha256 = hashlib.sha256(source_bytes).hexdigest()
    if expected is not None and source_sha256 != expected:
        raise Refusal(f"the source {source_channel} catalog is sha256 {source_sha256}, not the pinned {expected}")
    sequence = None
    if arguments.sequence:
        if len(arguments.sequence) > 20 or not re.fullmatch(r"[1-9][0-9]*\Z", arguments.sequence):
            raise Refusal(f"--sequence must be a positive integer within uint64 range, not {arguments.sequence!r}")
        sequence = int(arguments.sequence)
        if not _is_uint64_positive(sequence):
            raise Refusal(f"--sequence must be a positive integer within uint64 range, not {arguments.sequence!r}")
    tombstone = build_tombstone_catalog(
        source,
        channel,
        installer,
        now,
        source_channel=source_channel,
        sequence=sequence,
    )
    if arguments.verify_remote:
        verify_remote_installer(tombstone["installer"])
    if arguments.check_live:
        live = live_sequence(catalog_host(arguments.host), channel, trust_root, openssl)
        if tombstone["sequence"] <= live:
            raise Refusal(f"sequence {tombstone['sequence']} does not follow the published {channel} {live}")
    data = catalog_bytes(tombstone)
    arguments.out.mkdir(parents=True, exist_ok=True)
    output = arguments.out / f"catalog-{channel}.json"
    output.write_bytes(data)
    print(f"source={source_description}")
    print(f"source_catalog_sha256={source_sha256}")
    print(f"catalog={output}")
    print(f"catalog_sha256={hashlib.sha256(data).hexdigest()}")
    print(f"schema_version={tombstone['schemaVersion']}")
    print(f"channel={tombstone['channel']}")
    print(f"sequence={tombstone['sequence']}")
    print(f"minimum_version={tombstone['installer']['minimumVersion']}")
    print(f"models={len(tombstone['models'])}")


MAXIMUM_EVIDENCE_BYTES = 262_144


def catalog_evidence_url(catalog: dict) -> tuple[str, str]:
    """Derive the immutable release URL for acceptance-evidence.json from CATALOG
    and return (evidence_url, payload_sha256)."""
    digest = catalog_payload_digest(catalog)
    models = catalog.get("models")
    if not isinstance(models, list) or not models:
        raise Refusal("catalog has no models")
    urls: set[str] = set()
    for model in models:
        artifact = model.get("payloadArtifact") if isinstance(model, dict) else None
        source_url = artifact.get("sourceURL") if isinstance(artifact, dict) else None
        if not isinstance(source_url, str) or "/" not in source_url:
            raise Refusal("catalog model has invalid payloadArtifact.sourceURL")
        urls.add(source_url)
    if len(urls) != 1:
        raise Refusal(f"catalog models disagree on payloadArtifact.sourceURL ({len(urls)} distinct URLs)")
    payload_url = next(iter(urls))
    check_url(payload_url, "payloadArtifact.sourceURL", artifact_bases())
    evidence_url = payload_url.rsplit("/", 1)[0] + "/acceptance-evidence.json"
    check_url(evidence_url, "attested_evidence.url", artifact_bases(), "acceptance-evidence.json")
    return evidence_url, digest


def command_fetch_evidence(arguments) -> None:
    check_repository()
    catalog = load_json(arguments.catalog, "catalog")
    if not isinstance(catalog, dict):
        raise Refusal("catalog must be a JSON object")
    evidence_url, payload_sha256 = catalog_evidence_url(catalog)
    try:
        data = read_url_bytes_with_retry(evidence_url, MAXIMUM_EVIDENCE_BYTES, timeout=60, headers=NO_CACHE)
    except urllib.error.HTTPError as error:
        error.close()
        raise Refusal(f"attested evidence at {evidence_url} answered HTTP {error.code}") from None
    except (TimeoutError, ConnectionError, http.client.HTTPException, urllib.error.URLError, OSError) as error:
        raise Refusal(f"could not fetch attested evidence at {evidence_url}: {type(error).__name__}") from None
    if not data or len(data) > MAXIMUM_EVIDENCE_BYTES:
        raise Refusal(f"attested evidence at {evidence_url} has invalid size ({len(data)} bytes)")
    arguments.out.parent.mkdir(parents=True, exist_ok=True)
    arguments.out.write_bytes(data)
    print(f"evidence_url={evidence_url}")
    print(f"payload_sha256={payload_sha256}")
    print(f"evidence_path={arguments.out}")


def download_catalog_payload(catalog: dict, out_path: Path) -> tuple[str, int]:
    """Download the catalog's pinned payload (whole file or parts joined) into
    OUT_PATH, verifying every part's and the whole payload's exact size and
    SHA-256, so the signing job can cryptographically verify the image's build
    provenance attestation with `gh attestation verify`."""
    expected_sha256 = catalog_payload_digest(catalog)
    models = catalog.get("models")
    if not isinstance(models, list) or not models:
        raise Refusal("catalog has no models")
    artifacts: list[dict] = []
    for model in models:
        artifact = model.get("payloadArtifact") if isinstance(model, dict) else None
        if not isinstance(artifact, dict):
            raise Refusal("catalog model has no payloadArtifact")
        artifacts.append(artifact)
    first = json.dumps(artifacts[0], sort_keys=True)
    if any(json.dumps(item, sort_keys=True) != first for item in artifacts[1:]):
        raise Refusal("catalog models disagree on payloadArtifact")

    payload = check_artifact(
        from_catalog("payload", artifacts[0], f"sha256:{expected_sha256}", True),
        "payload",
        allow_parts=True,
    )
    pieces = payload.get("parts") or [payload]
    out_path.parent.mkdir(parents=True, exist_ok=True)
    whole = hashlib.sha256()
    total_size = 0
    with out_path.open("wb") as stream:
        for piece in pieces:
            piece_digest = hashlib.sha256()
            piece_size = 0
            url = piece["url"]
            expected_piece_size = piece["sizeBytes"]
            for attempt in range(REMOTE_READ_ATTEMPTS):
                headers = {"Range": f"bytes={piece_size}-"} if piece_size else None
                try:
                    with (open_url(url, headers=headers) if headers else open_url(url)) as response:
                        if piece_size and response.status != 206:
                            raise Refusal(f"{url} ignored a resume request (HTTP {response.status})")
                        while block := response.read(8 * 1024 * 1024):
                            piece_size += len(block)
                            if piece_size > expected_piece_size:
                                raise Refusal(f"{url} serves more than its pinned {expected_piece_size} bytes")
                            stream.write(block)
                            piece_digest.update(block)
                            whole.update(block)
                    if piece_size < expected_piece_size:
                        raise http.client.IncompleteRead(b"", expected_piece_size - piece_size)
                    break
                except urllib.error.HTTPError as error:
                    if error.code not in RETRYABLE_HTTP_STATUS or attempt + 1 == REMOTE_READ_ATTEMPTS:
                        error.close()
                        raise Refusal(f"payload download {url} answered HTTP {error.code}") from None
                    retry_after = error.headers.get("Retry-After") if error.headers else None
                    error.close()
                    time.sleep(max(5.0, r2_s3._retry_delay(attempt, retry_after)))
                except (TimeoutError, ConnectionError, http.client.HTTPException, urllib.error.URLError) as error:
                    if piece_size == expected_piece_size:
                        break
                    if attempt + 1 == REMOTE_READ_ATTEMPTS:
                        raise Refusal(f"payload download {url} failed: {type(error).__name__}") from None
                    time.sleep(5)
            if (piece_digest.hexdigest(), piece_size) != (piece["sha256"], expected_piece_size):
                raise Refusal(
                    f"payload {url} served sha256 {piece_digest.hexdigest()} ({piece_size} bytes), "
                    f"not pinned {piece['sha256']} ({expected_piece_size} bytes)"
                )
            total_size += piece_size
    if whole.hexdigest() != expected_sha256 or total_size != payload["sizeBytes"]:
        raise Refusal(
            f"downloaded payload sha256 {whole.hexdigest()} ({total_size} bytes) does not match "
            f"pinned {expected_sha256} ({payload['sizeBytes']} bytes)"
        )
    return expected_sha256, total_size


def command_download_payload(arguments) -> None:
    check_repository()
    catalog = load_json(arguments.catalog, "catalog")
    if not isinstance(catalog, dict):
        raise Refusal("catalog must be a JSON object")
    digest, size = download_catalog_payload(catalog, arguments.out)
    print(f"payload_sha256={digest}")
    print(f"payload_size={size}")
    print(f"payload_path={arguments.out}")


def check_catalog_pipeline_pins(
    catalog: dict,
    config_path: Path,
    engine_lock_path: Path = SOURCE_LOCK,
    supported_models_path: Path = supported_models.MANIFEST,
) -> str:
    """Verify CATALOG's installer block, every model's engine pin, and the
    channel's board coverage match main's .github/mac-release-pipeline.json,
    Engine/source-lock.json, and scripts/supported-models.json. Enforced for
    automated (non-override) signing and publishing so stale or withdrawn
    pins/boards cannot ship."""
    config = load_json(config_path, str(config_path))
    if not isinstance(config, dict) or "engine" not in config or not isinstance(config.get("installer"), dict):
        raise Refusal(f"{config_path} must declare engine and installer blocks")
    expected_engine = check_engine(pipeline_engine(config["engine"], source_lock=engine_lock_path), source_lock=engine_lock_path)
    base_installer, overrides = check_pipeline_config(config, expected_engine, source_lock=engine_lock_path)
    assert base_installer is not None
    channel = catalog.get("channel")
    if channel is not None:
        check_channel(channel)
        expected_installer = dict(base_installer)
        if channel in overrides:
            expected_installer["minimumVersion"] = overrides[channel]
        expected_installer = check_installer(expected_installer, expected_engine, source_lock=engine_lock_path)
    else:
        if overrides:
            raise Refusal("catalog declares no channel, so channelMinimumVersions cannot be verified")
        expected_installer = base_installer
    if catalog.get("installer") != expected_installer:
        raise Refusal("catalog installer block does not match main's .github/mac-release-pipeline.json")
    expected_artifact = {
        "sourceURL": expected_engine["artifact"]["url"],
        "fileName": expected_engine["artifact"]["fileName"],
        "sizeBytes": expected_engine["artifact"]["sizeBytes"],
    }
    expected_digest = f"sha256:{expected_engine['artifact']['sha256']}"
    models = catalog.get("models")
    if not isinstance(models, list) or not models:
        raise Refusal("catalog has no models")
    for model in models:
        ident = model.get("deviceIdentifier")
        if (
            model.get("engineVersion") != expected_engine["version"]
            or model.get("engineDigest") != expected_digest
            or model.get("downstreamRevision") != expected_engine["downstreamRevision"]
            or model.get("asahiInstallerTag") != expected_engine["asahiInstallerTag"]
            or model.get("asahiInstallerRevision") != expected_engine["asahiInstallerRevision"]
            or model.get("asahiInstallerDataRevision") != expected_engine["asahiInstallerDataRevision"]
            or model.get("engineArtifact") != expected_artifact
        ):
            raise Refusal(f"model {ident} engine pin does not match main's Engine/source-lock.json and pipeline config")
    channel = catalog.get("channel")
    if channel is not None:
        board_errors = supported_models.catalog_errors(catalog, channel, path=supported_models_path)
        if board_errors:
            raise Refusal("catalog does not match main's scripts/supported-models.json: " + "; ".join(board_errors))
    return f"pipeline_pins=verified engine={expected_engine['version']} installer={expected_installer['latestVersion']}"


def command_check_pipeline_pins(arguments) -> None:
    if (arguments.catalog is None) == (arguments.envelope is None):
        raise Refusal("pass exactly one of --catalog or --envelope")
    if arguments.envelope is not None:
        if not arguments.envelope.is_file() or arguments.envelope.is_symlink():
            raise Refusal(f"missing or unsafe envelope: {arguments.envelope}")
        catalog = verify_envelope(arguments.envelope.read_bytes(), read_trust_root(arguments.trust_root))
    else:
        catalog = load_json(arguments.catalog, "catalog")
    if not isinstance(catalog, dict):
        raise Refusal("catalog must be a JSON object")
    print(check_catalog_pipeline_pins(
        catalog, arguments.config, arguments.engine_lock, arguments.supported_models
    ))


def command_public_key(arguments) -> None:
    seed = load_private_key(arguments.key_env, arguments.key_file)
    public_key = openssl_public_key(find_openssl(), seed)
    arguments.output.write_bytes(public_key)
    print(f"trust_root_fingerprint={fingerprint(public_key)}")


def command_check_mirrored(arguments) -> None:
    check_mirrored_config(arguments.config, wait_seconds=arguments.wait_seconds, skip_engine=arguments.skip_engine)


def parse_arguments(argv: list[str]):
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    commands = parser.add_subparsers(dest="command", required=True)

    prepare = commands.add_parser("prepare")
    prepare.add_argument("--channel", required=True)
    prepare.add_argument("--image", required=True)
    prepare.add_argument("--payload", type=Path, required=True)
    prepare.add_argument("--engine", type=Path, required=True)
    prepare.add_argument("--installer-data", type=Path, required=True)
    prepare.add_argument("--evidence", type=Path)
    prepare.add_argument("--installer", type=Path, required=True)
    prepare.add_argument("--verify-remote", action="store_true")
    prepare.add_argument("--check-live", action="store_true")
    prepare.add_argument("--allow-superseded", action="store_true",
                         help="On edge, exit 0 with superseded=true when a newer sequence is already live")
    prepare.add_argument("--host", default="github-release")
    prepare.add_argument("--trust-root", type=Path, default=DEFAULT_TRUST_ROOT)
    prepare.add_argument("--now", help="YYYY-MM-DDTHH:MM:SSZ (tests only)")
    prepare.add_argument("--sequence", default="", help="Optional UTC unix timestamp sequence bound to build order")
    prepare.add_argument(
        "--schema",
        type=int,
        default=SCHEMA_VERSION,
        choices=SUPPORTED_SCHEMA_VERSIONS,
        help="Catalog schema version to emit (default: 4)",
    )
    prepare.add_argument("--out", type=Path, required=True)

    tombstone = commands.add_parser("tombstone")
    tombstone.add_argument("--channel", required=True)
    tombstone.add_argument("--installer", type=Path, required=True)
    tombstone.add_argument("--source-envelope", type=Path)
    tombstone.add_argument("--source-channel", default="")
    tombstone.add_argument("--source-sha256", default="")
    tombstone.add_argument("--verify-remote", action="store_true")
    tombstone.add_argument("--check-live", action="store_true")
    tombstone.add_argument("--host", default="github-release")
    tombstone.add_argument("--trust-root", type=Path, default=DEFAULT_TRUST_ROOT)
    tombstone.add_argument("--now", help="YYYY-MM-DDTHH:MM:SSZ (tests only)")
    tombstone.add_argument("--sequence", default="", help="Optional UTC unix timestamp sequence")
    tombstone.add_argument("--out", type=Path, required=True)

    promote = commands.add_parser("promote")
    promote.add_argument("--channel", required=True)
    promote.add_argument("--source", required=True, help="the channel whose published catalog is promoted")
    promote.add_argument("--source-sha256", default="", help="sha256 of the source's signed catalog")
    promote.add_argument("--real", action="store_true", help="a real promotion (parked: needs --confirm)")
    promote.add_argument("--confirm", default="", help="promote-<channel> for a real promotion")
    promote.add_argument("--verify-remote", action="store_true")
    promote.add_argument("--check-live", action="store_true")
    promote.add_argument("--host", default="github-release")
    promote.add_argument("--trust-root", type=Path, default=DEFAULT_TRUST_ROOT)
    promote.add_argument("--now", help="YYYY-MM-DDTHH:MM:SSZ (tests only)")
    promote.add_argument("--out", type=Path, required=True)

    check_promotion = commands.add_parser("check-promotion")
    check_promotion.add_argument("--channel", required=True)
    check_promotion.add_argument("--source-channel", required=True)
    check_promotion.add_argument("--catalog", type=Path, required=True)
    check_promotion.add_argument("--source", type=Path, required=True)
    check_promotion.add_argument("--source-sha256", default="")
    check_promotion.add_argument("--trust-root", type=Path, default=DEFAULT_TRUST_ROOT)

    evidence = commands.add_parser("check-evidence")
    evidence.add_argument("--catalog", type=Path, required=True)
    evidence.add_argument("--evidence", type=Path)

    fetch_ev = commands.add_parser("fetch-evidence")
    fetch_ev.add_argument("--catalog", type=Path, required=True)
    fetch_ev.add_argument("--out", type=Path, required=True)

    dl_payload = commands.add_parser("download-payload")
    dl_payload.add_argument("--catalog", type=Path, required=True)
    dl_payload.add_argument("--out", type=Path, required=True)

    check_pins = commands.add_parser("check-pipeline-pins")
    pins_src = check_pins.add_mutually_exclusive_group(required=True)
    pins_src.add_argument("--catalog", type=Path)
    pins_src.add_argument("--envelope", type=Path)
    check_pins.add_argument("--trust-root", type=Path, default=DEFAULT_TRUST_ROOT)
    check_pins.add_argument("--config", type=Path, default=ROOT / ".github" / "mac-release-pipeline.json")
    check_pins.add_argument("--engine-lock", type=Path, default=SOURCE_LOCK)
    check_pins.add_argument("--supported-models", type=Path, default=supported_models.MANIFEST)

    engine = commands.add_parser("check-engine")
    engine.add_argument("--catalog", type=Path, required=True)
    engine.add_argument("--allow-engine-digest", default="",
                        help="sha256:<hex>, an owner-approved rc or stable engine other than the locked one")

    mirrored = commands.add_parser("check-mirrored")
    mirrored.add_argument("--config", type=Path, default=ROOT / ".github" / "mac-release-pipeline.json",
                          help="Pipeline config JSON whose engine and installer URLs must be mirrored")
    mirrored.add_argument("--wait-seconds", type=int, default=0,
                          help="Wait up to N seconds for a 404 mirror to appear (for concurrent mirror jobs)")
    mirrored.add_argument("--skip-engine", action="store_true",
                          help="Check only the installer DMG and .sha256 (when Engine/source-lock.json is being bumped before merge)")

    for name in ("sign", "public-key"):
        command = commands.add_parser(name)
        command.add_argument("--key-env")
        command.add_argument("--key-file", type=Path)
        if name == "sign":
            command.add_argument("--catalog", type=Path, required=True)
            command.add_argument("--trust-root", type=Path, default=DEFAULT_TRUST_ROOT)
            command.add_argument("--tombstone", action="store_true",
                                 help="Sign a Schema-4 stopgap tombstone preserving a subset of valid models")
            command.add_argument("--out", type=Path, required=True)
        else:
            command.add_argument("--output", type=Path, required=True)

    verify = commands.add_parser("verify")
    verify.add_argument("public_key", type=Path)
    verify.add_argument("catalog", type=Path)
    verify.add_argument("signature", type=Path)

    verify = commands.add_parser("verify-envelope")
    verify.add_argument("--envelope", type=Path, required=True)
    verify.add_argument("--trust-root", type=Path, default=DEFAULT_TRUST_ROOT)
    verify.add_argument("--expect-sha256")

    show = commands.add_parser("show-channels", help="Compare the app and engine in each signed catalog")
    show.add_argument("--board", help="Show the image and payload digest for one Mac, e.g. apple,j316c")
    show.add_argument("--host", default="github-release", help="github-release (default), public r2 or scratch:DIR")
    show.add_argument("--trust-root", type=Path, default=DEFAULT_TRUST_ROOT)

    publish = commands.add_parser("publish")
    publish.add_argument("--channel", required=True)
    publish.add_argument("--envelope", type=Path, required=True)
    publish.add_argument("--host", required=True)
    publish.add_argument("--trust-root", type=Path, default=DEFAULT_TRUST_ROOT)
    publish.add_argument("--allow-superseded", action="store_true",
                         help="On edge, exit 0 with superseded=true if a strictly newer sequence is already live")
    publish.add_argument("--tombstone", action="store_true",
                         help="Publish a Schema-4 stopgap tombstone preserving a subset of valid models")
    return parser.parse_args(argv)


def main(argv: list[str]) -> int:
    arguments = parse_arguments(argv)
    handler = {
        "prepare": command_prepare,
        "check-evidence": command_check_evidence,
        "fetch-evidence": command_fetch_evidence,
        "download-payload": command_download_payload,
        "check-pipeline-pins": command_check_pipeline_pins,
        "check-engine": command_check_engine,
        "check-mirrored": command_check_mirrored,
        "promote": command_promote,
        "check-promotion": command_check_promotion,
        "sign": command_sign,
        "verify": command_verify,
        "verify-envelope": command_verify_envelope,
        "show-channels": command_show_channels,
        "publish": command_publish,
        "tombstone": command_tombstone,
        "public-key": command_public_key,
    }[arguments.command]
    try:
        handler(arguments)
    except Refusal as error:
        print(f"catalog_release: refused: {error}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
