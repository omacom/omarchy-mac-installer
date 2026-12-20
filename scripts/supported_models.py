#!/usr/bin/env python3
"""Which Macs each channel's catalog offers, and which stay out.

`supported-models.json` holds one record per board. A board either names the
highest channel it has qualified for, or the reason it is refused:

    "apple,j274":  {"qualified": "stable"}
    "apple,j616s": {"qualified": "developer", "note": "..."}
    "apple,j575d": {"refused": "..."}

Qualification runs developer, edge, rc, stable. A board appears in a channel's
catalog when it has qualified at or above that channel, so edge carries every
board qualified for edge or better and stable only the fully qualified ones.
Edge's set therefore always contains rc's, which always contains stable's: the
shape cannot express a Mac that stable offers and edge does not, and promotion
can only shrink a set. `developer` is qualification for no channel at all; only
a developer build's sealed catalog may add such a board.

A catalog must enable exactly its channel's set, so a release can neither drop
a Mac it promised nor add one that has not qualified. `note` is the warning a
catalog shows for a board that has not reached rc: a developer or edge board
must carry one, and a board past edge may not. `app_minimum` is the oldest
installer version that can admit the board at all.

Usage:
  supported_models.py check-catalog FILE                exit 1 unless FILE covers its channel
  supported_models.py check-destination FILE CHANNEL    exit 1 unless CHANNEL may serve FILE
"""
from __future__ import annotations

import json
import re
import sys
import urllib.parse
from pathlib import Path

MANIFEST = Path(__file__).resolve().with_name("supported-models.json")
SCHEMA_VERSION = 2
# Rising qualification. A board appears in a channel when its own level is at
# or above that channel's, which is why edge's set is the widest.
QUALIFICATION_ORDER = ("developer", "edge", "rc", "stable")
# The channels a signed catalog is published for; `developer` is not one.
CHANNELS = ("edge", "rc", "stable")
# The qualifications a catalog shows with a warning. Only edge publishes one.
NOTED = ("developer", "edge")
DEVICE_IDENTIFIER = re.compile(r"^apple,[0-9a-z]+\Z")
INSTALLER_VERSION = re.compile(r"^(?:0|[1-9][0-9]*)\.(?:0|[1-9][0-9]*)\.(?:0|[1-9][0-9]*)\Z")
SHA256_DIGEST = re.compile(r"^sha256:[0-9a-f]{64}\Z")
GIT_REVISION = re.compile(r"^[0-9a-f]{40}\Z")
ASAHI_TAG = re.compile(r"^v[0-9]+\.[0-9]+\.[0-9]+\Z")
ENGINE_VERSION = re.compile(r"^v[0-9A-Za-z+._-]{1,127}\Z")
EVIDENCE_REVISION = re.compile(r"^[0-9a-z.-]{1,128}\Z")
ARTIFACT_FILE_NAME = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._+-]{0,254}\Z")
SWIFT_INT_MAX = (1 << 63) - 1
SWIFT_UINT64_MAX = (1 << 64) - 1
SWIFT_UINT32_MAX = (1 << 32) - 1
RECORD_KEYS = {"qualified", "refused", "note", "app_minimum"}

# Mirrors CompiledHardwareCapabilityCeiling / HardwareProfileValidation in BoardHardwareProfile.swift.
ALLOWED_CAMERA_DAEMONS = frozenset({"appleh13camerad", "appleh16camerad"})
ALLOWED_IPSW_HOSTS = frozenset({"updates.cdn-apple.com"})
MAX_ISP_SETFILE_SIZE_BYTES = 16 * 1024 * 1024
FORBIDDEN_PRIVILEGE_KEYS = frozenset({
    "allowCustomBootArguments",
    "allowUnqualifiedBoard",
    "bootPolicyOverride",
    "bputilFlags",
    "bypassQualification",
    "customBootArguments",
    "enableDeveloperBoards",
    "securityPolicyOverride",
})
CHIP_IDENTIFIER = re.compile(r"^0x[0-9a-f]{1,8}\Z")
DOTTED_NUMERIC_VERSION = re.compile(
    r"^(?:0|[1-9][0-9]*)(?:\.(?:0|[1-9][0-9]*)){1,3}\Z"
)
IBOOT_VERSION = re.compile(r"^(?:iBoot|mBoot)-[0-9]+(?:\.[0-9]+){1,3}\Z")
SFR_VERSION = re.compile(r"^[0-9]+(?:\.[0-9]+){1,4}(?:,[0-9]+)?\Z")
ISP_FILENAME_TAG = re.compile(r"^[A-Za-z0-9_]{1,64}\Z")


def is_valid_installer_version(value: object) -> bool:
    """True iff VALUE matches Swift `InstallerVersion` (three non-negative
    canonical decimal components each fitting in a signed 64-bit Swift `Int`)."""
    if not isinstance(value, str) or not INSTALLER_VERSION.fullmatch(value):
        return False
    return all(len(piece) <= 19 and int(piece) <= SWIFT_INT_MAX for piece in value.split("."))


def is_valid_uint64_positive(value: object) -> bool:
    """True iff VALUE is a positive integer fitting in Swift `UInt64`."""
    return type(value) is int and 1 <= value <= SWIFT_UINT64_MAX


def _schema_and_sequence_errors(catalog: dict) -> tuple[int | None, list[str]]:
    errors: list[str] = []
    schema_version = catalog.get("schemaVersion")
    if "schemaVersion" in catalog:
        if type(schema_version) is not int:
            errors.append(f"schemaVersion must be an integer, not {schema_version!r}")
            schema_version = None
        elif not (1 <= schema_version <= SWIFT_INT_MAX):
            errors.append(f"schemaVersion must be a positive 64-bit integer, not {schema_version!r}")
            schema_version = None
    if "sequence" in catalog and not is_valid_uint64_positive(catalog["sequence"]):
        errors.append(
            f"sequence must be a positive integer within uint64 range, not {catalog['sequence']!r}"
        )
    return schema_version, errors


def _refuse(path: Path, message: str) -> None:
    raise SystemExit(f"{path}: {message}")


def _unique(pairs: list[tuple[str, object]]) -> dict:
    document = dict(pairs)
    if len(document) != len(pairs):
        raise ValueError("a JSON object repeats a key")
    return document


def read_json(text: str | bytes) -> object:
    """TEXT as JSON, refusing a repeated key: Python keeps the last and the app
    the first, so a catalog could show each of them different Macs."""
    return json.loads(text, object_pairs_hook=_unique)


def load(path: Path = MANIFEST) -> dict[str, dict]:
    """Every board's record, validated, in the manifest's own order."""
    try:
        document = read_json(path.read_text())
    except ValueError as error:
        _refuse(path, f"not valid JSON: {error}")
    if not isinstance(document, dict) or type(document.get("schema_version")) is not int or document.get("schema_version") != SCHEMA_VERSION:
        _refuse(path, "unsupported schema")
    macs = document.get("macs")
    if not isinstance(macs, dict) or not macs:
        _refuse(path, "macs maps each Mac to a record")
    for identifier, record in macs.items():
        if not DEVICE_IDENTIFIER.fullmatch(identifier):
            _refuse(path, f"{identifier} is not an apple,<board> identifier")
        if not isinstance(record, dict):
            _refuse(path, f"{identifier} must map to a record")
        stray = set(record) - RECORD_KEYS
        if stray:
            _refuse(path, f"{identifier} carries unknown keys: {', '.join(sorted(stray))}")
        if ("qualified" in record) == ("refused" in record):
            _refuse(path, f"{identifier} must name either a qualified channel or a refusal, not both")
        if "refused" in record:
            if not isinstance(record["refused"], str) or not record["refused"]:
                _refuse(path, f"{identifier} needs a reason for its refusal")
            for key in ("note", "app_minimum"):
                if key in record:
                    _refuse(path, f"{identifier} is refused, so it cannot carry {key}")
            continue
        if record["qualified"] not in QUALIFICATION_ORDER:
            _refuse(path, f"{identifier} must be qualified for one of {', '.join(QUALIFICATION_ORDER)}")
        if record["qualified"] in NOTED:
            if not isinstance(record.get("note"), str) or not record["note"]:
                _refuse(path, f"{identifier} has only qualified for {record['qualified']}, so it needs a note")
        elif "note" in record:
            _refuse(path, f"{identifier} has reached {record['qualified']}, so its note has nothing to warn about")
        if "app_minimum" in record and not is_valid_installer_version(record["app_minimum"]):
            _refuse(path, f"{identifier} needs an X.Y.Z app_minimum")
    return macs


def check_channel(channel: str) -> str:
    if channel not in CHANNELS:
        raise SystemExit(f"channel must be one of {', '.join(CHANNELS)}, not {channel}")
    return channel


def boards_for(channel: str, path: Path = MANIFEST) -> list[str]:
    """The Macs CHANNEL's catalog must enable, sorted."""
    check_channel(channel)
    wanted = QUALIFICATION_ORDER.index(channel)
    return sorted(
        identifier
        for identifier, record in load(path).items()
        if "qualified" in record
        and QUALIFICATION_ORDER.index(record["qualified"]) >= wanted
    )


def refused(path: Path = MANIFEST) -> dict[str, str]:
    """Each board that stays out of every catalog, and why."""
    return {
        identifier: record["refused"]
        for identifier, record in load(path).items()
        if "refused" in record
    }


def developer_boards(path: Path = MANIFEST) -> dict[str, str]:
    """The boards only a developer build's sealed catalog may add, with why."""
    return {
        identifier: record.get("note", "")
        for identifier, record in load(path).items()
        if record.get("qualified") == "developer"
    }


def notes(path: Path = MANIFEST) -> dict[str, str]:
    """The warning a catalog shows for each board qualified for edge alone."""
    return {
        identifier: record["note"]
        for identifier, record in load(path).items()
        if "note" in record and record.get("qualified") != "developer"
    }


def app_minimums(path: Path = MANIFEST) -> dict[str, str]:
    """The oldest installer version that can admit each board that names one."""
    return {
        identifier: record["app_minimum"]
        for identifier, record in load(path).items()
        if "app_minimum" in record
    }


def coverage_errors(identifiers: list[str], channel: str, path: Path = MANIFEST) -> list[str]:
    """Why IDENTIFIERS (the Macs a catalog enables) is not exactly CHANNEL's set."""
    check_channel(channel)
    macs = load(path)
    wanted = boards_for(channel, path)
    errors = []
    missing = [identifier for identifier in wanted if identifier not in identifiers]
    if missing:
        errors.append(
            f"every Mac qualified for {channel} must be enabled; missing " + ", ".join(missing)
        )
    for identifier in identifiers:
        if identifier in wanted:
            continue
        record = macs.get(identifier)
        if record is None:
            errors.append(
                f"{identifier} is not in scripts/supported-models.json; "
                "add it there, with its engine and device-tree support, first"
            )
        elif "refused" in record:
            errors.append(f"{identifier} is refused: {record['refused']}")
        else:
            errors.append(
                f"{identifier} has only qualified for {record['qualified']}, so {channel} may not offer it"
            )
    return errors


def private_coverage_errors(identifiers: list[str], path: Path = MANIFEST) -> list[str]:
    """Why IDENTIFIERS is not a valid private or developer catalog. Such a
    catalog is not published to a channel, so it owes the fully qualified Macs
    and may add any other a channel offers, but nothing refused, nothing
    unknown and no developer board, which a developer build adds in a group of
    its own (make-unsigned-catalog.py). It is deliberately tied to the
    narrowest channel: a board reaching edge must not break every private
    catalog."""
    macs = load(path)
    required = boards_for(CHANNELS[-1], path)
    errors = []
    missing = [identifier for identifier in required if identifier not in identifiers]
    if missing:
        errors.append(
            f"every Mac qualified for {CHANNELS[-1]} must be enabled; missing " + ", ".join(missing)
        )
    for identifier in identifiers:
        if identifier in required:
            continue
        record = macs.get(identifier)
        if record is None:
            errors.append(
                f"{identifier} is not in scripts/supported-models.json; "
                "add it there, with its engine and device-tree support, first"
            )
        elif "refused" in record:
            errors.append(f"{identifier} is refused: {record['refused']}")
        elif record["qualified"] == "developer":
            errors.append(f"{identifier} is a developer board: only a developer build's sealed catalog offers it")
    return errors


def _version_parts(version: str) -> tuple[int, ...]:
    return tuple(int(piece) for piece in version.split("."))


def installer_errors(installer: object, schema_version: int | None = None) -> list[str]:
    """Validate the catalog's optional `installer` compatibility block with
    parity to Swift `SignedSupportCatalogVerifier.installerCompatibility`.

    Explicit schema-versioned catalogs (4, 5+) must supply all three fields
    (`minimumVersion`, `latestVersion`, `downloadURL`); schema-less test
    fragments validate whichever fields are present.
    """
    if installer is None:
        return []
    if not isinstance(installer, dict):
        return ["the catalog's installer block must be a JSON object"]
    require_full = type(schema_version) is int
    errors: list[str] = []

    minimum = installer.get("minimumVersion")
    valid_minimum: str | None = None
    if require_full or "minimumVersion" in installer:
        if not is_valid_installer_version(minimum):
            errors.append(f"the catalog's minimum version {minimum} is not an X.Y.Z version")
        else:
            valid_minimum = minimum

    latest = installer.get("latestVersion")
    valid_latest: str | None = None
    if require_full or "latestVersion" in installer:
        if not is_valid_installer_version(latest):
            errors.append(f"the catalog's latest version {latest} is not an X.Y.Z version")
        else:
            valid_latest = latest

    if valid_minimum is not None and valid_latest is not None:
        if _version_parts(valid_minimum) > _version_parts(valid_latest):
            errors.append(
                f"installer.minimumVersion {valid_minimum} is newer than installer.latestVersion {valid_latest}"
            )

    download_url = installer.get("downloadURL")
    if require_full or "downloadURL" in installer:
        if (
            not isinstance(download_url, str)
            or not download_url
            or "#" in download_url
            or any(ord(ch) <= 0x20 or ord(ch) == 0x7F for ch in download_url)
        ):
            errors.append(f"installer.downloadURL is not a valid https URL: {download_url}")
        else:
            try:
                parsed = urllib.parse.urlsplit(download_url)
                _ = parsed.port
            except ValueError:
                errors.append(f"installer.downloadURL is not a valid https URL: {download_url}")
            else:
                if (
                    parsed.scheme != "https"
                    or not parsed.hostname
                    or parsed.username is not None
                    or parsed.password is not None
                    or parsed.fragment
                ):
                    errors.append(f"installer.downloadURL is not a valid https URL: {download_url}")
    return errors


def app_minimum_errors(
    channel_minimum: str | None,
    identifiers: list[str],
    path: Path = MANIFEST,
    model_minimums: dict[str, object] | None = None,
    schema_version: int | None = None,
    latest_version: object = None,
) -> list[str]:
    """Why CHANNEL_MINIMUM (and, on Schema 5+, per-board minimumInstallerVersion)
    is too old for IDENTIFIERS: a catalog may not offer a Mac that the oldest
    app it admits would refuse."""
    minimums = app_minimums(path)
    needed = {
        identifier: minimums[identifier] for identifier in identifiers if identifier in minimums
    }

    if type(schema_version) is int and schema_version >= 5:
        errors: list[str] = []
        valid_channel_min: str | None = None
        if channel_minimum is not None:
            if not is_valid_installer_version(channel_minimum):
                errors.append(f"the catalog's minimum version {channel_minimum} is not an X.Y.Z version")
            else:
                valid_channel_min = channel_minimum
        valid_latest: str | None = None
        if is_valid_installer_version(latest_version):
            valid_latest = latest_version
        valid_model_mins: dict[str, str] = {}
        for identifier, value in sorted((model_minimums or {}).items()):
            if not is_valid_installer_version(value):
                errors.append(f"{identifier} minimumInstallerVersion {value!r} is not an X.Y.Z version")
                continue
            if channel_minimum is None:
                errors.append(
                    f"{identifier} sets minimumInstallerVersion, so the catalog must name an installer block"
                )
            elif valid_latest is None:
                errors.append(
                    f"{identifier} sets minimumInstallerVersion, so installer.latestVersion must be an X.Y.Z version"
                )
            elif _version_parts(value) > _version_parts(valid_latest):
                errors.append(
                    f"{identifier} minimumInstallerVersion {value} is newer than installer.latestVersion {valid_latest}"
                )
            valid_model_mins[identifier] = value
        for identifier, version in sorted(needed.items()):
            candidates = [
                candidate
                for candidate in (valid_channel_min, valid_model_mins.get(identifier))
                if candidate is not None
            ]
            if not candidates:
                if channel_minimum is None:
                    errors.append(
                        f"{identifier} needs app {version} or newer, but the catalog names no minimum version"
                    )
                continue
            effective = max(candidates, key=_version_parts)
            if _version_parts(effective) < _version_parts(version):
                errors.append(
                    f"{identifier} needs app {version} or newer, but the catalog admits {effective}"
                )
        return errors

    if not needed:
        return []
    if channel_minimum is None:
        return [
            f"{identifier} needs app {version} or newer, but the catalog names no minimum version"
            for identifier, version in sorted(needed.items())
        ]
    if not is_valid_installer_version(channel_minimum):
        return [f"the catalog's minimum version {channel_minimum} is not an X.Y.Z version"]

    return [
        f"{identifier} needs app {version} or newer, but the catalog admits {channel_minimum}"
        for identifier, version in sorted(needed.items())
        if _version_parts(channel_minimum) < _version_parts(version)
    ]


def _is_valid_https_url(value: object) -> bool:
    if (
        not isinstance(value, str)
        or not value
        or "#" in value
        or any(ord(ch) <= 0x20 or ord(ch) == 0x7F for ch in value)
    ):
        return False
    try:
        parsed = urllib.parse.urlsplit(value)
        _ = parsed.port
    except ValueError:
        return False
    return (
        parsed.scheme == "https"
        and bool(parsed.hostname)
        and parsed.username is None
        and parsed.password is None
        and not parsed.fragment
    )


def _model_artifact_errors(identifier: str, field: str, artifact: object) -> list[str]:
    if not isinstance(artifact, dict):
        return [f"{identifier} {field} must be a JSON object"]
    errors: list[str] = []
    if not is_valid_uint64_positive(artifact.get("sizeBytes")):
        errors.append(f"{identifier} {field}.sizeBytes must be a positive integer within uint64 range")
    if "fileName" in artifact:
        file_name = artifact["fileName"]
        if not isinstance(file_name, str) or not ARTIFACT_FILE_NAME.fullmatch(file_name):
            errors.append(f"{identifier} {field}.fileName is invalid")
    if "sourceURL" in artifact and not _is_valid_https_url(artifact["sourceURL"]):
        errors.append(f"{identifier} {field}.sourceURL is not a valid https URL")
    if "parts" in artifact and artifact["parts"] is not None:
        parts = artifact["parts"]
        if not isinstance(parts, list):
            errors.append(f"{identifier} {field}.parts must be a list")
        else:
            for index, part in enumerate(parts):
                if not isinstance(part, dict):
                    errors.append(f"{identifier} {field}.parts[{index}] must be a JSON object")
                    continue
                if not is_valid_uint64_positive(part.get("sizeBytes")):
                    errors.append(
                        f"{identifier} {field}.parts[{index}].sizeBytes must be a positive integer within uint64 range"
                    )
                if "sha256" in part:
                    part_digest = part["sha256"]
                    if not isinstance(part_digest, str) or not SHA256_DIGEST.fullmatch(part_digest):
                        errors.append(f"{identifier} {field}.parts[{index}].sha256 must be sha256:<64 lowercase hex>")
                if "fileName" in part:
                    part_name = part["fileName"]
                    if not isinstance(part_name, str) or not ARTIFACT_FILE_NAME.fullmatch(part_name):
                        errors.append(f"{identifier} {field}.parts[{index}].fileName is invalid")
                if "sourceURL" in part and not _is_valid_https_url(part["sourceURL"]):
                    errors.append(f"{identifier} {field}.parts[{index}].sourceURL is not a valid https URL")
    return errors


def model_errors(models: object) -> list[str]:
    """Why MODELS is not a list of distinct enabled Macs, in the only form the
    app reads: one malformed or repeated row refuses its whole catalog."""
    if not isinstance(models, list):
        return ["the catalog has no models list"]
    errors = []
    seen = set()
    for model in models:
        identifier = model.get("deviceIdentifier") if isinstance(model, dict) else None
        if not isinstance(identifier, str) or not DEVICE_IDENTIFIER.fullmatch(identifier):
            errors.append("the catalog lists a Mac without an apple,<board> identifier")
            continue
        if identifier in seen:
            errors.append(f"{identifier} is listed twice")
        seen.add(identifier)
        if model.get("status") != "enabled":
            errors.append(f"{identifier} is listed but {model.get('status')}")
        for digest_field in ("engineDigest", "metadataDigest", "payloadDigest"):
            if digest_field in model:
                digest = model[digest_field]
                if not isinstance(digest, str) or not SHA256_DIGEST.fullmatch(digest):
                    errors.append(f"{identifier} {digest_field} must be sha256:<64 lowercase hex>")
        has_repair_digest = "repairManifestDigest" in model and model["repairManifestDigest"] is not None
        has_repair_artifact = "repairManifestArtifact" in model and model["repairManifestArtifact"] is not None
        if has_repair_digest:
            digest = model["repairManifestDigest"]
            if not isinstance(digest, str) or not SHA256_DIGEST.fullmatch(digest):
                errors.append(f"{identifier} repairManifestDigest must be sha256:<64 lowercase hex>")
        for artifact_field in ("engineArtifact", "metadataArtifact", "payloadArtifact"):
            if artifact_field in model:
                errors.extend(_model_artifact_errors(identifier, artifact_field, model[artifact_field]))
        if has_repair_artifact:
            if not has_repair_digest:
                errors.append(f"{identifier} carries repairManifestArtifact without repairManifestDigest")
            errors.extend(_model_artifact_errors(identifier, "repairManifestArtifact", model["repairManifestArtifact"]))
        elif has_repair_digest:
            errors.append(f"{identifier} carries repairManifestDigest without repairManifestArtifact")
        if "asahiInstallerTag" in model:
            tag = model["asahiInstallerTag"]
            if not isinstance(tag, str) or not ASAHI_TAG.fullmatch(tag):
                errors.append(f"{identifier} asahiInstallerTag is invalid")
        for rev_field in ("asahiInstallerRevision", "asahiInstallerDataRevision", "downstreamRevision"):
            if rev_field in model:
                rev = model[rev_field]
                if not isinstance(rev, str) or not GIT_REVISION.fullmatch(rev):
                    errors.append(f"{identifier} {rev_field} must be a 40-character lowercase hex revision")
        if "engineVersion" in model:
            engine_version = model["engineVersion"]
            if not isinstance(engine_version, str) or not ENGINE_VERSION.fullmatch(engine_version):
                errors.append(f"{identifier} engineVersion is invalid")
        if "evidenceRevision" in model:
            evidence_revision = model["evidenceRevision"]
            if not isinstance(evidence_revision, str) or not EVIDENCE_REVISION.fullmatch(evidence_revision):
                errors.append(f"{identifier} evidenceRevision is invalid")
        if "operation" in model and model["operation"] is not None:
            operation = model["operation"]
            if not isinstance(operation, str) or operation not in ("install", "repair-installed-system"):
                errors.append(f"{identifier} operation is invalid")
    return errors


def note_errors(models: list[dict], channel: str, path: Path = MANIFEST) -> list[str]:
    """Why MODELS' preview notes are wrong for CHANNEL. Edge shows every board
    qualified for edge alone its warning. The text is not compared, so a catalog
    signed before the manifest reworded a note stays valid."""
    if channel != "edge":
        return [
            f"{model.get('deviceIdentifier')} carries a preview note, which {channel} never shows"
            for model in models
            if "previewNote" in model
        ]
    noted = notes(path)
    errors = []
    for model in models:
        identifier = model["deviceIdentifier"]
        if "previewNote" not in model:
            if identifier in noted:
                errors.append(f"{identifier} has only qualified for edge but carries no preview note")
        elif not isinstance(model["previewNote"], str) or not model["previewNote"]:
            errors.append(f"{identifier} carries a preview note without text")
    return errors


def _model_minimums(models: list[dict]) -> dict[str, object]:
    return {
        model["deviceIdentifier"]: model["minimumInstallerVersion"]
        for model in models
        if "minimumInstallerVersion" in model
    }


def _is_valid_uint32(value: object, *, minimum: int = 0, maximum: int = SWIFT_UINT32_MAX) -> bool:
    return type(value) is int and minimum <= value <= maximum


def _is_valid_display_name(value: object) -> bool:
    if not isinstance(value, str) or not value.strip():
        return False
    encoded = value.encode("utf-8")
    return 1 <= len(encoded) <= 128 and all(byte >= 0x20 and byte != 0x7F for byte in encoded)


def _is_valid_ipsw_url(value: object) -> bool:
    if not isinstance(value, str) or not value or "%" in value:
        return False
    if any(ch.isspace() or ord(ch) < 0x20 or ord(ch) == 0x7F for ch in value):
        return False
    try:
        parsed = urllib.parse.urlsplit(value)
    except ValueError:
        return False
    if parsed.scheme != "https":
        return False
    if parsed.username is not None or parsed.password is not None:
        return False
    try:
        port = parsed.port
    except ValueError:
        return False
    if port is not None or parsed.query or parsed.fragment or "?" in value or "#" in value:
        return False
    host = (parsed.hostname or "").lower()
    if host not in ALLOWED_IPSW_HOSTS:
        return False
    if not parsed.path.endswith(".ipsw"):
        return False
    components = parsed.path.split("/")
    if "." in components or ".." in components:
        return False
    return True


def _forbidden_key_errors(obj: dict, prefix: str) -> list[str]:
    return [
        f"{prefix}.{key} is a forbidden privilege key"
        for key in sorted(obj)
        if key in FORBIDDEN_PRIVILEGE_KEYS
    ]


def hardware_profiles_errors(catalog: dict, *, schema_version: int | None) -> list[str]:
    """Validate forbidden privilege keys (manifest/models) and Schema-5+ `hardwareProfiles`
    with exact parity against Swift `SignedSupportCatalogVerifier.validateHardwareProfiles`."""
    errors = _forbidden_key_errors(catalog, "manifest")
    models = catalog.get("models")
    if isinstance(models, list):
        for idx, model in enumerate(models):
            if isinstance(model, dict):
                errors += _forbidden_key_errors(model, f"models[{idx}]")

    if not (type(schema_version) is int and schema_version >= 5):
        return errors
    if "hardwareProfiles" not in catalog or catalog["hardwareProfiles"] is None:
        return errors
    profiles = catalog["hardwareProfiles"]
    if not isinstance(profiles, dict):
        return errors + ["hardwareProfiles must be a JSON object"]
    errors += _forbidden_key_errors(profiles, "hardwareProfiles")

    chips = profiles.get("chips")
    if chips is not None:
        if not isinstance(chips, dict):
            errors.append("hardwareProfiles.chips must be a JSON object")
        else:
            for chip_id, chip_rec in chips.items():
                if not isinstance(chip_id, str) or not CHIP_IDENTIFIER.fullmatch(chip_id):
                    errors.append(f"hardwareProfiles.chips.{chip_id} is not a valid chip identifier")
                if not isinstance(chip_rec, dict):
                    errors.append(f"hardwareProfiles.chips.{chip_id} must be a JSON object")
                    continue
                errors += _forbidden_key_errors(chip_rec, "hardwareProfiles.chips")
                min_macos = chip_rec.get("minMacOSVersion")
                if not isinstance(min_macos, str) or not DOTTED_NUMERIC_VERSION.fullmatch(min_macos):
                    errors.append(
                        f"hardwareProfiles.chips.{chip_id}.minMacOSVersion is not a valid dotted version"
                    )

    boards = profiles.get("boards")
    if boards is not None:
        if not isinstance(boards, dict):
            errors.append("hardwareProfiles.boards must be a JSON object")
        else:
            for device_id, board_rec in boards.items():
                if not isinstance(device_id, str) or not DEVICE_IDENTIFIER.fullmatch(device_id):
                    errors.append(
                        f"hardwareProfiles.boards.{device_id} is not a valid device identifier"
                    )
                if not isinstance(board_rec, dict):
                    errors.append(f"hardwareProfiles.boards.{device_id} must be a JSON object")
                    continue
                errors += _forbidden_key_errors(board_rec, "hardwareProfiles.boards")
                if not _is_valid_display_name(board_rec.get("displayName")):
                    errors.append(f"hardwareProfiles.boards.{device_id}.displayName is invalid")
                chip_id = board_rec.get("chipIdentifier")
                if chip_id is not None and (
                    not isinstance(chip_id, str) or not CHIP_IDENTIFIER.fullmatch(chip_id)
                ):
                    errors.append(
                        f"hardwareProfiles.boards.{device_id}.chipIdentifier is invalid"
                    )
                min_macos = board_rec.get("minMacOSVersion")
                if not isinstance(min_macos, str) or not DOTTED_NUMERIC_VERSION.fullmatch(min_macos):
                    errors.append(
                        f"hardwareProfiles.boards.{device_id}.minMacOSVersion is invalid"
                    )
                daemons = board_rec.get("cameraDaemons")
                if daemons is not None:
                    if not isinstance(daemons, list):
                        errors.append(
                            f"hardwareProfiles.boards.{device_id}.cameraDaemons must be a list"
                        )
                    else:
                        seen_daemons: set[str] = set()
                        for d_idx, daemon in enumerate(daemons):
                            if (
                                not isinstance(daemon, str)
                                or daemon not in ALLOWED_CAMERA_DAEMONS
                                or daemon in seen_daemons
                            ):
                                errors.append(
                                    f"hardwareProfiles.boards.{device_id}.cameraDaemons[{d_idx}] is invalid"
                                )
                            else:
                                seen_daemons.add(daemon)
                setfiles = board_rec.get("ispSetfiles")
                if setfiles is not None:
                    if not isinstance(setfiles, list):
                        errors.append(
                            f"hardwareProfiles.boards.{device_id}.ispSetfiles must be a list"
                        )
                    else:
                        for s_idx, setfile in enumerate(setfiles):
                            if not isinstance(setfile, dict):
                                errors.append(
                                    f"hardwareProfiles.boards.{device_id}.ispSetfiles[{s_idx}] must be a JSON object"
                                )
                                continue
                            errors += _forbidden_key_errors(
                                setfile, "hardwareProfiles.boards.ispSetfiles"
                            )
                            if not _is_valid_uint32(setfile.get("sensorID"), minimum=1):
                                errors.append(
                                    f"hardwareProfiles.boards.{device_id}.ispSetfiles[{s_idx}].sensorID is invalid"
                                )
                            if not _is_valid_uint32(setfile.get("configVersion"), minimum=0):
                                errors.append(
                                    f"hardwareProfiles.boards.{device_id}.ispSetfiles[{s_idx}].configVersion is invalid"
                                )
                            tag = setfile.get("fileNameTag")
                            if not isinstance(tag, str) or not ISP_FILENAME_TAG.fullmatch(tag):
                                errors.append(
                                    f"hardwareProfiles.boards.{device_id}.ispSetfiles[{s_idx}].fileNameTag is invalid"
                                )
                            if not _is_valid_uint32(
                                setfile.get("sizeBytes"),
                                minimum=1,
                                maximum=MAX_ISP_SETFILE_SIZE_BYTES,
                            ):
                                errors.append(
                                    f"hardwareProfiles.boards.{device_id}.ispSetfiles[{s_idx}].sizeBytes is invalid"
                                )

    ipsws = profiles.get("ipsws")
    if ipsws is not None:
        if not isinstance(ipsws, list):
            errors.append("hardwareProfiles.ipsws must be a list")
        else:
            for idx, ipsw in enumerate(ipsws):
                if not isinstance(ipsw, dict):
                    errors.append(f"hardwareProfiles.ipsws[{idx}] must be a JSON object")
                    continue
                errors += _forbidden_key_errors(ipsw, "hardwareProfiles.ipsws")
                version = ipsw.get("version")
                if not isinstance(version, str) or not DOTTED_NUMERIC_VERSION.fullmatch(version):
                    errors.append(f"hardwareProfiles.ipsws[{idx}].version is invalid")
                min_macos = ipsw.get("minMacOSVersion")
                if not isinstance(min_macos, str) or not DOTTED_NUMERIC_VERSION.fullmatch(min_macos):
                    errors.append(f"hardwareProfiles.ipsws[{idx}].minMacOSVersion is invalid")
                min_iboot = ipsw.get("minIBootVersion")
                if not isinstance(min_iboot, str) or not IBOOT_VERSION.fullmatch(min_iboot):
                    errors.append(f"hardwareProfiles.ipsws[{idx}].minIBootVersion is invalid")
                min_sfr = ipsw.get("minSFRVersion")
                if not isinstance(min_sfr, str) or not SFR_VERSION.fullmatch(min_sfr):
                    errors.append(f"hardwareProfiles.ipsws[{idx}].minSFRVersion is invalid")
                expert_only = ipsw.get("expertOnly")
                if expert_only is not None and type(expert_only) is not bool:
                    errors.append(f"hardwareProfiles.ipsws[{idx}].expertOnly must be a boolean")
                devices = ipsw.get("deviceIdentifiers")
                if devices is not None:
                    if not isinstance(devices, list):
                        errors.append(
                            f"hardwareProfiles.ipsws[{idx}].deviceIdentifiers must be a list"
                        )
                    else:
                        seen_devs: set[str] = set()
                        for dev in devices:
                            if (
                                not isinstance(dev, str)
                                or not DEVICE_IDENTIFIER.fullmatch(dev)
                                or dev in seen_devs
                            ):
                                errors.append(
                                    f"hardwareProfiles.ipsws[{idx}].deviceIdentifiers is invalid"
                                )
                                break
                            seen_devs.add(dev)
                if not _is_valid_ipsw_url(ipsw.get("url")):
                    errors.append(f"hardwareProfiles.ipsws[{idx}].url is invalid")

    return errors


def destination_errors(catalog: dict, channel: str, path: Path = MANIFEST) -> list[str]:
    """Why CHANNEL may not serve CATALOG. Narrower than catalog_errors: the
    catalog may offer fewer Macs than CHANNEL does, so a rollback to an older
    one stays possible, but none CHANNEL does not offer."""
    check_channel(channel)
    if not isinstance(catalog, dict):
        return ["the catalog is not a JSON object"]
    schema_version, header_errors = _schema_and_sequence_errors(catalog)
    is_schema_5_plus = type(schema_version) is int and schema_version >= 5
    declared = catalog.get("channel")
    if is_schema_5_plus:
        if declared is None:
            errors = header_errors + [f"a schema {schema_version} catalog must declare channel {channel}"]
        elif declared != channel:
            errors = header_errors + [f"the catalog is signed for {declared}, not {channel}"]
        else:
            errors = list(header_errors)
    else:
        errors = list(header_errors) + (
            [] if declared in (None, channel) else [f"the catalog is signed for {declared}, not {channel}"]
        )
    models = catalog.get("models")
    profile_errors = hardware_profiles_errors(catalog, schema_version=schema_version)
    malformed = model_errors(models)
    if malformed:
        return errors + profile_errors + malformed
    offered = boards_for(channel, path)
    identifiers = [model.get("deviceIdentifier") for model in models]
    errors += [
        f"{channel} does not offer {identifier}" for identifier in identifiers if identifier not in offered
    ]
    installer = catalog.get("installer")
    block_errors = installer_errors(installer, schema_version=schema_version)
    minimum = installer.get("minimumVersion") if isinstance(installer, dict) else None
    latest = installer.get("latestVersion") if isinstance(installer, dict) else None
    minimum_errors = app_minimum_errors(
        minimum,
        identifiers,
        path,
        model_minimums=_model_minimums(models),
        schema_version=schema_version,
        latest_version=latest,
    )
    return errors + profile_errors + block_errors + note_errors(models, channel, path) + [
        error for error in minimum_errors if error not in block_errors
    ]


def catalog_errors(catalog: dict, channel: str | None = None,
                   path: Path = MANIFEST) -> list[str]:
    """Why CATALOG does not cover exactly its channel's set. CHANNEL names the
    channel to judge it against; without one the catalog's own `channel` is
    used, which a catalog published before that field existed does not have."""
    if not isinstance(catalog, dict):
        return ["the catalog is not a JSON object"]
    schema_version, header_errors = _schema_and_sequence_errors(catalog)
    is_schema_5_plus = type(schema_version) is int and schema_version >= 5
    explicit_channel = channel
    if channel is None:
        channel = catalog.get("channel")
    if channel is not None and channel not in CHANNELS:
        return header_errors + [f"{channel} is not one of {', '.join(CHANNELS)}"]
    channel_errors = list(header_errors)
    if is_schema_5_plus and explicit_channel is not None and catalog.get("channel") != explicit_channel:
        declared = catalog.get("channel")
        if declared is None:
            channel_errors.append(f"a schema {schema_version} catalog must declare channel {explicit_channel}")
        else:
            channel_errors.append(f"the catalog is signed for {declared}, not {explicit_channel}")
    installer = catalog.get("installer")
    block_errors = installer_errors(installer, schema_version=schema_version)
    profile_errors = hardware_profiles_errors(catalog, schema_version=schema_version)
    models = catalog.get("models")
    malformed = model_errors(models)
    if malformed:
        return channel_errors + block_errors + profile_errors + malformed
    if not models:
        return channel_errors + block_errors + profile_errors
    enabled = [model["deviceIdentifier"] for model in models]
    minimum = installer.get("minimumVersion") if isinstance(installer, dict) else None
    latest = installer.get("latestVersion") if isinstance(installer, dict) else None
    # A catalog that names no channel is a private or developer one, not
    # something a channel URL serves, so it is judged by the private rules.
    coverage = (
        coverage_errors(enabled, channel, path)
        if channel is not None
        else private_coverage_errors(enabled, path)
    )
    shown = note_errors(models, channel, path) if channel is not None else []
    minimum_errors = app_minimum_errors(
        minimum,
        enabled,
        path,
        model_minimums=_model_minimums(models),
        schema_version=schema_version,
        latest_version=latest,
    )
    return (
        channel_errors
        + block_errors
        + profile_errors
        + coverage
        + shown
        + [error for error in minimum_errors if error not in block_errors]
    )


def main(arguments: list[str]) -> int:
    command = arguments[0] if arguments else None
    if (command, len(arguments)) not in (("check-catalog", 2), ("check-destination", 3)):
        print(__doc__[__doc__.index("Usage:"):].strip(), file=sys.stderr)
        return 64
    if command == "check-destination" and arguments[2] not in CHANNELS:
        print(f"channel must be one of {', '.join(CHANNELS)}, not {arguments[2]}", file=sys.stderr)
        return 64
    try:
        catalog = read_json(Path(arguments[1]).read_text())
    except ValueError as error:
        print(f"{command}: {arguments[1]} is not valid JSON: {error}", file=sys.stderr)
        return 1
    errors = (
        catalog_errors(catalog) if command == "check-catalog" else destination_errors(catalog, arguments[2])
    )
    for error in errors:
        print(f"{command}: {error}", file=sys.stderr)
    return 1 if errors else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
