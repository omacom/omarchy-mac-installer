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

`macos_vm` lists the M1/M2 boards the macOS VM step is `qualified` or
`unverified` on; every other supported board is `unsupported`. A catalog
built today must carry exactly that tier per Mac as `macOSVMSupport` (missing
reads as unsupported). A catalog already signed (check-catalog, a promotion,
a publish) may carry a lower tier, never a higher one.

Usage:
  supported_models.py check-catalog FILE                exit 1 unless FILE covers its channel (a macOS VM tier may sit lower)
  supported_models.py check-destination FILE CHANNEL    exit 1 unless CHANNEL may serve FILE
"""
from __future__ import annotations

import json
import re
import sys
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
DEVICE_IDENTIFIER = re.compile(r"^apple,[0-9a-z]+$")
INSTALLER_VERSION = re.compile(r"^[0-9]+\.[0-9]+\.[0-9]+$")
RECORD_KEYS = {"qualified", "refused", "note", "app_minimum"}
MACOS_VM_ELIGIBLE_BOARDS = frozenset(
    {
        "apple,j274",
        "apple,j293",
        "apple,j313",
        "apple,j456",
        "apple,j457",
        "apple,j314s",
        "apple,j314c",
        "apple,j316s",
        "apple,j316c",
        "apple,j375c",
        "apple,j375d",
        "apple,j413",
        "apple,j415",
        "apple,j473",
        "apple,j493",
        "apple,j414s",
        "apple,j414c",
        "apple,j416s",
        "apple,j416c",
        "apple,j474s",
        "apple,j475c",
        "apple,j475d",
        "apple,j180d",
    }
)
MACOS_VM_SUPPORT_VALUES = frozenset({"qualified", "unverified", "unsupported"})
MACOS_VM_SUPPORT_ORDER = ("unsupported", "unverified", "qualified")
MACOS_VM_KEYS = {"qualified", "unverified"}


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
    if not isinstance(document, dict) or document.get("schema_version") != SCHEMA_VERSION:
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
        if "app_minimum" in record and not (
            isinstance(record["app_minimum"], str)
            and INSTALLER_VERSION.fullmatch(record["app_minimum"])
        ):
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


def macos_vm_support(path: Path = MANIFEST) -> dict[str, str]:
    """Per-model macOS VM catalog tier ('qualified', 'unverified', or 'unsupported')."""
    macs = load(path)
    supported = [identifier for identifier, record in macs.items() if "qualified" in record]
    document = read_json(path.read_text())
    section = document.get("macos_vm", {})
    if not isinstance(section, dict):
        raise SystemExit(f"{path}: macos_vm must be an object")
    stray_keys = set(section) - MACOS_VM_KEYS
    if stray_keys:
        raise SystemExit(f"{path}: macos_vm carries unknown keys: {', '.join(sorted(stray_keys))}")
    qualified = section.get("qualified", [])
    unverified = section.get("unverified", [])
    for key, entries in (("qualified", qualified), ("unverified", unverified)):
        if not isinstance(entries, list) or not all(isinstance(x, str) for x in entries):
            raise SystemExit(f"{path}: macos_vm.{key} must be a list of device identifiers")
        if len(set(entries)) != len(entries):
            raise SystemExit(f"{path}: macos_vm.{key} lists a Mac twice")
        stray = set(entries) - set(supported)
        if stray:
            raise SystemExit(
                f"{path}: macos_vm.{key} names unsupported Macs: {', '.join(sorted(stray))}"
            )
        ineligible = set(entries) - MACOS_VM_ELIGIBLE_BOARDS
        if ineligible:
            raise SystemExit(
                f"{path}: macos_vm.{key} names non-M1/M2 Macs: {', '.join(sorted(ineligible))}"
            )
    overlap = set(qualified) & set(unverified)
    if overlap:
        raise SystemExit(
            f"{path}: a Mac is both qualified and unverified for macOS VM: {', '.join(sorted(overlap))}"
        )
    qualified_set = set(qualified)
    unverified_set = set(unverified)
    return {
        identifier: (
            "qualified"
            if identifier in qualified_set
            else "unverified"
            if identifier in unverified_set
            else "unsupported"
        )
        for identifier in supported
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


def app_minimum_errors(channel_minimum: str | None, identifiers: list[str],
                       path: Path = MANIFEST) -> list[str]:
    """Why CHANNEL_MINIMUM (the catalog's installer.minimumVersion) is too old
    for IDENTIFIERS: a catalog may not offer a Mac that the oldest app it
    admits would refuse."""
    minimums = app_minimums(path)
    needed = {
        identifier: minimums[identifier] for identifier in identifiers if identifier in minimums
    }
    if not needed:
        return []
    if channel_minimum is None:
        return [
            f"{identifier} needs app {version} or newer, but the catalog names no minimum version"
            for identifier, version in sorted(needed.items())
        ]
    if not isinstance(channel_minimum, str) or not INSTALLER_VERSION.fullmatch(channel_minimum):
        return [f"the catalog's minimum version {channel_minimum} is not an X.Y.Z version"]

    def parts(version: str) -> tuple[int, ...]:
        return tuple(int(piece) for piece in version.split("."))

    return [
        f"{identifier} needs app {version} or newer, but the catalog admits {channel_minimum}"
        for identifier, version in sorted(needed.items())
        if parts(channel_minimum) < parts(version)
    ]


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


def destination_errors(catalog: dict, channel: str, path: Path = MANIFEST) -> list[str]:
    """Why CHANNEL may not serve CATALOG. Narrower than catalog_errors: the
    catalog may offer fewer Macs than CHANNEL does, so a rollback to an older
    one stays possible, but none CHANNEL does not offer."""
    check_channel(channel)
    if not isinstance(catalog, dict):
        return ["the catalog is not a JSON object"]
    declared = catalog.get("channel")
    errors = [] if declared in (None, channel) else [f"the catalog is signed for {declared}, not {channel}"]
    models = catalog.get("models")
    malformed = model_errors(models)
    if malformed:
        return errors + malformed
    offered = boards_for(channel, path)
    identifiers = [model.get("deviceIdentifier") for model in models]
    errors += [
        f"{channel} does not offer {identifier}" for identifier in identifiers if identifier not in offered
    ]
    installer = catalog.get("installer")
    minimum = installer.get("minimumVersion") if isinstance(installer, dict) else None
    return (
        errors
        + macos_vm_tier_errors(models)
        + macos_vm_errors(models, path, exact=False)
        + note_errors(models, channel, path)
        + app_minimum_errors(minimum, identifiers, path)
    )


def catalog_errors(catalog: dict, channel: str | None = None,
                   path: Path = MANIFEST, *, exact_vm: bool = True) -> list[str]:
    """Why CATALOG does not cover exactly its channel's set. CHANNEL names the
    channel to judge it against; without one the catalog's own `channel` is
    used, which a catalog published before that field existed does not have.
    EXACT_VM holds the macOS VM tiers to the manifest's exactly, as a catalog
    built today must be; without it (a catalog signed earlier, promoted or
    published as it is) a tier below the manifest's passes and only one above
    it is refused."""
    if not isinstance(catalog, dict):
        return ["the catalog is not a JSON object"]
    if channel is None:
        channel = catalog.get("channel")
    if channel is not None and channel not in CHANNELS:
        return [f"{channel} is not one of {', '.join(CHANNELS)}"]
    models = catalog.get("models")
    malformed = model_errors(models)
    if malformed:
        return malformed
    if not models:
        return []
    enabled = [model["deviceIdentifier"] for model in models]
    installer = catalog.get("installer")
    minimum = installer.get("minimumVersion") if isinstance(installer, dict) else None
    # A catalog that names no channel is a private or developer one, not
    # something a channel URL serves, so it is judged by the private rules.
    coverage = (
        coverage_errors(enabled, channel, path)
        if channel is not None
        else private_coverage_errors(enabled, path)
    )
    shown = note_errors(models, channel, path) if channel is not None else []
    return (
        macos_vm_tier_errors(models)
        + macos_vm_errors(models, path, exact=exact_vm)
        + coverage
        + shown
        + app_minimum_errors(minimum, enabled, path)
    )


def _macos_vm_tier(model: dict) -> tuple[object, str | None]:
    """MODEL's declared macOS VM tier, missing read as unsupported, and why it
    is malformed (None when it is one of MACOS_VM_SUPPORT_VALUES)."""
    tier = model.get("macOSVMSupport", "unsupported")
    if not isinstance(tier, str) or tier not in MACOS_VM_SUPPORT_VALUES:
        return tier, f"{model.get('deviceIdentifier')} has invalid macOSVMSupport {tier!r}"
    return tier, None


def macos_vm_tier_errors(models: list[dict]) -> list[str]:
    """Why MODELS' macOS VM tiers are malformed or above what the hardware
    allows. Applies to every catalog, private ones included."""
    errors = []
    for model in models:
        identifier = model.get("deviceIdentifier")
        tier, malformed = _macos_vm_tier(model)
        if malformed:
            errors.append(malformed)
        elif tier != "unsupported" and identifier not in MACOS_VM_ELIGIBLE_BOARDS:
            errors.append(f"{identifier} cannot enable macOSVMSupport={tier} on non-M1/M2 hardware")
    return errors


def macos_vm_errors(models: list[dict], path: Path = MANIFEST, *, exact: bool = True) -> list[str]:
    """Why MODELS' macOS VM tiers differ from the manifest's macos_vm section;
    a missing tier reads as unsupported. EXACT refuses any difference; without
    it only a tier above the manifest's is refused, so a rollback to an older
    catalog that offers less stays possible."""
    expected = macos_vm_support(path)
    errors = []
    for model in models:
        identifier = model.get("deviceIdentifier")
        tier, malformed = _macos_vm_tier(model)
        if malformed:
            continue
        granted = expected.get(identifier, "unsupported")
        if tier == granted:
            continue
        if exact or MACOS_VM_SUPPORT_ORDER.index(tier) > MACOS_VM_SUPPORT_ORDER.index(granted):
            errors.append(
                f"{identifier} carries macOSVMSupport={tier}, but the manifest grants {granted}"
            )
    return errors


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
        catalog_errors(catalog, exact_vm=False) if command == "check-catalog"
        else destination_errors(catalog, arguments[2])
    )
    for error in errors:
        print(f"{command}: {error}", file=sys.stderr)
    return 1 if errors else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
