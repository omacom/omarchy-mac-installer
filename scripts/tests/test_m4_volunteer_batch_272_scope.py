"""Guardrail test for the combined J713 + J773g + J575c + J614s + J514c 27.2 volunteer branch.

Fails if any board other than j713ap, j773gap, j575cap, j614sap, and j514cap
changes firmware selection relative to installer PR #366 head (f486bf2474b3), or if
scripts/supported-models.json diverges from f486bf2474b3's 2.5.0 catalog notes.
"""

from __future__ import annotations

import json
from pathlib import Path
import re
import unittest


REPO_ROOT = Path(__file__).resolve().parents[2]
PLANNER_PATH = REPO_ROOT / "Sources" / "OmarchyAppleInstaller" / "NativeInstallPlanner.swift"
SUPPORTED_MODELS_PATH = REPO_ROOT / "scripts" / "supported-models.json"

TARGET_DEVICE_CLASSES = frozenset({"j713ap", "j773gap", "j575cap", "j614sap", "j514cap"})

# Exact baseline on installer #366 head (f486bf2474b3).
BASE_DEFAULT_272 = frozenset({"j604ap", "j614cap", "j616cap", "j815ap"})
BASE_FORBIDDEN_272 = frozenset({"j514map", "j516map"})
BASE_272_ONLY_BOARDS = frozenset(
    {
        "j575dap",
        "j704ap",
        "j813ap",
        "j714sap",
        "j714cap",
        "j716sap",
        "j716cap",
        "j775cap",
        "j775dap",
        "j804ap",
        "j833ctap",
        "j873gap",
        "j873sap",
        "k114cap",
        "k114sap",
        "k116cap",
        "k116sap",
    }
)
BASE_NON_272_BOARDS = frozenset(
    {
        # M1
        "j274ap", "j293ap", "j313ap", "j456ap", "j457ap",
        "j314sap", "j316sap", "j314cap", "j316cap", "j375cap", "j375dap",
        # M2
        "j413ap", "j415ap", "j473ap", "j493ap",
        "j414sap", "j416sap", "j474sap", "j414cap", "j416cap", "j475cap",
        "j475dap", "j180dap",
        # M3
        "j433ap", "j434ap", "j504ap", "j613ap", "j615ap",
        "j514sap", "j516sap", "j514cap", "j516cap", "j514map", "j516map",
        # A18 Pro
        "j700ap",
        # Remaining M4 off 27.2 on f486bf2474b3
        "j623ap", "j624ap", "j713ap", "j715ap", "j773gap",
        "j614sap", "j616sap", "j773sap", "j575cap",
    }
)
BASE_SUPPORTED_MODELS_272 = frozenset(
    {
        "apple,j575d",
        "apple,j704",
        "apple,j714c",
        "apple,j714s",
        "apple,j716c",
        "apple,j716s",
        "apple,j775c",
        "apple,j775d",
        "apple,j804",
        "apple,j813",
        "apple,j815",
        "apple,j873g",
        "apple,j873s",
        "apple,k114c",
        "apple,k114s",
        "apple,k116c",
        "apple,k116s",
    }
)


def _extract_swift_string_set(source: str, symbol: str) -> set[str]:
    match = re.search(
        rf"public static let {re.escape(symbol)}:\s*Set<String>\s*=\s*\[(.*?)\]",
        source,
        re.S,
    )
    if not match:
        raise AssertionError(f"Could not find {symbol} in {PLANNER_PATH}")
    body = re.sub(r"//.*", "", match.group(1))
    return set(re.findall(r'"([^"]+)"', body))


def _extract_devices_minimum_versions(source: str) -> dict[str, str]:
    match = re.search(
        r"devices:\s*\[(.*?)\n\s*\],\n\s*// Preserves exact patched table order",
        source,
        re.S,
    )
    if not match:
        raise AssertionError(f"Could not find devices table in {PLANNER_PATH}")
    body = re.sub(r"//.*", "", match.group(1))
    entries = re.findall(
        r'"([^"]+)"\s*:\s*FirmwareDeviceEntry\((.*?)\)',
        body,
        re.S,
    )
    result: dict[str, str] = {}
    for device_class, args in entries:
        min_match = re.search(r'minimumVersion:\s*"([^"]+)"', args)
        if not min_match:
            raise AssertionError(f"Missing minimumVersion for {device_class}")
        result[device_class] = min_match.group(1)
    return result


class M4VolunteerBatch272ScopeTests(unittest.TestCase):
    def test_only_five_volunteer_boards_added_to_default272(self) -> None:
        source = PLANNER_PATH.read_text(encoding="utf-8")
        default_272 = _extract_swift_string_set(source, "default272DeviceClasses")
        forbidden_272 = _extract_swift_string_set(source, "forbidden272DeviceClasses")

        self.assertEqual(
            default_272,
            BASE_DEFAULT_272 | TARGET_DEVICE_CLASSES,
            "Only j713ap, j773gap, j575cap, j614sap, and j514cap may be added to default272DeviceClasses",
        )
        for held in (
            "j616sap", "j715ap", "j773sap", "j623ap", "j624ap",
            "j514sap", "j516sap", "j516cap", "j514map", "j516map",
        ):
            self.assertNotIn(held, default_272)
        self.assertEqual(forbidden_272, BASE_FORBIDDEN_272)

    def test_every_other_board_keeps_pr366_firmware_policy(self) -> None:
        source = PLANNER_PATH.read_text(encoding="utf-8")
        default_272 = _extract_swift_string_set(source, "default272DeviceClasses")
        devices = _extract_devices_minimum_versions(source)

        expected_all = BASE_DEFAULT_272 | BASE_272_ONLY_BOARDS | BASE_NON_272_BOARDS
        self.assertEqual(set(devices), expected_all)

        for board in sorted(BASE_NON_272_BOARDS - TARGET_DEVICE_CLASSES):
            self.assertNotIn(
                board,
                default_272,
                f"Board {board} must not be opted into 27.2 on this volunteer batch branch",
            )
            self.assertNotEqual(
                devices[board],
                "27.2",
                f"Board {board} minimumVersion changed to 27.2",
            )

    def test_supported_models_notes_stay_in_sync_with_pr366_f486bf24(self) -> None:
        data = json.loads(SUPPORTED_MODELS_PATH.read_text(encoding="utf-8"))
        models_on_272 = {
            model_id
            for model_id, entry in data["macs"].items()
            if "27.2" in entry.get("note", "")
        }
        self.assertEqual(
            models_on_272,
            BASE_SUPPORTED_MODELS_272,
            "supported-models.json notes must stay in sync with f486bf2474b3 (no volunteer 27.2 notes added)",
        )


if __name__ == "__main__":
    unittest.main()
