#!/usr/bin/env python3
"""The per-board qualification floor: what each channel offers, and what the
manifest refuses to say."""
from __future__ import annotations

import contextlib
import io
import json
import shutil
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

import supported_models  # noqa: E402

MANIFEST = Path(__file__).resolve().parents[1] / "supported-models.json"


def write(macs: dict, schema: int = supported_models.SCHEMA_VERSION) -> Path:
    directory = Path(tempfile.mkdtemp(prefix="omarchy-floor-"))
    path = directory / "supported-models.json"
    path.write_text(json.dumps({"schema_version": schema, "macs": macs}))
    return path


M4_BOARDS = {
    f"apple,{board}"
    for board in ("j604", "j623", "j624", "j713", "j715", "j773g", "j614s", "j616s", "j773s", "j614c", "j616c", "j575c")
}
NEW_272_EDGE_BOARDS = {
    f"apple,{board}"
    for board in (
        "j575d",
        "j704", "j813", "j815",
        "j714s", "j714c", "j716s", "j716c",
        "k114s", "k114c", "k116s", "k116c",
        "j873s", "j775c", "j775d",
        "j873g", "j804",
    )
}
EDGE_ONLY_BOARDS = M4_BOARDS | NEW_272_EDGE_BOARDS


class TodaysManifestTests(unittest.TestCase):
    def test_edge_offers_every_runnable_m3_ultra_m4_m5_m6_and_rc_and_stable_do_not(self) -> None:
        sets = {channel: supported_models.boards_for(channel) for channel in ("edge", "rc", "stable")}
        self.assertEqual(len(sets["stable"]), 35)
        self.assertEqual(sets["rc"], sets["stable"])
        self.assertEqual(set(sets["edge"]) - set(sets["stable"]), EDGE_ONLY_BOARDS)
        self.assertEqual(len(sets["edge"]), 64)
        self.assertTrue(set(sets["stable"]) <= set(sets["rc"]) <= set(sets["edge"]))

    def test_every_m4_and_272_board_names_its_required_app_minimum(self) -> None:
        # Older apps (< 2.3.17) lack AuraStage1 in native Recovery for M4 and
        # Neo. The 17 newly enabled M3 Ultra / M5 / M6 edge boards and the M6
        # iMac developer board need the Wave 1+2 + #359 native Swift installer (2.5.0).
        floor_2317 = M4_BOARDS | {"apple,j700"}
        floor_250 = NEW_272_EDGE_BOARDS | {"apple,j833ct"}
        expected_minimums = {
            **dict.fromkeys(floor_2317, "2.3.17"),
            **dict.fromkeys(floor_250, "2.5.0"),
        }
        self.assertEqual(supported_models.app_minimums(), expected_minimums)
        self.assertEqual(
            supported_models.app_minimum_errors("2.3.16", supported_models.boards_for("edge")),
            [
                f"{board} needs app {expected_minimums[board]} or newer, but the catalog admits 2.3.16"
                for board in sorted(floor_2317 | NEW_272_EDGE_BOARDS)
            ],
        )
        self.assertEqual(
            supported_models.app_minimum_errors("2.4.2", supported_models.boards_for("edge")),
            [
                f"{board} needs app 2.5.0 or newer, but the catalog admits 2.4.2"
                for board in sorted(NEW_272_EDGE_BOARDS)
            ],
        )
        self.assertEqual(
            supported_models.app_minimum_errors("2.5.0", supported_models.boards_for("edge")), []
        )
        # rc and stable offer the MacBook Neo, so they require 2.3.17 as well.
        self.assertEqual(
            supported_models.app_minimum_errors("2.3.16", supported_models.boards_for("stable")),
            ["apple,j700 needs app 2.3.17 or newer, but the catalog admits 2.3.16"],
        )
        self.assertEqual(
            supported_models.app_minimum_errors("2.3.17", supported_models.boards_for("stable")), []
        )

    def test_the_remaining_bring_up_boards_are_in_no_channel_and_the_refused_stay_out(self) -> None:
        self.assertEqual(set(supported_models.developer_boards()), {"apple,j833ct"})
        for channel in ("edge", "rc", "stable"):
            offered = supported_models.boards_for(channel)
            self.assertNotIn("apple,j833ct", offered, f"apple,j833ct in {channel}")
        self.assertEqual(set(supported_models.refused()), set())

    def test_only_the_edge_boards_carry_a_note(self) -> None:
        self.assertEqual(set(supported_models.notes()), EDGE_ONLY_BOARDS)

    def test_the_manifest_on_disk_loads(self) -> None:
        self.assertEqual(len(supported_models.load(MANIFEST)), 65)


class LadderTests(unittest.TestCase):
    """Edge's set contains rc's, which contains stable's, by construction."""

    MIXED = {
        "apple,j274": {"qualified": "stable"},
        "apple,j700": {"qualified": "rc"},
        "apple,j616s": {"qualified": "edge", "note": "edge only"},
        "apple,j815": {"qualified": "developer", "note": "bring-up"},
        "apple,j575d": {"refused": "no engine entry"},
    }

    def setUp(self) -> None:
        self.path = write(self.MIXED)

    def test_each_channel_offers_every_board_qualified_at_or_above_it(self) -> None:
        self.assertEqual(
            supported_models.boards_for("edge", self.path),
            ["apple,j274", "apple,j616s", "apple,j700"],
        )
        self.assertEqual(
            supported_models.boards_for("rc", self.path), ["apple,j274", "apple,j700"]
        )
        self.assertEqual(supported_models.boards_for("stable", self.path), ["apple,j274"])

    def test_the_sets_nest_so_no_channel_can_offer_what_a_looser_one_does_not(self) -> None:
        edge = set(supported_models.boards_for("edge", self.path))
        rc = set(supported_models.boards_for("rc", self.path))
        stable = set(supported_models.boards_for("stable", self.path))
        self.assertTrue(stable <= rc <= edge)

    def test_a_developer_board_reaches_no_channel(self) -> None:
        for channel in ("edge", "rc", "stable"):
            self.assertNotIn("apple,j815", supported_models.boards_for(channel, self.path))
        self.assertEqual(
            supported_models.developer_boards(self.path), {"apple,j815": "bring-up"}
        )

    def test_a_note_travels_for_a_board_qualified_for_edge_alone(self) -> None:
        self.assertEqual(supported_models.notes(self.path), {"apple,j616s": "edge only"})


class CoverageTests(unittest.TestCase):
    def setUp(self) -> None:
        self.path = write(LadderTests.MIXED)

    def test_a_catalog_must_enable_every_mac_its_channel_offers(self) -> None:
        errors = supported_models.coverage_errors(["apple,j274"], "edge", self.path)
        self.assertEqual(len(errors), 1)
        self.assertIn("every Mac qualified for edge must be enabled", errors[0])
        self.assertIn("apple,j616s", errors[0])
        self.assertIn("apple,j700", errors[0])

    def test_a_channel_may_not_offer_a_mac_that_has_not_reached_it(self) -> None:
        errors = supported_models.coverage_errors(
            ["apple,j274", "apple,j616s"], "stable", self.path
        )
        self.assertIn("apple,j616s has only qualified for edge, so stable may not offer it", errors)

    def test_refused_and_unknown_macs_are_named_with_a_reason(self) -> None:
        errors = supported_models.coverage_errors(
            ["apple,j274", "apple,j575d", "apple,j999"], "stable", self.path
        )
        self.assertIn("apple,j575d is refused: no engine entry", errors)
        self.assertTrue(any("apple,j999 is not in" in error for error in errors))

    def test_exactly_the_channels_set_passes(self) -> None:
        for channel in ("edge", "rc", "stable"):
            wanted = supported_models.boards_for(channel, self.path)
            self.assertEqual(supported_models.coverage_errors(wanted, channel, self.path), [])

    def test_a_private_catalog_owes_the_fully_qualified_macs_and_may_add_any_other(self) -> None:
        required = supported_models.boards_for("stable", self.path)
        self.assertEqual(supported_models.private_coverage_errors(required, self.path), [])
        # Anything a channel offers may be added; a developer board may not.
        self.assertEqual(
            supported_models.private_coverage_errors(
                required + ["apple,j700", "apple,j616s"], self.path
            ),
            [],
        )
        self.assertEqual(
            supported_models.private_coverage_errors(required + ["apple,j815"], self.path),
            ["apple,j815 is a developer board: only a developer build's sealed catalog offers it"],
        )
        # It is tied to the narrowest channel on purpose: a board reaching edge
        # must not break every private catalog.
        self.assertEqual(
            supported_models.private_coverage_errors([], self.path),
            ["every Mac qualified for stable must be enabled; missing apple,j274"],
        )
        self.assertIn(
            "apple,j575d is refused: no engine entry",
            supported_models.private_coverage_errors(required + ["apple,j575d"], self.path),
        )

    def test_an_unknown_channel_is_refused_rather_than_guessed(self) -> None:
        with self.assertRaises(SystemExit):
            supported_models.boards_for("beta", self.path)
        with self.assertRaises(SystemExit):
            supported_models.coverage_errors([], "developer", self.path)


class AppMinimumTests(unittest.TestCase):
    MACS = {
        "apple,j274": {"qualified": "stable"},
        "apple,j616s": {"qualified": "edge", "note": "edge only", "app_minimum": "2.4.0"},
    }

    def setUp(self) -> None:
        self.path = write(self.MACS)

    def test_a_catalog_may_not_offer_a_mac_its_oldest_app_would_refuse(self) -> None:
        offered = supported_models.boards_for("edge", self.path)
        errors = supported_models.app_minimum_errors("2.3.14", offered, self.path)
        self.assertEqual(
            errors, ["apple,j616s needs app 2.4.0 or newer, but the catalog admits 2.3.14"]
        )

    def test_the_exact_minimum_and_anything_newer_pass(self) -> None:
        offered = supported_models.boards_for("edge", self.path)
        for version in ("2.4.0", "2.4.1", "3.0.0", "2.10.0"):
            self.assertEqual(supported_models.app_minimum_errors(version, offered, self.path), [])

    def test_a_mac_with_no_minimum_constrains_nothing(self) -> None:
        self.assertEqual(
            supported_models.app_minimum_errors("1.0.0", ["apple,j274"], self.path), []
        )

    def test_a_catalog_naming_no_minimum_cannot_carry_a_mac_that_needs_one(self) -> None:
        offered = supported_models.boards_for("edge", self.path)
        errors = supported_models.app_minimum_errors(None, offered, self.path)
        self.assertEqual(
            errors, ["apple,j616s needs app 2.4.0 or newer, but the catalog names no minimum version"]
        )

    def test_the_check_runs_through_catalog_errors(self) -> None:
        catalog = {
            "channel": "edge",
            "installer": {"minimumVersion": "2.3.14"},
            "models": [
                {"deviceIdentifier": identifier, "status": "enabled"}
                for identifier in supported_models.boards_for("edge", self.path)
            ],
        }
        self.assertTrue(
            any("needs app 2.4.0" in error for error in supported_models.catalog_errors(catalog, path=self.path))
        )


class CatalogErrorsTests(unittest.TestCase):
    def setUp(self) -> None:
        self.path = write(LadderTests.MIXED)

    def models(self, channel: str) -> list[dict]:
        noted = supported_models.notes(self.path) if channel == "edge" else {}
        return [
            {"deviceIdentifier": identifier, "status": "enabled"}
            | ({"previewNote": noted[identifier]} if identifier in noted else {})
            for identifier in supported_models.boards_for(channel, self.path)
        ]

    def test_a_catalog_is_judged_by_the_channel_it_names(self) -> None:
        for channel in ("edge", "rc", "stable"):
            catalog = {"channel": channel, "models": self.models(channel)}
            self.assertEqual(supported_models.catalog_errors(catalog, path=self.path), [], channel)

    def test_an_explicit_channel_outranks_the_one_the_catalog_names(self) -> None:
        catalog = {"channel": "edge", "models": self.models("edge")}
        errors = supported_models.catalog_errors(catalog, channel="stable", path=self.path)
        self.assertTrue(any("stable may not offer it" in error for error in errors))

    def test_a_catalog_naming_no_channel_is_judged_as_a_private_one(self) -> None:
        for channel in ("edge", "rc", "stable"):
            catalog = {"models": self.models(channel)}
            self.assertEqual(
                supported_models.catalog_errors(catalog, path=self.path), [], channel
            )
        # Still closed to a Mac the manifest refuses or does not name.
        stray = {"models": self.models("edge") + [
            {"deviceIdentifier": "apple,j575d", "status": "enabled"}
        ]}
        self.assertTrue(supported_models.catalog_errors(stray, path=self.path))

    def test_a_disabled_model_is_named(self) -> None:
        catalog = {"channel": "edge", "models": self.models("edge")}
        catalog["models"][0]["status"] = "disabled"
        self.assertIn(
            "apple,j274 is listed but disabled",
            supported_models.catalog_errors(catalog, path=self.path),
        )


class NoteTests(unittest.TestCase):
    """Edge warns on every board it alone offers; no other channel carries a note."""

    def setUp(self) -> None:
        self.path = write(LadderTests.MIXED)

    def models(self, channel: str, notes: dict[str, str]) -> list[dict]:
        return [
            {"deviceIdentifier": identifier, "status": "enabled"}
            | ({"previewNote": notes[identifier]} if identifier in notes else {})
            for identifier in supported_models.boards_for(channel, self.path)
        ]

    def errors(self, channel: str, notes: dict) -> list[str]:
        catalog = {"channel": channel, "models": self.models(channel, notes)}
        return supported_models.catalog_errors(catalog, path=self.path)

    def test_edge_needs_the_warning_whatever_its_wording(self) -> None:
        self.assertEqual(self.errors("edge", {}),
                         ["apple,j616s has only qualified for edge but carries no preview note"])
        for identifier in ("apple,j616s", "apple,j274"):
            for text in ("", 1):
                self.assertIn(f"{identifier} carries a preview note without text",
                              self.errors("edge", {"apple,j616s": "edge only", identifier: text}))
        self.assertEqual(self.errors("edge", {"apple,j616s": "an older wording"}), [])

    def test_edge_may_still_warn_about_a_board_that_has_moved_on(self) -> None:
        notes = {"apple,j616s": "edge only", "apple,j700": "signed before it reached rc"}
        self.assertEqual(self.errors("edge", notes), [])

    def test_rc_and_stable_refuse_any_note(self) -> None:
        for channel in ("rc", "stable"):
            self.assertEqual(self.errors(channel, {"apple,j274": "careful"}),
                             [f"apple,j274 carries a preview note, which {channel} never shows"])


class MalformedCatalogTests(unittest.TestCase):
    """A malformed catalog is refused, never a crash, by both checks."""

    def setUp(self) -> None:
        self.path = write(LadderTests.MIXED)

    def test_malformed_rows_and_documents_are_refused(self) -> None:
        good = {"deviceIdentifier": "apple,j274", "status": "enabled"}
        for models, expected in (
            (None, "no models list"),
            ({"apple,j274": good}, "no models list"),
            (["apple,j274"], "without an apple,<board> identifier"),
            ([dict(good, deviceIdentifier=["apple,j274"])], "without an apple,<board> identifier"),
            ([good, good], "apple,j274 is listed twice"),
            ([dict(good, status="paused")], "apple,j274 is listed but paused"),
        ):
            for errors in (
                supported_models.catalog_errors({"channel": "stable", "models": models}, path=self.path),
                supported_models.destination_errors({"models": models}, "stable", self.path),
            ):
                self.assertTrue(any(expected in error for error in errors), (models, errors))
        for document in ([], "catalog", None):
            self.assertTrue(supported_models.catalog_errors(document, "stable", self.path))
            self.assertTrue(supported_models.destination_errors(document, "stable", self.path))

    def test_an_app_minimum_that_is_not_text_is_refused(self) -> None:
        path = write({"apple,j274": {"qualified": "stable", "app_minimum": "2.4.0"}})
        self.assertTrue(supported_models.app_minimum_errors(2317, ["apple,j274"], path))

    def test_a_repeated_key_is_refused(self) -> None:
        path = Path(tempfile.mkdtemp()) / "repeated.json"
        self.addCleanup(shutil.rmtree, path.parent)
        path.write_text('{"models": [], "models": []}')
        for arguments in (["check-catalog", str(path)], ["check-destination", str(path), "stable"]):
            with contextlib.redirect_stderr(io.StringIO()) as stderr:
                self.assertEqual(supported_models.main(arguments), 1)
            self.assertIn("repeats a key", stderr.getvalue())
        path.write_text('{"schema_version": 2, "macs": {"apple,j274": {"qualified": "edge", "note": "x"}, '
                        '"apple,j274": {"qualified": "stable"}}}')
        with self.assertRaisesRegex(SystemExit, "repeats a key"):
            supported_models.load(path)


class DestinationTests(unittest.TestCase):
    """What a channel may serve, whatever the catalog was staged for."""

    def setUp(self) -> None:
        self.path = write(LadderTests.MIXED | {
            "apple,j773g": {"qualified": "rc", "app_minimum": "2.4.0"},
        })

    def errors(self, destination: str, *identifiers: str, **fields) -> list[str]:
        models = [{"deviceIdentifier": identifier, "status": "enabled"} for identifier in identifiers]
        return supported_models.destination_errors({"models": models} | fields, destination, self.path)

    def test_a_catalog_signed_for_another_channel_is_refused(self) -> None:
        self.assertEqual(self.errors("stable", "apple,j274", channel="edge"),
                         ["the catalog is signed for edge, not stable"])
        self.assertEqual(self.errors("stable", "apple,j274", channel="stable"), [])

    def test_a_mac_the_channel_does_not_offer_is_refused_in_an_unnamed_catalog_too(self) -> None:
        for identifier in ("apple,j700", "apple,j616s", "apple,j815", "apple,j575d", "apple,j999"):
            self.assertIn(f"stable does not offer {identifier}", self.errors("stable", "apple,j274", identifier))

    def test_an_older_catalog_offering_fewer_macs_may_still_be_served(self) -> None:
        self.assertEqual(self.errors("edge", "apple,j274"), [])
        self.assertEqual(self.errors("stable"), [])

    def test_the_app_floor_follows_the_mac_on_every_channel(self) -> None:
        self.assertTrue(self.errors("rc", "apple,j773g", installer={"minimumVersion": "2.3.9"}))
        self.assertEqual(self.errors("rc", "apple,j773g", installer={"minimumVersion": "2.4.0"}), [])

    def test_a_note_is_refused_off_edge(self) -> None:
        models = [{"deviceIdentifier": "apple,j274", "status": "enabled", "previewNote": "careful"}]
        self.assertTrue(supported_models.destination_errors({"models": models}, "rc", self.path))

    def test_an_unknown_destination_is_not_treated_as_edge(self) -> None:
        with self.assertRaises(SystemExit):
            self.errors("beta", "apple,j274")
        self.assertEqual(supported_models.main(["check-destination", "unread.json", "beta"]), 64)


class ManifestValidationTests(unittest.TestCase):
    def assertRefused(self, macs: dict, fragment: str, schema: int | None = None) -> None:
        path = write(macs, supported_models.SCHEMA_VERSION if schema is None else schema)
        with self.assertRaises(SystemExit) as caught:
            supported_models.load(path)
        self.assertIn(fragment, str(caught.exception))

    def test_an_old_or_future_schema_is_refused(self) -> None:
        self.assertRefused({"apple,j274": {"qualified": "stable"}}, "unsupported schema", schema=1)
        self.assertRefused({"apple,j274": {"qualified": "stable"}}, "unsupported schema", schema=3)

    def test_a_board_needs_exactly_one_of_qualified_and_refused(self) -> None:
        self.assertRefused({"apple,j274": {}}, "must name either")
        self.assertRefused(
            {"apple,j274": {"qualified": "stable", "refused": "no"}}, "must name either"
        )

    def test_an_unknown_qualification_is_refused(self) -> None:
        self.assertRefused({"apple,j274": {"qualified": "beta"}}, "must be qualified for one of")

    def test_a_board_past_edge_may_not_carry_a_note(self) -> None:
        for channel in ("rc", "stable"):
            self.assertRefused(
                {"apple,j274": {"qualified": channel, "note": "careful"}},
                f"has reached {channel}, so its note has nothing to warn about",
            )

    def test_a_board_short_of_rc_needs_a_note(self) -> None:
        for channel in ("developer", "edge"):
            for record in ({}, {"note": ""}, {"note": 1}):
                self.assertRefused({"apple,j274": {"qualified": channel} | record}, "so it needs a note")

    def test_a_refused_board_carries_a_reason_and_nothing_else(self) -> None:
        self.assertRefused({"apple,j274": {"refused": ""}}, "needs a reason")
        self.assertRefused(
            {"apple,j274": {"refused": "no", "note": "hm"}}, "cannot carry note"
        )
        self.assertRefused(
            {"apple,j274": {"refused": "no", "app_minimum": "2.0.0"}}, "cannot carry app_minimum"
        )

    def test_an_app_minimum_is_an_x_y_z_version(self) -> None:
        for value in ("2.4", "v2.4.0", "2.4.0-rc1", "", "latest"):
            self.assertRefused(
                {"apple,j274": {"qualified": "stable", "app_minimum": value}},
                "needs an X.Y.Z app_minimum",
            )

    def test_an_unknown_key_is_refused_rather_than_ignored(self) -> None:
        self.assertRefused(
            {"apple,j274": {"qualified": "stable", "chanel": "edge"}}, "unknown keys: chanel"
        )

    def test_a_board_identifier_must_look_like_one(self) -> None:
        for identifier in ("j274", "apple,", "Apple,J274", "apple,j274!", "apple,j 274"):
            self.assertRefused({identifier: {"qualified": "stable"}}, "is not an apple,<board>")

    def test_a_k_series_board_identifier_is_accepted(self) -> None:
        # Some M5 Pro and Max boards are k-prefixed; nothing may assume apple,j.
        path = write({"apple,k116c": {"qualified": "developer", "note": "M5 Max 16-inch"}})
        self.assertEqual(list(supported_models.load(path)), ["apple,k116c"])

    def test_an_empty_manifest_is_refused(self) -> None:
        self.assertRefused({}, "macs maps each Mac to a record")


class SchemaFiveCatalogValidationTests(unittest.TestCase):
    MACS = {
        "apple,j274": {"qualified": "stable"},
        "apple,j700": {"qualified": "stable", "app_minimum": "2.3.17"},
        "apple,j616s": {"qualified": "edge", "note": "edge only", "app_minimum": "2.6.0"},
    }

    def setUp(self) -> None:
        self.path = write(self.MACS)

    def _edge_models(self, board_minimums: dict[str, str] | None = None) -> list[dict]:
        notes = supported_models.notes(self.path)
        minimums = board_minimums if board_minimums is not None else supported_models.app_minimums(self.path)
        models = []
        for identifier in supported_models.boards_for("edge", self.path):
            model = {"deviceIdentifier": identifier, "status": "enabled"}
            if identifier in notes:
                model["previewNote"] = notes[identifier]
            if identifier in minimums:
                model["minimumInstallerVersion"] = minimums[identifier]
            models.append(model)
        return models

    def _installer(
        self,
        minimum: str = "2.5.0",
        latest: str = "2.6.0",
        download_url: str = "https://downloads.example.invalid/v1/installer/Omarchy-2.6.0.dmg",
    ) -> dict:
        return {"minimumVersion": minimum, "latestVersion": latest, "downloadURL": download_url}

    def test_schema_5_allows_lower_top_level_minimum_when_per_board_floor_covers_board(self) -> None:
        # Top-level minimum is 2.5.0 while j616s carries per-board 2.6.0 (and latestVersion is 2.6.0).
        catalog = {
            "schemaVersion": 5,
            "channel": "edge",
            "installer": self._installer(),
            "models": self._edge_models(),
        }
        self.assertEqual(supported_models.catalog_errors(catalog, path=self.path), [])
        self.assertEqual(supported_models.destination_errors(catalog, "edge", path=self.path), [])

    def test_schema_5_refuses_per_board_minimum_below_app_minimum(self) -> None:
        catalog = {
            "schemaVersion": 5,
            "channel": "edge",
            "installer": self._installer(),
            "models": self._edge_models({"apple,j700": "2.3.17", "apple,j616s": "2.5.9"}),
        }
        errors = supported_models.catalog_errors(catalog, path=self.path)
        self.assertIn("apple,j616s needs app 2.6.0 or newer, but the catalog admits 2.5.9", errors)

    def test_schema_5_refuses_per_board_minimum_newer_than_latest_version(self) -> None:
        catalog = {
            "schemaVersion": 5,
            "channel": "edge",
            "installer": self._installer(latest="2.5.5"),
            "models": self._edge_models(),
        }
        errors = supported_models.catalog_errors(catalog, path=self.path)
        self.assertTrue(
            any("newer than installer.latestVersion 2.5.5" in error for error in errors), errors
        )

    def test_schema_5_refuses_malformed_minimum_installer_version_and_missing_installer(self) -> None:
        malformed = {
            "schemaVersion": 5,
            "channel": "edge",
            "installer": self._installer(),
            "models": self._edge_models({"apple,j616s": "v2.6.0"}),
        }
        self.assertTrue(
            any("is not an X.Y.Z version" in e for e in supported_models.catalog_errors(malformed, path=self.path))
        )
        no_installer = {
            "schemaVersion": 5,
            "channel": "edge",
            "models": self._edge_models(),
        }
        self.assertTrue(
            any("must name an installer block" in e for e in supported_models.catalog_errors(no_installer, path=self.path))
        )

    def test_schema_5_requires_channel_on_destination_and_explicit_channel_checks(self) -> None:
        unnamed = {
            "schemaVersion": 5,
            "installer": self._installer(),
            "models": self._edge_models(),
        }
        self.assertIn(
            "a schema 5 catalog must declare channel edge",
            supported_models.destination_errors(unnamed, "edge", path=self.path),
        )
        self.assertIn(
            "a schema 5 catalog must declare channel edge",
            supported_models.catalog_errors(unnamed, channel="edge", path=self.path),
        )

    def test_installer_block_validates_latest_version_and_download_url_with_swift_parity(self) -> None:
        base = {"schemaVersion": 5, "channel": "edge", "models": self._edge_models()}

        missing_latest = dict(
            base,
            installer={"minimumVersion": "2.5.0", "downloadURL": "https://downloads.example.invalid/v1/installer/app.dmg"},
        )
        self.assertTrue(
            any("latest version" in e or "latestVersion" in e for e in supported_models.catalog_errors(missing_latest, path=self.path))
        )

        inverted = dict(base, installer=self._installer(minimum="2.7.0", latest="2.6.0"))
        self.assertTrue(
            any("newer than installer.latestVersion" in e for e in supported_models.catalog_errors(inverted, path=self.path))
        )

        for bad_url in (
            "http://downloads.example.invalid/v1/installer/app.dmg",
            "https://user:pass@downloads.example.invalid/v1/installer/app.dmg",
            "https://downloads.example.invalid/v1/installer/app.dmg#frag",
            "https://downloads.example.invalid/v1/installer/app.dmg#",
            "https://[::1/app.dmg",
            "https://downloads.example.invalid:abc/app.dmg",
            "https://downloads.example.invalid:99999/app.dmg",
            "https://downloads.example.invalid/v1/installer/app name.dmg",
            "not-a-url",
            "",
        ):
            bad = dict(base, installer=self._installer(download_url=bad_url))
            errors = supported_models.catalog_errors(bad, path=self.path)
            self.assertTrue(any("downloadURL" in e for e in errors), (bad_url, errors))
            dest_errors = supported_models.destination_errors(bad, "edge", path=self.path)
            self.assertTrue(any("downloadURL" in e for e in dest_errors), (bad_url, dest_errors))

        # Overflowing Swift Int64 max (9223372036854775808) is rejected cleanly.
        overflow = "9223372036854775808.0.0"
        self.assertFalse(supported_models.is_valid_installer_version(overflow))
        self.assertTrue(supported_models.is_valid_installer_version("9223372036854775807.0.0"))
        for field in ("minimumVersion", "latestVersion"):
            bad = dict(base, installer=dict(self._installer(), **{field: overflow}))
            self.assertTrue(supported_models.catalog_errors(bad, path=self.path), field)
        overflow_board = dict(
            base,
            installer=self._installer(),
            models=self._edge_models({"apple,j616s": overflow}),
        )
        self.assertTrue(supported_models.catalog_errors(overflow_board, path=self.path))

        # Non-int schemaVersion (e.g. JSON float 5.0 or bool True) is rejected rather than bypassing Schema 5.
        for bad_schema in (5.0, 4.0, True, "5"):
            float_catalog = dict(base, schemaVersion=bad_schema, installer=self._installer())
            cat_errors = supported_models.catalog_errors(float_catalog, path=self.path)
            dest_errors = supported_models.destination_errors(float_catalog, "edge", path=self.path)
            self.assertTrue(any("schemaVersion must be an integer" in e for e in cat_errors), (bad_schema, cat_errors))
            self.assertTrue(any("schemaVersion must be an integer" in e for e in dest_errors), (bad_schema, dest_errors))

        # Missing downloadURL on explicit schema 4/5 catalog is rejected too, even on empty models.
        empty_bad = {
            "schemaVersion": 4,
            "channel": "stable",
            "installer": {"minimumVersion": "2.5.0", "latestVersion": "2.5.0"},
            "models": [],
        }
        self.assertTrue(any("downloadURL" in e for e in supported_models.catalog_errors(empty_bad, path=self.path)))

        # Trailing newline in deviceIdentifier or version strings is rejected (\Z, not $).
        self.assertFalse(supported_models.is_valid_installer_version("2.5.0\n"))
        newline_model_catalog = dict(
            base,
            installer=self._installer(),
            models=[{"deviceIdentifier": "apple,j274\n", "status": "enabled"}],
        )
        self.assertTrue(supported_models.catalog_errors(newline_model_catalog, path=self.path))
        self.assertTrue(supported_models.destination_errors(newline_model_catalog, "edge", path=self.path))

        # 5000-digit version string returns False cleanly without raising Python int_max_str_digits ValueError.
        huge_version = "9" * 5000 + ".0.0"
        self.assertFalse(supported_models.is_valid_installer_version(huge_version))
        huge_catalog = dict(base, installer=self._installer(minimum="2.5.0", latest=huge_version))
        self.assertTrue(any("latest version" in e for e in supported_models.catalog_errors(huge_catalog, path=self.path)))

        # B3.2: sequence must be an exact positive int fitting in Swift UInt64 across both validators.
        valid_max_seq = dict(base, sequence=(1 << 64) - 1, installer=self._installer())
        self.assertEqual(supported_models.catalog_errors(valid_max_seq, path=self.path), [])
        self.assertEqual(supported_models.destination_errors(valid_max_seq, "edge", path=self.path), [])
        for bad_seq in (True, False, 4.0, 5.0, 0, -1, "1", 1 << 64):
            bad_seq_catalog = dict(base, sequence=bad_seq, installer=self._installer())
            cat_errors = supported_models.catalog_errors(bad_seq_catalog, path=self.path)
            dest_errors = supported_models.destination_errors(bad_seq_catalog, "edge", path=self.path)
            self.assertTrue(any("sequence must be a positive integer" in e for e in cat_errors), (bad_seq, cat_errors))
            self.assertTrue(any("sequence must be a positive integer" in e for e in dest_errors), (bad_seq, dest_errors))
            empty_bad_seq = {"schemaVersion": 4, "channel": "stable", "sequence": bad_seq, "models": []}
            self.assertTrue(
                any("sequence must be a positive integer" in e for e in supported_models.catalog_errors(empty_bad_seq, path=self.path)),
                bad_seq,
            )

        # Out-of-range integer schemaVersion (0, -1, 2**63) is rejected cleanly.
        for bad_schema_int in (0, -1, 1 << 63):
            bad_schema_catalog = dict(base, schemaVersion=bad_schema_int, installer=self._installer())
            self.assertTrue(any("schemaVersion" in e for e in supported_models.catalog_errors(bad_schema_catalog, path=self.path)))
            self.assertTrue(any("schemaVersion" in e for e in supported_models.destination_errors(bad_schema_catalog, "edge", path=self.path)))

        # Present model digests, artifact sizeBytes (incl. parts), and revision/version fields reject \n and uint64 overflow.
        valid_hex64 = "a" * 64
        valid_hex40 = "b" * 40
        rich_models = self._edge_models()
        rich_models[0].update({
            "engineDigest": f"sha256:{valid_hex64}",
            "metadataDigest": f"sha256:{valid_hex64}",
            "payloadDigest": f"sha256:{valid_hex64}",
            "repairManifestDigest": f"sha256:{valid_hex64}",
            "engineArtifact": {"sourceURL": "https://downloads.example.invalid/v1/engine/e.tar.gz", "fileName": "e.tar.gz", "sizeBytes": 100},
            "metadataArtifact": {"sourceURL": "https://downloads.example.invalid/v1/releases/m.json", "fileName": "m.json", "sizeBytes": 100},
            "payloadArtifact": {
                "sourceURL": "https://downloads.example.invalid/v1/releases/p.zip",
                "fileName": "p.zip",
                "sizeBytes": 200,
                "parts": [
                    {"sourceURL": "https://downloads.example.invalid/v1/releases/p.part0", "fileName": "p.part0", "sizeBytes": 100, "sha256": f"sha256:{valid_hex64}"},
                    {"sourceURL": "https://downloads.example.invalid/v1/releases/p.part1", "fileName": "p.part1", "sizeBytes": 100, "sha256": f"sha256:{valid_hex64}"},
                ],
            },
            "repairManifestArtifact": {"sourceURL": "https://downloads.example.invalid/v1/releases/r.json", "fileName": "r.json", "sizeBytes": 50},
            "asahiInstallerTag": "v0.7.8",
            "asahiInstallerRevision": valid_hex40,
            "asahiInstallerDataRevision": valid_hex40,
            "downstreamRevision": valid_hex40,
            "engineVersion": "v0.9.2-omarchy.28",
            "evidenceRevision": "omarchy-mac-edge-2026.10.14-0123456789ab",
        })
        self.assertEqual(supported_models.catalog_errors(dict(base, installer=self._installer(), models=rich_models), path=self.path), [])
        self.assertEqual(supported_models.destination_errors(dict(base, installer=self._installer(), models=rich_models), "edge", path=self.path), [])

        for digest_key in ("engineDigest", "metadataDigest", "payloadDigest", "repairManifestDigest"):
            mutated = json.loads(json.dumps(rich_models))
            mutated[0][digest_key] = f"sha256:{valid_hex64}\n"
            self.assertTrue(supported_models.catalog_errors(dict(base, installer=self._installer(), models=mutated), path=self.path), digest_key)
            self.assertTrue(supported_models.destination_errors(dict(base, installer=self._installer(), models=mutated), "edge", path=self.path), digest_key)

        for artifact_key in ("engineArtifact", "metadataArtifact", "payloadArtifact", "repairManifestArtifact"):
            for bad_size in (1 << 64, True, 5.0, 0):
                mutated = json.loads(json.dumps(rich_models))
                mutated[0][artifact_key]["sizeBytes"] = bad_size
                self.assertTrue(supported_models.catalog_errors(dict(base, installer=self._installer(), models=mutated), path=self.path), (artifact_key, bad_size))
        bad_part_size = json.loads(json.dumps(rich_models))
        bad_part_size[0]["payloadArtifact"]["parts"][0]["sizeBytes"] = 1 << 64
        self.assertTrue(supported_models.catalog_errors(dict(base, installer=self._installer(), models=bad_part_size), path=self.path))

        for str_key in (
            "asahiInstallerTag",
            "asahiInstallerRevision",
            "asahiInstallerDataRevision",
            "downstreamRevision",
            "engineVersion",
            "evidenceRevision",
        ):
            mutated = json.loads(json.dumps(rich_models))
            mutated[0][str_key] = mutated[0][str_key] + "\n"
            self.assertTrue(supported_models.catalog_errors(dict(base, installer=self._installer(), models=mutated), path=self.path), str_key)
            self.assertTrue(supported_models.destination_errors(dict(base, installer=self._installer(), models=mutated), "edge", path=self.path), str_key)

        # repairManifestArtifact and repairManifestDigest must be paired when present.
        orphan_artifact = json.loads(json.dumps(rich_models))
        del orphan_artifact[0]["repairManifestDigest"]
        self.assertTrue(
            any("repairManifestArtifact without repairManifestDigest" in e for e in supported_models.catalog_errors(dict(base, installer=self._installer(), models=orphan_artifact), path=self.path))
        )
        self.assertTrue(
            any("repairManifestArtifact without repairManifestDigest" in e for e in supported_models.destination_errors(dict(base, installer=self._installer(), models=orphan_artifact), "edge", path=self.path))
        )
        orphan_digest = json.loads(json.dumps(rich_models))
        del orphan_digest[0]["repairManifestArtifact"]
        self.assertTrue(
            any("repairManifestDigest without repairManifestArtifact" in e for e in supported_models.catalog_errors(dict(base, installer=self._installer(), models=orphan_digest), path=self.path))
        )
        self.assertTrue(
            any("repairManifestDigest without repairManifestArtifact" in e for e in supported_models.destination_errors(dict(base, installer=self._installer(), models=orphan_digest), "edge", path=self.path))
        )

    def test_schema_5_hardware_profiles_validation_matches_swift(self) -> None:
        valid_profiles = {
            "chips": {"0x8132": {"minMacOSVersion": "15.1"}},
            "boards": {
                "apple,j715": {
                    "displayName": "MacBook Air (15-inch, M4)",
                    "chipIdentifier": "0x8132",
                    "minMacOSVersion": "15.3",
                    "cameraDaemons": ["appleh13camerad", "appleh16camerad"],
                    "ispSetfiles": [
                        {
                            "sensorID": 1,
                            "configVersion": 0,
                            "fileNameTag": "imx958_j715",
                            "sizeBytes": 4096,
                        }
                    ],
                }
            },
            "ipsws": [
                {
                    "version": "15.3.1",
                    "minMacOSVersion": "15.3",
                    "minIBootVersion": "iBoot-11881.81.4",
                    "minSFRVersion": "24.4.120,2",
                    "expertOnly": False,
                    "deviceIdentifiers": ["apple,j715"],
                    "url": "https://updates.cdn-apple.com/2025/UniversalMac_15.3.1_Restore.ipsw",
                }
            ],
        }
        base = {
            "schemaVersion": 5,
            "channel": "edge",
            "sequence": 10,
            "installer": self._installer(),
            "models": self._edge_models(),
            "hardwareProfiles": valid_profiles,
        }
        self.assertEqual(supported_models.catalog_errors(base, path=self.path), [])
        self.assertEqual(supported_models.destination_errors(base, "edge", path=self.path), [])

        # Every invalid mutation must be rejected by BOTH catalog_errors and destination_errors.
        bad_cases: list[tuple[str, dict]] = []

        def mutate(name: str, fn) -> None:
            doc = json.loads(json.dumps(base))
            fn(doc)
            bad_cases.append((name, doc))

        mutate("unknown_camera_daemon", lambda d: d["hardwareProfiles"]["boards"]["apple,j715"]["cameraDaemons"].append("appleh99camerad"))
        mutate("duplicate_camera_daemon", lambda d: d["hardwareProfiles"]["boards"]["apple,j715"]["cameraDaemons"].append("appleh13camerad"))
        mutate("non_apple_ipsw_host", lambda d: d["hardwareProfiles"]["ipsws"][0].__setitem__("url", "https://downloads.example.invalid/Restore.ipsw"))
        mutate("ipsw_query_string", lambda d: d["hardwareProfiles"]["ipsws"][0].__setitem__("url", "https://updates.cdn-apple.com/Restore.ipsw?sig=1"))
        mutate("ipsw_path_traversal", lambda d: d["hardwareProfiles"]["ipsws"][0].__setitem__("url", "https://updates.cdn-apple.com/../Restore.ipsw"))
        mutate("ipsw_non_ipsw_suffix", lambda d: d["hardwareProfiles"]["ipsws"][0].__setitem__("url", "https://updates.cdn-apple.com/Restore.zip"))
        mutate("bad_chip_id", lambda d: d["hardwareProfiles"]["chips"].__setitem__("0xZZZZ", {"minMacOSVersion": "15.1"}))
        mutate("bad_board_key", lambda d: d["hardwareProfiles"]["boards"].__setitem__("invalid_board", d["hardwareProfiles"]["boards"]["apple,j715"]))
        mutate("oversized_isp_setfile", lambda d: d["hardwareProfiles"]["boards"]["apple,j715"]["ispSetfiles"][0].__setitem__("sizeBytes", 16 * 1024 * 1024 + 1))
        mutate("zero_sensor_id", lambda d: d["hardwareProfiles"]["boards"]["apple,j715"]["ispSetfiles"][0].__setitem__("sensorID", 0))
        mutate("bad_filename_tag", lambda d: d["hardwareProfiles"]["boards"]["apple,j715"]["ispSetfiles"][0].__setitem__("fileNameTag", "bad-tag!"))
        mutate("bad_iboot_version", lambda d: d["hardwareProfiles"]["ipsws"][0].__setitem__("minIBootVersion", "uBoot-1.2"))
        mutate("bad_sfr_version", lambda d: d["hardwareProfiles"]["ipsws"][0].__setitem__("minSFRVersion", "24"))
        mutate("bool_expert_only", lambda d: d["hardwareProfiles"]["ipsws"][0].__setitem__("expertOnly", "false"))
        mutate("duplicate_ipsw_device", lambda d: d["hardwareProfiles"]["ipsws"][0].__setitem__("deviceIdentifiers", ["apple,j715", "apple,j715"]))
        mutate("forbidden_manifest_key", lambda d: d.__setitem__("allowCustomBootArguments", True))
        mutate("forbidden_model_key", lambda d: d["models"][0].__setitem__("bputilFlags", "-a"))
        mutate("forbidden_profiles_key", lambda d: d["hardwareProfiles"].__setitem__("bypassQualification", True))
        mutate("forbidden_board_key", lambda d: d["hardwareProfiles"]["boards"]["apple,j715"].__setitem__("customBootArguments", "x"))
        mutate("forbidden_setfile_key", lambda d: d["hardwareProfiles"]["boards"]["apple,j715"]["ispSetfiles"][0].__setitem__("bootPolicyOverride", True))
        mutate("forbidden_ipsw_key", lambda d: d["hardwareProfiles"]["ipsws"][0].__setitem__("securityPolicyOverride", True))
        mutate("non_object_profiles", lambda d: d.__setitem__("hardwareProfiles", []))

        for name, doc in bad_cases:
            with self.subTest(name):
                self.assertTrue(supported_models.catalog_errors(doc, path=self.path), name)
                self.assertTrue(supported_models.destination_errors(doc, "edge", path=self.path), name)


if __name__ == "__main__":
    unittest.main()
