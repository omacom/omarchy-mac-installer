#!/usr/bin/env python3
"""Tests for scripts/reconcile_releases.py."""
from __future__ import annotations

import datetime
import importlib.util
import io
import json
import shutil
import sys
import tarfile
import tempfile
import unittest
import unittest.mock
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
SCRIPTS = ROOT / "scripts"
sys.path.insert(0, str(SCRIPTS))


def load(name: str, path: Path):
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    sys.modules[name] = module
    spec.loader.exec_module(module)
    return module


reconcile = load("reconcile_releases", SCRIPTS / "reconcile_releases.py")
catalog = reconcile.catalog_release


def make_db(path: Path, packages: dict[str, str]) -> Path:
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w") as archive:
        for name, version in packages.items():
            folder = f"{name}-{version}"
            d_info = tarfile.TarInfo(folder)
            d_info.type = tarfile.DIRTYPE
            archive.addfile(d_info)
            desc = (
                f"%FILENAME%\n{name}-{version}-aarch64.pkg.tar.zst\n\n"
                f"%NAME%\n{name}\n\n"
                f"%VERSION%\n{version}\n\n"
                f"%CSIZE%\n1234\n\n"
                f"%SHA256SUM%\n{'a' * 64}\n\n"
                f"%ARCH%\naarch64\n"
            ).encode()
            f_info = tarfile.TarInfo(f"{folder}/desc")
            f_info.size = len(desc)
            archive.addfile(f_info, io.BytesIO(desc))
    path.write_bytes(buf.getvalue())
    return path


class LiveChannelReleaseTests(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = Path(tempfile.mkdtemp(prefix="omarchy-reconcile-test-"))
        self.addCleanup(shutil.rmtree, self.tmp)

    def test_stable_final_release_pair(self):
        db = make_db(self.tmp / "stable.db", {"omarchy": "4.6.3-1", "omarchy-settings": "4.6.3-2"})
        live = reconcile.live_channel_release("stable", db)
        self.assertIsNotNone(live)
        self.assertEqual(live.release_tag, "v4.6.3")
        self.assertFalse(live.final_tag_on_rc)
        self.assertEqual(live.version_key, (4, 6, 3, 1, 0))
        self.assertEqual(live.expected_run_title, "Mac release pipeline (v4.6.3)")

    def test_rc_prerelease_and_final_tag_on_rc(self):
        db_rc = make_db(self.tmp / "rc.db", {"omarchy": "4.7.0rc2-1", "omarchy-settings": "4.7.0rc2-1"})
        live_rc = reconcile.live_channel_release("rc", db_rc)
        self.assertEqual(live_rc.release_tag, "v4.7.0-rc2")
        self.assertFalse(live_rc.final_tag_on_rc)
        self.assertEqual(live_rc.version_key, (4, 7, 0, 0, 2))
        self.assertEqual(live_rc.expected_run_title, "Mac release pipeline (v4.7.0-rc2)")

        db_final = make_db(self.tmp / "rc-final.db", {"omarchy": "4.7.0-1", "omarchy-settings": "4.7.0-1"})
        live_final = reconcile.live_channel_release("rc", db_final)
        self.assertEqual(live_final.release_tag, "v4.7.0")
        self.assertTrue(live_final.final_tag_on_rc)
        self.assertEqual(live_final.version_key, (4, 7, 0, 1, 0))
        self.assertEqual(live_final.expected_run_title, "Mac release pipeline (v4.7.0 on rc)")
        self.assertGreater(live_final.version_key, live_rc.version_key)

    def test_mismatched_mixed_epoch_or_prerelease_on_stable_returns_none(self):
        db_mismatch = make_db(self.tmp / "m.db", {"omarchy": "4.6.3-1", "omarchy-settings": "4.6.2-1"})
        self.assertIsNone(reconcile.live_channel_release("stable", db_mismatch))
        db_mixed_epoch = make_db(self.tmp / "e.db", {"omarchy": "1:4.6.3-1", "omarchy-settings": "4.6.3-1"})
        self.assertIsNone(reconcile.live_channel_release("stable", db_mixed_epoch))
        db_rc_on_stable = make_db(self.tmp / "s.db", {"omarchy": "4.7.0rc1-1", "omarchy-settings": "4.7.0rc1-1"})
        self.assertIsNone(reconcile.live_channel_release("stable", db_rc_on_stable))

    def test_parse_image_revision_blocks_rc_prefix_collision_on_stable(self):
        self.assertEqual(
            reconcile.parse_image_revision("stable", "omarchy-mac-4.6.3-r1-2026.12.24-561ddf31a201"),
            (4, 6, 3, 1, 0),
        )
        # Stable MUST NOT accept -rc-r or -rc2-r revisions.
        self.assertIsNone(reconcile.parse_image_revision("stable", "omarchy-mac-4.6.3-rc-r1-2026.12.24-561ddf31a201"))
        self.assertIsNone(reconcile.parse_image_revision("stable", "omarchy-mac-4.6.3-rc2-r1-2026.12.24-561ddf31a201"))
        # RC accepts both -rcN-r and bare -rc-r, but not stable's -r<N>-.
        self.assertEqual(
            reconcile.parse_image_revision("rc", "omarchy-mac-4.6.3-rc-r1-2026.12.24-561ddf31a201"),
            (4, 6, 3, 1, 0),
        )
        self.assertEqual(
            reconcile.parse_image_revision("rc", "omarchy-mac-4.6.3-rc2-r1-2026.12.24-561ddf31a201"),
            (4, 6, 3, 0, 2),
        )
        self.assertIsNone(reconcile.parse_image_revision("rc", "omarchy-mac-4.6.3-r1-2026.12.24-561ddf31a201"))

    def test_verify_catalog_matches_live_accepts_current_and_refuses_stale_or_rc_collision(self):
        db = make_db(self.tmp / "stable.db", {"omarchy": "4.6.3-1", "omarchy-settings": "4.6.3-1"})
        good = self.tmp / "good.json"
        good.write_text(json.dumps({"models": [{"evidenceRevision": "omarchy-mac-4.6.3-r1-2026.12.24-561ddf31a201"}]}))
        out = reconcile.verify_catalog_matches_live("stable", catalog_path=good, db_path=db)
        self.assertIn("channel_current=stable v4.6.3", out)

        for bad_rev in (
            "omarchy-mac-4.6.2-r1-2026.12.22-064ee5d14215",
            "omarchy-mac-4.6.3-rc-r1-2026.12.24-561ddf31a201",
            "omarchy-mac-4.6.3-rc2-r1-2026.12.24-561ddf31a201",
        ):
            bad = self.tmp / "bad.json"
            bad.write_text(json.dumps({"models": [{"evidenceRevision": bad_rev}]}))
            with self.assertRaisesRegex(catalog.Refusal, "does not match live stable release v4.6.3"):
                reconcile.verify_catalog_matches_live("stable", catalog_path=bad, db_path=db)


class DecideActionTests(unittest.TestCase):
    def setUp(self) -> None:
        self.now = datetime.datetime(2026, 12, 25, 0, 0, 0, tzinfo=datetime.timezone.utc)
        self.live = reconcile.LiveRelease(
            channel="stable",
            release_tag="v4.6.3",
            final_tag_on_rc=False,
            omarchy_version="4.6.3-1",
            omarchy_settings_version="4.6.3-1",
            version_key=(4, 6, 3, 1, 0),
            expected_run_title="Mac release pipeline (v4.6.3)",
        )

    def test_up_to_date_when_catalog_matches(self):
        decision = reconcile.decide_action(self.live, "omarchy-mac-4.6.3-r1-2026.12.24-561ddf31a201", [], now=self.now)
        self.assertEqual(decision["action"], "up-to-date")

    def test_alerts_and_refuses_downgrade_when_catalog_is_newer(self):
        decision = reconcile.decide_action(self.live, "omarchy-mac-4.6.4-r1-2026.12.25-561ddf31a201", [], now=self.now)
        self.assertEqual(decision["action"], "alert")
        self.assertIn("refusing automatic downgrade", decision["reason"])

    def test_waits_when_matching_pipeline_run_or_dispatch_is_active(self):
        runs = [{"id": 100, "head_branch": "main", "display_title": "Mac release pipeline (v4.6.3)",
                 "status": "in_progress", "conclusion": None, "run_attempt": 1}]
        self.assertEqual(
            reconcile.decide_action(self.live, "omarchy-mac-4.6.2-r1-2026.12.22-064ee5d14215", runs, now=self.now)["action"],
            "wait",
        )
        self.assertEqual(
            reconcile.decide_action(
                self.live, "omarchy-mac-4.6.2-r1-2026.12.22-064ee5d14215", [], dispatch_active=True, now=self.now
            )["action"],
            "wait",
        )

    def test_dispatches_when_no_matching_run_exists_or_failed_run_is_too_old_to_rerun(self):
        other_runs = [{"id": 99, "head_branch": "main", "display_title": "Mac release pipeline (edge)",
                       "status": "completed", "conclusion": "failure", "run_attempt": 1}]
        decision = reconcile.decide_action(self.live, "omarchy-mac-4.6.2-r1-2026.12.22-064ee5d14215", other_runs, now=self.now)
        self.assertEqual(decision["action"], "dispatch")
        self.assertEqual(decision["release_tag"], "v4.6.3")

        old_run = [{"id": 101, "head_branch": "main", "display_title": "Mac release pipeline (v4.6.3)",
                    "status": "completed", "conclusion": "failure", "run_attempt": 1,
                    "created_at": "2026-11-01T00:00:00Z"}]
        old_decision = reconcile.decide_action(self.live, "omarchy-mac-4.6.2-r1-2026.12.22-064ee5d14215", old_run, now=self.now)
        self.assertEqual(old_decision["action"], "dispatch")

    def test_reruns_failed_jobs_until_max_attempts_then_alerts(self):
        runs = [{"id": 51560778392, "head_branch": "main", "display_title": "Mac release pipeline (v4.6.3)",
                 "status": "completed", "conclusion": "failure", "run_attempt": 1,
                 "created_at": "2026-12-24T20:00:00Z",
                 "html_url": "https://github.com/omacom/omarchy-mac-installer/actions/runs/51560778392"}]
        decision = reconcile.decide_action(
            self.live, "omarchy-mac-4.6.2-r1-2026.12.22-064ee5d14215", runs, max_attempts=3, now=self.now
        )
        self.assertEqual(decision["action"], "rerun-failed")
        self.assertEqual(decision["run_id"], 51560778392)

        runs[0]["run_attempt"] = 3
        exhausted = reconcile.decide_action(
            self.live, "omarchy-mac-4.6.2-r1-2026.12.22-064ee5d14215", runs, max_attempts=3, now=self.now
        )
        self.assertEqual(exhausted["action"], "alert")
        self.assertIn("exhausted 3 pipeline attempts", exhausted["reason"])

    def test_alerts_if_run_succeeded_but_catalog_is_still_behind(self):
        runs = [{"id": 200, "head_branch": "main", "display_title": "Mac release pipeline (v4.6.3)",
                 "status": "completed", "conclusion": "success", "run_attempt": 1}]
        decision = reconcile.decide_action(self.live, "omarchy-mac-4.6.2-r1-2026.12.22-064ee5d14215", runs, now=self.now)
        self.assertEqual(decision["action"], "alert")

    def test_alert_deduplication_and_per_channel_isolation(self):
        decision = {
            "channel": "stable", "release_tag": "v4.6.3", "final_tag_on_rc": False,
            "action": "alert", "run_id": 123, "run_url": "https://example.invalid/123",
            "reason": "exhausted 3 pipeline attempts",
        }
        marker = reconcile.alert_marker(decision)
        existing = {"number": 5, "title": reconcile.alert_issue_title("stable"), "body": f"header\n{marker}\n", "comments": []}
        self.assertTrue(reconcile.alert_already_recorded(existing, marker))
        with unittest.mock.patch.object(reconcile, "ensure_label", return_value=True), \
                unittest.mock.patch.object(reconcile, "find_open_alert", return_value=existing), \
                unittest.mock.patch.object(reconcile, "gh_run") as mock_gh:
            reconcile.open_or_update_alert("omacom/omarchy-mac-installer", decision)
        mock_gh.assert_not_called()

        # RC error must not stop stable reconciliation.
        def download_side_effect(channel, target):
            if channel == "rc":
                raise catalog.Refusal("rc db unreachable")
            make_db(target, {"omarchy": "4.6.3-1", "omarchy-settings": "4.6.3-1"})

        with unittest.mock.patch.object(reconcile, "fetch_pipeline_runs", return_value=[]), \
                unittest.mock.patch.object(reconcile, "gh_json", return_value={"workflow_runs": []}), \
                unittest.mock.patch.object(reconcile, "download_channel_db", side_effect=download_side_effect), \
                unittest.mock.patch.object(
                    reconcile, "catalog_evidence_revision", return_value="omarchy-mac-4.6.3-r1-2026.12.24-561ddf31a201"
                ), \
                unittest.mock.patch("sys.stderr", io.StringIO()):
            decisions, had_errors = reconcile.execute_reconcile(
                "omacom/omarchy-mac-installer", "github-release", catalog.DEFAULT_TRUST_ROOT,
                dry_run=True, max_attempts=3,
            )
        self.assertTrue(had_errors)
        by_channel = {d["channel"]: d["action"] for d in decisions}
        self.assertEqual(by_channel, {"rc": "error", "stable": "up-to-date"})


if __name__ == "__main__":
    unittest.main()
