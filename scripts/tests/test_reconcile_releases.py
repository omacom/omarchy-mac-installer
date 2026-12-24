#!/usr/bin/env python3
"""Tests for scripts/reconcile_releases.py."""
from __future__ import annotations

import hashlib
import importlib.util
import io
import json
import shutil
import sys
import tarfile
import tempfile
import unittest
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
        self.assertEqual(live.image_prefix, "omarchy-mac-4.6.3-r")
        self.assertEqual(live.expected_run_title, "Mac release pipeline (v4.6.3)")

    def test_rc_prerelease_and_final_tag_on_rc(self):
        db_rc = make_db(self.tmp / "rc.db", {"omarchy": "4.7.0rc2-1", "omarchy-settings": "4.7.0rc2-1"})
        live_rc = reconcile.live_channel_release("rc", db_rc)
        self.assertEqual(live_rc.release_tag, "v4.7.0-rc2")
        self.assertFalse(live_rc.final_tag_on_rc)
        self.assertEqual(live_rc.image_prefix, "omarchy-mac-4.7.0-rc2-r")
        self.assertEqual(live_rc.expected_run_title, "Mac release pipeline (v4.7.0-rc2)")

        db_final = make_db(self.tmp / "rc-final.db", {"omarchy": "4.7.0-1", "omarchy-settings": "4.7.0-1"})
        live_final = reconcile.live_channel_release("rc", db_final)
        self.assertEqual(live_final.release_tag, "v4.7.0")
        self.assertTrue(live_final.final_tag_on_rc)
        self.assertEqual(live_final.image_prefix, "omarchy-mac-4.7.0-rc-r")
        self.assertEqual(live_final.expected_run_title, "Mac release pipeline (v4.7.0 on rc)")

    def test_mismatched_or_prerelease_on_stable_returns_none(self):
        db_mismatch = make_db(self.tmp / "m.db", {"omarchy": "4.6.3-1", "omarchy-settings": "4.6.2-1"})
        self.assertIsNone(reconcile.live_channel_release("stable", db_mismatch))
        db_rc_on_stable = make_db(self.tmp / "s.db", {"omarchy": "4.7.0rc1-1", "omarchy-settings": "4.7.0rc1-1"})
        self.assertIsNone(reconcile.live_channel_release("stable", db_rc_on_stable))

    def test_verify_catalog_matches_live_accepts_current_and_refuses_stale(self):
        db = make_db(self.tmp / "stable.db", {"omarchy": "4.6.3-1", "omarchy-settings": "4.6.3-1"})
        good = self.tmp / "good.json"
        good.write_text(json.dumps({"models": [{"evidenceRevision": "omarchy-mac-4.6.3-r1-2026.12.24-561ddf31a201"}]}))
        out = reconcile.verify_catalog_matches_live("stable", good, db)
        self.assertIn("channel_current=stable v4.6.3", out)

        stale = self.tmp / "stale.json"
        stale.write_text(json.dumps({"models": [{"evidenceRevision": "omarchy-mac-4.6.2-r1-2026.12.22-064ee5d14215"}]}))
        with self.assertRaisesRegex(catalog.Refusal, "does not match live stable release v4.6.3"):
            reconcile.verify_catalog_matches_live("stable", stale, db)


class DecideActionTests(unittest.TestCase):
    def setUp(self) -> None:
        self.live = reconcile.LiveRelease(
            channel="stable",
            release_tag="v4.6.3",
            final_tag_on_rc=False,
            omarchy_version="4.6.3-1",
            omarchy_settings_version="4.6.3-1",
            image_prefix="omarchy-mac-4.6.3-r",
            expected_run_title="Mac release pipeline (v4.6.3)",
        )

    def test_up_to_date_when_catalog_matches(self):
        decision = reconcile.decide_action(self.live, "omarchy-mac-4.6.3-r1-2026.12.24-561ddf31a201", [])
        self.assertEqual(decision["action"], "up-to-date")

    def test_waits_when_matching_pipeline_run_or_dispatch_is_active(self):
        runs = [{"id": 100, "head_branch": "main", "display_title": "Mac release pipeline (v4.6.3)",
                 "status": "in_progress", "conclusion": None, "run_attempt": 1}]
        self.assertEqual(reconcile.decide_action(self.live, "omarchy-mac-4.6.2-r1-2026.12.22-064ee5d14215", runs)["action"], "wait")
        self.assertEqual(
            reconcile.decide_action(self.live, "omarchy-mac-4.6.2-r1-2026.12.22-064ee5d14215", [], dispatch_active=True)["action"],
            "wait",
        )

    def test_dispatches_when_no_matching_run_exists(self):
        other_runs = [{"id": 99, "head_branch": "main", "display_title": "Mac release pipeline (edge)",
                       "status": "completed", "conclusion": "failure", "run_attempt": 1}]
        decision = reconcile.decide_action(self.live, "omarchy-mac-4.6.2-r1-2026.12.22-064ee5d14215", other_runs)
        self.assertEqual(decision["action"], "dispatch")
        self.assertEqual(decision["release_tag"], "v4.6.3")

    def test_reruns_failed_jobs_until_max_attempts_then_alerts(self):
        runs = [{"id": 51560778392, "head_branch": "main", "display_title": "Mac release pipeline (v4.6.3)",
                 "status": "completed", "conclusion": "failure", "run_attempt": 1,
                 "html_url": "https://github.com/omacom/omarchy-mac-installer/actions/runs/51560778392"}]
        decision = reconcile.decide_action(self.live, "omarchy-mac-4.6.2-r1-2026.12.22-064ee5d14215", runs, max_attempts=3)
        self.assertEqual(decision["action"], "rerun-failed")
        self.assertEqual(decision["run_id"], 51560778392)

        runs[0]["run_attempt"] = 3
        exhausted = reconcile.decide_action(self.live, "omarchy-mac-4.6.2-r1-2026.12.22-064ee5d14215", runs, max_attempts=3)
        self.assertEqual(exhausted["action"], "alert")
        self.assertIn("exhausted 3 pipeline attempts", exhausted["reason"])

    def test_alerts_if_run_succeeded_but_catalog_is_still_behind(self):
        runs = [{"id": 200, "head_branch": "main", "display_title": "Mac release pipeline (v4.6.3)",
                 "status": "completed", "conclusion": "success", "run_attempt": 1}]
        decision = reconcile.decide_action(self.live, "omarchy-mac-4.6.2-r1-2026.12.22-064ee5d14215", runs)
        self.assertEqual(decision["action"], "alert")


if __name__ == "__main__":
    unittest.main()
