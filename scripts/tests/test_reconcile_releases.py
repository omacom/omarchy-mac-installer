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

        # Signed envelope path: verifies declared channel matches requested channel and revision matches live tag.
        env_path = self.tmp / "catalog-stable.signed.json"
        env_path.write_bytes(b"{}")
        good_doc = {"channel": "stable", "models": [{"evidenceRevision": "omarchy-mac-4.6.3-r1-2026.12.24-561ddf31a201"}]}
        with unittest.mock.patch.object(catalog, "read_trust_root", return_value=b"k" * 32), \
                unittest.mock.patch.object(catalog, "verify_envelope", return_value=good_doc):
            out_env = reconcile.verify_catalog_matches_live("stable", envelope_path=env_path, db_path=db)
        self.assertIn("channel_current=stable v4.6.3", out_env)

        wrong_channel_doc = {"channel": "rc", "models": [{"evidenceRevision": "omarchy-mac-4.6.3-r1-2026.12.24-561ddf31a201"}]}
        with unittest.mock.patch.object(catalog, "read_trust_root", return_value=b"k" * 32), \
                unittest.mock.patch.object(catalog, "verify_envelope", return_value=wrong_channel_doc):
            with self.assertRaisesRegex(catalog.Refusal, "declares channel 'rc', not 'stable'"):
                reconcile.verify_catalog_matches_live("stable", envelope_path=env_path, db_path=db)

    def test_catalog_evidence_revision_returns_none_only_when_absent_and_refuses_malformed(self):
        class FakeHost:
            def __init__(self, payload):
                self._payload = payload

            def fetch(self, channel):
                return self._payload

            def describe(self, channel):
                return f"fake:{channel}"

        # Absent catalog returns None (valid initial release).
        with unittest.mock.patch.object(catalog, "catalog_host", return_value=FakeHost(None)):
            self.assertIsNone(reconcile.catalog_evidence_revision("stable", "github-release", catalog.DEFAULT_TRUST_ROOT))

        # Valid signed channel-bound empty catalog ("No Mac release yet") also returns None
        # so the first real release can sign and publish cleanly.
        valid_empty_doc = {
            "schemaVersion": 4,
            "sequence": 1,
            "issuedAt": "2026-12-24T00:00:00Z",
            "channel": "stable",
            "installer": {
                "minimumVersion": "2.4.0",
                "latestVersion": "2.4.0",
                "downloadURL": f"{catalog.identity()['INSTALLER_CATALOG_BASE']}/installer/2.4.0/installer-2.4.0.dmg",
            },
            "models": [],
        }
        with unittest.mock.patch.object(catalog, "catalog_host", return_value=FakeHost(b"{}")), \
                unittest.mock.patch.object(catalog, "read_trust_root", return_value=b"k" * 32), \
                unittest.mock.patch.object(catalog, "verify_envelope", return_value=valid_empty_doc):
            self.assertIsNone(reconcile.catalog_evidence_revision("stable", "github-release", catalog.DEFAULT_TRUST_ROOT))
            db_first = make_db(self.tmp / "stable-first.db", {"omarchy": "4.6.3-1", "omarchy-settings": "4.6.3-1"})
            cand_first = self.tmp / "cand-first.json"
            cand_first.write_text(json.dumps({"models": [{"evidenceRevision": "omarchy-mac-4.6.3-r1-2026.12.24-561ddf31a201"}]}))
            out_first = reconcile.verify_catalog_matches_live(
                "stable", catalog_path=cand_first, db_path=db_first, host_spec="github-release"
            )
            self.assertIn("channel_current=stable v4.6.3", out_first)

        valid_empty_with_expiry = {**valid_empty_doc, "expiresAt": "2027-01-01T00:00:00Z"}
        with unittest.mock.patch.object(catalog, "catalog_host", return_value=FakeHost(b"{}")), \
                unittest.mock.patch.object(catalog, "read_trust_root", return_value=b"k" * 32), \
                unittest.mock.patch.object(catalog, "verify_envelope", return_value=valid_empty_with_expiry):
            self.assertIsNone(reconcile.catalog_evidence_revision("stable", "github-release", catalog.DEFAULT_TRUST_ROOT))

        # Real `scripts/publish-channels empty-catalog` output (Schema 4 without channel/installer)
        # must also return None and permit the first real release to sign and publish.
        publish_channels_empty = {
            "schemaVersion": 4,
            "sequence": 1700000000,
            "issuedAt": "2026-12-24T00:00:00Z",
            "models": [],
        }
        with unittest.mock.patch.object(catalog, "catalog_host", return_value=FakeHost(b"{}")), \
                unittest.mock.patch.object(catalog, "read_trust_root", return_value=b"k" * 32), \
                unittest.mock.patch.object(catalog, "verify_envelope", return_value=publish_channels_empty):
            self.assertIsNone(reconcile.catalog_evidence_revision("stable", "github-release", catalog.DEFAULT_TRUST_ROOT))
            db_first = make_db(self.tmp / "stable-empty-s4.db", {"omarchy": "4.6.3-1", "omarchy-settings": "4.6.3-1"})
            cand_first = self.tmp / "cand-empty-s4.json"
            cand_first.write_text(json.dumps({"models": [{"evidenceRevision": "omarchy-mac-4.6.3-r1-2026.12.24-561ddf31a201"}]}))
            out_s4 = reconcile.verify_catalog_matches_live(
                "stable", catalog_path=cand_first, db_path=db_first, host_spec="github-release"
            )
            self.assertIn("channel_current=stable v4.6.3", out_s4)

        # Populated Schema 4 catalog without `channel` is accepted; populated Schema 5 without `channel` is refused.
        pop_rev = "omarchy-mac-4.6.3-r1-2026.12.24-561ddf31a201"
        pop_s4_no_channel = {
            "schemaVersion": 4,
            "sequence": 1700000001,
            "issuedAt": "2026-12-24T00:00:00Z",
            "models": [{"deviceIdentifier": "apple,j314s", "status": "enabled", "evidenceRevision": pop_rev}],
        }
        with unittest.mock.patch.object(catalog, "catalog_host", return_value=FakeHost(b"{}")), \
                unittest.mock.patch.object(catalog, "read_trust_root", return_value=b"k" * 32), \
                unittest.mock.patch.object(catalog, "verify_envelope", return_value=pop_s4_no_channel):
            self.assertEqual(
                reconcile.catalog_evidence_revision("stable", "github-release", catalog.DEFAULT_TRUST_ROOT),
                pop_rev,
            )

        # Every malformed existing catalog (including empty catalogs with missing/invalid timestamps,
        # Schema 5 catalogs omitting channel, or wrong declared channels) MUST refuse
        # rather than returning None or looking up-to-date.
        missing_issued_at = {k: v for k, v in valid_empty_doc.items() if k != "issuedAt"}
        schema5_missing_channel = {**publish_channels_empty, "schemaVersion": 5}
        pop_s5_missing_channel = {**pop_s4_no_channel, "schemaVersion": 5}
        schema4_wrong_channel = {**publish_channels_empty, "channel": "rc"}
        for label, bad_doc in (
            ("malformed empty models", {"channel": "stable", "models": []}),
            ("empty schema 5 missing channel", schema5_missing_channel),
            ("populated schema 5 missing channel", pop_s5_missing_channel),
            ("empty schema 4 wrong channel", schema4_wrong_channel),
            ("empty missing issuedAt", missing_issued_at),
            ("empty invalid issuedAt format", {**valid_empty_doc, "issuedAt": "not-a-timestamp"}),
            ("empty invalid issuedAt calendar", {**valid_empty_doc, "issuedAt": "2026-02-30T00:00:00Z"}),
            ("empty invalid expiresAt format", {**valid_empty_doc, "expiresAt": "bad-expiry"}),
            ("empty expiresAt before issuedAt", {**valid_empty_doc, "expiresAt": "2026-12-23T00:00:00Z"}),
            ("empty expiresAt equal issuedAt", {**valid_empty_doc, "expiresAt": "2026-12-24T00:00:00Z"}),
            ("missing revision", {"channel": "stable", "models": [{}]}),
            ("non-string revision", {"channel": "stable", "models": [{"evidenceRevision": 123}]}),
            ("malformed deviceIdentifier", {"channel": "stable", "models": [{"deviceIdentifier": "BAD ID", "evidenceRevision": "omarchy-mac-4.6.3-r1-2026.12.24-561ddf31a201"}]}),
            ("multiple revisions", {"channel": "stable", "models": [
                {"deviceIdentifier": "apple,j314s", "evidenceRevision": "omarchy-mac-4.6.3-r1-2026.12.24-561ddf31a201"},
                {"deviceIdentifier": "apple,j316s", "evidenceRevision": "omarchy-mac-4.6.2-r1-2026.12.22-064ee5d14215"},
            ]}),
        ):
            with self.subTest(label), \
                    unittest.mock.patch.object(catalog, "catalog_host", return_value=FakeHost(b"{}")), \
                    unittest.mock.patch.object(catalog, "read_trust_root", return_value=b"k" * 32), \
                    unittest.mock.patch.object(catalog, "verify_envelope", return_value=bad_doc):
                with self.assertRaises(catalog.Refusal):
                    reconcile.catalog_evidence_revision("stable", "github-release", catalog.DEFAULT_TRUST_ROOT)

        # verify_catalog_matches_live with host_spec refuses downgrading a newer published catalog
        # even if pkgs.omarchy.org rolled back to an older tag.
        db_old = make_db(self.tmp / "stable-old.db", {"omarchy": "4.6.2-1", "omarchy-settings": "4.6.2-1"})
        cand = self.tmp / "cand-462.json"
        cand.write_text(json.dumps({"models": [{"evidenceRevision": "omarchy-mac-4.6.2-r1-2026.12.22-064ee5d14215"}]}))
        with unittest.mock.patch.object(
            reconcile, "catalog_evidence_revision", return_value="omarchy-mac-4.6.3-r1-2026.12.24-561ddf31a201"
        ):
            with self.assertRaisesRegex(catalog.Refusal, "refusing automatic downgrade"):
                reconcile.verify_catalog_matches_live("stable", catalog_path=cand, db_path=db_old, host_spec="github-release")

        with unittest.mock.patch.object(
            reconcile, "catalog_evidence_revision", return_value="omarchy-mac-4.6.3-rc2-r1-2026.12.24-561ddf31a201"
        ):
            with self.assertRaisesRegex(catalog.Refusal, "unrecognized evidenceRevision"):
                reconcile.verify_catalog_matches_live("stable", catalog_path=cand, db_path=db_old, host_spec="github-release")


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

    def test_alerts_and_refuses_downgrade_or_unrecognized_revision(self):
        decision = reconcile.decide_action(self.live, "omarchy-mac-4.6.4-r1-2026.12.25-561ddf31a201", [], now=self.now)
        self.assertEqual(decision["action"], "alert")
        self.assertEqual(decision["alert_kind"], "downgrade")
        self.assertIn("refusing automatic downgrade", decision["reason"])

        # An RC-shaped or corrupt revision on stable must alert rather than dispatching.
        corrupt = reconcile.decide_action(self.live, "omarchy-mac-4.6.3-rc-r1-2026.12.24-561ddf31a201", [], now=self.now)
        self.assertEqual(corrupt["action"], "alert")
        self.assertEqual(corrupt["alert_kind"], "unrecognized-revision")

        # Only an absent live catalog (None) dispatches an initial release.
        initial = reconcile.decide_action(self.live, None, [], now=self.now)
        self.assertEqual(initial["action"], "dispatch")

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

        # 15-day-old run exceeds the 13-day rerun window (14-day artifact retention) -> fresh dispatch.
        old_run = [{"id": 101, "head_branch": "main", "display_title": "Mac release pipeline (v4.6.3)",
                    "status": "completed", "conclusion": "failure", "run_attempt": 1,
                    "created_at": "2026-12-10T00:00:00Z"}]
        old_decision = reconcile.decide_action(self.live, "omarchy-mac-4.6.2-r1-2026.12.22-064ee5d14215", old_run, now=self.now)
        self.assertEqual(old_decision["action"], "dispatch")

        # Missing created_at fails closed to fresh dispatch instead of blindly rerunning.
        missing_ts = [{"id": 102, "head_branch": "main", "display_title": "Mac release pipeline (v4.6.3)",
                       "status": "completed", "conclusion": "failure", "run_attempt": 1}]
        missing_decision = reconcile.decide_action(self.live, "omarchy-mac-4.6.2-r1-2026.12.22-064ee5d14215", missing_ts, now=self.now)
        self.assertEqual(missing_decision["action"], "dispatch")

        # Stale run head_sha != current main_sha dispatches a fresh run with mac_revision=2 instead of rerunning stale pins.
        stale_run = [{
            "id": 103, "head_branch": "main", "head_sha": "1" * 40,
            "display_title": "Mac release pipeline (v4.6.3)",
            "status": "completed", "conclusion": "failure", "run_attempt": 1,
            "created_at": "2026-12-24T20:00:00Z",
        }]
        stale_decision = reconcile.decide_action(
            self.live, "omarchy-mac-4.6.2-r1-2026.12.22-064ee5d14215", stale_run,
            now=self.now, main_sha="2" * 40,
        )
        self.assertEqual(stale_decision["action"], "dispatch")
        self.assertEqual(stale_decision["mac_revision"], 2)

        # Active manual override run waits; failed manual override run alerts rather than
        # replacing custom overrides (and catalog-override approval) with a default dispatch.
        active_override = [{
            "id": 104, "head_branch": "main", "head_sha": "1" * 40,
            "display_title": "Mac release pipeline (v4.6.3, override)",
            "status": "waiting", "conclusion": None, "run_attempt": 1,
        }]
        self.assertEqual(
            reconcile.decide_action(
                self.live, "omarchy-mac-4.6.2-r1-2026.12.22-064ee5d14215", active_override,
                now=self.now, main_sha="2" * 40,
            )["action"],
            "wait",
        )
        failed_override = [{
            "id": 105, "head_branch": "main", "head_sha": "1" * 40,
            "display_title": "Mac release pipeline (v4.6.3, override)",
            "status": "completed", "conclusion": "failure", "run_attempt": 1,
            "created_at": "2026-12-24T20:00:00Z",
            "html_url": "https://github.com/omacom/omarchy-mac-installer/actions/runs/105",
        }]
        override_decision = reconcile.decide_action(
            self.live, "omarchy-mac-4.6.2-r1-2026.12.22-064ee5d14215", failed_override,
            now=self.now, main_sha="2" * 40,
        )
        self.assertEqual(override_decision["action"], "alert")
        self.assertEqual(override_decision["alert_kind"], "manual-override")
        self.assertEqual(override_decision["run_id"], 105)

        # Recently completed release-dispatch.yml (within 120s) counts as active so async run creation never duplicates.
        self.assertTrue(reconcile._dispatch_recently_active([{"status": "completed", "updated_at": "2026-12-24T23:59:00Z"}], self.now))
        self.assertFalse(reconcile._dispatch_recently_active([{"status": "completed", "updated_at": "2026-12-24T23:50:00Z"}], self.now))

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

    def test_alert_deduplication_label_fallback_and_per_channel_isolation(self):
        decision = {
            "channel": "stable", "release_tag": "v4.6.3", "final_tag_on_rc": False,
            "action": "alert", "alert_kind": "exhausted", "run_id": 123,
            "run_url": "https://example.invalid/123", "reason": "exhausted 3 pipeline attempts",
        }
        marker = reconcile.alert_marker(decision)
        id_marker = reconcile.alert_identity_marker("stable")
        ex_marker = reconcile.exhaustion_marker("stable", "v4.6.3")
        bot_user = {"login": reconcile.BOT_LOGIN}
        human_user = {"login": "some-human"}
        # Bot issue is matched by durable body marker even if renamed; human-filed issue with exact title is ignored.
        spoofed_human = {
            "number": 4, "title": reconcile.alert_issue_title("stable"), "user": human_user,
            "body": f"{id_marker}\n{ex_marker}\n", "comments": [], "labels": [],
        }
        existing = {
            "number": 5, "title": "Renamed: stable blocked alert", "user": bot_user,
            "body": f"header\n{id_marker}\n{marker}\n{ex_marker}\n",
            "comments": [{"user": human_user, "body": reconcile.exhaustion_marker("stable", "v4.6.4")}],
            "labels": [],
        }
        self.assertTrue(reconcile.alert_already_recorded(existing, marker))
        self.assertTrue(reconcile.issue_records_exhaustion(existing, "stable", "v4.6.3"))
        # Human comment trying to spoof exhaustion for v4.6.4 MUST be ignored.
        self.assertFalse(reconcile.issue_records_exhaustion(existing, "stable", "v4.6.4"))

        # Even if label creation fails (False), open_or_update_alert ignores the human issue,
        # finds the renamed bot issue by body identity marker, and does NOT duplicate.
        with unittest.mock.patch.object(reconcile, "ensure_label", return_value=False), \
                unittest.mock.patch.object(reconcile, "gh_json", return_value=[spoofed_human, existing]), \
                unittest.mock.patch.object(reconcile, "gh_run") as mock_gh:
            reconcile.open_or_update_alert("omacom/omarchy-mac-installer", decision)
        mock_gh.assert_not_called()

        # close_resolved_alert closes ONLY the bot issue (never the human issue).
        with unittest.mock.patch.object(reconcile, "gh_json", return_value=[spoofed_human, existing]), \
                unittest.mock.patch.object(reconcile, "gh_run") as mock_close:
            reconcile.close_resolved_alert("omacom/omarchy-mac-installer", {
                "channel": "stable", "release_tag": "v4.6.3",
                "live_catalog_revision": "omarchy-mac-4.6.3-r1-2026.12.24-561ddf31a201",
            })
        mock_close.assert_called_once()
        self.assertEqual(mock_close.call_args[0][:3], ("issue", "close", "5"))

        # RC error must not stop stable reconciliation, and DBs are downloaded BEFORE Actions snapshots
        # with release-dispatch.yml queried BEFORE mac-release-pipeline.yml.
        events = []

        def fake_gh_json(*args):
            events.append(("gh", args[1]))
            if "commits/main" in args[1]:
                return {"sha": "a" * 40}
            return {"workflow_runs": []}

        def download_side_effect(channel, target):
            events.append(("db", channel))
            if channel == "rc":
                raise catalog.Refusal("rc db unreachable")
            make_db(target, {"omarchy": "4.6.3-1", "omarchy-settings": "4.6.3-1"})

        with unittest.mock.patch.object(reconcile, "gh_json", side_effect=fake_gh_json), \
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
        self.assertEqual([e[0] for e in events[:2]], ["db", "db"])
        self.assertIn("release-dispatch.yml", events[2][1])
        self.assertIn("mac-release-pipeline.yml", events[3][1])

    def test_failed_dispatch_reports_only_the_error_for_each_channel(self):
        def download(channel, target):
            make_db(target, {"omarchy": "4.6.3-1", "omarchy-settings": "4.6.3-1"})

        with unittest.mock.patch.object(reconcile, "gh_json", return_value=[]), \
                unittest.mock.patch.object(reconcile, "download_channel_db", side_effect=download), \
                unittest.mock.patch.object(reconcile, "catalog_evidence_revision", return_value=None), \
                unittest.mock.patch.object(reconcile, "gh_run", side_effect=RuntimeError("dispatch failed")), \
                unittest.mock.patch("sys.stderr", io.StringIO()):
            decisions, had_errors = reconcile.execute_reconcile(
                "omacom/omarchy-mac-installer", "github-release", catalog.DEFAULT_TRUST_ROOT,
                dry_run=False, max_attempts=3,
            )
        self.assertTrue(had_errors)
        self.assertEqual(decisions, [
            {"channel": channel, "action": "error", "reason": "dispatch failed"} for channel in reconcile.CHANNELS
        ])

    def test_durable_exhaustion_caps_both_dispatch_and_rerun_in_dry_run_and_live(self):
        bot_user = {"login": reconcile.BOT_LOGIN}
        ex_issue = {
            "number": 42,
            "title": reconcile.alert_issue_title("stable"),
            "user": bot_user,
            "body": f"exhausted\n{reconcile.alert_identity_marker('stable')}\n{reconcile.exhaustion_marker('stable', 'v4.6.3')}\n",
            "comments": [],
            "labels": [{"name": reconcile.ALERT_LABEL}],
        }
        non_ex_issue = {
            "number": 43,
            "title": reconcile.alert_issue_title("stable"),
            "user": bot_user,
            "body": f"downgrade\n{reconcile.alert_identity_marker('stable')}\n<!-- reconcile-key: stable:v4.6.3:downgrade:none:old -->\n",
            "comments": [],
            "labels": [{"name": reconcile.ALERT_LABEL}],
        }
        recent_failed_run = [{
            "id": 999, "head_branch": "main", "head_sha": "a" * 40,
            "display_title": "Mac release pipeline (v4.6.3)",
            "status": "completed", "conclusion": "failure", "run_attempt": 1,
            "created_at": datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
            "html_url": "https://example.invalid/999",
        }]

        def make_channel_db(channel, target):
            make_db(target, {"omarchy": "4.6.3-1", "omarchy-settings": "4.6.3-1"})

        # Both empty history (would dispatch) and partial history (1 failed run -> would rerun-failed)
        # MUST be capped to alert in BOTH dry_run=True and dry_run=False when exhaustion issue is open,
        # even when the alert sits past 100 unrelated open issues (position 101+ on page 2).
        page1_unrelated = [{"number": 1000 + i, "title": f"Unrelated issue {i}", "user": {"login": "u"}, "body": ""} for i in range(100)]

        def fake_gh_json_paginated(*args):
            if args[:1] == ("api",):
                path = args[1]
                if "commits/main" in path:
                    return {"sha": "a" * 40}
                if "release-dispatch.yml" in path:
                    return {"workflow_runs": []}
                if "issues?state=open" in path and path.endswith("&page=1"):
                    return page1_unrelated
                if "issues?state=open" in path and path.endswith("&page=2"):
                    return [ex_issue]
                if f"issues/{ex_issue['number']}/comments" in path:
                    return []
            return []

        for runs in ([], recent_failed_run):
            for dry_run in (True, False):
                with unittest.mock.patch.object(reconcile, "fetch_pipeline_runs", return_value=runs), \
                        unittest.mock.patch.object(reconcile, "gh_json", side_effect=fake_gh_json_paginated), \
                        unittest.mock.patch.object(reconcile, "download_channel_db", side_effect=make_channel_db), \
                        unittest.mock.patch.object(
                            reconcile, "catalog_evidence_revision",
                            side_effect=lambda ch, *_: "omarchy-mac-4.6.3-rc-r1-2026.12.24-561ddf31a201" if ch == "rc" else "omarchy-mac-4.6.2-r1-2026.12.22-064ee5d14215",
                        ), \
                        unittest.mock.patch.object(reconcile, "open_or_update_alert") as mock_alert, \
                        unittest.mock.patch.object(reconcile, "gh_run") as mock_gh:
                    decisions, had_errors = reconcile.execute_reconcile(
                        "omacom/omarchy-mac-installer", "github-release", catalog.DEFAULT_TRUST_ROOT,
                        dry_run=dry_run, max_attempts=3,
                    )
                self.assertFalse(had_errors)
                stable_dec = [d for d in decisions if d["channel"] == "stable"][0]
                self.assertEqual(stable_dec["action"], "alert")
                self.assertEqual(stable_dec["alert_kind"], "exhausted")
                mock_gh.assert_not_called()
                if dry_run:
                    mock_alert.assert_not_called()
                else:
                    mock_alert.assert_called_once()

        # A non-exhaustion issue (e.g. downgrade) must NOT suppress retries for a legitimate dispatch/rerun.
        def fake_gh_json_non_ex(*args):
            if args[:1] == ("api",):
                path = args[1]
                if "commits/main" in path:
                    return {"sha": "a" * 40}
                if "release-dispatch.yml" in path:
                    return {"workflow_runs": []}
                if "issues?state=open" in path:
                    return [non_ex_issue]
            return []

        with unittest.mock.patch.object(reconcile, "fetch_pipeline_runs", return_value=recent_failed_run), \
                unittest.mock.patch.object(reconcile, "gh_json", side_effect=fake_gh_json_non_ex), \
                unittest.mock.patch.object(reconcile, "download_channel_db", side_effect=make_channel_db), \
                unittest.mock.patch.object(
                    reconcile, "catalog_evidence_revision",
                    side_effect=lambda ch, *_: "omarchy-mac-4.6.3-rc-r1-2026.12.24-561ddf31a201" if ch == "rc" else "omarchy-mac-4.6.2-r1-2026.12.22-064ee5d14215",
                ):
            decisions, had_errors = reconcile.execute_reconcile(
                "omacom/omarchy-mac-installer", "github-release", catalog.DEFAULT_TRUST_ROOT,
                dry_run=True, max_attempts=3,
            )
        self.assertFalse(had_errors)
        stable_dec = [d for d in decisions if d["channel"] == "stable"][0]
        self.assertEqual(stable_dec["action"], "rerun-failed")

    def test_fetch_pipeline_runs_caps_pages_deduplicates_ids_and_handles_rerun_outcomes(self):
        pages = []

        def fake_page(*args):
            page_num = len(pages) + 1
            pages.append(args[1])
            # Include an overlapping run ID (id=9999) on pages 1 and 2 to verify deduplication.
            batch = [{"id": page_num * 1000 + i} for i in range(99)]
            batch.append({"id": 9999 if page_num <= 2 else page_num * 1000 + 99})
            return {"workflow_runs": batch}

        with unittest.mock.patch.object(reconcile, "gh_json", side_effect=fake_page):
            runs = reconcile.fetch_pipeline_runs("omacom/omarchy-mac-installer", max_pages=5)
        self.assertEqual(len(pages), 5)
        self.assertEqual(len(runs), 499)
        self.assertEqual(len({r["id"] for r in runs}), 499)

        recent_failed_run = [{
            "id": 999, "head_branch": "main", "display_title": "Mac release pipeline (v4.6.3)",
            "status": "completed", "conclusion": "failure", "run_attempt": 1,
            "created_at": datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
            "html_url": "https://example.invalid/999",
        }]

        # Case 1: Definitive 403/422 rerun rejection with run still completed at attempt 1 ->
        # falls back to fresh dispatch AND updates decision['action'] to 'dispatch'.
        gh_calls = []

        def fake_gh_run_reject(*args):
            gh_calls.append(args)
            if args[:2] == ("run", "rerun"):
                raise RuntimeError("HTTP 403: cannot be re-run (expired artifact)")
            return ""

        def fake_gh_json_still_completed(*args):
            if args[:1] == ("api",):
                path = args[1]
                if "commits/main" in path:
                    return {"sha": "a" * 40}
                if "release-dispatch.yml" in path:
                    return {"workflow_runs": []}
                if "issues?state=open" in path:
                    return []
                if "actions/runs/999" in path:
                    return {"id": 999, "status": "completed", "run_attempt": 1}
            return []

        with unittest.mock.patch.object(reconcile, "fetch_pipeline_runs", return_value=recent_failed_run), \
                unittest.mock.patch.object(reconcile, "gh_json", side_effect=fake_gh_json_still_completed), \
                unittest.mock.patch.object(reconcile, "download_channel_db", side_effect=lambda ch, t: make_db(t, {"omarchy": "4.6.3-1", "omarchy-settings": "4.6.3-1"})), \
                unittest.mock.patch.object(
                    reconcile, "catalog_evidence_revision",
                    side_effect=lambda ch, *_: "omarchy-mac-4.6.3-rc-r1-2026.12.24-561ddf31a201" if ch == "rc" else "omarchy-mac-4.6.2-r1-2026.12.22-064ee5d14215",
                ), \
                unittest.mock.patch.object(reconcile, "gh_run", side_effect=fake_gh_run_reject), \
                unittest.mock.patch("sys.stderr", io.StringIO()):
            decisions, had_errors = reconcile.execute_reconcile(
                "omacom/omarchy-mac-installer", "github-release", catalog.DEFAULT_TRUST_ROOT,
                dry_run=False, max_attempts=3,
            )
        self.assertFalse(had_errors)
        self.assertEqual(gh_calls[0][:3], ("run", "rerun", "999"))
        self.assertEqual(gh_calls[1][:3], ("workflow", "run", "mac-release-pipeline.yml"))
        stable_dec = [d for d in decisions if d["channel"] == "stable"][0]
        self.assertEqual(stable_dec["action"], "dispatch")

        # Case 2: Ambiguous CLI error (e.g. lost HTTP 502 response) where GitHub ACTUALLY
        # accepted the rerun (status is now queued / run_attempt=2) -> MUST NOT dispatch duplicate!
        gh_calls.clear()

        def fake_gh_run_502(*args):
            gh_calls.append(args)
            if args[:2] == ("run", "rerun"):
                raise RuntimeError("HTTP 502: Bad Gateway")
            return ""

        def fake_gh_json_now_queued(*args):
            if args[:1] == ("api",):
                path = args[1]
                if "commits/main" in path:
                    return {"sha": "a" * 40}
                if "release-dispatch.yml" in path:
                    return {"workflow_runs": []}
                if "issues?state=open" in path:
                    return []
                if "actions/runs/999" in path:
                    return {"id": 999, "status": "queued", "run_attempt": 2}
            return []

        with unittest.mock.patch.object(reconcile, "fetch_pipeline_runs", return_value=recent_failed_run), \
                unittest.mock.patch.object(reconcile, "gh_json", side_effect=fake_gh_json_now_queued), \
                unittest.mock.patch.object(reconcile, "download_channel_db", side_effect=lambda ch, t: make_db(t, {"omarchy": "4.6.3-1", "omarchy-settings": "4.6.3-1"})), \
                unittest.mock.patch.object(
                    reconcile, "catalog_evidence_revision",
                    side_effect=lambda ch, *_: "omarchy-mac-4.6.3-rc-r1-2026.12.24-561ddf31a201" if ch == "rc" else "omarchy-mac-4.6.2-r1-2026.12.22-064ee5d14215",
                ), \
                unittest.mock.patch.object(reconcile, "gh_run", side_effect=fake_gh_run_502), \
                unittest.mock.patch("sys.stderr", io.StringIO()):
            decisions, had_errors = reconcile.execute_reconcile(
                "omacom/omarchy-mac-installer", "github-release", catalog.DEFAULT_TRUST_ROOT,
                dry_run=False, max_attempts=3,
            )
        self.assertFalse(had_errors)
        self.assertEqual(len(gh_calls), 1)  # Only the rerun call; NO duplicate workflow run!
        stable_dec = [d for d in decisions if d["channel"] == "stable"][0]
        self.assertEqual(stable_dec["action"], "wait")

        # Case 3: Ambiguous 502 error while run remains completed -> defer (error) without duplicate dispatch.
        gh_calls.clear()
        with unittest.mock.patch.object(reconcile, "fetch_pipeline_runs", return_value=recent_failed_run), \
                unittest.mock.patch.object(reconcile, "gh_json", side_effect=fake_gh_json_still_completed), \
                unittest.mock.patch.object(reconcile, "download_channel_db", side_effect=lambda ch, t: make_db(t, {"omarchy": "4.6.3-1", "omarchy-settings": "4.6.3-1"})), \
                unittest.mock.patch.object(
                    reconcile, "catalog_evidence_revision",
                    side_effect=lambda ch, *_: "omarchy-mac-4.6.3-rc-r1-2026.12.24-561ddf31a201" if ch == "rc" else "omarchy-mac-4.6.2-r1-2026.12.22-064ee5d14215",
                ), \
                unittest.mock.patch.object(reconcile, "gh_run", side_effect=fake_gh_run_502), \
                unittest.mock.patch("sys.stderr", io.StringIO()):
            decisions, had_errors = reconcile.execute_reconcile(
                "omacom/omarchy-mac-installer", "github-release", catalog.DEFAULT_TRUST_ROOT,
                dry_run=False, max_attempts=3,
            )
        self.assertTrue(had_errors)
        self.assertEqual(len(gh_calls), 1)
        stable_dec = [d for d in decisions if d["channel"] == "stable"][0]
        self.assertEqual(stable_dec["action"], "error")

    def test_real_gh_run_wrapper_rejects_run_id_403_422_false_positives_and_incomplete_refresh(self):
        """Exercise the real gh_run() / GhError wrapper via mocked subprocess.run."""
        now_iso = datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")

        cases = [
            # Run ID containing 403/422 with transient 502 / connection reset MUST defer, NOT dispatch.
            ("run_id_has_403_http_502", 123403456, 2, "HTTP 502: Bad Gateway", {"id": 123403456, "status": "completed", "run_attempt": 2}, "error", True, False),
            ("run_id_has_422_reset", 123422456, 2, "connection reset by peer", {"id": 123422456, "status": "completed", "run_attempt": 2}, "error", True, False),
            # Generic HTTP 403 (e.g. GitHub rate limit) MUST defer instead of triggering a full rebuild.
            ("rate_limit_403", 999, 2, "HTTP 403: API rate limit exceeded", {"id": 999, "status": "completed", "run_attempt": 2}, "error", True, False),
            # Empty or mismatched refreshed attempt MUST defer even on HTTP 422.
            ("empty_refresh_422", 999, 2, "HTTP 422: Unprocessable Entity", {}, "error", True, False),
            ("lower_attempt_refresh_422", 999, 2, "HTTP 422: Unprocessable Entity", {"id": 999, "status": "completed", "run_attempt": 1}, "error", True, False),
            # Real HTTP 422 rejection with explicitly confirmed completed + unchanged attempt -> dispatches with mac-revision=2.
            ("confirmed_422_rejection", 123403456, 2, "HTTP 422: This workflow run cannot be re-run", {"id": 123403456, "status": "completed", "run_attempt": 2}, "dispatch", False, True),
            # Active refreshed run -> wait without dispatching.
            ("active_after_502", 123403456, 2, "HTTP 502: Bad Gateway", {"id": 123403456, "status": "queued", "run_attempt": 2}, "wait", False, False),
        ]

        for label, run_id, prev_attempt, rerun_stderr, refreshed_payload, want_action, want_err, want_dispatch in cases:
            with self.subTest(label):
                failed_run = [{
                    "id": run_id, "head_branch": "main", "head_sha": "a" * 40,
                    "display_title": "Mac release pipeline (v4.6.3)",
                    "status": "completed", "conclusion": "failure", "run_attempt": prev_attempt,
                    "created_at": now_iso, "html_url": f"https://example.invalid/{run_id}",
                }]
                subproc_cmds = []

                def fake_subproc(cmd, **_kwargs):
                    subproc_cmds.append(cmd)
                    if cmd[:3] == ["gh", "run", "rerun"]:
                        return reconcile.subprocess.CompletedProcess(cmd, 1, "", rerun_stderr)
                    if cmd[:3] == ["gh", "workflow", "run"]:
                        return reconcile.subprocess.CompletedProcess(cmd, 0, "", "")
                    if cmd[:2] == ["gh", "api"]:
                        path = cmd[2]
                        if "commits/main" in path:
                            return reconcile.subprocess.CompletedProcess(cmd, 0, json.dumps({"sha": "a" * 40}), "")
                        if "release-dispatch.yml" in path:
                            return reconcile.subprocess.CompletedProcess(cmd, 0, json.dumps({"workflow_runs": []}), "")
                        if "mac-release-pipeline.yml" in path:
                            return reconcile.subprocess.CompletedProcess(cmd, 0, json.dumps({"workflow_runs": failed_run}), "")
                        if "issues?state=open" in path:
                            return reconcile.subprocess.CompletedProcess(cmd, 0, json.dumps([]), "")
                        if f"actions/runs/{run_id}" in path:
                            return reconcile.subprocess.CompletedProcess(cmd, 0, json.dumps(refreshed_payload), "")
                    raise AssertionError(f"unexpected subprocess command: {cmd}")

                with unittest.mock.patch.object(reconcile.subprocess, "run", side_effect=fake_subproc), \
                        unittest.mock.patch.object(reconcile, "download_channel_db", side_effect=lambda ch, t: make_db(t, {"omarchy": "4.6.3-1", "omarchy-settings": "4.6.3-1"})), \
                        unittest.mock.patch.object(
                            reconcile, "catalog_evidence_revision",
                            side_effect=lambda ch, *_: "omarchy-mac-4.6.3-rc-r1-2026.12.24-561ddf31a201" if ch == "rc" else "omarchy-mac-4.6.2-r1-2026.12.22-064ee5d14215",
                        ), \
                        unittest.mock.patch("sys.stderr", io.StringIO()):
                    decisions, had_errors = reconcile.execute_reconcile(
                        "omacom/omarchy-mac-installer", "github-release", catalog.DEFAULT_TRUST_ROOT,
                        dry_run=False, max_attempts=3,
                    )
                self.assertEqual(had_errors, want_err)
                stable_dec = [d for d in decisions if d["channel"] == "stable"][0]
                self.assertEqual(stable_dec["action"], want_action)
                dispatched = [c for c in subproc_cmds if c[:3] == ["gh", "workflow", "run"]]
                self.assertEqual(bool(dispatched), want_dispatch)


if __name__ == "__main__":
    unittest.main()
