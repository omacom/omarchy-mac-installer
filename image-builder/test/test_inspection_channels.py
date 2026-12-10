#!/usr/bin/env python3
"""Inspection of public images built from edge, stable and rc channel sets."""
import json
import shutil
import tempfile
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from inspection_support import inspection, fixtures, SUBVOLUMES  # noqa: E402


class ChannelImageInspectionTest(unittest.TestCase):
    """A public image built from an edge channel set (builder/channel_set.py)."""

    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.TemporaryDirectory()
        cls.base = Path(cls.tmp.name)
        cls.candidate = fixtures.Signer(cls.base / "candidate")
        cls.channel = fixtures.Signer(cls.base / "channel", "Omarchy fixture <pkgs@example.invalid>")
        cls.trust = fixtures.channel_trust(cls.base, cls.candidate, cls.channel)
        database, sha256 = fixtures.make_channel(cls.base / "edge", cls.channel)
        channel_set = fixtures.load("channel_set", "builder/channel_set.py")
        cls.set = cls.base / "set"
        cls.summary = channel_set.snapshot(database, sha256, "edge", cls.base / "edge/packages", cls.set, cls.trust)
        cls.good = cls.base / "root"
        fixtures.make_root(cls.good, cls.set, "e1b0e5e9b")

    @classmethod
    def tearDownClass(cls):
        for signer in (cls.candidate, cls.channel):
            signer.close()
        for path in cls.base.rglob("*"):
            if path.is_dir() and not path.is_symlink():
                path.chmod(0o700)
        cls.tmp.cleanup()

    def setUp(self):
        work = Path(tempfile.mkdtemp(dir=self.base))
        self.root = work / "root"
        shutil.copytree(self.good, self.root, symlinks=True)
        self.factory = work / "factory"
        fixtures.make_factory(self.factory, self.root, self.summary)
        SUBVOLUMES.clear()
        SUBVOLUMES.add(self.root / ".snapshots")

    def inspect(self):
        return inspection.inspect(self.root, self.set, "edge", self.factory, trust=self.trust)

    def assertFails(self, check, pattern):
        report = self.inspect()
        self.assertEqual(report["checks"][check]["result"], "failed", report["checks"][check])
        self.assertRegex(report["checks"][check]["detail"], pattern)

    def test_a_channel_image_passes_as_a_public_image(self):
        report = self.inspect()
        failed = {name: check for name, check in report["checks"].items() if check["result"] != "passed"}
        self.assertEqual(report["result"], "passed", failed)
        self.assertEqual(report["set_kind"], "channel")
        self.assertEqual(report["database_sha256"], self.summary["database_sha256"])
        self.assertEqual(report["image_target"]["image_profile"], "release")
        self.assertEqual(report["image_target"]["channel_db_sha256"], self.summary["database_sha256"])
        self.assertNotIn("candidate_set", report["image_target"])
        self.assertEqual(report["runtime_sources"], {"omarchy-mac": fixtures.SOURCE, "omarchy-mac-boot": fixtures.SOURCE})
        self.assertNotIn("test image pin", report["checks"]["pacman-config"]["detail"])
        self.assertEqual(report["installed_versions"]["omarchy-dev"], fixtures.CHANNEL_VERSIONS["omarchy"])
        # An edge image admits the edge-only Macs as well.
        self.assertEqual(len(report["supported_models"]), len(fixtures.MODELS))
        self.assertFalse({"lane-channel", "install-receipt"} & set(report["checks"]), "edge inspects as it always has")
        self.assertNotIn("install_receipt", report)

    def test_the_image_target_must_name_the_channel_set_as_a_public_image(self):
        target = self.root / "var/lib/omarchy/image/target"
        for text, pattern in ((fixtures.image_target(self.summary, "test"), "does not record the release profile"),
                              (fixtures.image_target(self.summary).replace(self.summary["database_sha256"], "0" * 64),
                               "records another channel set"),
                              (fixtures.image_target(self.summary) + "candidate_set=apple-test-fixture\n",
                               "names a candidate set")):
            with self.subTest(pattern=pattern):
                target.write_text(text)
                self.assertFails("image-target", pattern)

    def test_a_test_image_pin_fails_a_channel_image(self):
        conf = self.root / "etc/pacman.conf"
        conf.write_bytes(fixtures.test_image_pin.render(conf.read_bytes(), ["omarchy", "omarchy-settings"]))
        self.assertFails("pacman-config", "configuration$")

    def test_the_dev_runtime_must_provide_its_roles(self):
        desc = next((self.root / "var/lib/pacman/local").glob("omarchy-dev-*/desc"))
        desc.write_text(desc.read_text().replace("%PROVIDES%\nomarchy\n", ""))
        self.assertFails("installed-system", "packages-required-present")

    def test_the_factory_must_be_sealed_for_the_channel_set(self):
        fixtures.write(self.factory, "var/lib/omarchy/factory-sealed", "format=2\ncandidate_set=x\ncandidate_source_commit=y\n")
        self.assertFails("factory", "records another channel set")

    def test_an_edge_image_boots_aura_behind_m1n1_auroras_neo_stage1(self):
        report = self.inspect()
        self.assertEqual(report["installed_versions"]["aura"], fixtures.AURA_VERSION)
        self.assertIsNone(report["installed_versions"]["m1n1-aurora"], "the Stage 1 source is never installed")
        self.assertIn("Stage 2 from aura, the MacBook Neo's raw Stage 1 from m1n1-aurora",
                      report["checks"]["boot-loader"]["detail"])
        self.assertIn("m1n1-aurora", report["checks"]["refused-packages"]["detail"])
        self.assertNotIn("aura,", report["checks"]["refused-packages"]["detail"])
        stage2 = fixtures.aura_contents()["usr/lib/asahi-boot/m1n1.bin"]
        self.assertTrue((self.root / "boot/efi/m1n1/boot.bin").read_bytes().startswith(stage2))
        self.assertEqual((self.root / "boot/efi/aurora/stage1-j700.bin").read_bytes(),
                         fixtures.default_contents()["m1n1-aurora"]["usr/share/m1n1-aurora/stage1/m1n1-raw.bin"])

    def test_an_edge_image_with_aura_s_own_stage1_fails(self):
        # Edge new installs keep m1n1-aurora's Stage 1 until aura's is qualified on a Neo.
        (self.root / "boot/efi/aurora/stage1-j700.bin").write_bytes(
            fixtures.aura_contents()["usr/share/aura/stage1/aura-raw.bin"])
        self.assertFails("installed-boot-payloads", "J700 Stage 1 does not match the authenticated m1n1-aurora package")

    def test_an_edge_image_with_m1n1_aurora_installed_fails(self):
        fixtures.local_package(self.root, "m1n1-aurora", fixtures.VERSIONS["m1n1-aurora"], [])
        self.assertFails("refused-packages", "m1n1-aurora")
        self.assertFails("candidate-versions", "m1n1-aurora is installed, but the set carries it only for its raw Stage 1")

    def test_an_edge_image_with_m1n1_aurora_s_stage2_fails(self):
        (self.root / "usr/lib/asahi-boot/m1n1.bin").write_bytes(
            fixtures.default_contents()["m1n1-aurora"]["usr/lib/asahi-boot/m1n1.bin"])
        self.assertFails("installed-boot-payloads", "m1n1.bin is not aura's")

    def test_an_edge_set_must_carry_the_policys_boot_loader(self):
        imported = Path(tempfile.mkdtemp(dir=self.base)) / "set"
        shutil.copytree(self.set, imported)
        imported.chmod(0o755)
        summary = imported / "import.json"
        summary.chmod(0o644)
        value = json.loads(summary.read_text())
        value["boot_loader"] = {"stage2": "aura", "stage1": "aura"}
        summary.write_text(json.dumps(value))
        report = inspection.inspect(self.root, imported, "edge", self.factory, trust=self.trust)
        self.assertEqual(report["checks"]["boot-loader"]["result"], "failed")
        self.assertRegex(report["checks"]["boot-loader"]["detail"], "is not the policy's")


class StableChannelImageInspectionTest(unittest.TestCase):
    """A public image built from the stable channel set for v4.5.0: the clean runtime, the stable
    repositories and mirror, and nothing from edge or rc."""

    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.TemporaryDirectory()
        cls.base = Path(cls.tmp.name)
        cls.candidate = fixtures.Signer(cls.base / "candidate")
        cls.channel = fixtures.Signer(cls.base / "channel", "Omarchy fixture <pkgs@example.invalid>")
        cls.trust = fixtures.channel_trust(cls.base, cls.candidate, cls.channel)
        database, sha256 = fixtures.make_channel(cls.base / "stable", cls.channel, lane="stable")
        channel_set = fixtures.load("channel_set", "builder/channel_set.py")
        cls.set = cls.base / "set"
        cls.summary = channel_set.snapshot(database, sha256, "stable", cls.base / "stable/packages", cls.set, cls.trust,
                                           release_tag=fixtures.STABLE_RELEASE)
        cls.good = cls.base / "good"
        fixtures.make_root(cls.good, cls.set, "e1b0e5e9b", lane="stable")

    @classmethod
    def tearDownClass(cls):
        for signer in (cls.candidate, cls.channel):
            signer.close()
        for path in cls.base.rglob("*"):
            if path.is_dir() and not path.is_symlink():
                path.chmod(0o700)
        cls.tmp.cleanup()

    def setUp(self):
        work = Path(tempfile.mkdtemp(dir=self.base))
        self.root = work / "root"
        shutil.copytree(self.good, self.root, symlinks=True)
        self.factory = work / "factory"
        fixtures.make_factory(self.factory, self.root, self.summary)
        SUBVOLUMES.clear()
        SUBVOLUMES.add(self.root / ".snapshots")

    def inspect(self):
        return inspection.inspect(self.root, self.set, "stable", self.factory, trust=self.trust)

    def test_a_stable_image_passes_with_its_receipt(self):
        report = self.inspect()
        failed = {name: check for name, check in report["checks"].items() if check["result"] != "passed"}
        self.assertEqual(report["result"], "passed", failed)
        self.assertEqual(report["channel"], "stable")
        self.assertEqual(report["installed_versions"]["omarchy"], "4.5.0-1")
        receipt = report["install_receipt"]
        self.assertEqual((receipt["release_tag"], receipt["lane"], receipt["catalog_channel"], receipt["omarchy_image_ref"]),
                         ("v4.5.0", "stable", "stable", "v4.5.0"))
        self.assertEqual(receipt["image"], f"omarchy-mac-4.5.0-r1-2026.09.28-{fixtures.PACKAGE_SET_SHA256[:12]}")

    def test_a_receipt_with_an_rc_lane_name_is_refused_on_the_stable_lane(self):
        path = self.root / "var/lib/omarchy/install-receipt"
        path.write_text(path.read_text().replace("image=omarchy-mac-4.5.0-r1-", "image=omarchy-mac-4.5.0-rc-r1-"))
        report = self.inspect()
        self.assertEqual(report["result"], "failed")
        self.assertIn("names another image", report["checks"]["install-receipt"]["detail"])

    def test_another_lanes_or_rolling_mirror_is_refused(self):
        for server in ("https://arm-rc-mirror.omarchy.org/$arch/$repo", "https://ca.us.mirror.archlinuxarm.org/$arch/$repo"):
            with self.subTest(server):
                (self.root / "etc/pacman.d/mirrorlist").write_text(f"Server = {server}\n")
                report = self.inspect()
                self.assertEqual(report["checks"]["lane-channel"]["result"], "failed", report["checks"]["lane-channel"])
                self.assertIn("is not the stable Arch Linux ARM mirror", report["checks"]["lane-channel"]["detail"])

    def test_stable_boots_aura_behind_m1n1_auroras_neo_stage1(self):
        report = self.inspect()
        self.assertEqual(report["installed_versions"]["aura"], fixtures.AURA_VERSION)
        self.assertIsNone(report["installed_versions"]["m1n1-aurora"])
        self.assertIn("Stage 2 from aura, the MacBook Neo's raw Stage 1 from m1n1-aurora",
                      report["checks"]["boot-loader"]["detail"])


class RcChannelImageInspectionTest(unittest.TestCase):
    """A public image built from an rc channel set for v4.5.0-rc2: the clean runtime, the rc
    repositories and nothing from edge, and the install receipt that names the release."""

    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.TemporaryDirectory()
        cls.base = Path(cls.tmp.name)
        cls.candidate = fixtures.Signer(cls.base / "candidate")
        cls.channel = fixtures.Signer(cls.base / "channel", "Omarchy fixture <pkgs@example.invalid>")
        cls.trust = fixtures.channel_trust(cls.base, cls.candidate, cls.channel)
        database, sha256 = fixtures.make_channel(cls.base / "rc", cls.channel, lane="rc")
        channel_set = fixtures.load("channel_set", "builder/channel_set.py")
        cls.set = cls.base / "set"
        cls.summary = channel_set.snapshot(database, sha256, "rc", cls.base / "rc/packages", cls.set, cls.trust,
                                           release_tag=fixtures.RC_RELEASE)
        cls.good = cls.base / "good"
        fixtures.make_root(cls.good, cls.set, "e1b0e5e9b", lane="rc")

    @classmethod
    def tearDownClass(cls):
        for signer in (cls.candidate, cls.channel):
            signer.close()
        for path in cls.base.rglob("*"):
            if path.is_dir() and not path.is_symlink():
                path.chmod(0o700)
        cls.tmp.cleanup()

    def setUp(self):
        work = Path(tempfile.mkdtemp(dir=self.base))
        self.root = work / "root"
        shutil.copytree(self.good, self.root, symlinks=True)
        self.factory = work / "factory"
        fixtures.make_factory(self.factory, self.root, self.summary)
        SUBVOLUMES.clear()
        SUBVOLUMES.add(self.root / ".snapshots")

    def inspect(self):
        return inspection.inspect(self.root, self.set, "rc", self.factory, trust=self.trust)

    def assertFails(self, check, pattern):
        report = self.inspect()
        self.assertEqual(report["checks"][check]["result"], "failed", report["checks"][check])
        self.assertRegex(report["checks"][check]["detail"], pattern)

    def receipt(self, **changes):
        text = fixtures.install_receipt()
        for key, value in changes.items():
            text = "".join(f"{key}={value}\n" if line.startswith(f"{key}=") else f"{line}\n"
                           for line in text.splitlines())
        for root in (self.root, self.factory):
            fixtures.write(root, "var/lib/omarchy/install-receipt", text)

    def test_an_rc_image_passes_with_its_receipt(self):
        report = self.inspect()
        failed = {name: check for name, check in report["checks"].items() if check["result"] != "passed"}
        self.assertEqual(report["result"], "passed", failed)
        self.assertEqual(report["channel"], "rc")
        self.assertEqual(report["installed_versions"]["omarchy"], "4.5.0rc2-1")
        self.assertNotIn("omarchy-dev", report["installed_versions"])
        receipt = report["install_receipt"]
        self.assertEqual((receipt["release_tag"], receipt["mac_revision"], receipt["lane"], receipt["catalog_channel"]),
                         ("v4.5.0-rc2", "1", "rc", "rc"))
        self.assertEqual((receipt["omarchy_mirror"], receipt["omarchy_runtime_package"],
                          receipt["omarchy_settings_package"], receipt["omarchy_image_ref"]),
                         ("rc", "omarchy", "omarchy-settings", "v4.5.0-rc2"))
        self.assertEqual(receipt["image"], f"omarchy-mac-4.5.0-rc2-r1-2026.09.28-{fixtures.PACKAGE_SET_SHA256[:12]}")
        self.assertIn("rc", report["checks"]["lane-channel"]["detail"])

    def test_the_receipt_is_required_and_root_owned(self):
        (self.root / "var/lib/omarchy/install-receipt").unlink()
        self.assertFails("install-receipt", "carries no install receipt")
        self.receipt()
        (self.root / "var/lib/omarchy/install-receipt").chmod(0o666)
        self.assertFails("install-receipt", "is not mode 644")

    def test_the_receipt_must_name_this_lane_its_contract_and_its_build(self):
        for changes, pattern in (({"lane": "edge"}, "is not for the rc lane"),
                                 ({"catalog_channel": "stable"}, "is not for the rc lane"),
                                 ({"release_tag": "v4.5.0-rc3"}, "does not name the rc lane's install contract"),
                                 ({"release_tag": "v4.5"}, "v4.5 is not an rc release tag"),
                                 ({"omarchy_runtime_package": "omarchy-dev"}, "does not name the rc lane's install contract"),
                                 ({"omarchy_image_ref": "rc"}, "does not name the rc lane's install contract"),
                                 ({"mac_revision": "0"}, "names no Mac revision"),
                                 ({"package_set_sha256": "0" * 64}, "package_set_sha256 is not the image target's"),
                                 ({"image": "omarchy-mac-4.5.0-rc2-r2-2026.09.28-" + fixtures.PACKAGE_SET_SHA256[:12]},
                                  "names another image"),
                                 ({"format": "2"}, "is not format 1")):
            with self.subTest(changes=changes):
                self.receipt(**changes)
                self.assertFails("install-receipt", pattern)
        self.receipt()
        fixtures.write(self.root, "var/lib/omarchy/install-receipt", fixtures.install_receipt() + "extra=1\n")
        self.assertFails("install-receipt", "is not format 1")

    def test_a_final_tag_on_the_rc_lane_names_its_image_with_a_bare_rc(self):
        final = {"release_tag": "v4.5.0", "omarchy_image_ref": "v4.5.0"}
        self.receipt(**final, image="omarchy-mac-4.5.0-rc-r1-2026.09.28-" + fixtures.PACKAGE_SET_SHA256[:12])
        self.assertEqual(self.inspect()["checks"]["install-receipt"]["result"], "passed")
        self.receipt(**final, image="omarchy-mac-4.5.0-r1-2026.09.28-" + fixtures.PACKAGE_SET_SHA256[:12])
        self.assertFails("install-receipt", "names another image")

    def test_the_factory_keeps_the_images_receipt(self):
        fixtures.write(self.factory, "var/lib/omarchy/install-receipt", fixtures.install_receipt(revision="2"))
        self.assertFails("install-receipt", "@factory's install receipt is not the image's")

    def test_nothing_comes_from_edge(self):
        for path in (self.root / "etc/pacman.conf",
                     self.root / "usr/share/omarchy/default/pacman/aarch64-apple/pacman-rc.conf"):
            path.write_text(path.read_text().replace("pkgs.omarchy.org/rc/", "pkgs.omarchy.org/edge/"))
        self.assertFails("lane-channel", "/etc/pacman.conf names edge: https://pkgs.omarchy.org/edge/")

    def test_an_edge_mirror_is_refused(self):
        for path in (self.root / "etc/pacman.d/mirrorlist",
                     self.root / "usr/share/omarchy/default/pacman/aarch64-apple/mirrorlist-rc"):
            path.write_text("Server = https://arm-mirror.omarchy.org/$arch/$repo\n")
        self.assertFails("lane-channel", "/etc/pacman.d/mirrorlist names edge")

    def test_the_runtime_must_ship_the_apple_rc_configuration(self):
        # Like omarchy-settings 4.5.0rc2: Apple templates for edge only, the plain aarch64 ones for rc.
        apple = self.root / "usr/share/omarchy/default/pacman/aarch64-apple"
        (apple / "pacman-rc.conf").unlink()
        (apple / "mirrorlist-rc").unlink()
        self.assertFails("lane-channel", "the runtime ships no Apple rc pacman configuration")

    def test_edges_runtime_installed_on_rc_is_refused(self):
        fixtures.local_package(self.root, "omarchy-dev", "4.0.0.r7195.g3ac4365-1", [], ("omarchy",))
        self.assertFails("lane-channel", "the rc image installs edge's omarchy-dev")
        self.assertFails("installed-system", "packages-no-legacy")

    def test_rc_boots_aura_behind_m1n1_auroras_neo_stage1(self):
        report = self.inspect()
        self.assertEqual(report["installed_versions"]["aura"], fixtures.AURA_VERSION)
        self.assertIsNone(report["installed_versions"]["m1n1-aurora"])
        self.assertIn("Stage 2 from aura, the MacBook Neo's raw Stage 1 from m1n1-aurora",
                      report["checks"]["boot-loader"]["detail"])

    def test_retired_asahi_alarm_is_stripped_only_when_omarchy_mac_carries_the_drop_helper(self):
        # Without usr/bin/omarchy-mac-drop-asahi-alarm in the set's omarchy-mac, a template
        # still naming [asahi-alarm] cannot pass with [asahi-alarm] stripped from /etc/pacman.conf.
        template = self.root / "usr/share/omarchy/default/pacman/aarch64-apple/pacman-rc.conf"
        clean = template.read_text()
        with_asahi = clean.replace(
            "[core]\n",
            "[asahi-alarm]\nServer = https://github.com/asahi-alarm/asahi-alarm/releases/download/aarch64\n\n[core]\n",
        )
        template.write_text(with_asahi)
        self.assertFails("pacman-config", "aarch64-apple rc configuration$")

        # Even planting an untracked helper file in the root is refused unless omarchy-mac's
        # authenticated archive carries it.
        fixtures.write(self.root, "usr/bin/omarchy-mac-drop-asahi-alarm", "#!/bin/bash\n", 0o755)
        self.assertFails("pacman-config", "aarch64-apple rc configuration$")

        # With omarchy-mac carrying an executable usr/bin/omarchy-mac-drop-asahi-alarm,
        # /etc/pacman.conf must match the 4.6.0-rc2 template with [asahi-alarm] stripped.
        work = Path(tempfile.mkdtemp(dir=self.base))
        contents = fixtures.channel_contents()
        contents["omarchy-mac"]["usr/bin/omarchy-mac-drop-asahi-alarm"] = b"#!/bin/bash\n"
        contents["omarchy-settings"]["usr/share/omarchy/default/pacman/aarch64-apple/pacman-rc.conf"] = (
            with_asahi.encode()
        )
        versions = {
            "omarchy": "4.6.0rc2-1",
            "omarchy-settings": "4.6.0rc2-1",
            "linux-aurora": "7.3.0.aurora2-2",
            "linux-aurora-headers": "7.3.0.aurora2-2",
        }
        database, sha256 = fixtures.make_channel(work / "rc", self.channel, lane="rc",
                                                 versions=versions, contents=contents)
        channel_set = fixtures.load("channel_set", "builder/channel_set.py")
        drop_set = work / "set"
        drop_summary = channel_set.snapshot(database, sha256, "rc", work / "rc/packages", drop_set, self.trust,
                                            release_tag="v4.6.0-rc2")
        drop_root = work / "root"
        fixtures.make_root(drop_root, drop_set, "e1b0e5e9b", lane="rc")
        fixtures.write(drop_root, "var/lib/omarchy/install-receipt", fixtures.install_receipt("rc", "v4.6.0-rc2"))
        # Restore the template extracted from the signed omarchy-settings archive (make_root overwrites it).
        archive_template = (
            fixtures.subprocess.check_output(
                ["bsdtar", "-xOf", str(drop_set / next(p["filename"] for p in drop_summary["packages"]
                                                       if p["name"] == "omarchy-settings")),
                 "usr/share/omarchy/default/pacman/aarch64-apple/pacman-rc.conf"]
            )
        )
        (drop_root / "usr/share/omarchy/default/pacman/aarch64-apple/pacman-rc.conf").write_bytes(archive_template)
        drop_factory = work / "factory"
        fixtures.make_factory(drop_factory, drop_root, drop_summary)
        SUBVOLUMES.add(drop_root / ".snapshots")
        report = inspection.inspect(drop_root, drop_set, "rc", drop_factory, trust=self.trust)
        self.assertEqual(report["checks"]["pacman-config"]["result"], "passed", report["checks"]["pacman-config"])
        self.assertIn("retired [asahi-alarm] stripped", report["checks"]["pacman-config"]["detail"])
        self.assertEqual(report["result"], "passed",
                         {k: v for k, v in report["checks"].items() if v["result"] != "passed"})
        # A non-executable helper in the root does not qualify to strip [asahi-alarm].
        (drop_root / "usr/bin/omarchy-mac-drop-asahi-alarm").chmod(0o644)
        nonexec = inspection.inspect(drop_root, drop_set, "rc", drop_factory, trust=self.trust)
        self.assertEqual(nonexec["checks"]["pacman-config"]["result"], "failed")
        (drop_root / "usr/bin/omarchy-mac-drop-asahi-alarm").chmod(0o755)
        # Leaving [asahi-alarm] unstripped in /etc/pacman.conf fails both pacman-config and installed-system.
        (drop_root / "etc/pacman.conf").write_text(with_asahi)
        bad = inspection.inspect(drop_root, drop_set, "rc", drop_factory, trust=self.trust)
        self.assertEqual(bad["checks"]["pacman-config"]["result"], "failed")
        self.assertIn("without retired [asahi-alarm]", bad["checks"]["pacman-config"]["detail"])
        self.assertEqual(bad["checks"]["installed-system"]["result"], "failed")


if __name__ == "__main__":
    unittest.main()
