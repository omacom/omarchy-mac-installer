#!/usr/bin/env python3
"""Inspection of the image target manifest, factory, first-boot contract and pacman configuration."""
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import inspection_support  # noqa: E402
from inspection_support import inspection, fixtures  # noqa: E402


class ImageTargetInspectionTest(inspection_support.InspectionCase):
    """The image's target record, factory and pacman configuration."""

    def test_image_target_manifest(self):
        good = fixtures.image_target(self.summary)
        for name, change, pattern in (
            ("missing", lambda p: p.unlink(), "missing"),
            ("another platform", lambda p: p.write_text(good.replace("apple-silicon", "qualcomm")), "apple-silicon"),
            ("writable", lambda p: p.chmod(0o666), "mode"),
            ("an older image's two lines", lambda p: p.write_text("format=1\nplatform=apple-silicon\n"),
             "does not record candidate_set, candidate_source_commit, builder_commit, builder_tree_clean, image_profile$"),
            ("a package set digest without a build time", lambda p: p.write_text(good.replace(f"built={fixtures.BUILT}\n", "")),
             "does not record built$"),
            ("a build time without a package set digest", lambda p: p.write_text(
                good.replace(f"package_set_sha256={fixtures.PACKAGE_SET_SHA256}\n", "")),
             "does not record package_set_sha256$"),
            ("a short package set digest", lambda p: p.write_text(
                good.replace(fixtures.PACKAGE_SET_SHA256, fixtures.PACKAGE_SET_SHA256[:12])), "package set digest"),
            ("an uppercase package set digest", lambda p: p.write_text(
                good.replace(fixtures.PACKAGE_SET_SHA256, "A" * 64)), "package set digest"),
            ("a local build time", lambda p: p.write_text(
                good.replace(fixtures.BUILT, "2026-09-28T13:04:05+10:00")), "UTC build time"),
            ("a build time without seconds", lambda p: p.write_text(
                good.replace(fixtures.BUILT, "2026-09-28T03:04Z")), "UTC build time"),
            ("an impossible build time", lambda p: p.write_text(
                good.replace(fixtures.BUILT, "2026-13-40T25:04:05Z")), "UTC build time"),
            ("a build time with a carriage return", lambda p: p.write_text(
                good.replace(fixtures.BUILT, fixtures.BUILT + "\r")), "UTC build time"),
            ("an empty build time", lambda p: p.write_text(good.replace(fixtures.BUILT, "")), "UTC build time"),
            ("a candidate set name with a space", lambda p: p.write_text(
                good.replace(f"candidate_set={self.summary['set']}", f"candidate_set={self.summary['set']} x")),
             "another candidate set"),
            ("another set", lambda p: p.write_text(good.replace(self.summary["set"], "apple-test-other")),
             "another candidate set"),
            ("another source commit", lambda p: p.write_text(
                good.replace(self.summary["source_commit"], "b" * 40)), "another candidate set"),
            ("no builder commit", lambda p: p.write_text(good.replace("c" * 40, "unknown")), "builder commit"),
            ("an unknown tree state", lambda p: p.write_text(good.replace("clean=true", "clean=yes")), "clean"),
            ("the lab profile", lambda p: p.write_text(good.replace("=test", "=lab")), "test profile"),
            ("a field twice", lambda p: p.write_text(good + "image_profile=test\n"), "twice"),
            ("a line without a value", lambda p: p.write_text(good + "stray\n"), "malformed"),
        ):
            with self.subTest(name):
                self.setUp()
                change(self.root / "var/lib/omarchy/image/target")
                self.assertFails("image-target", pattern)

    def test_image_target_records_the_images_provenance(self):
        report = self.inspect()
        self.assertEqual(report["checks"]["image-target"]["result"], "passed")
        self.assertEqual(report["image_target"], {
            "candidate_set": self.summary["set"], "candidate_source_commit": self.summary["source_commit"],
            "builder_commit": "c" * 40, "builder_tree_clean": "true", "image_profile": "test",
            "package_set_sha256": fixtures.PACKAGE_SET_SHA256, "built": fixtures.BUILT})
        self.assertIn(f"package set {fixtures.PACKAGE_SET_SHA256[:12]}, built {fixtures.BUILT}",
                      report["checks"]["image-target"]["detail"])

    def test_an_image_built_before_the_build_identity_passes(self):
        legacy = fixtures.image_target(self.summary).split("package_set_sha256=")[0]
        for tree in (self.root, self.factory):
            (tree / "var/lib/omarchy/image/target").write_text(legacy)
        report = self.inspect()
        self.assertEqual(report["checks"]["image-target"]["result"], "passed", report["checks"]["image-target"])
        self.assertEqual(report["checks"]["factory"]["result"], "passed", report["checks"]["factory"])
        self.assertIn("built before images recorded their build identity", report["checks"]["image-target"]["detail"])
        self.assertNotIn("package_set_sha256", report["image_target"])
        self.assertNotIn("built", report["image_target"])

    def test_image_target_keeps_the_runtimes_reading_rules(self):
        target = self.root / "var/lib/omarchy/image/target"
        target.write_text("# comment\n" + target.read_text() + "later_key=ignored\n")
        (self.factory / "var/lib/omarchy/image/target").write_bytes(target.read_bytes())
        self.assertEqual(self.inspect()["checks"]["image-target"]["result"], "passed")

    def test_image_target_profile_follows_the_build(self):
        target = self.root / "var/lib/omarchy/image/target"
        target.write_text(target.read_text().replace("=test", "=lab"))
        (self.factory / "var/lib/omarchy/image/target").write_bytes(target.read_bytes())
        report = inspection.inspect(self.root, self.candidates, "edge", self.factory, trust=self.signer.trust,
                                    profile="lab")
        self.assertEqual(report["checks"]["image-target"]["result"], "passed", report["checks"]["image-target"])
        release = dict(self.summary, candidate_only=False)
        self.assertEqual(inspection.image_profile("release", type("C", (), {"summary": release})()), "release")

    def test_factory(self):
        for name, change in (
            ("fresh-image state", lambda f: fixtures.write(f, "var/lib/omarchy/mac-first-boot/pending", b"")),
            ("owner state", lambda f: fixtures.write(f, "var/lib/omarchy/provisioning/pending", b"")),
            ("another set", lambda f: fixtures.write(f, "var/lib/omarchy/factory-sealed", "format=2\ncandidate_set=x\n")),
            ("no image target", lambda f: (f / "var/lib/omarchy/image/target").unlink()),
            ("another image target", lambda f: fixtures.write(f, "var/lib/omarchy/image/target",
                                                              fixtures.image_target(self.summary, "lab"))),
            ("another build's identity", lambda f: fixtures.write(f, "var/lib/omarchy/image/target",
                fixtures.image_target(self.summary).replace(fixtures.BUILT, "2026-09-29T00:00:00Z"))),
            ("no build identity", lambda f: fixtures.write(f, "var/lib/omarchy/image/target",
                fixtures.image_target(self.summary).split("package_set_sha256=")[0])),
            ("a keyring", lambda f: (f / "etc/pacman.d/gnupg").mkdir(parents=True)),
        ):
            with self.subTest(name):
                self.setUp()
                change(self.factory)
                self.assertFails("factory", "@factory")

    def test_first_boot_contract(self):
        for rel, change, pattern in (
            ("var/lib/omarchy/mac-first-boot/deferred-steps", lambda p: p.write_text("install/hardware/all.sh\n"),
             "contract"),
            ("var/lib/omarchy/mac-first-boot/pending", lambda p: p.unlink(), "first boot"),
            ("var/lib/omarchy/limine.enabled", lambda p: p.unlink(), "Limine gate"),
            ("var/lib/omarchy/image/deferred-steps", lambda p: p.write_text("install/hardware/apple/audio.sh\n"),
             "never runs"),
        ):
            with self.subTest(rel):
                self.setUp()
                change(self.root / rel)
                self.assertFails("first-boot", pattern)

    def test_first_boot_never_adds_the_unsigned_repository(self):
        fixtures.write(self.root, "var/lib/omarchy/image/deferred-steps",
                       "install/hardware/vulkan.sh\ninstall/hardware/apple/pacman.sh\ninstall/hardware/apple/audio.sh\n")
        fixtures.write(self.root, "usr/bin/omarchy-provision-hardware", "#!/bin/bash\n", 0o755)
        (self.root / "etc/systemd/system/multi-user.target.wants/omarchy-provision-hardware.service").symlink_to(
            "/etc/systemd/system/omarchy-provision-hardware.service")
        self.assertFails("first-boot", "unsigned \\[omarchy-aarch64\\]")
        fixtures.write(self.root, "var/lib/omarchy/image/deferred-steps",
                       "install/hardware/vulkan.sh\ninstall/hardware/apple/audio.sh\n")
        report = self.inspect()
        self.assertEqual(report["checks"]["first-boot"]["result"], "passed", report["checks"]["first-boot"])

    def test_installed_pacman_config_trusts_no_unsigned_repository(self):
        conf = self.root / "etc/pacman.conf"
        good = conf.read_text()
        for name, extra, check in (
                ("fork repository", "\n[omarchy-aarch64]\nServer = https://github.com/omarchy-mac/"
                 "omarchy-pkgs-aarch64/releases/download/edge\n", "pacman-no-fork-or-build-repositories"),
                ("TrustAll", "\n[extra-trust]\nSigLevel = Optional TrustAll\nServer = https://example.invalid\n",
                 "pacman-no-trust-all")):
            with self.subTest(name):
                conf.write_text(good + extra)
                report = self.assertFails("installed-system", check)
                self.assertEqual(report["installed_system"][check]["result"], "failed")
        conf.write_text(good + "\n# SigLevel = Optional TrustAll\n")
        report = self.inspect()
        self.assertEqual(report["installed_system"]["pacman-no-trust-all"]["result"], "passed",
                         report["installed_system"]["pacman-no-trust-all"])

    def test_pacman_config_is_the_runtimes(self):
        (self.root / "etc/pacman.conf").write_text("[omarchy-candidates]\nServer = file:///work/repos\n")
        self.assertFails("pacman-config", "pacman.conf")

    def test_pacman_config_follows_the_runtimes_apple_silicon_template(self):
        templates = self.root / "usr/share/omarchy/default/pacman"
        apple = "[options]\nArchitecture = auto\n\n[omarchy]\nServer = https://pkgs.omarchy.org/edge/$arch\n"
        apple += "".join(f"\n[{r}]\nInclude = /etc/pacman.d/mirrorlist\n" for r in ("core", "extra", "alarm", "aur"))
        (templates / "apple-silicon").mkdir()
        (templates / "apple-silicon/pacman-edge.conf").write_text(apple)
        self.assertFails("pacman-config", "apple-silicon edge configuration")
        pinned = fixtures.test_image_pin.pinned(self.summary)
        (self.root / "etc/pacman.conf").write_bytes(fixtures.test_image_pin.render(apple.encode(), pinned))
        report = self.inspect()
        self.assertEqual(report["checks"]["pacman-config"]["result"], "passed", report["checks"]["pacman-config"])
        self.assertIn("apple-silicon edge pacman.conf", report["checks"]["pacman-config"]["detail"])

    def test_pacman_config_prefers_omarchy_macs_template(self):
        runtime = self.root / "usr/share/omarchy/default/pacman"
        apple = "[options]\nArchitecture = auto\n\n[omarchy]\nServer = https://pkgs.omarchy.org/edge/$arch\n"
        apple += "".join(f"\n[{r}]\nInclude = /etc/pacman.d/mirrorlist\n" for r in ("core", "extra", "alarm", "aur"))
        (runtime / "apple-silicon").mkdir()
        (runtime / "apple-silicon/pacman-edge.conf").write_text(apple)
        package = self.root / "usr/share/omarchy-mac/pacman"
        package.mkdir(parents=True)
        (package / "pacman-edge.conf").write_text(apple + "\n# omarchy-mac\n")
        pinned = fixtures.test_image_pin.pinned(self.summary)
        (self.root / "etc/pacman.conf").write_bytes(fixtures.test_image_pin.render(apple.encode(), pinned))
        self.assertFails("pacman-config", "omarchy-mac's apple-silicon edge configuration")
        (self.root / "etc/pacman.conf").write_bytes(fixtures.test_image_pin.render((apple + "\n# omarchy-mac\n").encode(), pinned))
        report = self.inspect()
        self.assertEqual(report["checks"]["pacman-config"]["result"], "passed", report["checks"]["pacman-config"])
        self.assertIn("omarchy-mac's apple-silicon edge pacman.conf", report["checks"]["pacman-config"]["detail"])

    def test_pacman_config_follows_the_runtimes_aarch64_apple_templates(self):
        runtime = self.root / "usr/share/omarchy/default/pacman"
        apple = "[options]\nArchitecture = auto\n\n[omarchy]\nServer = https://pkgs.omarchy.org/edge/$arch\n"
        apple += "".join(f"\n[{r}]\nInclude = /etc/pacman.d/mirrorlist\n" for r in ("core", "extra", "alarm", "aur"))
        for directory in (runtime / "apple-silicon", self.root / "usr/share/omarchy-mac/pacman"):
            directory.mkdir(parents=True)
            (directory / "pacman-edge.conf").write_text(apple + f"\n# {directory.name}\n")
        (runtime / "aarch64-apple").mkdir()
        (runtime / "aarch64-apple/pacman-edge.conf").write_text(apple)
        (runtime / "aarch64-apple/mirrorlist-edge").write_text("Server = https://arm-mirror.omarchy.org/$arch/$repo\n")
        pinned = fixtures.test_image_pin.pinned(self.summary)
        self.assertFails("pacman-config", "is not the runtime's aarch64-apple edge configuration")
        (self.root / "etc/pacman.conf").write_bytes(fixtures.test_image_pin.render(apple.encode(), pinned))
        self.assertFails("pacman-config", "mirrorlist is not the runtime's aarch64-apple edge mirror list")
        (self.root / "etc/pacman.d/mirrorlist").write_text("Server = https://arm-mirror.omarchy.org/$arch/$repo\n")
        report = self.inspect()
        self.assertEqual(report["checks"]["pacman-config"]["result"], "passed", report["checks"]["pacman-config"])
        self.assertIn("the runtime's aarch64-apple edge pacman.conf and the runtime's aarch64-apple mirror list",
                      report["checks"]["pacman-config"]["detail"])
        # Without a mirror list of its own, the aarch64-apple template takes the aarch64 one.
        (runtime / "aarch64-apple/mirrorlist-edge").unlink()
        self.assertFails("pacman-config", "mirrorlist is not the runtime's aarch64 edge mirror list")
        (self.root / "etc/pacman.d/mirrorlist").write_bytes((runtime / "aarch64/mirrorlist-edge").read_bytes())
        report = self.inspect()
        self.assertEqual(report["checks"]["pacman-config"]["result"], "passed", report["checks"]["pacman-config"])

    def test_pacman_config_needs_a_template(self):
        (self.root / "usr/share/omarchy/default/pacman/aarch64/pacman-edge.conf").unlink()
        self.assertFails("pacman-config", "the image ships no Apple Silicon pacman configuration for edge")

    def test_pacman_config_takes_a_single_aarch64_mirror_list(self):
        runtime = self.root / "usr/share/omarchy/default/pacman"
        mirrors = (runtime / "aarch64/mirrorlist-edge").read_text()
        (runtime / "aarch64/mirrorlist-edge").unlink()
        (runtime / "mirrorlist-aarch64").write_text(mirrors + "# one list for every channel\n")
        self.assertFails("pacman-config", "aarch64 edge mirror list")
        (self.root / "etc/pacman.d/mirrorlist").write_text(mirrors + "# one list for every channel\n")
        report = self.inspect()
        self.assertEqual(report["checks"]["pacman-config"]["result"], "passed", report["checks"]["pacman-config"])
        # With both layouts, the channel's own list wins, as build-mac-image writes it.
        (runtime / "aarch64/mirrorlist-edge").write_text(mirrors)
        self.assertFails("pacman-config", "aarch64 edge mirror list")
        (self.root / "etc/pacman.d/mirrorlist").write_text(mirrors)
        report = self.inspect()
        self.assertEqual(report["checks"]["pacman-config"]["result"], "passed", report["checks"]["pacman-config"])

    def test_test_image_keeps_the_sets_runtime(self):
        conf = (self.root / "etc/pacman.conf").read_text()
        self.assertIn("[options]\n" + fixtures.test_image_pin.MARK + "\n", conf)
        self.assertIn("\nIgnorePkg = omarchy omarchy-mac omarchy-mac-boot omarchy-settings\n", conf)
        self.assertRegex(self.inspect()["checks"]["pacman-config"]["detail"], "IgnorePkg = omarchy ")
        template = self.root / "usr/share/omarchy/default/pacman/aarch64/pacman-edge.conf"
        for name, text in (("unpinned", template.read_text()),
                           ("another pin", conf.replace("IgnorePkg = omarchy ", "IgnorePkg = "))):
            with self.subTest(name):
                (self.root / "etc/pacman.conf").write_text(text)
                self.assertFails("pacman-config", "with the test image's pin")


if __name__ == "__main__":
    unittest.main()
