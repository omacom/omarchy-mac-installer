#!/usr/bin/env python3
"""Inspection of the installed system: snapshots, audio, first-boot and Apple packages, versions."""
import shutil
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import inspection_support  # noqa: E402
from inspection_support import fixtures, SUBVOLUMES, real_is_subvolume  # noqa: E402


class SystemInspectionTest(inspection_support.InspectionCase):
    """The installed system carries what the set and the runtime require."""

    def test_snapshots(self):
        snapshots = lambda: self.root / ".snapshots"
        cases = (
            ("flattened by the image copy", lambda: SUBVOLUMES.clear(), "plain directory"),
            ("carrying the build's snapshots", lambda: (snapshots() / "1/snapshot").mkdir(parents=True),
             "taken during the build"),
            ("without snapper's configuration", lambda: (self.root / "etc/snapper/configs/root").unlink(),
             "no snapper root configuration"),
            ("a file", lambda: (snapshots().rmdir(), snapshots().write_text("")), "not a directory"),
            ("missing, with nothing to create it", lambda: snapshots().rmdir(), "no deferred hardware step"),
        )
        for name, change, pattern in cases:
            with self.subTest(name):
                self.setUp()
                change()
                self.assertFails("snapshots", pattern)

    def test_snapshots_created_on_first_boot(self):
        (self.root / ".snapshots").rmdir()
        fixtures.write(self.root, "var/lib/omarchy/image/deferred-steps", "install/hardware/apple/snapshots-subvolume.sh\n")
        fixtures.write(self.root, "usr/bin/omarchy-provision-hardware", "#!/bin/bash\n", 0o755)
        (self.root / "etc/systemd/system/multi-user.target.wants/omarchy-provision-hardware.service").symlink_to(
            "/etc/systemd/system/omarchy-provision-hardware.service")
        report = self.inspect()
        self.assertEqual(report["checks"]["snapshots"]["result"], "passed", report["checks"]["snapshots"])
        self.assertIn("snapshots-subvolume.sh", report["checks"]["snapshots"]["detail"])

    def test_a_plain_directory_is_not_a_subvolume(self):
        self.assertFalse(real_is_subvolume(self.root / ".snapshots"))
        self.assertFalse(real_is_subvolume(self.root / "etc"))

    def test_audio_stack_missing(self):
        # The image fills each role with its Aurora replacement.
        for name, package in (("alsa-ucm-conf-asahi", "alsa-ucm-conf-aurora"), ("asahi-audio", "aurora-audio")):
            with self.subTest(name):
                self.setUp()
                shutil.rmtree(next((self.root / "var/lib/pacman/local").glob(f"{package}-*")))
                report = self.assertFails("installed-system", "packages-required-present")
                self.assertIn(name, report["installed_system"]["packages-required-present"]["detail"])

    def test_first_boot_packages_missing(self):
        # The image fills each role with its Aurora replacement.
        for name, package in (("vulkan-asahi", "vulkan-aurora"), ("asahi-bless", "aurora-bless")):
            with self.subTest(name):
                self.setUp()
                shutil.rmtree(next((self.root / "var/lib/pacman/local").glob(f"{package}-*")))
                report = self.assertFails("installed-system", "packages-required-present")
                self.assertIn(name, report["installed_system"]["packages-required-present"]["detail"])

    def test_bluetooth_enabled_by_a_deferred_hardware_step(self):
        (self.root / "etc/systemd/system/dbus-org.bluez.service").unlink()
        report = self.assertFails("installed-system", "unit-enabled-bluetooth")
        queue = self.root / "var/lib/omarchy/image/deferred-steps"
        queue.write_text("install/hardware/apple/audio.sh\ninstall/hardware/bluetooth.sh\n")
        report = self.inspect()
        self.assertEqual(report["checks"]["installed-system"]["result"], "passed", report["checks"]["installed-system"])
        self.assertIn("deferred install/hardware/bluetooth.sh",
                      report["installed_system"]["unit-enabled-bluetooth"]["detail"])

    def test_apple_package_list_by_either_name(self):
        install = self.root / "usr/share/omarchy/install"
        report = self.inspect()
        self.assertEqual(report["checks"]["apple-packages"]["result"], "passed", report["checks"]["apple-packages"])
        self.assertEqual(report["apple_package_list"], "omarchy-apple-silicon.packages")
        # omarchy-mac's compatibility link beside upstream's name.
        (install / "omarchy-apple.packages").symlink_to("omarchy-apple-silicon.packages")
        self.assertEqual(self.inspect()["apple_package_list"], "omarchy-apple-silicon.packages")
        # An older runtime's name alone.
        (install / "omarchy-apple.packages").unlink()
        (install / "omarchy-apple-silicon.packages").rename(install / "omarchy-apple.packages")
        report = self.inspect()
        self.assertEqual(report["checks"]["apple-packages"]["result"], "passed", report["checks"]["apple-packages"])
        self.assertEqual(report["apple_package_list"], "omarchy-apple.packages")
        self.assertIn("omarchy-apple.packages", report["checks"]["apple-packages"]["detail"])
        # The platform's name (omacom/omarchy e1b0e5e9b) alone.
        (install / "omarchy-apple.packages").rename(install / "omarchy-aarch64-apple.packages")
        report = self.inspect()
        self.assertEqual(report["checks"]["apple-packages"]["result"], "passed", report["checks"]["apple-packages"])
        self.assertEqual(report["apple_package_list"], "omarchy-aarch64-apple.packages")
        # A link by the platform's name is passed over for the list it names.
        (install / "omarchy-aarch64-apple.packages").rename(install / "omarchy-apple-silicon.packages")
        (install / "omarchy-aarch64-apple.packages").symlink_to("omarchy-apple-silicon.packages")
        self.assertEqual(self.inspect()["apple_package_list"], "omarchy-apple-silicon.packages")

    def test_apple_package_list_takes_the_lanes_tool_names(self):
        install = self.root / "usr/share/omarchy/install"
        (install / "omarchy-apple-silicon.packages").write_text("omarchy-mac\naurora-scripts\n")
        self.assertFails("apple-packages", "names packages that are not installed: aurora-scripts$")
        # A lane without the imports installs asahi-alarm's name for it.
        entry = self.root / "var/lib/pacman/local/asahi-scripts-1-1"
        entry.mkdir(parents=True)
        (entry / "desc").write_text("%NAME%\nasahi-scripts\n\n%VERSION%\n1-1\n\n")
        report = self.inspect()
        self.assertEqual(report["checks"]["apple-packages"]["result"], "passed", report["checks"]["apple-packages"])

    def test_apple_package_list_prefers_upstreams_name(self):
        install = self.root / "usr/share/omarchy/install"
        (install / "omarchy-apple.packages").write_text("omarchy-mac\nnot-installed\n")
        report = self.inspect()
        self.assertEqual(report["checks"]["apple-packages"]["result"], "passed", report["checks"]["apple-packages"])
        (install / "omarchy-apple-silicon.packages").write_text("# Apple\nomarchy-mac\n  # indented\nwf-recorder\n")
        self.assertFails("apple-packages", "omarchy-apple-silicon.packages names packages that are not installed: wf-recorder$")
        # The platform's name wins over apple-silicon's.
        (install / "omarchy-aarch64-apple.packages").write_text("omarchy-mac\n")
        report = self.inspect()
        self.assertEqual(report["checks"]["apple-packages"]["result"], "passed", report["checks"]["apple-packages"])
        self.assertEqual(report["apple_package_list"], "omarchy-aarch64-apple.packages")
        (install / "omarchy-aarch64-apple.packages").write_text("omarchy-mac\nnot-installed\n")
        self.assertFails("apple-packages", "omarchy-aarch64-apple.packages names packages that are not installed: not-installed$")

    def test_apple_package_list_accepts_only_exact_aurora_replacements(self):
        install = self.root / "usr/share/omarchy/install"
        (install / "omarchy-aarch64-apple.packages").write_text("omarchy-mac\nasahi-bless\n")
        local = self.root / "var/lib/pacman/local"
        for installed in (*local.glob("asahi-bless-*"), *local.glob("aurora-bless-*")):
            shutil.rmtree(installed)
        self.assertFails("apple-packages", "names packages that are not installed: asahi-bless$")
        fixtures.local_package(self.root, "aurora-bless", "0.4.4.aurora2-1", [], provides=("asahi-bless=0.4.4.aurora2",))
        report = self.inspect()
        self.assertEqual(report["checks"]["apple-packages"]["result"], "passed", report["checks"]["apple-packages"])
        shutil.rmtree(local / "aurora-bless-0.4.4.aurora2-1")
        fixtures.local_package(self.root, "aurora-bless", "0.4.4.aurora2-1", [])
        self.assertFails("apple-packages", "names packages that are not installed: asahi-bless$")
        shutil.rmtree(local / "aurora-bless-0.4.4.aurora2-1")
        fixtures.local_package(self.root, "bless-impostor", "1-1", [], provides=("asahi-bless",))
        self.assertFails("apple-packages", "names packages that are not installed: asahi-bless$")

    def test_apple_package_list_missing(self):
        install = self.root / "usr/share/omarchy/install"
        (install / "omarchy-apple-silicon.packages").unlink()
        self.assertFails("apple-packages", "the image ships no Apple package list")
        (install / "omarchy-apple.packages").symlink_to("omarchy-apple-silicon.packages")
        self.assertFails("apple-packages", "the image ships no Apple package list")
        (install / "omarchy-apple.packages").unlink()
        (install / "omarchy-apple-silicon.packages").write_text("# Apple\n\n")
        self.assertFails("apple-packages", "omarchy-apple-silicon.packages names no package")

    def test_installed_version_below_the_minimum(self):
        local = self.root / "var/lib/pacman/local"
        entry = next(local.glob("limine-mkinitcpio-hook-*"))
        (entry / "desc").write_text("%NAME%\nlimine-mkinitcpio-hook\n\n%VERSION%\n1.38.0-1.1\n\n")
        report = self.assertFails("minimum-versions", "below the minimum")
        self.assertEqual(report["checks"]["candidate-versions"]["result"], "failed")

    def test_runtime_sources_are_the_installed_revisions(self):
        report = self.inspect()
        self.assertEqual(report["runtime_sources"], {name: fixtures.SOURCE for name in
                                                     ("omarchy", "omarchy-mac", "omarchy-mac-boot", "omarchy-settings")})
        (self.root / "usr/share/omarchy-mac/source-revision").write_text("d" * 40 + "\n")
        self.assertFails("runtime-sources", "does not name")

    def test_refused_package_installed(self):
        fixtures.local_package(self.root, "linux-asahi", "6.16-1", [])
        self.assertFails("refused-packages", "linux-asahi")

    def test_grub_installed(self):
        fixtures.local_package(self.root, "grub", "2:2.16-1", [])
        self.assertFails("refused-packages", "grub")

    def test_maintenance_hook_without_the_apple_gate(self):
        hook = self.root / "etc/pacman.d/hooks/90-mkinitcpio-install.hook"
        hook.write_text("[Action]\nExec = /usr/share/libalpm/scripts/limine-mkinitcpio-install\n")
        self.assertFails("boot-maintenance", "incomplete")


if __name__ == "__main__":
    unittest.main()
