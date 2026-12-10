#!/usr/bin/env python3
"""Inspection of the boot payloads: m1n1 stage 2, U-Boot, device trees, display-gate modules and speaker routing."""
import re
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import inspection_support  # noqa: E402
from inspection_support import inspection, fixtures  # noqa: E402


class BootPayloadInspectionTest(inspection_support.InspectionCase):
    """The staged boot payloads must be the set's."""

    def uki_with_initramfs_modules(self, *modules):
        """The image's UKI with an initramfs carrying MODULES as packaged .ko files."""
        uki = self.root / "boot/efi/EFI/Linux/omarchy_linux-aurora.efi"
        sections = dict(inspection.limine.pe_sections(uki))
        extra = fixtures.initramfs({f"usr/lib/modules/{fixtures.RELEASE}/kernel/drivers/{m}.ko": b"ko" for m in modules})
        sections[".initrd"] = sections[".initrd"] + extra
        uki.write_bytes(fixtures.pe_image(sections))

    def display_gate_dropin(self):
        dropin = self.root / inspection.DISPLAY_GATE_DROPIN
        dropin.parent.mkdir(parents=True, exist_ok=True)
        dropin.write_text("MODULES+=(phy-apple-t6040-usb2 mux-apple-display-crossbar atc-t6050-dp phy-apple-atc phy-apple-dptx)\n")

    def test_an_image_without_the_display_gate_dropin_holds_no_modules(self):
        # Today's lanes: the kernel ships some gate modules, but omarchy-mac-boot has no drop-in yet.
        candidates = inspection.Candidates(self.candidates)
        candidates._listings[inspection.KERNEL] = candidates.listing(inspection.KERNEL) + [
            f"usr/lib/modules/{fixtures.RELEASE}/kernel/drivers/phy/apple/phy-apple-dptx.ko.zst"]
        self.assertIn("no display gate drop-in", inspection.check_display_gate_modules(self.root, candidates))

    def test_a_kernel_without_display_gate_modules_needs_none(self):
        self.display_gate_dropin()
        self.assertIn("ships none", inspection.check_display_gate_modules(self.root, inspection.Candidates(self.candidates)))

    def test_the_display_gate_modules_a_kernel_ships_must_be_in_the_initramfs(self):
        # out6: the J616s DP PHY was on the root only, so the first boot's display gate gave up.
        self.display_gate_dropin()
        shipped = [f"usr/lib/modules/{fixtures.RELEASE}/kernel/drivers/phy/apple/{m}.ko.zst"
                   for m in ("phy-apple-t6040-usb2", "mux-apple-display-crossbar", "atc_t6050_dp", "phy-apple-atc",
                             "phy-apple-dptx")]
        candidates = inspection.Candidates(self.candidates)
        listing = candidates.listing(inspection.KERNEL)
        candidates._listings[inspection.KERNEL] = listing + shipped
        with self.assertRaisesRegex(inspection.InspectionError, "lacks the display gate's .*phy-apple-t6040-usb2"):
            inspection.check_display_gate_modules(self.root, candidates)
        self.uki_with_initramfs_modules("mux-apple-display-crossbar", "atc-t6050-dp", "phy-apple-atc", "phy-apple-dptx")
        with self.assertRaisesRegex(inspection.InspectionError, r"lacks the display gate's phy-apple-t6040-usb2 \("):
            inspection.check_display_gate_modules(self.root, candidates)
        self.uki_with_initramfs_modules("phy_apple_t6040_usb2")
        self.assertIn("phy-apple-t6040-usb2", inspection.check_display_gate_modules(self.root, candidates))

    def test_an_image_without_the_confined_stage2_needs_no_ctxr_uboot(self):
        report = self.inspect()
        self.assertEqual(report["checks"]["ctxr-uboot"]["result"], "passed")
        self.assertIn("no confined Stage 2", report["checks"]["ctxr-uboot"]["detail"])

    def confined_candidates(self, uboot=b"u-boot"):
        """The fixture set as an aura set: aura's boot object and the given U-Boot."""
        candidates = inspection.Candidates(self.candidates)
        candidates.loader = {"stage2": "aura", "stage1": "m1n1-aurora"}
        member = candidates.member
        staged = {"usr/share/aura/stage1/aura-boot.macho": b"aura boot object",
                  "usr/lib/asahi-boot/u-boot-nodtb.bin": uboot}
        candidates.member = lambda name, path: staged[path] if path in staged else member(name, path)
        return candidates

    def stage_confined(self, confined=None, macho=b"aura boot object"):
        stage2 = (self.root / "boot/efi/m1n1/boot.bin").read_bytes()
        (self.root / "boot/efi/m1n1/boot-ctxr.bin").write_bytes(stage2 if confined is None else confined)
        path = self.root / "boot/efi/aurora/stage1.macho"
        path.unlink(missing_ok=True)
        if macho is not None:
            path.write_bytes(macho)

    def test_the_confined_stage2_needs_a_uboot_that_reads_the_ctxr_window(self):
        # A J616s booted on one CPU with uboot-aurora d30213e, which predates u-boot#32.
        self.stage_confined()
        self.assertFails("ctxr-uboot", "not aura")
        with self.assertRaisesRegex(inspection.InspectionError, "aurora-silicon/u-boot#32"):
            inspection.check_ctxr_uboot(self.root, self.confined_candidates())
        candidates = self.confined_candidates(b"u-boot " + inspection.CTXR_WINDOW_PROPERTY)
        self.assertIn("u-boot#32", inspection.check_ctxr_uboot(self.root, candidates))

    def test_the_staged_m4_boot_payloads_must_be_the_sets(self):
        # What an execute-window Mac loads is the staged copies, so a stale one is caught.
        stage2 = (self.root / "boot/efi/m1n1/boot.bin").read_bytes()
        candidates = self.confined_candidates(b"u-boot " + inspection.CTXR_WINDOW_PROPERTY)
        for confined, macho, message in ((stage2 + b"stale", b"aura boot object", "the inspected common bundle"),
                                         (None, b"another boot object", "the authenticated aura package"),
                                         (None, None, "the authenticated aura package")):
            with self.subTest(message=message, macho=macho):
                self.stage_confined(confined, macho)
                with self.assertRaisesRegex(inspection.InspectionError, message):
                    inspection.check_ctxr_uboot(self.root, candidates)

    def test_the_j700_boot_payloads_must_be_the_sets(self):
        for rel, data in (("boot/efi/aurora/stage1-j700.bin", b"another stage 1"),
                          ("boot/efi/m1n1/boot-j700.bin", b"another stage 2")):
            with self.subTest(rel):
                self.setUp()
                (self.root / rel).write_bytes(data)
                self.assertFails("installed-boot-payloads", "J700 Stage")

    def test_speakerguardd_starts_only_for_the_j700_and_speakersafetyd_skips_it(self):
        self.assertIn("starts only for AppleJ700", self.inspect()["checks"]["speaker-routing"]["detail"])

        def rules():
            return self.root / "usr/lib/udev/rules.d/95-speakerguardd.rules"

        def guard():
            return self.root / "usr/lib/systemd/system/speakersafetyd.service.d/50-j700-guard.conf"

        def enable():
            wants = self.root / "etc/systemd/system/multi-user.target.wants"
            wants.mkdir(parents=True, exist_ok=True)
            (wants / "speakerguardd.service").symlink_to("/usr/lib/systemd/system/speakerguardd.service")

        cases = (
            ("for more than the AppleJ700 codec", lambda: rules().write_text(
                rules().read_text().replace('ATTRS{id}=="AppleJ700", TAG', 'ATTRS{id}=="AppleJ*", TAG'))),
            ("no udev rule starts", lambda: rules().write_text(
                "\n".join(line for line in rules().read_text().splitlines() if "SYSTEMD_WANTS" not in line))),
            ("90-speaker.rules:1 starts speakerguardd.service for more than", lambda: fixtures.write(
                self.root, "etc/udev/rules.d/90-speaker.rules",
                'SUBSYSTEM=="sound", ENV{SYSTEMD_WANTS}="speakerguardd.service"\n')),
            ("enabled for every Mac", enable),
            ("also runs on the J700", lambda: guard().unlink()),
            ("does not hold speakersafetyd", lambda: guard().write_text("[Service]\nExecCondition=/bin/true\n")),
            ("does not test for the J700", lambda: (self.root / "usr/lib/speakerguardd/use-feedback-guard")
                .write_text("#!/bin/sh\nexit 0\n")),
        )
        for pattern, change in cases:
            with self.subTest(pattern):
                self.setUp()
                change()
                self.assertFails("speaker-routing", re.escape(pattern))

    def test_m1n1_stage2_as_the_fixture_stages_it(self):
        self.stage2()
        self.assertEqual(self.inspect()["checks"]["m1n1-stage2"]["result"], "passed")

    def test_m1n1_stage2_mismatches(self):
        dtbs = sorted(["s8000-n66", *fixtures.MODELS], key=str.encode)
        options = inspection_support.STAGE2_OPTIONS
        not_the_options = "does not end with exactly the image's m1n1 options"
        cases = {
            "another m1n1": (dict(m1n1=b"toy m1n1 build"), "does not start with the set's m1n1"),
            "a missing device tree": (dict(dtbs=dtbs[:-1]), f"does not carry {dtbs[-1]}.dtb from the set's kernel"),
            "device trees out of C order": (dict(dtbs=dtbs[::-1]), f"does not carry {dtbs[0]}.dtb from the set's kernel"),
            "an extra device tree": (dict(dtbs=[*dtbs, "t8152-j804"]), "carries a device tree the set's kernel lacks"),
            "junk before U-Boot": (dict(junk=b"toy padding"), "has no readable U-Boot gzip stream"),
            "another U-Boot": (dict(uboot=b"toy u-boot build"), "U-Boot is not the set's"),
            "trailing bytes": (dict(tail=options + b"toy trailer"), not_the_options),
            "options the image does not set": (dict(tail=options + b"display=1920x1080\n"), not_the_options),
            "no options": (dict(tail=b""), not_the_options),
        }
        for name, (change, message) in cases.items():
            with self.subTest(name):
                self.stage2(**change)
                self.assertFails("m1n1-stage2", re.escape(message))

    def test_missing_stage2(self):
        (self.root / "boot/efi/m1n1/boot.bin").unlink()
        self.assertFails("m1n1-stage2", "not a regular file")

    def test_m1n1_options_as_update_m1n1_reads_them(self):
        (self.root / "etc/m1n1.conf").write_text("chosen.asahi,efi-system-partition=EFI\ndisplay=1920x1080")
        self.assertEqual(self.inspect()["checks"]["m1n1-stage2"]["result"], "passed")

    def test_mac_without_an_aurora_device_tree(self):
        policy = dict(fixtures.POLICY, device_trees=[*fixtures.POLICY["device_trees"], "t8152-j804"])
        report = {}
        with self.assertRaisesRegex(inspection.InspectionError, "t8152-j804"):
            inspection.check_supported_models(self.root, inspection.Candidates(self.candidates), report, policy)

    def test_an_edge_only_device_tree_is_required_on_edge_alone(self):
        policy = dict(fixtures.POLICY, edge_device_trees=["t8152-j804"])
        candidates = inspection.Candidates(self.candidates)
        for channel in (None, "rc", "stable"):
            with self.subTest(channel):
                inspection.check_supported_models(self.root, candidates, {}, policy, channel)
        with self.assertRaisesRegex(inspection.InspectionError, "t8152-j804"):
            inspection.check_supported_models(self.root, candidates, {}, policy, "edge")


if __name__ == "__main__":
    unittest.main()
