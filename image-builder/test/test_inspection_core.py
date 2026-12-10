#!/usr/bin/env python3
"""Inspection of an image built from a candidate set: package integrity, the supported Macs and the set's files."""
import json
import re
import shutil
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import inspection_support  # noqa: E402
from inspection_support import inspection, fixtures, CHECKS  # noqa: E402


class CoreInspectionTest(inspection_support.InspectionCase):
    """The image passes as built; a changed package, payload or set file fails it."""

    def test_missing_corrupt_and_replaced_integrity_references_fail(self):
        import gzip
        entry = next((self.root / 'var/lib/pacman/local').glob('linux-aurora-*')) / 'mtree'
        original = entry.read_bytes()
        for data, reason in [(None, 'no installed mtree'), (b'not gzip', 'invalid compressed mtree'),
                             (gzip.compress(b'#mtree\n./changed sha256digest=' + b'0' * 64 + b'\n'),
                              'differs from its source')]:
            with self.subTest(reason=reason):
                if data is None:
                    entry.unlink()
                else:
                    entry.write_bytes(data)
                self.assertFails('package-mtrees', reason)
                entry.write_bytes(original)

    def test_source_package_without_mtree_is_rejected_even_with_installed_reference(self):
        candidates = inspection.Candidates(self.candidates)
        listing = candidates.listing(inspection.KERNEL)
        candidates._listings[inspection.KERNEL] = [p for p in listing if p != '.MTREE']
        with self.assertRaisesRegex(inspection.InspectionError, 'source package has no .MTREE'):
            inspection.check_package_mtrees(self.root, candidates)

    def test_image_built_from_the_set_passes_inspection(self):
        report = self.inspect()
        self.assertEqual(sorted(report["checks"]), sorted(CHECKS))
        for check in CHECKS:
            self.assertEqual(report["checks"][check]["result"], "passed", (check, report["checks"][check]))
        self.assertEqual(report["result"], "passed")
        # The kernel carries the edge-only trees too; stage 2 takes every tree it ships.
        self.assertEqual(report["m1n1_stage2"]["device_trees"], len(fixtures.MODELS) + 1)
        # An edge image (the fixture's lane) admits the edge-only Macs as well.
        self.assertEqual(report["supported_models"], sorted(fixtures.MODELS))
        # Counted from the manifest rather than the policy the check reads, so a
        # bucket losing a board cannot agree with itself.
        qualified = [
            identifier
            for identifier, record in json.loads(
                (fixtures.ROOT.parent / "scripts/supported-models.json").read_text()
            )["macs"].items()
            if record.get("qualified") in ("edge", "rc", "stable")
        ]
        self.assertEqual(len(report["supported_models"]), len(qualified))
        self.assertNotIn("hardware_profile", report)
        self.assertEqual(report["hardware_setup"], "build")

    def test_every_supported_mac_comes_from_the_policy_and_needs_its_kernel_tree(self):
        candidates = inspection.Candidates(self.candidates)
        boot_owner = candidates.boot_owners["usr/lib/asahi-boot/u-boot-nodtb.bin"]
        self.assertEqual(boot_owner, "uboot-aurora")
        self.assertFalse([p for p in candidates.listing(boot_owner) if "/dtb/" in p])
        for tree in ("t8140-j700", "t8122-j613", "t6034-j516m", "t8103-j274"):
            with self.subTest(tree):
                candidates.dtbs = lambda tree=tree: [p for p in inspection.Candidates.dtbs(candidates)
                                                     if not p.endswith(f"/{tree}.dtb")]
                with self.assertRaisesRegex(inspection.InspectionError, f"lacks device trees for {tree}"):
                    inspection.check_supported_models(self.root, candidates, {}, fixtures.POLICY)

    def test_a_set_recording_a_hardware_profile_is_refused(self):
        imported = self.root.parent / "profile-import"
        shutil.copytree(self.candidates, imported)
        summary = imported / "import.json"
        summary.chmod(0o644)
        value = __import__("json").loads(summary.read_text())
        value["hardware_profile"] = "neo"
        summary.write_text(__import__("json").dumps(value))
        with self.assertRaisesRegex(inspection.InspectionError, "retired hardware profile"):
            inspection.Candidates(imported)

    def test_installed_payload_differs_from_the_set(self):
        (self.root / "usr/lib/asahi-boot/u-boot-nodtb.bin").write_bytes(b"patched")
        self.assertFails("installed-boot-payloads", "u-boot-nodtb.bin")

    def test_a_set_file_rewritten_during_the_build(self):
        for rel in ("usr/lib/omarchy/initcpio/omarchy-mac-encrypt", "usr/share/libalpm/scripts/limine-apple-gate",
                    "usr/share/omarchy/default/limine/limine.conf"):
            with self.subTest(rel):
                self.setUp()
                (self.root / rel).write_bytes(b"#!/bin/bash\nexit 0\n")
                self.assertFails("candidate-files", re.escape(rel))

    def test_a_set_file_with_another_mode(self):
        (self.root / "usr/lib/omarchy/initcpio/omarchy-mac-encrypt").chmod(0o644)
        self.assertFails("candidate-files", "omarchy-mac-encrypt.*mode")

    def test_a_set_link_retargeted_or_replaced(self):
        cases = (("retargeted", lambda link: (link.unlink(), link.symlink_to("elsewhere"))),
                 ("replaced by a directory", lambda link: (link.unlink(), link.mkdir())))
        for name, change in cases:
            with self.subTest(name):
                self.setUp()
                change(self.root / f"usr/lib/modules/{fixtures.RELEASE}/source")
                self.assertFails("candidate-files", "source.*link")

    def test_a_set_file_missing(self):
        (self.root / "usr/share/omarchy-mac/source-revision").unlink()
        self.assertFails("candidate-files", "source-revision")


if __name__ == "__main__":
    unittest.main()
