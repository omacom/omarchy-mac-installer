"""Shared setup for the test_inspection_*.py modules: the inspection module under test, its
check names, the btrfs subvolume stand-in and the base case that builds one image from a set."""
import os
import shutil
import sys
import tempfile
import unittest
import zlib
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import fixtures  # noqa: E402

inspection = fixtures.load("inspection", "builder/inspection.py")
inspection.OWNER_UID = os.geteuid()
CHECKS = ("candidate-versions", "runtime-sources", "boot-loader", "minimum-versions", "refused-packages", "apple-packages", "installed-boot-payloads",
          "candidate-files", "package-mtrees",
          "m1n1-stage2", "ctxr-uboot", "aurora-device-trees", "limine-uki", "embedded-initramfs", "display-gate-modules", "boot-splash", "boot-maintenance",
          "image-target", "first-boot", "snapshots", "pacman-config", "installed-system", "speaker-routing", "macos-vm",
          "factory")
STAGE2_OPTIONS = b"chosen.asahi,efi-system-partition=EFI\n"
# Fixture roots live on whatever filesystem the tests run on: these paths stand in for btrfs subvolumes.
SUBVOLUMES: set[Path] = set()
real_is_subvolume = inspection.is_subvolume
inspection.is_subvolume = lambda path: path in SUBVOLUMES


class InspectionCase(unittest.TestCase):
    """An image built from a fixture set, copied afresh with its factory for every test."""

    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.TemporaryDirectory()
        cls.base = Path(cls.tmp.name)
        cls.signer = fixtures.Signer(cls.base / "signer")
        receipt = fixtures.make_set(cls.base / "set", cls.signer)
        cls.candidates = cls.base / "candidates"
        fixtures.import_set(cls.base / "set", cls.candidates, cls.signer, receipt)
        cls.good = cls.base / "root"
        fixtures.make_root(cls.good, cls.candidates)
        cls.summary = __import__("json").loads((cls.candidates / "import.json").read_text())

    @classmethod
    def tearDownClass(cls):
        cls.signer.close()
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

    def inspect(self, candidates=None):
        return inspection.inspect(self.root, candidates or self.candidates, "edge", self.factory,
                                  trust=self.signer.trust)

    def assertFails(self, check, pattern, candidates=None):
        report = self.inspect(candidates)
        self.assertEqual(report["result"], "failed")
        self.assertEqual(report["checks"][check]["result"], "failed", report["checks"][check])
        self.assertRegex(report["checks"][check]["detail"], pattern)
        return report

    def stage2(self, m1n1=None, dtbs=None, junk=b"", uboot=None, tail=None):
        """Rewrites m1n1/boot.bin as the fixture image stages it, with any part replaced:
        JUNK goes between the last device tree and the gzipped U-Boot, TAIL replaces the options."""
        m1n1 = m1n1 if m1n1 is not None else fixtures.default_contents()["m1n1-aurora"]["usr/lib/asahi-boot/m1n1.bin"]
        uboot = uboot if uboot is not None else fixtures.default_contents()["uboot-aurora"]["usr/lib/asahi-boot/u-boot-nodtb.bin"]
        if dtbs is None:
            dtbs = sorted(["s8000-n66", *fixtures.MODELS], key=str.encode)
        tail = tail if tail is not None else STAGE2_OPTIONS
        compressor = zlib.compressobj(wbits=31)
        data = (m1n1 + b"".join(fixtures.dtb(name) for name in dtbs) + junk
                + compressor.compress(uboot) + compressor.flush() + tail)
        (self.root / "boot/efi/m1n1/boot.bin").write_bytes(data)
