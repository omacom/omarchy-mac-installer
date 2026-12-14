# SPDX-License-Identifier: MIT
"""Restamp file systems real mkfs tools made, and let their checkers judge.

Runs where e2fsprogs and btrfs-progs are installed (any Linux, or a
container: `apk add e2fsprogs btrfs-progs python3`) and skips elsewhere.
Nothing is mounted; the images are sparse files in a temporary directory.
"""

from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))
import omarchy_identity as identity  # noqa: E402

NEW_BOOT = "11111111-2222-4333-8444-555555555555"
NEW_ROOT = "66666666-7777-4888-9999-aaaaaaaaaaaa"


def restamp(source, destination, kind, new_uuid):
    size = source.stat().st_size
    restamper = identity.ImageRestamper(kind, new_uuid, size)
    with source.open("rb") as stream, destination.open("wb") as output:
        offset = 0
        while chunk := stream.read(4 << 20):
            output.write(restamper(offset, chunk))
            offset += len(chunk)
    restamper.finish()
    return restamper


def run(*command):
    return subprocess.run(command, capture_output=True, text=True, check=False)


class RealFileSystemTests(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory()
        self.root = Path(self.temporary.name)

    def tearDown(self):
        self.temporary.cleanup()

    @unittest.skipUnless(shutil.which("mkfs.ext4") and shutil.which("e2fsck") and shutil.which("dumpe2fs"),
                         "e2fsprogs is not installed")
    def test_a_restamped_ext4_passes_e2fsck(self):
        for features in ("metadata_csum,64bit,orphan_file", "metadata_csum,64bit,metadata_csum_seed",
                         "^metadata_csum,^uninit_bg"):
            with self.subTest(features=features):
                image, restamped = self.root / "boot.img", self.root / "boot2.img"
                with image.open("wb") as stream:
                    stream.truncate(1 << 30)
                made = run("mkfs.ext4", "-q", "-F", "-L", "OMARCHY_BOOT", "-U", identity.LEGACY_BOOT_UUID,
                           "-O", features, "-E", "lazy_itable_init=0,lazy_journal_init=0", str(image))
                if made.returncode != 0 and "orphan_file" in made.stderr:
                    self.skipTest("this mkfs.ext4 has no orphan_file")
                self.assertEqual(made.returncode, 0, made.stderr)
                restamper = restamp(image, restamped, "ext4", NEW_BOOT)
                self.assertGreater(len(restamper.done), 1)
                checked = run("e2fsck", "-fn", str(restamped))
                self.assertEqual(checked.returncode, 0, checked.stdout + checked.stderr)
                header = run("dumpe2fs", "-h", str(restamped)).stdout
                self.assertRegex(header, rf"Filesystem UUID:\s+{NEW_BOOT}")
                for offset in restamper.done:
                    with restamped.open("rb") as stream:
                        stream.seek(offset)
                        self.assertEqual(identity.ext4_uuid(stream.read(1024)), NEW_BOOT)

    @unittest.skipUnless(shutil.which("mkfs.btrfs") and shutil.which("btrfs"), "btrfs-progs is not installed")
    def test_a_restamped_btrfs_passes_btrfs_check(self):
        for checksum in ("crc32c", "sha256"):
            with self.subTest(checksum=checksum):
                image, restamped = self.root / "root.img", self.root / "root2.img"
                with image.open("wb") as stream:
                    stream.truncate(300 << 20)
                made = run("mkfs.btrfs", "-q", "-f", "-L", "OMARCHY_ROOT", "-U", identity.LEGACY_ROOT_UUID,
                           "--csum", checksum, str(image))
                self.assertEqual(made.returncode, 0, made.stderr)
                restamper = restamp(image, restamped, "btrfs", NEW_ROOT)
                self.assertEqual(sorted(restamper.done), [0x10000, 0x4000000])
                checked = run("btrfs", "check", str(restamped))
                self.assertEqual(checked.returncode, 0, checked.stdout + checked.stderr)
                supers = run("btrfs", "inspect-internal", "dump-super", "-a", str(restamped)).stdout
                self.assertEqual(supers.count(f"\nfsid\t\t\t{NEW_ROOT}"), 2, supers)
                self.assertEqual(supers.count(f"\nmetadata_uuid\t\t{identity.LEGACY_ROOT_UUID}"), 2, supers)


if __name__ == "__main__":
    unittest.main()
