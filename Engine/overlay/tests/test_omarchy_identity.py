# SPDX-License-Identifier: MIT
import hashlib
import io
from pathlib import Path
import struct
import sys
import unittest
import uuid

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))
import omarchy_identity as identity  # noqa: E402
from omarchy_identity import IdentityError  # noqa: E402

LEGACY_ROOT = identity.LEGACY_ROOT_UUID
LEGACY_BOOT = identity.LEGACY_BOOT_UUID
NEW_ROOT = "66666666-7777-4888-9999-aaaaaaaaaaaa"
NEW_BOOT = "11111111-2222-4333-8444-555555555555"


def btrfs_superblock(offset, fsid=LEGACY_ROOT, *, devices=1, flags=0, incompat=0x361, csum_type=0):
    block = bytearray(4096)
    block[0x20:0x30] = uuid.UUID(fsid).bytes
    struct.pack_into("<Q", block, 0x30, offset)
    struct.pack_into("<Q", block, 0x38, flags)
    block[0x40:0x48] = identity.BTRFS_MAGIC
    struct.pack_into("<Q", block, 0x88, devices)
    struct.pack_into("<Q", block, 0xBC, incompat)
    struct.pack_into("<H", block, 0xC4, csum_type)
    # dev_item.fsid names the file system the device belongs to.
    block[0x11B:0x12B] = uuid.UUID(fsid).bytes
    block[0x12B:0x137] = b"OMARCHY_ROOT"
    if csum_type in (0, 2):
        block[:32] = identity._btrfs_checksum(block, csum_type)
    return bytes(block)


def ext4_superblock(fs_uuid=LEGACY_BOOT, *, group=0, blocks=2560, per_group=256, log_block=0,
                    ro_compat=0x403, incompat=0x2C2, compat=0x3C):
    sb = bytearray(1024)
    struct.pack_into("<I", sb, 0x04, blocks)
    struct.pack_into("<I", sb, 0x14, 1 if log_block == 0 else 0)
    struct.pack_into("<I", sb, 0x18, log_block)
    struct.pack_into("<I", sb, 0x20, per_group)
    struct.pack_into("<H", sb, 0x38, identity.EXT4_MAGIC)
    struct.pack_into("<H", sb, 0x5A, group)
    struct.pack_into("<III", sb, 0x5C, compat, incompat, ro_compat)
    sb[0x68:0x78] = uuid.UUID(fs_uuid).bytes
    sb[0x78:0x84] = b"OMARCHY_BOOT"
    sb[0x175] = 1
    if ro_compat & identity.EXT4_RO_COMPAT_METADATA_CSUM:
        struct.pack_into("<I", sb, 0x3FC, identity.crc32c_raw(0xFFFFFFFF, sb[:0x3FC]))
    return bytes(sb)


def ext4_image(**kwargs):
    """A 1 KiB-block ext4 image: primary at 1024, backups in groups 1, 3, 5, 7, 9."""
    blocks, per_group = kwargs.get("blocks", 2560), kwargs.get("per_group", 256)
    image = bytearray(blocks * 1024)
    image[1024:2048] = ext4_superblock(**kwargs)
    for group in (1, 3, 5, 7, 9):
        offset = (group * per_group + 1) * 1024
        image[offset:offset + 1024] = ext4_superblock(group=group, **kwargs)
    return image


def stream_restamp(restamper, chunks):
    output, offset = [], 0
    for chunk in chunks:
        output.append(restamper(offset, chunk))
        offset += len(chunk)
    restamper.finish()
    return b"".join(output)


def chunked(data, size):
    return [bytes(data[i:i + size]) for i in range(0, len(data), size)]


class ChecksumTests(unittest.TestCase):
    def test_crc32c_matches_the_standard_check_value(self):
        self.assertEqual(identity.crc32c(b"123456789"), 0xE3069283)
        self.assertEqual(identity.crc32c_raw(0xFFFFFFFF, b"123456789") ^ 0xFFFFFFFF, 0xE3069283)


class BtrfsTests(unittest.TestCase):
    def test_restamp_keeps_the_tree_stamp_as_metadata_uuid(self):
        block = identity.restamp_btrfs_superblock(btrfs_superblock(0x10000), NEW_ROOT, offset=0x10000)
        self.assertEqual(identity.btrfs_fsid(block), NEW_ROOT)
        self.assertEqual(block[0x23B:0x24B], uuid.UUID(LEGACY_ROOT).bytes)
        self.assertEqual(block[0x11B:0x12B], uuid.UUID(LEGACY_ROOT).bytes, "dev_item.fsid is the tree stamp")
        incompat = struct.unpack_from("<Q", block, 0xBC)[0]
        self.assertTrue(incompat & identity.BTRFS_INCOMPAT_METADATA_UUID)
        self.assertEqual(block[:4], struct.pack("<I", identity.crc32c(block[0x20:4096])))
        self.assertEqual(block[4:32], bytes(28))

    def test_restamp_of_an_already_restamped_superblock_keeps_its_stamp(self):
        once = identity.restamp_btrfs_superblock(btrfs_superblock(0x10000), NEW_ROOT, offset=0x10000)
        twice = identity.restamp_btrfs_superblock(once, str(uuid.uuid4()), offset=0x10000)
        self.assertEqual(twice[0x23B:0x24B], uuid.UUID(LEGACY_ROOT).bytes)

    def test_sha256_checksums_are_recomputed(self):
        block = identity.restamp_btrfs_superblock(
            btrfs_superblock(0x10000, csum_type=2), NEW_ROOT, offset=0x10000)
        self.assertEqual(block[:32], hashlib.sha256(block[0x20:4096]).digest())

    def test_unsafe_superblocks_are_refused(self):
        bad_checksum = bytearray(btrfs_superblock(0x10000))
        bad_checksum[0] ^= 1
        cases = {
            "checksum": (bytes(bad_checksum), 0x10000),
            "offset": (btrfs_superblock(0x4000000), 0x10000),
            "seed": (btrfs_superblock(0x10000, flags=identity.BTRFS_FLAG_SEEDING), 0x10000),
            "fsid change": (btrfs_superblock(0x10000, flags=identity.BTRFS_FLAG_CHANGING_FSID_V2), 0x10000),
            "devices": (btrfs_superblock(0x10000, devices=2), 0x10000),
            "xxhash": (btrfs_superblock(0x10000, csum_type=1), 0x10000),
            "magic": (bytes(4096), 0x10000),
        }
        for name, (block, offset) in cases.items():
            with self.subTest(name), self.assertRaises(IdentityError):
                identity.restamp_btrfs_superblock(block, NEW_ROOT, offset=offset)
        with self.assertRaises(IdentityError):
            identity.restamp_btrfs_superblock(btrfs_superblock(0x10000), LEGACY_ROOT, offset=0x10000)

    def test_image_stream_restamps_primary_and_mirror(self):
        size = 0x4000000 + 0x100000
        primary, mirror = btrfs_superblock(0x10000), btrfs_superblock(0x4000000)

        def chunks():
            for offset in range(0, size, 4 * 1024 * 1024):
                chunk = bytearray(min(4 * 1024 * 1024, size - offset))
                for at, block in ((0x10000, primary), (0x4000000, mirror)):
                    if offset <= at < offset + len(chunk):
                        chunk[at - offset:at - offset + 4096] = block
                yield bytes(chunk)

        restamper = identity.ImageRestamper("btrfs", NEW_ROOT, size)
        output = {}
        offset = 0
        for chunk in chunks():
            patched = restamper(offset, chunk)
            for at in (0x10000, 0x4000000):
                if offset <= at < offset + len(chunk):
                    output[at] = patched[at - offset:at - offset + 4096]
            offset += len(chunk)
        restamper.finish()
        self.assertEqual(restamper.original_uuid, LEGACY_ROOT)
        self.assertEqual(sorted(restamper.done), [0x10000, 0x4000000])
        for block in output.values():
            self.assertEqual(identity.btrfs_fsid(block), NEW_ROOT)

    def test_mirrors_that_disagree_are_refused(self):
        size = 0x4000000 + 4096
        image = bytearray(size)
        image[0x10000:0x11000] = btrfs_superblock(0x10000)
        image[0x4000000:0x4001000] = btrfs_superblock(0x4000000, fsid=str(uuid.uuid4()))
        with self.assertRaisesRegex(IdentityError, "disagree"):
            stream_restamp(identity.ImageRestamper("btrfs", NEW_ROOT, size), chunked(image, 1 << 22))

    def test_a_truncated_image_or_straddling_chunk_fails_closed(self):
        image = bytearray(0x20000)
        image[0x10000:0x11000] = btrfs_superblock(0x10000)
        restamper = identity.ImageRestamper("btrfs", NEW_ROOT, len(image))
        restamper(0, bytes(image[:0x8000]))
        with self.assertRaisesRegex(IdentityError, "finish|ended"):
            restamper.finish()
        with self.assertRaisesRegex(IdentityError, "straddles"):
            identity.ImageRestamper("btrfs", NEW_ROOT, len(image))(0, bytes(image[:0x10800]))


class Ext4Tests(unittest.TestCase):
    def test_restamp_seeds_checksums_with_the_old_uuid(self):
        sb = identity.restamp_ext4_superblock(ext4_superblock(), NEW_BOOT)
        self.assertEqual(identity.ext4_uuid(sb), NEW_BOOT)
        incompat = struct.unpack_from("<I", sb, 0x60)[0]
        self.assertTrue(incompat & identity.EXT4_INCOMPAT_CSUM_SEED)
        self.assertEqual(struct.unpack_from("<I", sb, 0x270)[0],
                         identity.crc32c_raw(0xFFFFFFFF, uuid.UUID(LEGACY_BOOT).bytes))
        self.assertEqual(struct.unpack_from("<I", sb, 0x3FC)[0], identity.crc32c_raw(0xFFFFFFFF, sb[:0x3FC]))

    def test_an_existing_seed_is_kept(self):
        once = identity.restamp_ext4_superblock(ext4_superblock(), NEW_BOOT)
        twice = identity.restamp_ext4_superblock(once, str(uuid.uuid4()))
        self.assertEqual(twice[0x270:0x274], once[0x270:0x274])

    def test_without_metadata_csum_only_the_uuid_changes(self):
        plain = ext4_superblock(ro_compat=0x3)
        sb = identity.restamp_ext4_superblock(plain, NEW_BOOT)
        self.assertEqual(sb[:0x68] + sb[0x78:], plain[:0x68] + plain[0x78:])

    def test_unsafe_superblocks_are_refused(self):
        bad = bytearray(ext4_superblock())
        bad[0x3FC] ^= 1
        for name, sb in {
            "gdt_csum": ext4_superblock(ro_compat=0x13),
            "checksum": bytes(bad),
            "magic": bytes(1024),
            "group": ext4_superblock(group=3),
        }.items():
            with self.subTest(name), self.assertRaises(IdentityError):
                identity.restamp_ext4_superblock(sb, NEW_BOOT)

    def test_backup_superblocks_follow_sparse_super(self):
        sb = ext4_superblock(blocks=524288, per_group=32768, log_block=2)
        self.assertEqual(identity.ext4_backup_offsets(sb, 2 << 30),
                         [(group * 32768 * 4096, group) for group in (1, 3, 5, 7, 9)])
        dense = ext4_superblock(blocks=4 * 8192, per_group=8192, ro_compat=0x402)
        self.assertEqual([group for _, group in identity.ext4_backup_offsets(dense, 32 << 20)], [1, 2, 3])
        for name, sb in {"meta_bg": ext4_superblock(incompat=0x2D2),
                         "sparse_super2": ext4_superblock(compat=0x23C)}.items():
            with self.subTest(name), self.assertRaises(IdentityError):
                identity.ext4_backup_offsets(sb, 2 << 30)

    def test_image_stream_restamps_every_copy(self):
        image = ext4_image()
        for chunk_size in (4096, 1 << 20):
            with self.subTest(chunk_size=chunk_size):
                restamper = identity.ImageRestamper("ext4", NEW_BOOT, len(image))
                output = stream_restamp(restamper, chunked(image, chunk_size))
                self.assertEqual(len(output), len(image))
                self.assertEqual(sorted(restamper.done), [1024] + [(g * 256 + 1) * 1024 for g in (1, 3, 5, 7, 9)])
                for offset in restamper.done:
                    self.assertEqual(identity.ext4_uuid(output[offset:offset + 1024]), NEW_BOOT)
                changed = [i for i in range(0, len(image), 1024) if output[i:i + 1024] != image[i:i + 1024]]
                self.assertEqual(changed, sorted(restamper.done))

    def test_a_backup_that_names_another_file_system_is_refused(self):
        image = ext4_image()
        offset = (3 * 256 + 1) * 1024
        image[offset:offset + 1024] = ext4_superblock(fs_uuid=str(uuid.uuid4()), group=3)
        with self.assertRaisesRegex(IdentityError, "disagree"):
            stream_restamp(identity.ImageRestamper("ext4", NEW_BOOT, len(image)), chunked(image, 4096))

    def test_a_dry_run_restamps_every_copy_without_writing(self):
        image = ext4_image()
        restamper = identity.dry_run_restamp("ext4", io.BytesIO(bytes(image)), len(image), NEW_BOOT)
        self.assertEqual(sorted(restamper.done), [1024] + [(g * 256 + 1) * 1024 for g in (1, 3, 5, 7, 9)])
        root = bytearray(0x4001000)
        root[0x10000:0x11000] = btrfs_superblock(0x10000)
        root[0x4000000:0x4001000] = btrfs_superblock(0x4000000)
        restamper = identity.dry_run_restamp("btrfs", io.BytesIO(bytes(root)), len(root), NEW_ROOT)
        self.assertEqual(restamper.done, [0x10000, 0x4000000])

    def test_a_dry_run_refuses_what_the_install_would_refuse(self):
        cases = {
            "meta_bg": (ext4_image(incompat=0x2D2), "unsupported ext4"),
            "gdt_csum": (ext4_image(ro_compat=0x13), "group descriptor"),
            "truncated": (ext4_image()[:200 * 1024], "ended before"),
        }
        for name, (image, message) in cases.items():
            with self.subTest(name), self.assertRaisesRegex(IdentityError, message):
                size = 2560 * 1024 if name == "truncated" else len(image)
                identity.dry_run_restamp("ext4", io.BytesIO(bytes(image)), size, NEW_BOOT)


class DerivationTests(unittest.TestCase):
    PARTS = ("AAAAAAAA-0000-4000-8000-000000000001", "AAAAAAAA-0000-4000-8000-000000000002",
             "AAAAAAAA-0000-4000-8000-000000000003")

    def test_the_same_partitions_give_the_same_identity(self):
        first = identity.derive_identity(*self.PARTS)
        self.assertEqual(first, identity.derive_identity(*(part.lower() for part in self.PARTS)))
        self.assertEqual(first.esp_partuuid, self.PARTS[0].lower())

    def test_identities_are_distinct_from_the_images_and_each_other(self):
        seen = set()
        for index in range(200):
            parts = [str(uuid.UUID(int=index * 3 + role + 1)) for role in range(3)]
            value = identity.derive_identity(*parts)
            self.assertNotIn(value.root_uuid, (LEGACY_ROOT, LEGACY_BOOT, value.boot_uuid))
            self.assertNotEqual(value.esp_volume_id, identity.LEGACY_ESP_VOLUME_ID)
            self.assertEqual(uuid.UUID(value.root_uuid).version, 4)
            seen.update((value.root_uuid, value.boot_uuid, value.esp_volume_id))
        self.assertEqual(len(seen), 600)

    def test_identities_already_on_the_disk_are_never_chosen(self):
        first = identity.derive_identity(*self.PARTS)
        again = identity.derive_identity(
            *self.PARTS, existing=[first.root_uuid.upper(), first.boot_uuid, first.esp_volume_id])
        self.assertNotIn(again.root_uuid, (first.root_uuid, first.boot_uuid))
        self.assertNotEqual(again.boot_uuid, first.boot_uuid)
        self.assertNotEqual(again.esp_volume_id, first.esp_volume_id)
        with self.assertRaises(IdentityError):
            identity.derive_identity(*self.PARTS, esp_volume_id=identity.LEGACY_ESP_VOLUME_ID)
        with self.assertRaises(IdentityError):
            identity.derive_identity("", *self.PARTS[1:])

    def test_record_names_every_identity(self):
        value = identity.derive_identity(*self.PARTS)
        record = value.record().decode()
        self.assertTrue(record.startswith("format=1\n"))
        self.assertIn(f"esp_uuid={value.esp_uuid}\n", record)
        self.assertIn(f"root_uuid={value.root_uuid}\n", record)
        self.assertIn(f"boot_partuuid={self.PARTS[1].lower()}\n", record)
        self.assertRegex(value.esp_uuid, r"^[0-9A-F]{4}-[0-9A-F]{4}$")


class EspRewriterTests(unittest.TestCase):
    def setUp(self):
        self.value = identity.derive_identity(*DerivationTests.PARTS)
        self.rewriter = identity.EspRewriter(
            self.value, original_root=LEGACY_ROOT, original_boot=LEGACY_BOOT,
            original_esp_volume_id=identity.LEGACY_ESP_VOLUME_ID)

    def test_boot_files_name_the_new_identities_at_the_same_length(self):
        uki = b"MZ\0\0.cmdline\0root=UUID=" + LEGACY_ROOT.encode() + b" rw quiet\0initrd..."
        rewritten = self.rewriter.rewrite("EFI/Linux/omarchy_linux-aurora.efi", uki)
        self.assertEqual(len(rewritten), len(uki))
        self.assertIn(b"root=UUID=" + self.value.root_uuid.encode(), rewritten)
        menu = f"/Omarchy\n  cmdline: root=UUID={LEGACY_ROOT} rd.luks.key=x:UUID={LEGACY_BOOT.upper()} esp=4F4D-5801\n"
        menu = self.rewriter.rewrite("limine.conf", menu.encode()).decode()
        self.assertIn(self.value.root_uuid, menu)
        self.assertIn(self.value.boot_uuid.upper(), menu)
        self.assertIn(self.value.esp_uuid, menu)
        self.assertNotIn("4f4d5801", menu.lower())

    def test_other_files_are_left_alone(self):
        data = b"root=UUID=" + LEGACY_ROOT.encode()
        self.assertIs(self.rewriter.rewrite("EFI/BOOT/BOOTAA64.EFI", data), data)
        self.assertIs(self.rewriter.rewrite("m1n1/boot.bin", data), data)
        self.assertFalse(identity.is_rewritten_esp_file("EFI/Linux/sub/x.efi"))

    UKI = b"MZ\0\0.cmdline\0root=UUID=" + LEGACY_ROOT.encode() + b" rw quiet\0initrd..."

    def _pinned_menu(self, uki, path="boot():/EFI/Linux/omarchy_linux-aurora.efi"):
        return (f"/Omarchy\n//linux-aurora\n    protocol: efi\n    path: {path}#{hashlib.blake2b(uki).hexdigest()}\n"
                f"    cmdline: root=UUID={LEGACY_ROOT} rw\n").encode()

    def test_a_pinned_kernel_image_is_re_pinned_to_the_bytes_written(self):
        uki = self.UKI
        written = self.rewriter.add_kernel_image("EFI/Linux/omarchy_linux-aurora.efi", uki)
        self.assertEqual(identity.limine_hash(uki), hashlib.blake2b(uki, digest_size=64).hexdigest())
        menu = self._pinned_menu(uki)
        rewritten = self.rewriter.rewrite("limine.conf", menu)
        self.assertEqual(len(rewritten), len(menu))
        self.assertEqual(self.rewriter.pins(rewritten),
                         [("efi/linux/omarchy_linux-aurora.efi", hashlib.blake2b(written).hexdigest())])
        self.assertNotIn(hashlib.blake2b(uki).hexdigest().encode(), rewritten)
        self.rewriter.verify_menu(rewritten)
        with self.assertRaisesRegex(IdentityError, "does not match the kernel image written"):
            self.rewriter.verify_menu(menu.replace(LEGACY_ROOT.encode(), self.value.root_uuid.encode()))

    def test_a_pin_that_names_no_payload_kernel_image_is_refused(self):
        self.rewriter.add_kernel_image("EFI/Linux/omarchy_linux-aurora.efi", self.UKI)
        cases = {
            "unknown file": self._pinned_menu(self.UKI, "boot():/EFI/Linux/other.efi"),
            "stale hash": self._pinned_menu(b"another kernel image"),
        }
        for name, menu in cases.items():
            with self.subTest(name), self.assertRaisesRegex(IdentityError, "limine.conf"):
                self.rewriter.rewrite("limine.conf", menu)
        with self.assertRaisesRegex(IdentityError, "not a kernel image of the payload"):
            identity.EspRewriter(
                self.value, original_root=LEGACY_ROOT, original_boot=LEGACY_BOOT,
                original_esp_volume_id=identity.LEGACY_ESP_VOLUME_ID,
            ).rewrite("limine.conf", self._pinned_menu(self.UKI))

    def test_a_kernel_image_that_does_not_boot_the_image_root_is_refused(self):
        with self.assertRaisesRegex(IdentityError, "does not boot"):
            self.rewriter.rewrite("EFI/Linux/omarchy.efi", b"root=/dev/sda2")


class PartitionIdentityTests(unittest.TestCase):
    def test_each_file_system_is_read(self):
        fat = bytearray(4096)
        fat[67:71] = (0x4F4D5801).to_bytes(4, "little")
        fat[82:87] = b"FAT32"
        fat[510:512] = b"\x55\xaa"
        ext4 = bytearray(0x11000)
        ext4[1024:2048] = ext4_superblock()
        btrfs = bytearray(0x11000)
        btrfs[0x10000:0x11000] = btrfs_superblock(0x10000)
        luks = bytearray(4096)
        luks[:6] = identity.LUKS_MAGIC
        luks[168:204] = NEW_ROOT.encode()
        for data, expected in ((fat, 0x4F4D5801), (ext4, LEGACY_BOOT), (btrfs, LEGACY_ROOT),
                               (luks, NEW_ROOT), (bytes(4096), None)):
            with self.subTest(expected=expected):
                self.assertEqual(identity.read_partition_identity(io.BytesIO(bytes(data))), expected)
        self.assertTrue(identity.is_legacy(0x4F4D5801))
        self.assertTrue(identity.is_legacy(LEGACY_ROOT.upper()))
        self.assertTrue(identity.is_legacy("4f4d-5801"))
        self.assertFalse(identity.is_legacy(NEW_ROOT))


if __name__ == "__main__":
    unittest.main()
