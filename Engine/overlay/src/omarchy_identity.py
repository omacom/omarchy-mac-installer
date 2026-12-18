# SPDX-License-Identifier: MIT
"""Per-install filesystem identities for Omarchy's ESP, Boot and Root.

Every image before this contract formats its ESP with FAT serial 4F4D-5801
and builds Boot (ext4) and Root (btrfs) with fixed UUIDs, and every install
written from it binds its kernel command line, fstab, initramfs and boot
scripts to those values. Two such installs on one Mac resolve each other's
filesystems. An install can't change what an existing one on the disk binds
to, so each new install gets its own identities instead:

* the ESP's FAT serial is chosen before newfs_msdos formats it;
* the Boot and Root images are restamped while they are written, touching
  only their superblocks (ext4: s_uuid, with metadata_csum_seed preserving
  every metadata checksum; btrfs: fsid, with metadata_uuid preserving every
  tree block's stamp), each re-checksummed;
* the ESP's Limine menu and unified kernel images name the new UUIDs in
  place of the image's (same length, so nothing moves);
* omarchy/identity.conf on the ESP records the new identities and the GPT
  PARTUUIDs, so the installed system can bind to them and refuse an ESP or
  Boot partition that belongs to another install.

Identities derive from the partitions' GPT PARTUUIDs, which diskutil creates
at random, so a retry re-derives the same values from the same partitions.
"""

import hashlib
import re
import struct
import uuid as uuid_module

CONTRACT = "omarchy-per-install-v1"
TEMPLATE_KEY = "filesystem_identity"
RECORD_PATH = ("omarchy", "identity.conf")

LEGACY_ROOT_UUID = "4f4d5801-524f-4f54-8000-000000000001"
LEGACY_BOOT_UUID = "4f4d5801-424f-4f54-8000-000000000001"
LEGACY_ESP_VOLUME_ID = 0x4F4D5801

SUPERBLOCK_REGION = 4096


class IdentityError(Exception):
    pass


def _crc32c_table():
    table = []
    for byte in range(256):
        crc = byte
        for _ in range(8):
            crc = (crc >> 1) ^ 0x82F63B78 if crc & 1 else crc >> 1
        table.append(crc)
    return table


_CRC32C = _crc32c_table()


def crc32c_raw(seed, data):
    """CRC-32C without the final inversion (ext4's ext4_chksum)."""
    crc = seed
    for byte in bytes(data):
        crc = _CRC32C[(crc ^ byte) & 0xFF] ^ (crc >> 8)
    return crc


def crc32c(data):
    """Standard CRC-32C (btrfs's superblock checksum)."""
    return crc32c_raw(0xFFFFFFFF, data) ^ 0xFFFFFFFF


def esp_uuid_string(volume_id):
    """The FAT serial as blkid, fstab and mount name it: XXXX-XXXX."""
    return f"{volume_id >> 16:04X}-{volume_id & 0xFFFF:04X}"


def _normalized_partuuid(value):
    if not isinstance(value, str) or not value.strip():
        raise IdentityError("a partition has no GPT PARTUUID")
    return value.strip().lower()


def _derived_bytes(role, partuuid, counter):
    material = f"omarchy.apple.filesystem-identity|1|{role}|{partuuid}|{counter}"
    return hashlib.sha256(material.encode("utf-8")).digest()


def _derived_uuid(role, partuuid, forbidden):
    for counter in range(64):
        raw = bytearray(_derived_bytes(role, partuuid, counter)[:16])
        raw[6] = (raw[6] & 0x0F) | 0x40
        raw[8] = (raw[8] & 0x3F) | 0x80
        value = str(uuid_module.UUID(bytes=bytes(raw)))
        if value not in forbidden:
            return value
    raise IdentityError("could not derive a distinct filesystem UUID")


def derive_esp_volume_id(esp_partuuid, forbidden=()):
    partuuid = _normalized_partuuid(esp_partuuid)
    taken = {LEGACY_ESP_VOLUME_ID, 0, *forbidden}
    for counter in range(64):
        value = int.from_bytes(_derived_bytes("esp", partuuid, counter)[:4], "big")
        if value not in taken:
            return value
    raise IdentityError("could not derive a distinct ESP serial")


class InstallIdentity:
    def __init__(self, *, esp_partuuid, boot_partuuid, root_partuuid,
                 esp_volume_id, boot_uuid, root_uuid):
        self.esp_partuuid = esp_partuuid
        self.boot_partuuid = boot_partuuid
        self.root_partuuid = root_partuuid
        self.esp_volume_id = esp_volume_id
        self.boot_uuid = boot_uuid
        self.root_uuid = root_uuid

    @property
    def esp_uuid(self):
        return esp_uuid_string(self.esp_volume_id)

    def __eq__(self, other):
        return isinstance(other, InstallIdentity) and vars(self) == vars(other)

    def record(self):
        """omarchy/identity.conf: key=value lines the installed system reads."""
        lines = [
            "format=1",
            f"esp_partuuid={self.esp_partuuid}",
            f"esp_uuid={self.esp_uuid}",
            f"boot_partuuid={self.boot_partuuid}",
            f"boot_uuid={self.boot_uuid}",
            f"root_partuuid={self.root_partuuid}",
            f"root_uuid={self.root_uuid}",
        ]
        return ("\n".join(lines) + "\n").encode("ascii")


def derive_identity(esp_partuuid, boot_partuuid, root_partuuid, *,
                    esp_volume_id=None, existing=()):
    """The identities of the install on these three partitions.

    EXISTING holds the filesystem UUIDs and FAT serials already on the disk;
    none of them, and none of the image's fixed values, is ever chosen.
    """
    existing_uuids = {str(value).lower() for value in existing if isinstance(value, str)}
    existing_serials = {value for value in existing if isinstance(value, int)}
    if esp_volume_id is None:
        esp_volume_id = derive_esp_volume_id(esp_partuuid, existing_serials)
    forbidden = {LEGACY_ROOT_UUID, LEGACY_BOOT_UUID, *existing_uuids}
    boot_uuid = _derived_uuid("boot", _normalized_partuuid(boot_partuuid), forbidden)
    root_uuid = _derived_uuid("root", _normalized_partuuid(root_partuuid), forbidden | {boot_uuid})
    if esp_volume_id in (0, LEGACY_ESP_VOLUME_ID) or esp_volume_id in existing_serials:
        raise IdentityError("the ESP serial is not distinct from the disk's other filesystems")
    return InstallIdentity(
        esp_partuuid=_normalized_partuuid(esp_partuuid),
        boot_partuuid=_normalized_partuuid(boot_partuuid),
        root_partuuid=_normalized_partuuid(root_partuuid),
        esp_volume_id=esp_volume_id,
        boot_uuid=boot_uuid,
        root_uuid=root_uuid,
    )


# ── btrfs ────────────────────────────────────────────────────────────────
BTRFS_MAGIC = b"_BHRfS_M"
BTRFS_MIRRORS = (0x10000, 0x4000000, 0x4000000000)
BTRFS_CSUM_CRC32C = 0
BTRFS_CSUM_SHA256 = 2
BTRFS_INCOMPAT_METADATA_UUID = 1 << 10
BTRFS_FLAG_SEEDING = 1 << 32
BTRFS_FLAG_CHANGING_FSID = 1 << 35
BTRFS_FLAG_CHANGING_FSID_V2 = 1 << 36


def btrfs_fsid(block):
    if len(block) < SUPERBLOCK_REGION or block[0x40:0x48] != BTRFS_MAGIC:
        raise IdentityError("not a btrfs superblock")
    return str(uuid_module.UUID(bytes=bytes(block[0x20:0x30])))


def _btrfs_checksum(block, csum_type):
    if csum_type == BTRFS_CSUM_CRC32C:
        return struct.pack("<I", crc32c(block[0x20:SUPERBLOCK_REGION])).ljust(32, b"\0")
    if csum_type == BTRFS_CSUM_SHA256:
        return hashlib.sha256(block[0x20:SUPERBLOCK_REGION]).digest()
    raise IdentityError("unsupported btrfs checksum type")


def restamp_btrfs_superblock(block, new_fsid, *, offset, expected_fsid=None):
    """One btrfs superblock copy with fsid NEW_FSID, its trees left alone.

    The incompat metadata_uuid feature keeps the original fsid as the stamp
    every tree block and the device item carry, as btrfstune -m does.
    """
    block = bytearray(block)
    if len(block) != SUPERBLOCK_REGION or block[0x40:0x48] != BTRFS_MAGIC:
        raise IdentityError("not a btrfs superblock")
    if struct.unpack_from("<Q", block, 0x30)[0] != offset:
        raise IdentityError("btrfs superblock copy is not at its own offset")
    csum_type = struct.unpack_from("<H", block, 0xC4)[0]
    if bytes(block[:32]) != _btrfs_checksum(block, csum_type):
        raise IdentityError("btrfs superblock checksum does not match")
    flags = struct.unpack_from("<Q", block, 0x38)[0]
    if flags & (BTRFS_FLAG_SEEDING | BTRFS_FLAG_CHANGING_FSID | BTRFS_FLAG_CHANGING_FSID_V2):
        raise IdentityError("btrfs superblock is a seed or mid fsid change")
    if struct.unpack_from("<Q", block, 0x88)[0] != 1:
        raise IdentityError("btrfs image spans more than one device")
    fsid = bytes(block[0x20:0x30])
    if expected_fsid is not None and fsid != uuid_module.UUID(expected_fsid).bytes:
        raise IdentityError("btrfs superblock copies disagree on the fsid")
    incompat = struct.unpack_from("<Q", block, 0xBC)[0]
    if not incompat & BTRFS_INCOMPAT_METADATA_UUID:
        block[0x23B:0x24B] = fsid
        struct.pack_into("<Q", block, 0xBC, incompat | BTRFS_INCOMPAT_METADATA_UUID)
    new = uuid_module.UUID(new_fsid).bytes
    if new == bytes(block[0x23B:0x24B]) or new == fsid:
        raise IdentityError("the new btrfs fsid is not distinct")
    block[0x20:0x30] = new
    block[:32] = _btrfs_checksum(block, csum_type)
    return bytes(block)


# ── ext4 ─────────────────────────────────────────────────────────────────
EXT4_MAGIC = 0xEF53
EXT4_COMPAT_SPARSE_SUPER2 = 0x200
EXT4_INCOMPAT_META_BG = 0x10
EXT4_INCOMPAT_64BIT = 0x80
EXT4_INCOMPAT_CSUM_SEED = 0x2000
EXT4_RO_COMPAT_SPARSE_SUPER = 0x1
EXT4_RO_COMPAT_GDT_CSUM = 0x10
EXT4_RO_COMPAT_METADATA_CSUM = 0x400
EXT4_SUPERBLOCK = 1024


def ext4_uuid(superblock):
    if len(superblock) < EXT4_SUPERBLOCK or struct.unpack_from("<H", superblock, 0x38)[0] != EXT4_MAGIC:
        raise IdentityError("not an ext4 superblock")
    return str(uuid_module.UUID(bytes=bytes(superblock[0x68:0x78])))


def _ext4_fields(sb):
    compat, incompat, ro_compat = struct.unpack_from("<III", sb, 0x5C)
    return compat, incompat, ro_compat


def ext4_backup_offsets(superblock, image_size):
    """(offset, group) of each backup superblock a primary SUPERBLOCK implies."""
    sb = bytes(superblock)
    compat, incompat, ro_compat = _ext4_fields(sb)
    if compat & EXT4_COMPAT_SPARSE_SUPER2 or incompat & EXT4_INCOMPAT_META_BG:
        raise IdentityError("unsupported ext4 superblock layout")
    blocks = struct.unpack_from("<I", sb, 0x04)[0]
    if incompat & EXT4_INCOMPAT_64BIT:
        blocks |= struct.unpack_from("<I", sb, 0x150)[0] << 32
    first = struct.unpack_from("<I", sb, 0x14)[0]
    log_size = struct.unpack_from("<I", sb, 0x18)[0]
    per_group = struct.unpack_from("<I", sb, 0x20)[0]
    if log_size > 6 or per_group <= 0 or blocks <= first:
        raise IdentityError("invalid ext4 geometry")
    block_size = 1024 << log_size
    groups = (blocks - first + per_group - 1) // per_group

    def has_backup(group):
        if not ro_compat & EXT4_RO_COMPAT_SPARSE_SUPER or group <= 1:
            return True
        for base in (3, 5, 7):
            value = base
            while value < group:
                value *= base
            if value == group:
                return True
        return False

    offsets = []
    for group in range(1, groups):
        if has_backup(group):
            offset = (group * per_group + first) * block_size
            if offset + EXT4_SUPERBLOCK <= image_size:
                offsets.append((offset, group))
    return offsets


def restamp_ext4_superblock(superblock, new_uuid, *, group=0, expected_uuid=None):
    """One ext4 superblock copy with s_uuid NEW_UUID, all else checksum-stable.

    metadata_csum seeds every metadata checksum with the UUID unless
    metadata_csum_seed records the seed; setting it first (as tune2fs -U
    does on a mounted file system) keeps every group descriptor, inode and
    bitmap checksum valid. gdt_csum (crc16 over the UUID) is refused.
    """
    sb = bytearray(superblock)
    if len(sb) != EXT4_SUPERBLOCK or struct.unpack_from("<H", sb, 0x38)[0] != EXT4_MAGIC:
        raise IdentityError("not an ext4 superblock")
    if struct.unpack_from("<H", sb, 0x5A)[0] != group:
        raise IdentityError("ext4 superblock copy names another group")
    compat, incompat, ro_compat = _ext4_fields(sb)
    old = bytes(sb[0x68:0x78])
    if expected_uuid is not None and old != uuid_module.UUID(expected_uuid).bytes:
        raise IdentityError("ext4 superblock copies disagree on the UUID")
    metadata_csum = bool(ro_compat & EXT4_RO_COMPAT_METADATA_CSUM)
    if metadata_csum:
        if sb[0x175] != 1:
            raise IdentityError("unsupported ext4 checksum type")
        stored = struct.unpack_from("<I", sb, 0x3FC)[0]
        if stored != crc32c_raw(0xFFFFFFFF, sb[:0x3FC]):
            raise IdentityError("ext4 superblock checksum does not match")
        if not incompat & EXT4_INCOMPAT_CSUM_SEED:
            struct.pack_into("<I", sb, 0x270, crc32c_raw(0xFFFFFFFF, old))
            struct.pack_into("<I", sb, 0x60, incompat | EXT4_INCOMPAT_CSUM_SEED)
    elif ro_compat & EXT4_RO_COMPAT_GDT_CSUM:
        raise IdentityError("ext4 group descriptor checksums depend on the UUID")
    new = uuid_module.UUID(new_uuid).bytes
    if new == old:
        raise IdentityError("the new ext4 UUID is not distinct")
    sb[0x68:0x78] = new
    if metadata_csum:
        struct.pack_into("<I", sb, 0x3FC, crc32c_raw(0xFFFFFFFF, sb[:0x3FC]))
    return bytes(sb)


# ── streaming image restamp ──────────────────────────────────────────────
class ImageRestamper:
    """Restamps a Boot or Root image as its bytes stream past.

    Called with each chunk and its offset, in order; the superblocks must not
    straddle a chunk (chunks are 4 KiB multiples). finish() fails unless every
    copy the image holds was restamped.
    """

    def __init__(self, kind, new_uuid, size):
        if kind not in ("ext4", "btrfs"):
            raise IdentityError("unknown image file system")
        self.kind = kind
        self.new_uuid = new_uuid
        self.size = size
        self.original_uuid = None
        if kind == "btrfs":
            self.pending = {offset: SUPERBLOCK_REGION for offset in BTRFS_MIRRORS
                            if offset + SUPERBLOCK_REGION <= size}
            if 0x10000 not in self.pending:
                raise IdentityError("btrfs image is too small")
        else:
            self.pending = {1024: EXT4_SUPERBLOCK}
        self.groups = {1024: 0}
        self.done = []

    def __call__(self, offset, chunk):
        end = offset + len(chunk)
        patched = None
        while True:
            # Restamping the primary ext4 superblock adds its backups.
            regions = [region for region, length in sorted(self.pending.items())
                       if region < end and region + length > offset]
            if not regions:
                break
            region = regions[0]
            length = self.pending[region]
            if region < offset or region + length > end:
                raise IdentityError("a superblock straddles an image chunk")
            if patched is None:
                patched = bytearray(chunk)
            start = region - offset
            patched[start:start + length] = self._restamp(region, bytes(patched[start:start + length]))
        return chunk if patched is None else bytes(patched)

    def _restamp(self, region, data):
        del self.pending[region]
        self.done.append(region)
        if self.kind == "btrfs":
            if self.original_uuid is None:
                self.original_uuid = btrfs_fsid(data)
            return restamp_btrfs_superblock(data, self.new_uuid, offset=region,
                                            expected_fsid=self.original_uuid)
        if region == 1024:
            self.original_uuid = ext4_uuid(data)
            for backup, group in ext4_backup_offsets(data, self.size):
                self.pending[backup] = EXT4_SUPERBLOCK
                self.groups[backup] = group
            return restamp_ext4_superblock(data, self.new_uuid)
        return restamp_ext4_superblock(data, self.new_uuid, group=self.groups[region],
                                       expected_uuid=self.original_uuid)

    def finish(self):
        if self.pending:
            raise IdentityError("the image ended before every superblock was restamped")


def image_kind(name):
    return {"boot.img": "ext4", "root.img": "btrfs"}.get(name)


def read_image_uuid(kind, prefix):
    """The UUID of an image from its first bytes (at least 68 KiB for btrfs)."""
    if kind == "btrfs":
        return btrfs_fsid(prefix[0x10000:0x10000 + SUPERBLOCK_REGION])
    return ext4_uuid(prefix[1024:2048])


def dry_run_restamp(kind, stream, size, new_uuid):
    """Restamp every superblock copy of an image read from STREAM without
    writing anything, so a layout the restamp can't handle is refused before
    any disk changes. Reads (or skips over) only up to the last copy."""
    restamper = ImageRestamper(kind, new_uuid, size)
    position = 0
    while restamper.pending:
        region = min(restamper.pending)
        length = restamper.pending[region]
        if region < position:
            raise IdentityError("the image's superblock copies overlap")
        while position < region:
            skipped = stream.read(min(1 << 20, region - position))
            if not skipped:
                raise IdentityError("the image ended before every superblock was restamped")
            position += len(skipped)
        data = stream.read(length)
        if len(data) != length:
            raise IdentityError("the image ended before every superblock was restamped")
        restamper(region, data)
        position += length
    restamper.finish()
    return restamper


# ── ESP files ────────────────────────────────────────────────────────────
MAXIMUM_REWRITTEN_FILE = 512 * 1024 * 1024


def is_rewritten_esp_file(relative):
    parts = relative.split("/")
    if relative == "limine.conf":
        return True
    return (len(parts) == 3 and parts[0] == "EFI" and parts[1] == "Linux"
            and parts[2].lower().endswith(".efi"))


# Limine pins a file with "<path>#<BLAKE2b-512 hex>" and refuses one whose
# hash differs, so a pinned kernel image that is rewritten is re-pinned.
LIMINE_PIN = re.compile(rb"(?P<uri>[^\s#]+)#(?P<hash>[0-9A-Fa-f]{128})(?![0-9A-Za-z])")
LIMINE_RESOURCE = re.compile(rb"^[A-Za-z_]+\([^)]*\):/*")


def limine_hash(data):
    """The hash Limine verifies a pinned file against: BLAKE2b-512, hex."""
    return hashlib.blake2b(data, digest_size=64).hexdigest()


def _pinned_relative(uri):
    path = LIMINE_RESOURCE.sub(b"", uri, count=1)
    return path.decode("ascii", "replace").lower()


class EspRewriter:
    """Same-length replacement of the image's identities in boot files.

    limine.conf may pin a kernel image by hash; each rewritten kernel image
    must be added (add_kernel_image) before the menu is rewritten, so its
    pin can name the bytes the install actually writes.
    """

    def __init__(self, identity, *, original_root, original_boot, original_esp_volume_id):
        pairs = [
            (original_root, identity.root_uuid),
            (original_boot, identity.boot_uuid),
            (esp_uuid_string(original_esp_volume_id), identity.esp_uuid),
        ]
        self.root_argument = f"root=UUID={original_root.lower()}".encode("ascii")
        self.replacements = []
        self.kernel_hashes = {}
        for old, new in pairs:
            for transform in (str.lower, str.upper):
                old_bytes, new_bytes = transform(old).encode("ascii"), transform(new).encode("ascii")
                if len(old_bytes) != len(new_bytes) or old_bytes == new_bytes:
                    raise IdentityError("identity replacement changes length")
                self.replacements.append((old_bytes, new_bytes))

    def add_kernel_image(self, relative, data):
        """Rewrite one kernel image and remember its hash before and after."""
        rewritten = self.rewrite(relative, data)
        if relative != "limine.conf" and is_rewritten_esp_file(relative):
            self.kernel_hashes[relative.lower()] = (limine_hash(data), limine_hash(rewritten))
        return rewritten

    def _replace(self, relative, data):
        for old, new in self.replacements:
            data = data.replace(old, new)
        for old, _ in self.replacements:
            if old in data:
                raise IdentityError(f"{relative} still names the image's identity")
        return data

    def _repin(self, data):
        def repin(match):
            relative = _pinned_relative(match["uri"])
            hashes = self.kernel_hashes.get(relative)
            if hashes is None:
                raise IdentityError(f"limine.conf pins {relative}, which is not a kernel image of the payload")
            old, new = hashes
            if match["hash"].decode("ascii").lower() != old:
                raise IdentityError(f"limine.conf's hash for {relative} does not match the payload")
            return match["uri"] + b"#" + new.encode("ascii")

        return LIMINE_PIN.sub(repin, data)

    def pins(self, data):
        """(relative path, hash) of every file a Limine menu pins."""
        return [(_pinned_relative(match["uri"]), match["hash"].decode("ascii").lower())
                for match in LIMINE_PIN.finditer(data)]

    def verify_menu(self, data):
        """Fail unless every pin in a rewritten menu names its rewritten kernel image."""
        for relative, pinned in self.pins(data):
            hashes = self.kernel_hashes.get(relative)
            if hashes is None or hashes[1] != pinned:
                raise IdentityError(f"limine.conf's hash for {relative} does not match the kernel image written")

    def rewrite(self, relative, data):
        if not is_rewritten_esp_file(relative):
            return data
        if len(data) > MAXIMUM_REWRITTEN_FILE:
            raise IdentityError(f"{relative} is too large to rewrite")
        if relative == "limine.conf":
            rewritten = self._replace(relative, self._repin(data))
            self.verify_menu(rewritten)
            return rewritten
        if self.root_argument not in data:
            raise IdentityError(f"{relative} does not boot the image's root by UUID")
        return self._replace(relative, data)


# ── what is already on the disk ──────────────────────────────────────────
LUKS_MAGIC = b"LUKS\xba\xbe"


def read_partition_identity(stream):
    """A partition's file system identity from its first 68 KiB: a FAT serial
    (int), an ext4, btrfs or LUKS UUID (str), or None."""
    head = stream.read(0x11000)
    if len(head) >= 512 and head[510:512] == b"\x55\xaa" and head[82:87] == b"FAT32":
        return int.from_bytes(head[67:71], "little")
    if len(head) >= 2048 and struct.unpack_from("<H", head, 1024 + 0x38)[0] == EXT4_MAGIC:
        return ext4_uuid(head[1024:2048])
    if len(head) >= 0x11000 and head[0x10040:0x10048] == BTRFS_MAGIC:
        return btrfs_fsid(head[0x10000:0x11000])
    if head[:6] == LUKS_MAGIC and len(head) >= 208:
        value = head[168:208].split(b"\0", 1)[0].decode("ascii", "replace").strip().lower()
        return value or None
    return None


def is_legacy(value):
    if isinstance(value, int):
        return value == LEGACY_ESP_VOLUME_ID
    return isinstance(value, str) and value.lower() in (
        LEGACY_ROOT_UUID, LEGACY_BOOT_UUID, esp_uuid_string(LEGACY_ESP_VOLUME_ID).lower())
