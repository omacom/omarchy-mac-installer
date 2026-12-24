# SPDX-License-Identifier: MIT
"""Minimal offline-only firmware parsing worker (Phase 5B Adapter A).

Consumes an allowlisted, symlink-free, SHA-256-verified firmware acquisition
bundle produced by `PrivilegedFirmwareAcquisition` and emits the exact 5-artifact
output contract:
  - vendorfw/firmware.tar
  - vendorfw/firmware.cpio
  - vendorfw/manifest.txt
  - vendorfw/u-boot/asmedia/asm2214a-apple.bin (optional)
  - asahi/all_firmware.tar.gz

Isolation guarantees (enforced by AST tests):
  - ZERO imports of `main`, `stub`, `diskutil`, `system`, `osenum`, `osinstall`,
    `urlcache`, `omarchy_asahi`, `omarchy_runtime`, `omarchy_planner`,
    `omarchy_execution`, `omarchy_contract`, `omarchy_stage1`, `omarchy_image`,
    `omarchy_recovery`, `omarchy_stub_worker`, `omarchy_apple_aea`, or
    `subprocess`.
  - Never spawns subprocesses, never opens raw disk devices, never reads files
    outside `--bundle`, and never collects or archives device-private root keys
    (`MSRk-*`, `apple/msrk-j700.bin`).
"""

from __future__ import annotations

import argparse
import contextlib
from dataclasses import dataclass, replace
import errno
import gzip
import hashlib
import io
import json
import logging
import os
from pathlib import Path, PurePosixPath
import plistlib
import posixpath
import re
import secrets
import stat
import sys
import tarfile
import unicodedata
from xml.parsers.expat import ExpatError

import omarchy_als
import omarchy_isp
import omarchy_mesa
import omarchy_mt7932
import omarchy_mt7932_policy
import omarchy_wifi

SCHEMA_VERSION = 1
MANIFEST_FILENAME = "acquisition-manifest.json"
CPIO_NEWC_MAGIC = b"070701"
HEX8_PATTERN = re.compile(rb"^[0-9A-Fa-f]{8}$")
SHA256_LOWER_PATTERN = re.compile(r"^[0-9a-f]{64}$")
DEVICE_CLASS_PATTERN = re.compile(r"^[a-z][a-z0-9]{1,31}$")
DEVICE_IDENTIFIER_PATTERN = re.compile(r"^[a-z0-9,_-]{3,64}$")
CHIP_ID_PATTERN = re.compile(r"^0x[0-9a-f]{1,8}$")
MACOS_VERSION_PATTERN = re.compile(r"^(?:0|[1-9][0-9]*)(?:\.(?:0|[1-9][0-9]*)){1,3}$")
SFR_VERSION_PATTERN = re.compile(r"^[0-9]+(?:\.[0-9]+){1,4}(?:,[0-9]+)?$")
SAFE_FILENAME_PATTERN = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$")

MAX_MANIFEST_BYTES = 4 * 1024 * 1024
MAX_FILE_COUNT = 4096
MAX_WIFI_ALIAS_COUNT = 8192
MAX_FACTORY_METADATA_FILE_BYTES = 16 * 1024 * 1024
MAX_PERIPHERAL_FILE_BYTES = 64 * 1024 * 1024
MAX_BLUETOOTH_FILE_BYTES = MAX_PERIPHERAL_FILE_BYTES
MAX_KERNEL_FILE_BYTES = 256 * 1024 * 1024
MAX_ASMEDIA_FILE_BYTES = 16 * 1024 * 1024
# Output artifact ceilings aligned 1:1 with FirmwareOutputContractVerifier,
# BootAndRecoveryStager, and macOS 13 RecoveryInstallData.
MAX_VENDOR_ARCHIVE_BYTES = 256 << 20
MAX_MANIFEST_TXT_BYTES = 1 << 20
MAX_ASMEDIA_OUTPUT_BYTES = 16 << 20
MAX_FALLBACK_ARCHIVE_BYTES = 512 << 20
CATEGORY_LIMITS = {
    "isc_factory": 64 << 20,
    "ioreg_snapshot": 32 << 20,
    "recovery_input": 512 << 20,
    "ipsw_input": 512 << 20,
    "installed_system_wifi": 256 << 20,
}
MAX_TOTAL_BUNDLE_BYTES = 1024 << 20
MAX_ERROR_MESSAGE_CHARS = 512
MAX_WARNING_MESSAGE_CHARS = 256
MAX_WARNINGS = 32

# Authoritative pinned Apple 25G83 radio firmware inputs (must match
# `Engine/overlay/src/omarchy_apple_aea.py`, `j700-25G83-ranges.json`, and
# `FirmwareAcquisitionManifest.authoritative25G83RadioPins`).
AUTHORITATIVE_25G83_RADIO_PINS: dict[str, tuple[int, str]] = {
    "sunrise/IZUBA_W7932_2.bin": (
        1190788,
        "aa9ca3443279aa2878ca8275e69829d429fa8856ca74b84da1f65f7c2da989d4",
    ),
    "sunrise/IZUBA_WIFI_MT7932_patch_mcu_1_2_hdr.bin": (
        33568,
        "60e37f53dbc6d757c2a23fb125e53b0b04c0104be5315910885955d0f6b57379",
    ),
    "sunrise/IZUBA_PPR_MT7932.bin": (
        412,
        "5b3193034aed2b73be88dc8074699992a04c0e450d051d52af44489093b9b1e8",
    ),
    "sunrise/IZUBA_wifi.cfg": (
        1696,
        "9f1adcb329c47a25421cad3ede473e1fdf41edb36f295f17f021d2689430899d",
    ),
    "sunrise/IZUBA_db.dat": (
        133959,
        "a61e0b70cbc9a381fc41ff9afa8f036cbd032cadad66209134d4a5adfa18c8b2",
    ),
    "sunrise/IZUBA_TxPwrLimit_MT79x1.dat": (
        20104839,
        "03ee51df5231d131c1976f1d2ea7f81a1396988e63a132a318a9893e8ef5ec38",
    ),
    "sunrise/IZUBA_TxPwrLimit_SAR.dat": (
        153930,
        "d8dc9dfff2ad2d1ddf301d892e60c93f476603992f71de9e742194a395ca850d",
    ),
    "sunrise/IZUBA_TxPwrLimit_2gCommonPath.dat": (
        48957,
        "43185e334cb074b9c89b71aa6440d5d22cc45e9d8dc1fdc66c8a4933f2376b6c",
    ),
    "sunrise/IZUBA_TxPwrLimit_SDB.dat": (
        1119,
        "042906f4b23f05d82f211549b22f195a57d3437b137009fda0a0e40935abbfd0",
    ),
    "bluetooth/MT7932B0_OS_TypeB_0.1.44.0_241001003711.bin": (
        603360,
        "01cce2cbcdaf712d0f44472260e4cf1cf129f3abf4be60c035b26a8cf2f7f76e",
    ),
    "bluetooth/MT7932B1_OS_TypeB_0.1.133.0_260128190103.bin": (
        611680,
        "52d866cdd475875f7290ebea5529fda8dd72c2aec078266860993afe199f98e9",
    ),
    "bluetooth/MT7932_PTB_IzubaA_0.1.0.0_20251021141303.ptx": (
        198,
        "2d50c3e4f703f9705c39d050808f33232a5fe3b616e0f3b1444c8b30851656e7",
    ),
}

_AUDIT_HOOK_INSTALLED = False
_BLOCKED_AUDIT_EVENTS = frozenset(
    {
        "subprocess.Popen",
        "os.system",
        "os.posix_spawn",
        "os.exec",
        "os.fork",
        "os.forkpty",
        "socket.connect",
        "socket.bind",
        "socket.sendmsg",
        "socket.sendto",
        "urllib.Request",
        "http.client.connect",
    }
)


def _offline_audit_hook(event: str, args: tuple[object, ...]) -> None:
    """Runtime defense-in-depth audit hook blocking subprocess, network, and `/dev/` access."""
    if event in _BLOCKED_AUDIT_EVENTS or event.startswith("os.spawn"):
        raise PermissionError(f"offline firmware worker blocks runtime event: {event}")
    if event in ("open", "os.open") and args:
        target = args[0]
        if isinstance(target, (str, bytes, os.PathLike)):
            path_str = os.fsdecode(target)
            normalized = posixpath.normpath(path_str) if path_str.startswith("/") else path_str
            if (
                normalized == "/dev"
                or normalized.startswith("/dev/")
                or normalized == "/private/dev"
                or normalized.startswith("/private/dev/")
            ):
                raise PermissionError("offline firmware worker blocks /dev/ access")


def _install_offline_audit_hook() -> None:
    global _AUDIT_HOOK_INSTALLED
    if _AUDIT_HOOK_INSTALLED:
        return
    sys.addaudithook(_offline_audit_hook)
    _AUDIT_HOOK_INSTALLED = True

CATEGORY_DIR_PREFIXES = {
    "isc_factory": "isc_factory",
    "ioreg_snapshot": "ioreg_snapshots",
    "recovery_input": "recovery_inputs",
    "ipsw_input": "ipsw_inputs",
    "installed_system_wifi": "installed_system_wifi",
}
VALID_CATEGORIES = frozenset(CATEGORY_LIMITS.keys())
VALID_PERIPHERALS = frozenset(
    {
        "wifi",
        "bluetooth",
        "camera",
        "multitouch",
        "kernel",
        "als",
        "asmedia",
        "radio",
        "touch-id",
    }
)
ALLOWED_CAMERA_DAEMONS = frozenset({"appleh13camerad", "appleh16camerad"})
ALLOWED_WIFI_EXTS = frozenset({"trx", "txt", "clmb", "txcb", "sig"})
NEO_REQUIRED_ISP_SENSORS = ("1921_01XX", "1922_02XX", "1925_03XX")

OPTIONAL_ASMEDIA_MANIFEST_KEY = "asmedia/asm2214a-apple.bin"
OPTIONAL_ASMEDIA_OUTPUT = "vendorfw/u-boot/asmedia/asm2214a-apple.bin"
FALLBACK_ARCHIVE_OUTPUT = "asahi/all_firmware.tar.gz"

_ALLOWED_SYSTEM_SYMLINKS = {
    "/var": "private/var",
    "/tmp": "private/tmp",
    "/etc": "private/etc",
}

_FORBIDDEN_KEY_SUBSTRINGS = (
    "msrk",
    "root_key",
    "root-key",
    "rootkey",
    "private_key",
    "private-key",
    "privatekey",
    "secret_key",
    "secret-key",
    "sep_key",
    "sep-key",
    "sepkey",
    "id_rsa",
    "id_ed25519",
)

_MANIFEST_ALLOWED_KEYS = frozenset(
    {
        "schema_version",
        "host",
        "isc_factory",
        "ioreg_snapshots",
        "recovery_inputs",
        "ipsw_inputs",
        "installed_system_wifi",
    }
)
_HOST_ALLOWED_KEYS = frozenset(
    {
        "device_class",
        "device_identifier",
        "chip_id",
        "macos_version",
        "sfr_version",
        "required_peripherals",
        "optional_peripherals",
    }
)
_CAPTURED_FILE_KEYS = frozenset({"relative_path", "size_bytes", "sha256", "category"})
_ISC_FACTORY_KEYS = frozenset(
    {
        "mesa_calibration_record",
        "seal_record",
        "trust_object",
        "trust_object_current",
        "hmca_records",
    }
)
_IOREG_KEYS = frozenset(
    {
        "chosen_plist",
        "exbright_lsci_plist",
        "als_plist",
        "wlan_plist",
        "arm_io_spi2_plist",
        "bwc2_record",
    }
)
_RECOVERY_REQUIRED_KEYS = frozenset(
    {
        "wifi_files",
        "bluetooth_files",
        "camera_daemons",
        "multitouch_files",
        "kernel_files",
        "als_files",
        "asmedia_files",
    }
)
_RECOVERY_KEYS = _RECOVERY_REQUIRED_KEYS | {"wifi_aliases"}
_IPSW_KEYS = frozenset({"fud_firmware_files", "kernelcache", "pinned_radio_25g83_files"})
_SYS_WIFI_REQUIRED_KEYS = frozenset({"source_volume_read_only", "files"})
_SYS_WIFI_KEYS = _SYS_WIFI_REQUIRED_KEYS | {"wifi_aliases"}

_ANSI_ESCAPE_RE = re.compile(r"\x1b\[[0-9;?]*[A-Za-z]")
_URL_USERINFO_RE = re.compile(r"(https?://)[^/\s@]+@")
_URL_QUERY_RE = re.compile(r"(https?://[^\s?#]+)\?[^\s#]*")
_BEARER_BASIC_RE = re.compile(r"(?i)\b(authorization\s*[:=]\s*)?(bearer|basic)\s+\S+")
_QUOTED_SECRET_RE = re.compile(
    r'(?i)(["\']?(?:password|passwd|passphrase|secret|token|api[_-]?key|access[_-]?token|authorization)["\']?\s*[:=]\s*)'
    r'(?:"(?:\\.|[^"\\])*"|\'(?:\\.|[^\'\\])*\')'
)
_UNQUOTED_SECRET_RE = re.compile(
    r"(?i)\b(password|passwd|passphrase|secret|token|api[_-]?key|access[_-]?token|authorization)\s*([:=])\s*\S+"
)


def sanitize_message(raw: object, limit: int = MAX_ERROR_MESSAGE_CHARS) -> str:
    text = str(raw)
    text = _ANSI_ESCAPE_RE.sub("", text)
    text = _URL_USERINFO_RE.sub(r"\1<redacted>@", text)
    text = _URL_QUERY_RE.sub(r"\1?<redacted>", text)
    text = _BEARER_BASIC_RE.sub(r"\1\2 <redacted>", text)
    text = _QUOTED_SECRET_RE.sub(r"\1<redacted>", text)
    text = _UNQUOTED_SECRET_RE.sub(r"\1\2<redacted>", text)
    text = "".join(ch if (32 <= ord(ch) < 127) else " " for ch in text)
    text = " ".join(text.split())
    if len(text) > limit:
        text = text[: max(0, limit - 3)] + "..."
    return text or "unexpected error"


class OfflineWorkerError(RuntimeError):
    def __init__(self, code: str, message: str):
        self.code = code
        self.safe_message = sanitize_message(message, MAX_ERROR_MESSAGE_CHARS)
        super().__init__(self.safe_message)


class InvalidBundleError(OfflineWorkerError):
    def __init__(self, message: str, *, result_unsafe: bool = False):
        self.result_unsafe = result_unsafe
        super().__init__("invalid_bundle", message)


class _PostReplaceFsyncError(OSError):
    """Raised when fsync(dir_fd) fails AFTER os.replace has published the file."""


class _ResultWriteError(OfflineWorkerError):
    def __init__(self, message: str, *, result_replaced: bool):
        self.result_replaced = result_replaced
        super().__init__("result_write_failed", message)


@dataclass(frozen=True)
class CapturedFileEntry:
    relative_path: str
    size_bytes: int
    sha256: str
    category: str


@dataclass(frozen=True)
class HostMetadata:
    device_class: str
    device_identifier: str
    chip_id: str
    macos_version: str
    sfr_version: str
    required_peripherals: tuple[str, ...]
    optional_peripherals: tuple[str, ...]


@dataclass(frozen=True)
class ParsedManifest:
    host: HostMetadata
    mesa_calibration_record: CapturedFileEntry | None
    seal_record: CapturedFileEntry | None
    trust_object: CapturedFileEntry | None
    trust_object_current: CapturedFileEntry | None
    hmca_records: tuple[CapturedFileEntry, ...]
    chosen_plist: CapturedFileEntry | None
    exbright_lsci_plist: CapturedFileEntry | None
    als_plist: CapturedFileEntry | None
    wlan_plist: CapturedFileEntry | None
    arm_io_spi2_plist: CapturedFileEntry | None
    bwc2_record: CapturedFileEntry | None
    recovery_wifi: tuple[CapturedFileEntry, ...]
    recovery_bluetooth: tuple[CapturedFileEntry, ...]
    recovery_camera_daemons: tuple[CapturedFileEntry, ...]
    recovery_multitouch: tuple[CapturedFileEntry, ...]
    recovery_kernel: tuple[CapturedFileEntry, ...]
    recovery_als: tuple[CapturedFileEntry, ...]
    recovery_asmedia: tuple[CapturedFileEntry, ...]
    ipsw_fud_files: tuple[CapturedFileEntry, ...]
    ipsw_kernelcache: CapturedFileEntry | None
    ipsw_pinned_radio_25g83: tuple[CapturedFileEntry, ...]
    system_wifi_read_only: bool
    system_wifi_files: tuple[CapturedFileEntry, ...]
    all_files: dict[str, CapturedFileEntry]
    recovery_wifi_aliases: dict[str, str] | None = None
    system_wifi_aliases: dict[str, str] | None = None
    manifest_sha256: str = ""


@dataclass(frozen=True)
class FirmwareModules:
    core: object
    cpio: object
    bluetooth: object
    wifi: object
    isp: object
    multitouch: object
    kernel: object
    asmedia: object


def _load_asahi_firmware() -> FirmwareModules:
    """Import offline parsing modules from `asahi_firmware` strictly on demand.

    Note: `asahi_firmware.als` is deliberately NOT imported because its live
    `load()` invokes `subprocess.run(["ioreg", ...])`. ALS snapshots are parsed
    purely offline via `plistlib.loads` and `omarchy_als`.
    """
    try:
        import asahi_firmware.asmedia as fw_asmedia
        import asahi_firmware.bluetooth as fw_bluetooth
        import asahi_firmware.core as fw_core
        import asahi_firmware.cpio as fw_cpio
        import asahi_firmware.isp as fw_isp
        import asahi_firmware.kernel as fw_kernel
        import asahi_firmware.multitouch as fw_multitouch
        import asahi_firmware.wifi as fw_wifi
    except ModuleNotFoundError as error:
        raise OfflineWorkerError(
            "asahi_firmware_unavailable",
            f"offline asahi_firmware module is unavailable: {error}",
        ) from error
    return FirmwareModules(
        core=fw_core,
        cpio=fw_cpio,
        bluetooth=fw_bluetooth,
        wifi=fw_wifi,
        isp=fw_isp,
        multitouch=fw_multitouch,
        kernel=fw_kernel,
        asmedia=fw_asmedia,
    )


# MARK: - Allowlists, Denylists & Path / FD Validation


def is_forbidden_key_path(path: str) -> bool:
    for component in path.split("/"):
        low = component.lower()
        if (
            low == "sep"
            or low.startswith("sep-")
            or low.startswith("sep_")
            or low.endswith((".pem", ".p12", ".key"))
        ):
            return True
        if any(token in low for token in _FORBIDDEN_KEY_SUBSTRINGS):
            return True
    return False


def _is_allowlisted_seal(name: str) -> bool:
    return (
        name.startswith("seal-")
        and not name.endswith("-current")
        and len(name) > len("seal-")
        and SAFE_FILENAME_PATTERN.fullmatch(name) is not None
        and not is_forbidden_key_path(name)
    )


def _allowlisted_trustobject_digest(name: str) -> str | None:
    if not name.startswith("trustobject-"):
        return None
    suffix = name[len("trustobject-") :].lower()
    return suffix if SHA256_LOWER_PATTERN.fullmatch(suffix) is not None else None


def _is_allowlisted_bwc2(name: str) -> bool:
    return (
        name.startswith("BWC2-")
        and not name.endswith("-current")
        and len(name) > len("BWC2-")
        and SAFE_FILENAME_PATTERN.fullmatch(name) is not None
        and not is_forbidden_key_path(name)
    )


def _is_allowlisted_hmca(name: str) -> bool:
    return (
        name.startswith("HmCA")
        and len(name) > len("HmCA")
        and SAFE_FILENAME_PATTERN.fullmatch(name) is not None
        and not is_forbidden_key_path(name)
    )


def _is_allowlisted_camera_daemon_path(rel_path: str) -> bool:
    parts = rel_path.split("/")
    return (
        len(parts) == 4
        and parts[0] == "recovery_inputs"
        and parts[1] == "usr"
        and parts[2] in ("sbin", "libexec")
        and parts[3] in ALLOWED_CAMERA_DAEMONS
    )


def _is_allowlisted_wifi_path(rel_path: str) -> bool:
    parts = rel_path.split("/")
    if not parts or "perf" in parts or "assert" in parts:
        return False
    fname = parts[-1]
    if "_gen" in fname or "." not in fname:
        return False
    ext = fname.rsplit(".", 1)[1]
    return ext in ALLOWED_WIFI_EXTS


def _is_allowlisted_pinned_25g83_path(rel_path: str) -> bool:
    parts = rel_path.split("/")
    return (
        len(parts) == 4
        and parts[0] == "ipsw_inputs"
        and parts[1] == "radio_25g83"
        and parts[2] in ("sunrise", "bluetooth")
        and SAFE_FILENAME_PATTERN.fullmatch(parts[3]) is not None
        and not is_forbidden_key_path(parts[3])
    )


def _validate_raw_path_string(raw: object, field_name: str) -> str:
    if not isinstance(raw, str) or not raw:
        raise InvalidBundleError(f"{field_name} must be a non-empty absolute path", result_unsafe=True)
    if "\x00" in raw or "\\" in raw or any(ord(ch) < 32 or ord(ch) == 127 for ch in raw):
        raise InvalidBundleError(f"{field_name} contains invalid characters", result_unsafe=True)
    posix = PurePosixPath(raw)
    if not posix.is_absolute():
        raise InvalidBundleError(f"{field_name} must be an absolute path", result_unsafe=True)
    if ".." in posix.parts:
        raise InvalidBundleError(f"{field_name} must not contain path traversal", result_unsafe=True)
    return raw


def _reject_symlink_ancestors(path: Path, field_name: str, *, leaf_must_exist: bool) -> None:
    current = Path(path.anchor)
    parts = path.parts[1:]
    for idx, part in enumerate(parts):
        if part in ("", "."):
            continue
        if part == "..":
            raise InvalidBundleError(f"{field_name} contains path traversal", result_unsafe=True)
        current = current / part
        is_leaf = idx == len(parts) - 1
        try:
            info = os.lstat(current)
        except FileNotFoundError:
            if is_leaf and not leaf_must_exist:
                return
            raise InvalidBundleError(f"{field_name} does not exist", result_unsafe=True) from None
        except OSError as error:
            raise InvalidBundleError(f"{field_name} cannot be inspected: {error}", result_unsafe=True) from error
        if stat.S_ISLNK(info.st_mode):
            if is_leaf:
                raise InvalidBundleError(f"{field_name} must not be a symbolic link", result_unsafe=True)
            allowed = _ALLOWED_SYSTEM_SYMLINKS.get(str(current))
            try:
                target = os.readlink(current)
            except OSError as error:
                raise InvalidBundleError(f"{field_name} symlink unreadable: {error}", result_unsafe=True) from error
            if allowed is None or target != allowed:
                raise InvalidBundleError(f"{field_name} traverses a symbolic link", result_unsafe=True)


def _existing_inode(path: Path) -> tuple[int, int] | None:
    try:
        st = os.lstat(path)
    except OSError:
        return None
    return (st.st_dev, st.st_ino)


def _ancestor_inodes(path: Path) -> set[tuple[int, int]]:
    inodes: set[tuple[int, int]] = set()
    cur = path
    for _ in range(512):
        node = _existing_inode(cur)
        if node is not None:
            inodes.add(node)
        parent = cur.parent
        if parent == cur:
            break
        cur = parent
    return inodes


def _normalize_apfs_path(path: Path) -> Path:
    return Path(unicodedata.normalize("NFD", os.path.normcase(str(path)).casefold()))


def _paths_overlap(lhs: Path, rhs: Path) -> bool:
    """Detect path equality or containment across exact, APFS case/NFD, and inode aliases."""
    a = lhs.resolve(strict=False)
    b = rhs.resolve(strict=False)
    if a == b or a.is_relative_to(b) or b.is_relative_to(a):
        return True
    a_cf = _normalize_apfs_path(a)
    b_cf = _normalize_apfs_path(b)
    if a_cf == b_cf or a_cf.is_relative_to(b_cf) or b_cf.is_relative_to(a_cf):
        return True
    inode_a = _existing_inode(a)
    inode_b = _existing_inode(b)
    if inode_a is not None and inode_a in _ancestor_inodes(b):
        return True
    if inode_b is not None and inode_b in _ancestor_inodes(a):
        return True
    parent_a = _existing_inode(a.parent)
    parent_b = _existing_inode(b.parent)
    if (
        parent_a is not None
        and parent_a == parent_b
        and unicodedata.normalize("NFD", a.name.casefold())
        == unicodedata.normalize("NFD", b.name.casefold())
    ):
        return True
    return False


def _open_private_dir_fd(path: Path, field_name: str) -> int:
    flags = os.O_RDONLY | getattr(os, "O_DIRECTORY", 0) | getattr(os, "O_NOFOLLOW", 0) | os.O_CLOEXEC
    try:
        fd = os.open(path, flags)
    except OSError as error:
        raise InvalidBundleError(f"{field_name} cannot be opened: {error}") from error
    try:
        info = os.fstat(fd)
        if not stat.S_ISDIR(info.st_mode):
            raise InvalidBundleError(f"{field_name} must be a directory")
        if info.st_uid != os.geteuid():
            raise InvalidBundleError(f"{field_name} must be owned by current user")
        if stat.S_IMODE(info.st_mode) != 0o700:
            raise InvalidBundleError(f"{field_name} must have exact 0700 permissions")
        return fd
    except BaseException:
        os.close(fd)
        raise


def _open_result_target(raw_path: str) -> tuple[int, str, Path]:
    path_str = _validate_raw_path_string(raw_path, "--result")
    path = Path(path_str)
    if not path.name or path.name in (".", ".."):
        raise InvalidBundleError("--result must name a file", result_unsafe=True)
    _reject_symlink_ancestors(path, "--result", leaf_must_exist=False)
    try:
        parent_fd = _open_private_dir_fd(path.parent, "--result parent")
    except InvalidBundleError as error:
        raise InvalidBundleError(error.safe_message, result_unsafe=True) from error
    try:
        try:
            existing = os.lstat(path.name, dir_fd=parent_fd)
        except FileNotFoundError:
            existing = None
        if existing is not None:
            if stat.S_ISLNK(existing.st_mode) or not stat.S_ISREG(existing.st_mode):
                raise InvalidBundleError(
                    "--result target must be a regular file or absent", result_unsafe=True
                )
            if existing.st_uid != os.geteuid():
                raise InvalidBundleError("--result target is not owned by current user", result_unsafe=True)
        canonical = path.parent.resolve(strict=True) / path.name
        return parent_fd, path.name, canonical
    except BaseException:
        os.close(parent_fd)
        raise


def _openat_regular_strict(
    dir_fd: int,
    name: str,
    label: str,
    *,
    expected_dev: int,
    require_0600: bool = True,
) -> tuple[int, os.stat_result]:
    flags = (
        os.O_RDONLY
        | getattr(os, "O_NOFOLLOW", 0)
        | getattr(os, "O_NONBLOCK", 0)
        | os.O_CLOEXEC
    )
    try:
        fd = os.open(name, flags, dir_fd=dir_fd)
    except OSError as error:
        if error.errno == errno.ELOOP:
            raise InvalidBundleError(f"symbolic link rejected: {label}") from error
        raise InvalidBundleError(f"cannot open {label}: {error}") from error
    try:
        info = os.fstat(fd)
        if not stat.S_ISREG(info.st_mode):
            raise InvalidBundleError(f"non-regular file rejected: {label}")
        if info.st_nlink != 1:
            raise InvalidBundleError(f"hardlinked file rejected: {label}")
        if info.st_uid != os.geteuid():
            raise InvalidBundleError(f"unexpected file owner: {label}")
        if info.st_dev != expected_dev:
            raise InvalidBundleError(f"cross-device file rejected: {label}")
        if require_0600 and stat.S_IMODE(info.st_mode) != 0o600:
            raise InvalidBundleError(f"file must have exact 0600 permissions: {label}")
        return fd, info
    except BaseException:
        os.close(fd)
        raise


def _read_bounded_fd(fd: int, max_bytes: int, label: str) -> tuple[bytes, str]:
    chunks: list[bytes] = []
    hasher = hashlib.sha256()
    total = 0
    while True:
        chunk = os.read(fd, min(262144, max_bytes - total + 1))
        if not chunk:
            break
        total += len(chunk)
        if total > max_bytes:
            raise InvalidBundleError(f"{label} exceeds allowed byte bound")
        chunks.append(chunk)
        hasher.update(chunk)
    return b"".join(chunks), hasher.hexdigest()


def _atomic_write_at(dir_fd: int, name: str, data: bytes, *, mode: int = 0o600) -> None:
    if not name or "/" in name or "\\" in name or name in (".", ".."):
        raise OfflineWorkerError("unsafe_path", f"invalid output filename: {name!r}")
    try:
        existing = os.lstat(name, dir_fd=dir_fd)
    except FileNotFoundError:
        existing = None
    if existing is not None and not stat.S_ISREG(existing.st_mode):
        raise OfflineWorkerError("unsafe_path", f"refusing to overwrite non-regular entry: {name}")

    tmp_name = f".omarchy-tmp-{secrets.token_hex(8)}"
    flags = (
        os.O_WRONLY
        | os.O_CREAT
        | os.O_EXCL
        | getattr(os, "O_NOFOLLOW", 0)
        | os.O_CLOEXEC
    )
    fd = os.open(tmp_name, flags, 0o600, dir_fd=dir_fd)
    created = True
    try:
        view = memoryview(data)
        written = 0
        while written < len(view):
            n = os.write(fd, view[written:])
            if n <= 0:
                raise OSError("short write")
            written += n
        os.fchmod(fd, mode)
        os.fsync(fd)
        fd_to_close, fd = fd, -1
        os.close(fd_to_close)
        os.replace(tmp_name, name, src_dir_fd=dir_fd, dst_dir_fd=dir_fd)
        created = False
        try:
            os.fsync(dir_fd)
        except OSError as error:
            raise _PostReplaceFsyncError(error.errno, error.strerror) from error
    finally:
        if fd >= 0:
            os.close(fd)
        if created:
            try:
                os.unlink(tmp_name, dir_fd=dir_fd)
            except OSError:
                pass


def _open_or_create_private_subdir(parent_fd: int, *components: str) -> int:
    current_fd = os.dup(parent_fd)
    dir_flags = os.O_RDONLY | getattr(os, "O_DIRECTORY", 0) | getattr(os, "O_NOFOLLOW", 0) | os.O_CLOEXEC
    try:
        for comp in components:
            if comp in ("", ".", "..") or "/" in comp or "\\" in comp:
                raise OfflineWorkerError("unsafe_path", f"invalid directory component: {comp!r}")
            created = False
            try:
                os.mkdir(comp, 0o700, dir_fd=current_fd)
                created = True
            except FileExistsError:
                pass
            next_fd = os.open(comp, dir_flags, dir_fd=current_fd)
            try:
                os.fchmod(next_fd, 0o700)
                info = os.fstat(next_fd)
                if (
                    not stat.S_ISDIR(info.st_mode)
                    or info.st_uid != os.geteuid()
                    or stat.S_IMODE(info.st_mode) != 0o700
                ):
                    raise OfflineWorkerError("unsafe_path", f"directory is not private 0700: {comp}")
                if created:
                    os.fsync(next_fd)
                    os.fsync(current_fd)
            except BaseException:
                os.close(next_fd)
                raise
            old_fd, current_fd = current_fd, next_fd
            os.close(old_fd)
        return current_fd
    except BaseException:
        os.close(current_fd)
        raise


def _rmtree_at(parent_fd: int, name: str) -> None:
    try:
        info = os.lstat(name, dir_fd=parent_fd)
    except FileNotFoundError:
        return
    if not stat.S_ISDIR(info.st_mode) or stat.S_ISLNK(info.st_mode):
        os.unlink(name, dir_fd=parent_fd)
        return
    dir_flags = os.O_RDONLY | getattr(os, "O_DIRECTORY", 0) | getattr(os, "O_NOFOLLOW", 0) | os.O_CLOEXEC
    sub_fd = os.open(name, dir_flags, dir_fd=parent_fd)
    try:
        for child in os.listdir(sub_fd):
            _rmtree_at(sub_fd, child)
    finally:
        os.close(sub_fd)
    os.rmdir(name, dir_fd=parent_fd)


def _write_staged_file(root_fd: int, rel_path: str, data: bytes) -> None:
    parts = rel_path.split("/")
    if len(parts) > 1:
        parent_fd = _open_or_create_private_subdir(root_fd, *parts[:-1])
        try:
            _atomic_write_at(parent_fd, parts[-1], data, mode=0o600)
        finally:
            os.close(parent_fd)
    else:
        _atomic_write_at(root_fd, parts[0], data, mode=0o600)


# MARK: - Strict Manifest Parsing & Bundle Verification


def _reject_duplicate_json_keys(pairs: list[tuple[str, object]]) -> dict[str, object]:
    result: dict[str, object] = {}
    for key, value in pairs:
        if key in result:
            raise InvalidBundleError(f"duplicate JSON key in manifest: {key}")
        result[key] = value
    return result


def _format_error_with_rollback(base_msg: str, rollback_errors: list[str]) -> str:
    """Format a primary failure + rollback errors while reserving tail budget for rollback details."""
    suffix_prefix = "; rollback failed: "
    rollback_text = sanitize_message("; ".join(rollback_errors), MAX_ERROR_MESSAGE_CHARS)
    max_suffix = max(128, MAX_ERROR_MESSAGE_CHARS // 2)
    if len(suffix_prefix) + len(rollback_text) > max_suffix:
        allowed_rb = max(16, max_suffix - len(suffix_prefix) - 3)
        rollback_text = rollback_text[:allowed_rb] + "..."
    suffix = suffix_prefix + rollback_text
    max_base = max(16, MAX_ERROR_MESSAGE_CHARS - len(suffix))
    safe_base = sanitize_message(base_msg, max_base)
    return safe_base + suffix


def _validate_relative_bundle_path(raw: object, expected_prefix: str) -> str:
    if not isinstance(raw, str) or not raw:
        raise InvalidBundleError(f"invalid relative bundle path: {raw!r}")
    try:
        raw_utf8 = raw.encode("utf-8")
    except UnicodeEncodeError as error:
        raise InvalidBundleError("invalid UTF-8 in relative bundle path") from error
    if (
        len(raw_utf8) > 1024
        or raw.startswith("/")
        or raw.endswith("/")
        or "\\" in raw
        or "//" in raw
        or raw == MANIFEST_FILENAME
        or any(ord(ch) < 32 or ord(ch) == 127 for ch in raw)
    ):
        raise InvalidBundleError(f"invalid relative bundle path: {raw!r}")
    parts = raw.split("/")
    if len(parts) < 2 or parts[0] != expected_prefix:
        raise InvalidBundleError(f"bundle path outside category prefix {expected_prefix}: {raw}")
    for part in parts:
        if not part or len(part.encode("utf-8")) > 255 or part in (".", "..") or part.startswith("."):
            raise InvalidBundleError(f"unsafe bundle path component in: {raw}")
    if is_forbidden_key_path(raw):
        raise InvalidBundleError(f"forbidden device-private key file in bundle: {raw}")
    return raw


def _resolve_wifi_alias_subpath(
    start: str,
    aliases: dict[str, str],
    *,
    max_hops: int = 16,
    section: str = "wifi_aliases",
) -> str:
    current = start
    visited: set[str] = set()
    hops = 0
    while True:
        if current in visited:
            raise InvalidBundleError(f"Wi-Fi alias cycle detected in {section}: {start}")
        visited.add(current)
        next_target = aliases.get(current)
        if next_target is None:
            return current
        hops += 1
        if hops > max_hops:
            raise InvalidBundleError(
                f"Wi-Fi alias hop limit ({max_hops}) exceeded in {section}: {start}"
            )
        stack = current.split("/")[:-1]
        for comp in next_target.split("/"):
            if not comp or comp == ".":
                continue
            if comp == "..":
                if not stack:
                    raise InvalidBundleError(f"Wi-Fi alias escapes root in {section}: {start}")
                stack.pop()
            else:
                stack.append(comp)
        if not stack:
            raise InvalidBundleError(f"Wi-Fi alias resolves to root in {section}: {start}")
        current = "/".join(stack)


def _parse_wifi_aliases(
    section_raw: dict[str, object],
    section_name: str,
    regular_subpaths: set[str],
) -> dict[str, str]:
    if "wifi_aliases" not in section_raw:
        return {}
    raw_aliases = section_raw["wifi_aliases"]
    if not isinstance(raw_aliases, dict):
        raise InvalidBundleError(f"{section_name}.wifi_aliases must be a JSON object")
    if len(raw_aliases) > MAX_WIFI_ALIAS_COUNT:
        raise InvalidBundleError(
            f"{section_name}.wifi_aliases exceeds limit {MAX_WIFI_ALIAS_COUNT}"
        )
    if not raw_aliases:
        return {}

    seen_lower_regular = {
        unicodedata.normalize("NFD", sub.lower()) for sub in regular_subpaths
    }
    seen_lower_aliases: set[str] = set()
    parsed: dict[str, str] = {}

    for alias in sorted(raw_aliases.keys()):
        target = raw_aliases[alias]
        if not isinstance(alias, str) or not isinstance(target, str):
            raise InvalidBundleError(f"{section_name}.wifi_aliases entries must be strings")
        try:
            alias_utf8 = alias.encode("utf-8")
            target_utf8 = target.encode("utf-8")
        except UnicodeEncodeError as error:
            raise InvalidBundleError(
                f"{section_name}.wifi_aliases contains invalid UTF-8"
            ) from error
        if (
            not alias
            or len(alias_utf8) > 1024
            or alias.startswith("/")
            or alias.endswith("/")
            or "//" in alias
            or "\\" in alias
            or any(ord(ch) < 32 or ord(ch) == 127 for ch in alias)
        ):
            raise InvalidBundleError(f"invalid Wi-Fi alias path in {section_name}: {alias!r}")
        alias_parts = alias.split("/")
        for part in alias_parts:
            if not part or len(part.encode("utf-8")) > 255 or part in (".", "..") or part.startswith("."):
                raise InvalidBundleError(f"unsafe Wi-Fi alias component in {section_name}: {alias!r}")
        if is_forbidden_key_path(alias) or not _is_allowlisted_wifi_path(alias):
            raise InvalidBundleError(f"disallowed Wi-Fi alias path in {section_name}: {alias!r}")

        lower_alias = unicodedata.normalize("NFD", alias.lower())
        if alias in regular_subpaths or lower_alias in seen_lower_regular:
            raise InvalidBundleError(
                f"Wi-Fi alias collides with regular file in {section_name}: {alias!r}"
            )
        if lower_alias in seen_lower_aliases:
            raise InvalidBundleError(
                f"duplicate case-folded Wi-Fi alias in {section_name}: {alias!r}"
            )
        seen_lower_aliases.add(lower_alias)

        if (
            not target
            or len(target_utf8) > 1024
            or target.startswith("/")
            or target.endswith("/")
            or "//" in target
            or "\\" in target
            or any(ord(ch) < 32 or ord(ch) == 127 for ch in target)
            or is_forbidden_key_path(target)
        ):
            raise InvalidBundleError(
                f"invalid Wi-Fi alias target in {section_name}: {alias!r} -> {target!r}"
            )
        target_parts = target.split("/")
        for part in target_parts:
            if not part or len(part.encode("utf-8")) > 255:
                raise InvalidBundleError(
                    f"unsafe Wi-Fi alias target component in {section_name}: {alias!r} -> {target!r}"
                )
        stack = alias_parts[:-1]
        for comp in target_parts:
            if comp == ".":
                continue
            if comp == "..":
                if not stack:
                    raise InvalidBundleError(
                        f"Wi-Fi alias target escapes root in {section_name}: {alias!r} -> {target!r}"
                    )
                stack.pop()
            else:
                stack.append(comp)
        if not stack or is_forbidden_key_path("/".join(stack)):
            raise InvalidBundleError(
                f"Wi-Fi alias target resolves to root or forbidden path in {section_name}: {alias!r}"
            )
        parsed[alias] = target

    for start in sorted(parsed.keys()):
        _resolve_wifi_alias_subpath(start, parsed, section=section_name)
    return parsed


def _parse_captured_file(
    raw: object,
    *,
    expected_category: str,
    max_file_bytes: int | None = None,
) -> CapturedFileEntry:
    if not isinstance(raw, dict):
        raise InvalidBundleError("captured file record must be a JSON object")
    if set(raw.keys()) != _CAPTURED_FILE_KEYS:
        raise InvalidBundleError("captured file record has missing or unknown keys")
    category = raw["category"]
    if category != expected_category or category not in VALID_CATEGORIES:
        raise InvalidBundleError(f"captured file category mismatch: expected {expected_category}")
    expected_prefix = CATEGORY_DIR_PREFIXES[expected_category]
    rel_path = _validate_relative_bundle_path(raw["relative_path"], expected_prefix)
    size_bytes = raw["size_bytes"]
    if type(size_bytes) is not int or size_bytes <= 0:
        raise InvalidBundleError(f"captured file size_bytes must be positive integer: {rel_path}")
    if max_file_bytes is not None and size_bytes > max_file_bytes:
        raise InvalidBundleError(f"captured file exceeds single-file cap: {rel_path}")
    sha256 = raw["sha256"]
    if not isinstance(sha256, str) or SHA256_LOWER_PATTERN.fullmatch(sha256) is None:
        raise InvalidBundleError(f"captured file sha256 is invalid: {rel_path}")
    return CapturedFileEntry(
        relative_path=rel_path,
        size_bytes=size_bytes,
        sha256=sha256,
        category=category,
    )


def _parse_optional_file(
    parent: dict[str, object],
    key: str,
    *,
    expected_category: str,
    max_file_bytes: int | None = None,
) -> CapturedFileEntry | None:
    if key not in parent:
        return None
    val = parent[key]
    if val is None:
        raise InvalidBundleError(f"{key} must be omitted rather than null")
    return _parse_captured_file(
        val,
        expected_category=expected_category,
        max_file_bytes=max_file_bytes,
    )


def _parse_file_list(
    parent: dict[str, object],
    key: str,
    *,
    expected_category: str,
    max_file_bytes: int | None = None,
) -> tuple[CapturedFileEntry, ...]:
    raw_list = parent.get(key)
    if not isinstance(raw_list, list):
        raise InvalidBundleError(f"{key} must be a JSON array")
    return tuple(
        _parse_captured_file(
            item,
            expected_category=expected_category,
            max_file_bytes=max_file_bytes,
        )
        for item in raw_list
    )


def parse_manifest_json(
    raw: object,
    *,
    pinned_25g83_pins: dict[str, tuple[int, str]] | None = AUTHORITATIVE_25G83_RADIO_PINS,
) -> ParsedManifest:
    if not isinstance(raw, dict):
        raise InvalidBundleError("acquisition manifest must be a JSON object")
    if set(raw.keys()) != _MANIFEST_ALLOWED_KEYS:
        unknown = sorted(set(raw.keys()) - _MANIFEST_ALLOWED_KEYS)
        missing = sorted(_MANIFEST_ALLOWED_KEYS - set(raw.keys()))
        raise InvalidBundleError(
            f"manifest keys invalid (unknown={unknown}, missing={missing})"
        )
    schema = raw["schema_version"]
    if type(schema) is not int or schema != SCHEMA_VERSION:
        raise InvalidBundleError(f"unsupported manifest schema_version: {schema!r}")

    # Host metadata
    host_raw = raw["host"]
    if not isinstance(host_raw, dict) or set(host_raw.keys()) != _HOST_ALLOWED_KEYS:
        raise InvalidBundleError("manifest host section has missing or unknown keys")
    device_class = host_raw["device_class"]
    device_identifier = host_raw["device_identifier"]
    chip_id = host_raw["chip_id"]
    macos_version = host_raw["macos_version"]
    sfr_version = host_raw["sfr_version"]
    if not isinstance(device_class, str) or DEVICE_CLASS_PATTERN.fullmatch(device_class) is None:
        raise InvalidBundleError("invalid host.device_class")
    if (
        not isinstance(device_identifier, str)
        or "," not in device_identifier
        or DEVICE_IDENTIFIER_PATTERN.fullmatch(device_identifier) is None
    ):
        raise InvalidBundleError("invalid host.device_identifier")
    if not isinstance(chip_id, str) or CHIP_ID_PATTERN.fullmatch(chip_id) is None:
        raise InvalidBundleError("invalid host.chip_id")
    if not isinstance(macos_version, str) or MACOS_VERSION_PATTERN.fullmatch(macos_version) is None:
        raise InvalidBundleError("invalid host.macos_version")
    if not isinstance(sfr_version, str) or SFR_VERSION_PATTERN.fullmatch(sfr_version) is None:
        raise InvalidBundleError("invalid host.sfr_version")

    req_periph = host_raw["required_peripherals"]
    opt_periph = host_raw["optional_peripherals"]
    if not isinstance(req_periph, list) or not isinstance(opt_periph, list):
        raise InvalidBundleError("host peripheral lists must be arrays")
    for item in (*req_periph, *opt_periph):
        if not isinstance(item, str) or item not in VALID_PERIPHERALS:
            raise InvalidBundleError(f"invalid host peripheral requirement: {item!r}")
    if len(set(req_periph)) != len(req_periph) or len(set(opt_periph)) != len(opt_periph):
        raise InvalidBundleError("duplicate entries in host peripheral requirements")
    if set(req_periph) & set(opt_periph):
        raise InvalidBundleError("required_peripherals and optional_peripherals must be disjoint")

    host = HostMetadata(
        device_class=device_class,
        device_identifier=device_identifier,
        chip_id=chip_id,
        macos_version=macos_version,
        sfr_version=sfr_version,
        required_peripherals=tuple(req_periph),
        optional_peripherals=tuple(opt_periph),
    )

    # Sections
    isc_raw = raw["isc_factory"]
    if not isinstance(isc_raw, dict) or not set(isc_raw.keys()).issubset(_ISC_FACTORY_KEYS) or "hmca_records" not in isc_raw:
        raise InvalidBundleError("invalid isc_factory section")
    mesa_cal = _parse_optional_file(
        isc_raw,
        "mesa_calibration_record",
        expected_category="isc_factory",
        max_file_bytes=MAX_FACTORY_METADATA_FILE_BYTES,
    )
    if mesa_cal is not None and mesa_cal.relative_path != "isc_factory/mesa_calibration.der":
        raise InvalidBundleError(f"disallowed mesa_calibration_record: {mesa_cal.relative_path}")
    seal_rec = _parse_optional_file(
        isc_raw, "seal_record", expected_category="isc_factory", max_file_bytes=MAX_FACTORY_METADATA_FILE_BYTES
    )
    if seal_rec is not None:
        base = seal_rec.relative_path.rsplit("/", 1)[-1]
        if seal_rec.relative_path != f"isc_factory/factory/{base}" or not _is_allowlisted_seal(base):
            raise InvalidBundleError(f"disallowed seal_record: {seal_rec.relative_path}")
    trust_obj = _parse_optional_file(
        isc_raw, "trust_object", expected_category="isc_factory", max_file_bytes=MAX_FACTORY_METADATA_FILE_BYTES
    )
    if trust_obj is not None:
        base = trust_obj.relative_path.rsplit("/", 1)[-1]
        digest_suffix = _allowlisted_trustobject_digest(base)
        if trust_obj.relative_path != f"isc_factory/factory/{base}" or digest_suffix is None or digest_suffix != trust_obj.sha256:
            raise InvalidBundleError("trust_object filename digest does not match sha256")
    trust_cur = _parse_optional_file(
        isc_raw, "trust_object_current", expected_category="isc_factory", max_file_bytes=MAX_FACTORY_METADATA_FILE_BYTES
    )
    if trust_cur is not None:
        if trust_cur.relative_path != "isc_factory/factory/trustobject-current":
            raise InvalidBundleError(f"disallowed trust_object_current: {trust_cur.relative_path}")
        if trust_obj is None or trust_cur.sha256 != trust_obj.sha256:
            raise InvalidBundleError("trust_object_current does not match named trust_object")
    hmca_records = _parse_file_list(
        isc_raw, "hmca_records", expected_category="isc_factory", max_file_bytes=MAX_FACTORY_METADATA_FILE_BYTES
    )
    for rec in hmca_records:
        base = rec.relative_path.rsplit("/", 1)[-1]
        if rec.relative_path != f"isc_factory/hmca/{base}" or not _is_allowlisted_hmca(base):
            raise InvalidBundleError(f"disallowed HmCA record: {rec.relative_path}")

    ioreg_raw = raw["ioreg_snapshots"]
    if not isinstance(ioreg_raw, dict) or not set(ioreg_raw.keys()).issubset(_IOREG_KEYS):
        raise InvalidBundleError("invalid ioreg_snapshots section")
    chosen_plist = _parse_optional_file(
        ioreg_raw, "chosen_plist", expected_category="ioreg_snapshot", max_file_bytes=MAX_FACTORY_METADATA_FILE_BYTES
    )
    exbright_plist = _parse_optional_file(
        ioreg_raw, "exbright_lsci_plist", expected_category="ioreg_snapshot", max_file_bytes=MAX_FACTORY_METADATA_FILE_BYTES
    )
    als_plist = _parse_optional_file(
        ioreg_raw, "als_plist", expected_category="ioreg_snapshot", max_file_bytes=MAX_FACTORY_METADATA_FILE_BYTES
    )
    wlan_plist = _parse_optional_file(
        ioreg_raw, "wlan_plist", expected_category="ioreg_snapshot", max_file_bytes=MAX_FACTORY_METADATA_FILE_BYTES
    )
    spi2_plist = _parse_optional_file(
        ioreg_raw, "arm_io_spi2_plist", expected_category="ioreg_snapshot", max_file_bytes=MAX_FACTORY_METADATA_FILE_BYTES
    )
    for plist_entry in (chosen_plist, exbright_plist, als_plist, wlan_plist, spi2_plist):
        if plist_entry is not None:
            parts = plist_entry.relative_path.split("/")
            if len(parts) != 2 or parts[0] != "ioreg_snapshots" or not plist_entry.relative_path.endswith(".plist"):
                raise InvalidBundleError(f"ioreg snapshot must be ioreg_snapshots/*.plist: {plist_entry.relative_path}")
    bwc2_rec = _parse_optional_file(
        ioreg_raw, "bwc2_record", expected_category="ioreg_snapshot", max_file_bytes=MAX_FACTORY_METADATA_FILE_BYTES
    )
    if bwc2_rec is not None:
        base = bwc2_rec.relative_path.rsplit("/", 1)[-1]
        if bwc2_rec.relative_path != f"ioreg_snapshots/{base}" or not _is_allowlisted_bwc2(base):
            raise InvalidBundleError(f"disallowed bwc2_record: {bwc2_rec.relative_path}")

    rec_raw = raw["recovery_inputs"]
    if (
        not isinstance(rec_raw, dict)
        or not set(rec_raw.keys()).issubset(_RECOVERY_KEYS)
        or not _RECOVERY_REQUIRED_KEYS.issubset(rec_raw.keys())
    ):
        raise InvalidBundleError("invalid recovery_inputs section")
    rec_wifi = _parse_file_list(
        rec_raw,
        "wifi_files",
        expected_category="recovery_input",
        max_file_bytes=MAX_PERIPHERAL_FILE_BYTES,
    )
    for f in rec_wifi:
        if not f.relative_path.startswith("recovery_inputs/wifi/") or not _is_allowlisted_wifi_path(f.relative_path):
            raise InvalidBundleError(f"disallowed recovery Wi-Fi file: {f.relative_path}")
    rec_wifi_aliases = _parse_wifi_aliases(
        rec_raw,
        "recovery_inputs",
        {f.relative_path[len("recovery_inputs/wifi/") :] for f in rec_wifi},
    )
    rec_bt = _parse_file_list(
        rec_raw,
        "bluetooth_files",
        expected_category="recovery_input",
        max_file_bytes=MAX_BLUETOOTH_FILE_BYTES,
    )
    for f in rec_bt:
        if not f.relative_path.startswith("recovery_inputs/bluetooth/"):
            raise InvalidBundleError(f"disallowed recovery Bluetooth file: {f.relative_path}")
    rec_cam = _parse_file_list(
        rec_raw,
        "camera_daemons",
        expected_category="recovery_input",
        max_file_bytes=MAX_PERIPHERAL_FILE_BYTES,
    )
    for f in rec_cam:
        if not _is_allowlisted_camera_daemon_path(f.relative_path):
            raise InvalidBundleError(f"disallowed camera daemon path: {f.relative_path}")
    rec_mt = _parse_file_list(
        rec_raw,
        "multitouch_files",
        expected_category="recovery_input",
        max_file_bytes=MAX_PERIPHERAL_FILE_BYTES,
    )
    for f in rec_mt:
        if not f.relative_path.startswith("recovery_inputs/multitouch/"):
            raise InvalidBundleError(f"disallowed recovery multitouch file: {f.relative_path}")
    rec_kern = _parse_file_list(
        rec_raw,
        "kernel_files",
        expected_category="recovery_input",
        max_file_bytes=MAX_KERNEL_FILE_BYTES,
    )
    for f in rec_kern:
        if not f.relative_path.startswith("recovery_inputs/kernel/"):
            raise InvalidBundleError(f"disallowed recovery kernel file: {f.relative_path}")
    rec_als = _parse_file_list(
        rec_raw,
        "als_files",
        expected_category="recovery_input",
        max_file_bytes=MAX_FACTORY_METADATA_FILE_BYTES,
    )
    for f in rec_als:
        if not f.relative_path.startswith("recovery_inputs/als/"):
            raise InvalidBundleError(f"disallowed recovery ALS file: {f.relative_path}")
    rec_asmedia = _parse_file_list(
        rec_raw,
        "asmedia_files",
        expected_category="recovery_input",
        max_file_bytes=MAX_ASMEDIA_FILE_BYTES,
    )
    for f in rec_asmedia:
        if not f.relative_path.startswith("recovery_inputs/asmedia/"):
            raise InvalidBundleError(f"disallowed recovery ASMedia file: {f.relative_path}")

    ipsw_raw = raw["ipsw_inputs"]
    if (
        not isinstance(ipsw_raw, dict)
        or not set(ipsw_raw.keys()).issubset(_IPSW_KEYS)
        or not {"fud_firmware_files", "pinned_radio_25g83_files"}.issubset(ipsw_raw.keys())
    ):
        raise InvalidBundleError("invalid ipsw_inputs section")
    ipsw_fud = _parse_file_list(
        ipsw_raw,
        "fud_firmware_files",
        expected_category="ipsw_input",
        max_file_bytes=MAX_PERIPHERAL_FILE_BYTES,
    )
    for f in ipsw_fud:
        if not f.relative_path.startswith("ipsw_inputs/fud_firmware/") or not f.relative_path.endswith(".im4p"):
            raise InvalidBundleError(f"FUD firmware must be ipsw_inputs/fud_firmware/**/*.im4p: {f.relative_path}")
    ipsw_kc = _parse_optional_file(
        ipsw_raw,
        "kernelcache",
        expected_category="ipsw_input",
        max_file_bytes=MAX_KERNEL_FILE_BYTES,
    )
    if ipsw_kc is not None:
        base = ipsw_kc.relative_path.rsplit("/", 1)[-1]
        if ipsw_kc.relative_path != f"ipsw_inputs/kernelcache/{base}" or not base.startswith("kernelcache."):
            raise InvalidBundleError(f"disallowed kernelcache filename: {ipsw_kc.relative_path}")
    ipsw_radio = _parse_file_list(ipsw_raw, "pinned_radio_25g83_files", expected_category="ipsw_input")
    for f in ipsw_radio:
        if not _is_allowlisted_pinned_25g83_path(f.relative_path):
            raise InvalidBundleError(f"disallowed 25G83 radio path: {f.relative_path}")
        if pinned_25g83_pins is not None:
            sub_key = f.relative_path[len("ipsw_inputs/radio_25g83/") :]
            expected_pin = pinned_25g83_pins.get(sub_key)
            if expected_pin is None or (f.size_bytes, f.sha256) != expected_pin:
                raise InvalidBundleError(
                    f"unpinned or digest-mismatched 25G83 radio file: {f.relative_path}"
                )

    sys_wifi_raw = raw["installed_system_wifi"]
    if (
        not isinstance(sys_wifi_raw, dict)
        or not set(sys_wifi_raw.keys()).issubset(_SYS_WIFI_KEYS)
        or not _SYS_WIFI_REQUIRED_KEYS.issubset(sys_wifi_raw.keys())
    ):
        raise InvalidBundleError("invalid installed_system_wifi section")
    sys_ro = sys_wifi_raw["source_volume_read_only"]
    if type(sys_ro) is not bool:
        raise InvalidBundleError("installed_system_wifi.source_volume_read_only must be boolean")
    sys_files = _parse_file_list(
        sys_wifi_raw,
        "files",
        expected_category="installed_system_wifi",
        max_file_bytes=MAX_PERIPHERAL_FILE_BYTES,
    )
    sys_wifi_aliases = _parse_wifi_aliases(
        sys_wifi_raw,
        "installed_system_wifi",
        {f.relative_path[len("installed_system_wifi/") :] for f in sys_files},
    )
    if (sys_files or sys_wifi_aliases) and not sys_ro:
        raise InvalidBundleError("installed_system_wifi requires a read-only source volume")
    for f in sys_files:
        if not _is_allowlisted_wifi_path(f.relative_path):
            raise InvalidBundleError(f"disallowed installed_system_wifi file: {f.relative_path}")

    all_entries_list: list[CapturedFileEntry] = []
    for opt in (mesa_cal, seal_rec, trust_obj, trust_cur, chosen_plist, exbright_plist, als_plist, wlan_plist, spi2_plist, bwc2_rec, ipsw_kc):
        if opt is not None:
            all_entries_list.append(opt)
    all_entries_list.extend(hmca_records)
    all_entries_list.extend(rec_wifi)
    all_entries_list.extend(rec_bt)
    all_entries_list.extend(rec_cam)
    all_entries_list.extend(rec_mt)
    all_entries_list.extend(rec_kern)
    all_entries_list.extend(rec_als)
    all_entries_list.extend(rec_asmedia)
    all_entries_list.extend(ipsw_fud)
    all_entries_list.extend(ipsw_radio)
    all_entries_list.extend(sys_files)

    if len(all_entries_list) > MAX_FILE_COUNT:
        raise InvalidBundleError("bundle exceeds maximum captured file count")

    all_files: dict[str, CapturedFileEntry] = {}
    seen_lower: set[str] = set()
    cat_bytes: dict[str, int] = {cat: 0 for cat in CATEGORY_LIMITS}
    total_bytes = 0
    for entry in all_entries_list:
        low = unicodedata.normalize("NFD", entry.relative_path.lower())
        if entry.relative_path in all_files or low in seen_lower:
            raise InvalidBundleError(f"duplicate bundle path: {entry.relative_path}")
        all_files[entry.relative_path] = entry
        seen_lower.add(low)
        cat_bytes[entry.category] += entry.size_bytes
        if cat_bytes[entry.category] > CATEGORY_LIMITS[entry.category]:
            raise InvalidBundleError(f"category {entry.category} exceeds byte cap")
        total_bytes += entry.size_bytes
        if total_bytes > MAX_TOTAL_BUNDLE_BYTES:
            raise InvalidBundleError("bundle exceeds total byte cap")

    return ParsedManifest(
        host=host,
        mesa_calibration_record=mesa_cal,
        seal_record=seal_rec,
        trust_object=trust_obj,
        trust_object_current=trust_cur,
        hmca_records=hmca_records,
        chosen_plist=chosen_plist,
        exbright_lsci_plist=exbright_plist,
        als_plist=als_plist,
        wlan_plist=wlan_plist,
        arm_io_spi2_plist=spi2_plist,
        bwc2_record=bwc2_rec,
        recovery_wifi=rec_wifi,
        recovery_bluetooth=rec_bt,
        recovery_camera_daemons=rec_cam,
        recovery_multitouch=rec_mt,
        recovery_kernel=rec_kern,
        recovery_als=rec_als,
        recovery_asmedia=rec_asmedia,
        ipsw_fud_files=ipsw_fud,
        ipsw_kernelcache=ipsw_kc,
        ipsw_pinned_radio_25g83=ipsw_radio,
        system_wifi_read_only=sys_ro,
        system_wifi_files=sys_files,
        all_files=all_files,
        recovery_wifi_aliases=rec_wifi_aliases,
        system_wifi_aliases=sys_wifi_aliases,
    )


def load_and_verify_bundle(
    bundle_dir: Path,
    *,
    pinned_25g83_pins: dict[str, tuple[int, str]] | None = AUTHORITATIVE_25G83_RADIO_PINS,
    expected_manifest_sha256: str | None = None,
) -> tuple[ParsedManifest, dict[str, bytes]]:
    """Verify 0700 symlink-free bundle, strict manifest, and SHA-256 of every file."""
    if expected_manifest_sha256 is not None and (
        not isinstance(expected_manifest_sha256, str)
        or SHA256_LOWER_PATTERN.fullmatch(expected_manifest_sha256) is None
    ):
        raise InvalidBundleError("invalid --expected-manifest-sha256 format")
    bundle_fd = _open_private_dir_fd(bundle_dir, "--bundle")
    try:
        root_stat = os.fstat(bundle_fd)
        root_dev = root_stat.st_dev
        manifest_fd, manifest_stat = _openat_regular_strict(
            bundle_fd, MANIFEST_FILENAME, MANIFEST_FILENAME, expected_dev=root_dev
        )
        try:
            if manifest_stat.st_size <= 0 or manifest_stat.st_size > MAX_MANIFEST_BYTES:
                raise InvalidBundleError("acquisition-manifest.json size out of bounds")
            manifest_bytes, manifest_sha256 = _read_bounded_fd(
                manifest_fd, MAX_MANIFEST_BYTES, MANIFEST_FILENAME
            )
        finally:
            os.close(manifest_fd)

        if expected_manifest_sha256 is not None and manifest_sha256 != expected_manifest_sha256:
            raise InvalidBundleError(
                "bundle acquisition-manifest.json digest differs from expected manifest SHA-256"
            )

        try:
            raw_manifest = json.loads(
                manifest_bytes.decode("utf-8"),
                object_pairs_hook=_reject_duplicate_json_keys,
            )
        except InvalidBundleError:
            raise
        except (UnicodeDecodeError, json.JSONDecodeError) as error:
            raise InvalidBundleError(f"invalid manifest JSON: {error}") from error

        manifest = replace(
            parse_manifest_json(raw_manifest, pinned_25g83_pins=pinned_25g83_pins),
            manifest_sha256=manifest_sha256,
        )

        verified_bytes: dict[str, bytes] = {}
        seen_inodes: set[tuple[int, int]] = {(manifest_stat.st_dev, manifest_stat.st_ino)}
        dir_flags = (
            os.O_RDONLY
            | getattr(os, "O_DIRECTORY", 0)
            | getattr(os, "O_NOFOLLOW", 0)
            | os.O_CLOEXEC
        )

        def walk(dir_fd: int, prefix: str) -> int:
            files_here = 0
            for name in sorted(os.listdir(dir_fd)):
                rel = name if not prefix else f"{prefix}/{name}"
                if not prefix and name == MANIFEST_FILENAME:
                    continue
                if is_forbidden_key_path(rel):
                    raise InvalidBundleError(f"forbidden device-private key file in bundle: {rel}")
                info = os.lstat(name, dir_fd=dir_fd)
                if stat.S_ISLNK(info.st_mode):
                    raise InvalidBundleError(f"symbolic link rejected in bundle: {rel}")
                if stat.S_ISDIR(info.st_mode):
                    sub_fd = os.open(name, dir_flags, dir_fd=dir_fd)
                    try:
                        sub_stat = os.fstat(sub_fd)
                        if (
                            not stat.S_ISDIR(sub_stat.st_mode)
                            or sub_stat.st_uid != os.geteuid()
                            or sub_stat.st_dev != root_dev
                            or stat.S_IMODE(sub_stat.st_mode) != 0o700
                        ):
                            raise InvalidBundleError(f"unsafe bundle subdirectory: {rel}")
                        nested = walk(sub_fd, rel)
                        if nested == 0:
                            raise InvalidBundleError(f"empty unlisted bundle directory: {rel}")
                        files_here += nested
                    finally:
                        os.close(sub_fd)
                elif stat.S_ISREG(info.st_mode):
                    entry = manifest.all_files.get(rel)
                    if entry is None:
                        raise InvalidBundleError(f"unlisted file in bundle: {rel}")
                    file_fd, file_stat = _openat_regular_strict(
                        dir_fd, name, rel, expected_dev=root_dev
                    )
                    try:
                        inode_key = (file_stat.st_dev, file_stat.st_ino)
                        if inode_key in seen_inodes:
                            raise InvalidBundleError(f"duplicate inode in bundle: {rel}")
                        seen_inodes.add(inode_key)
                        if file_stat.st_size != entry.size_bytes:
                            raise InvalidBundleError(f"bundle file size mismatch: {rel}")
                        data, digest = _read_bounded_fd(file_fd, entry.size_bytes, rel)
                        if len(data) != entry.size_bytes:
                            raise InvalidBundleError(f"bundle file read length mismatch: {rel}")
                        if digest != entry.sha256:
                            raise InvalidBundleError(f"bundle file SHA-256 mismatch: {rel}")
                        verified_bytes[rel] = data
                        files_here += 1
                    finally:
                        os.close(file_fd)
                else:
                    raise InvalidBundleError(f"non-regular entry in bundle: {rel}")
            return files_here

        walk(bundle_fd, "")
        missing = sorted(set(manifest.all_files.keys()) - set(verified_bytes.keys()))
        if missing:
            raise InvalidBundleError(f"missing bundle files: {', '.join(missing[:5])}")
        if manifest.mesa_calibration_record is not None:
            cal_bytes = verified_bytes[manifest.mesa_calibration_record.relative_path]
            try:
                carved = omarchy_mesa.calibration(cal_bytes)
            except Exception as error:
                raise InvalidBundleError(
                    f"invalid mesa_calibration_record: {error}"
                ) from error
            if carved != cal_bytes:
                raise InvalidBundleError(
                    "mesa_calibration_record must contain only a single carved FSCl/FSC2 calibration blob"
                )
        return manifest, verified_bytes
    finally:
        os.close(bundle_fd)


# MARK: - Pure Offline IORegistry Parsers (Zero Subprocesses)


def _parse_wlan_broadcom_board(plist_bytes: bytes) -> str | None:
    """Offline equivalent of `omarchy_wifi.board()` consuming captured wlan plist."""
    try:
        found = plistlib.loads(plist_bytes) if plist_bytes.strip() else []
    except (ValueError, TypeError, ExpatError, plistlib.InvalidFileException) as error:
        raise omarchy_wifi.WiFiError(f"cannot parse wlan ioreg snapshot: {error}") from error
    nodes = [
        node
        for node in (found if isinstance(found, list) else [found])
        if isinstance(node, dict)
    ]
    pci_vendors = [v for v in (omarchy_wifi.pci_broadcom(node) for node in nodes) if v is not None]
    if pci_vendors and not any(pci_vendors):
        return None
    if not any(omarchy_wifi.broadcom(node.get("compatible")) for node in nodes):
        return None
    for node in nodes:
        value = node.get("module-instance")
        if isinstance(value, bytes):
            return omarchy_wifi.admitted(value)
    return None


def _parse_arm_io_has_spi2(plist_bytes: bytes) -> bool:
    """Offline equivalent of `omarchy_mesa.has_builtin_sensor()`."""
    try:
        roots = plistlib.loads(plist_bytes)
        if not isinstance(roots, list) or len(roots) != 1:
            raise ValueError("expected one arm-io node")
        root = roots[0]
        if not isinstance(root, dict) or str(root.get("IORegistryEntryName", "")).split("@")[0] != "arm-io":
            raise ValueError("not the arm-io node")
        children = root["IORegistryEntryChildren"]
        if not isinstance(children, list) or not children:
            raise ValueError("arm-io children are missing")
        names = [child["IORegistryEntryName"].split("@")[0] for child in children]
    except (ValueError, KeyError, TypeError, AttributeError, ExpatError, plistlib.InvalidFileException) as error:
        raise omarchy_mesa.MesaError(f"cannot determine built-in Touch ID hardware: {error}") from error
    return "spi2" in names


def _parse_chosen_dict(plist_bytes: bytes) -> dict[str, object]:
    """Offline equivalent of `omarchy_mt7932.device_tree_chosen()`."""
    try:
        found = plistlib.loads(plist_bytes)
    except (ValueError, TypeError, ExpatError, plistlib.InvalidFileException) as error:
        raise omarchy_mt7932.Mt7932Error(f"invalid chosen ioreg snapshot: {error}") from error
    if isinstance(found, list):
        found = found[0] if found else {}
    if not isinstance(found, dict):
        raise omarchy_mt7932.Mt7932Error("chosen ioreg snapshot is not a dictionary")
    return found


def _parse_non_neo_als_calibration(plist_bytes: bytes) -> bytes | None:
    """Offline equivalent of `.28/asahi_firmware/als.py:47-54`."""
    try:
        tree = plistlib.loads(plist_bytes)
        cal_data = tree[0]["IORegistryEntryChildren"][0]["IORegistryEntryChildren"][0][
            "IORegistryEntryChildren"
        ][0]["CalibrationData"]
        if isinstance(cal_data, bytes) and cal_data:
            return cal_data
    except Exception:
        return None
    return None


@contextlib.contextmanager
def _newer_trackpad_keys(multitouch_mod):
    """Map C1FE multitouch keys (MacBook Neo trackpad) to trackpad firmware."""
    original = multitouch_mod.device_key_to_kind

    def device_key_to_kind(key):
        if key.startswith("C1FE"):
            return multitouch_mod.DEVICE_KIND_TRACKPAD
        return original(key)

    multitouch_mod.device_key_to_kind = device_key_to_kind
    try:
        yield
    finally:
        multitouch_mod.device_key_to_kind = original


def _record_warning(warnings: list[dict[str, str]], code: str, message: str) -> None:
    if len(warnings) >= MAX_WARNINGS:
        return
    warnings.append(
        {
            "code": code,
            "message": sanitize_message(message, MAX_WARNING_MESSAGE_CHARS),
        }
    )


def _neo_country_policy(derive):
    """Return (files, None) or ({}, error) so policy failure drops only Wi-Fi when optional."""
    try:
        files = derive()
        missing = sorted(
            name for name, _country in omarchy_mt7932_policy.POLICIES if not files.get(name)
        )
        if missing:
            raise omarchy_mt7932.Mt7932Error("missing required files: " + ", ".join(missing))
        return files, None
    except Exception as error:
        return {}, error


# MARK: - Pure-Python Deterministic Fallback Archive Builder (Zero Subprocesses)


def _build_deterministic_fallback_tar_gz(members: dict[str, bytes]) -> bytes:
    """Build deterministic gzipped tar `all_firmware.tar.gz` purely in Python.

    Audit note on `.28/stub.py:475-482`:
    Upstream `stub.py` ran `tar czf all_firmware.tar.gz ... -C dirname(FACTORY_DIR)
    com.apple.factorydata`, archiving the entire live factory-cache directory.
    This offline worker NEVER archives raw factory-cache directories or
    device-private root keys (`MSRk-*`), emits ZERO symlinks, and includes only
    explicitly allowlisted, confined regular entries.
    """
    if not members:
        raise OfflineWorkerError("invalid_firmware_output", "fallback archive has no members")
    normalized_items: list[tuple[str, bytes, str | None]] = []
    seen_names: set[str] = set()
    canonical_path_by_sha256: dict[str, str] = {}
    unique_payload_bytes = 0
    needs_pax = False
    for name in sorted(members):
        normalized = _normalize_archive_member_path(name, FALLBACK_ARCHIVE_OUTPUT)
        if is_forbidden_key_path(normalized):
            raise OfflineWorkerError(
                "forbidden_key_output",
                f"refusing forbidden key in fallback archive: {normalized}",
            )
        if normalized in seen_names:
            raise OfflineWorkerError(
                "invalid_firmware_output",
                f"duplicate normalized member in fallback archive: {normalized}",
            )
        seen_names.add(normalized)
        payload = members[name]
        digest = hashlib.sha256(payload).hexdigest()
        target = canonical_path_by_sha256.get(digest)
        if target is None:
            unique_payload_bytes += len(payload)
            if unique_payload_bytes > MAX_FALLBACK_ARCHIVE_BYTES:
                raise OfflineWorkerError(
                    "invalid_firmware_output",
                    f"{FALLBACK_ARCHIVE_OUTPUT} uncompressed tar exceeds {MAX_FALLBACK_ARCHIVE_BYTES} bytes",
                )
            canonical_path_by_sha256[digest] = normalized
        if len(normalized.encode("utf-8")) > 100 or (target is not None and len(target.encode("utf-8")) > 100):
            needs_pax = True
        normalized_items.append((normalized, payload, target))

    tar_format = tarfile.PAX_FORMAT if needs_pax else tarfile.USTAR_FORMAT

    class _BoundedTarWriteProxy:
        """Stream TAR bytes directly into gzip while enforcing the uncompressed limit."""

        def __init__(self, wrapped: gzip.GzipFile, limit: int) -> None:
            self._wrapped = wrapped
            self._limit = limit
            self.bytes_written = 0

        def write(self, data: bytes | bytearray | memoryview) -> int:
            chunk_len = len(data)
            if self.bytes_written + chunk_len > self._limit:
                raise OfflineWorkerError(
                    "invalid_firmware_output",
                    f"{FALLBACK_ARCHIVE_OUTPUT} uncompressed tar exceeds {self._limit} bytes",
                )
            self.bytes_written += chunk_len
            return self._wrapped.write(data)

        def flush(self) -> None:
            self._wrapped.flush()

        def tell(self) -> int:
            return self.bytes_written

    gz_buf = io.BytesIO()
    with gzip.GzipFile(filename="", mode="wb", fileobj=gz_buf, mtime=0) as gz:
        bounded_stream = _BoundedTarWriteProxy(gz, MAX_FALLBACK_ARCHIVE_BYTES)
        with tarfile.open(fileobj=bounded_stream, mode="w", format=tar_format) as archive:
            for normalized, payload, target in normalized_items:
                info = tarfile.TarInfo(name=normalized)
                info.mode = 0o644
                info.uid = 0
                info.gid = 0
                info.uname = ""
                info.gname = ""
                info.mtime = 0
                if target is not None:
                    info.type = tarfile.LNKTYPE
                    info.linkname = target
                    info.size = 0
                    archive.addfile(info)
                else:
                    info.type = tarfile.REGTYPE
                    info.size = len(payload)
                    archive.addfile(info, io.BytesIO(payload))
    return gz_buf.getvalue()


# MARK: - Output Contract Self-Verification


def _normalize_archive_member_path(raw_name: str, label: str) -> str:
    if (
        not raw_name
        or "\x00" in raw_name
        or "\\" in raw_name
        or any(ord(ch) < 32 or ord(ch) == 127 for ch in raw_name)
    ):
        raise OfflineWorkerError("invalid_firmware_output", f"invalid member name in {label}")
    if raw_name.startswith("/"):
        raise OfflineWorkerError("invalid_firmware_output", f"absolute path in {label}: {raw_name}")
    parts = PurePosixPath(raw_name).parts
    if ".." in parts:
        raise OfflineWorkerError("invalid_firmware_output", f"path traversal in {label}: {raw_name}")
    normalized = posixpath.normpath(raw_name)
    if normalized in (".", "") or normalized.startswith("../") or normalized == "..":
        raise OfflineWorkerError("invalid_firmware_output", f"unsafe member path in {label}: {raw_name}")
    if len(normalized.encode("utf-8")) > 1024:
        raise OfflineWorkerError(
            "invalid_firmware_output", f"member path exceeds 1024 bytes in {label}"
        )
    for component in normalized.split("/"):
        if len(component.encode("utf-8")) > 255:
            raise OfflineWorkerError(
                "invalid_firmware_output", f"path component exceeds 255 bytes in {label}"
            )
    return normalized


def _verify_firmware_tar_bytes(data: bytes) -> dict[str, tuple[str, str]]:
    if not data:
        raise OfflineWorkerError("invalid_firmware_output", "firmware.tar is empty")
    inventory: dict[str, tuple[str, str]] = {}
    seen_names: set[str] = set()
    regular_files: set[str] = set()
    try:
        with tarfile.open(fileobj=io.BytesIO(data), mode="r:") as archive:
            members = archive.getmembers()
            if not members:
                raise OfflineWorkerError("invalid_firmware_output", "firmware.tar is empty")
            for member in members:
                name = _normalize_archive_member_path(member.name, "firmware.tar")
                if is_forbidden_key_path(name):
                    raise OfflineWorkerError("forbidden_key_output", f"forbidden key in firmware.tar: {name}")
                if name in seen_names:
                    raise OfflineWorkerError("invalid_firmware_output", f"duplicate entry in firmware.tar: {name}")
                seen_names.add(name)
                if member.isdir():
                    if member.size != 0:
                        raise OfflineWorkerError(
                            "invalid_firmware_output",
                            f"firmware.tar directory {name} has non-zero size",
                        )
                    continue
                if member.isfile():
                    stream = archive.extractfile(member)
                    if stream is None:
                        raise OfflineWorkerError("invalid_firmware_output", f"unreadable entry in firmware.tar: {name}")
                    digest = hashlib.sha256(stream.read()).hexdigest()
                    inventory[name] = ("FILE", digest)
                    regular_files.add(name)
                elif member.islnk():
                    if member.size != 0:
                        raise OfflineWorkerError(
                            "invalid_firmware_output",
                            f"firmware.tar hardlink {name} has non-zero size",
                        )
                    target = _normalize_archive_member_path(member.linkname, "firmware.tar")
                    if target not in regular_files:
                        raise OfflineWorkerError(
                            "invalid_firmware_output",
                            f"firmware.tar hardlink {name} targets absent regular entry {target}",
                        )
                    inventory[name] = ("LINK", target)
                else:
                    raise OfflineWorkerError(
                        "invalid_firmware_output",
                        f"unsupported member type in firmware.tar: {name}",
                    )
    except (OSError, tarfile.TarError) as error:
        raise OfflineWorkerError("invalid_firmware_output", f"invalid firmware.tar: {error}") from error
    if not regular_files:
        raise OfflineWorkerError("invalid_firmware_output", "firmware.tar contains no regular files")
    return inventory


def _verify_fallback_tar_gz_bytes(data: bytes) -> None:
    if not data:
        raise OfflineWorkerError("invalid_firmware_output", "all_firmware.tar.gz is empty")
    try:
        with tarfile.open(fileobj=io.BytesIO(data), mode="r:gz") as archive:
            members = archive.getmembers()
            if not members:
                raise OfflineWorkerError("invalid_firmware_output", "all_firmware.tar.gz is empty")
            seen_names: set[str] = set()
            regular_files: set[str] = set()
            for member in members:
                name = _normalize_archive_member_path(member.name, FALLBACK_ARCHIVE_OUTPUT)
                if is_forbidden_key_path(name):
                    raise OfflineWorkerError("forbidden_key_output", f"forbidden key in fallback archive: {name}")
                if name in seen_names:
                    raise OfflineWorkerError(
                        "invalid_firmware_output",
                        f"duplicate entry in all_firmware.tar.gz: {name}",
                    )
                seen_names.add(name)
                if member.isfile():
                    regular_files.add(name)
                elif member.isdir():
                    if member.size != 0:
                        raise OfflineWorkerError(
                            "invalid_firmware_output",
                            f"all_firmware.tar.gz directory {name} has non-zero size",
                        )
                    continue
                elif member.islnk():
                    if member.size != 0:
                        raise OfflineWorkerError(
                            "invalid_firmware_output",
                            f"all_firmware.tar.gz hardlink {name} has non-zero size",
                        )
                    target = _normalize_archive_member_path(member.linkname, FALLBACK_ARCHIVE_OUTPUT)
                    if target not in regular_files:
                        raise OfflineWorkerError(
                            "invalid_firmware_output",
                            f"all_firmware.tar.gz hardlink {name} targets absent regular entry {target}",
                        )
                else:
                    raise OfflineWorkerError(
                        "invalid_firmware_output",
                        f"unsupported member type in all_firmware.tar.gz: {name}",
                    )
            if not regular_files:
                raise OfflineWorkerError("invalid_firmware_output", "all_firmware.tar.gz contains no files")
    except (OSError, tarfile.TarError) as error:
        raise OfflineWorkerError("invalid_firmware_output", f"invalid all_firmware.tar.gz: {error}") from error


def _parse_cpio_entries(data: bytes) -> tuple[list[dict[str, object]], bytes | None]:
    entries: list[dict[str, object]] = []
    seen_names: set[str] = set()
    by_inode: dict[tuple[int, int, int], list[dict[str, object]]] = {}
    embedded_manifest: bytes | None = None
    offset = 0
    total = len(data)
    saw_trailer = False

    while offset < total:
        aligned = offset + ((4 - (offset & 3)) & 3)
        if aligned + 110 > total:
            raise OfflineWorkerError("invalid_firmware_output", "truncated CPIO header")
        if any(b != 0 for b in data[offset:aligned]):
            raise OfflineWorkerError("invalid_firmware_output", "non-zero CPIO header padding")
        if data[aligned : aligned + 6] != CPIO_NEWC_MAGIC:
            raise OfflineWorkerError("invalid_firmware_output", "invalid CPIO magic")
        fields: list[int] = []
        for idx in range(13):
            raw_field = data[aligned + 6 + idx * 8 : aligned + 14 + idx * 8]
            if HEX8_PATTERN.fullmatch(raw_field) is None:
                raise OfflineWorkerError("invalid_firmware_output", "malformed CPIO hex field")
            fields.append(int(raw_field, 16))
        inode, mode, _uid, _gid, nlink, _mtime, filesize, devmajor, devminor, _rmaj, _rmin, namesize, _chksum = fields
        if namesize == 0:
            raise OfflineWorkerError("invalid_firmware_output", "CPIO entry has zero namesize")
        name_start = aligned + 110
        name_end = name_start + namesize
        if name_end > total:
            raise OfflineWorkerError("invalid_firmware_output", "truncated CPIO entry name")
        raw_name = data[name_start:name_end]
        if not raw_name.endswith(b"\x00") or b"\x00" in raw_name[:-1]:
            raise OfflineWorkerError("invalid_firmware_output", "invalid NUL framing in CPIO name")
        try:
            name = raw_name[:-1].decode("ascii")
        except UnicodeDecodeError as error:
            raise OfflineWorkerError("invalid_firmware_output", "non-ASCII CPIO name") from error
        data_start = name_end + ((4 - (name_end & 3)) & 3)
        if data_start > total or any(b != 0 for b in data[name_end:data_start]):
            raise OfflineWorkerError("invalid_firmware_output", f"invalid CPIO name padding for {name}")
        data_end = data_start + filesize
        if data_end > total or data_end <= offset:
            raise OfflineWorkerError("invalid_firmware_output", f"invalid CPIO data bounds for {name}")
        if name == "TRAILER!!!":
            if filesize != 0:
                raise OfflineWorkerError("invalid_firmware_output", "CPIO trailer must have zero size")
            saw_trailer = True
            offset = data_end
            break
        normalized = _normalize_archive_member_path(name, "firmware.cpio")
        if is_forbidden_key_path(normalized):
            raise OfflineWorkerError("forbidden_key_output", f"forbidden key in firmware.cpio: {normalized}")
        if normalized in seen_names:
            raise OfflineWorkerError("invalid_firmware_output", f"duplicate CPIO entry: {normalized}")
        seen_names.add(normalized)
        fmt = stat.S_IFMT(mode)
        if fmt not in (stat.S_IFREG, stat.S_IFDIR):
            raise OfflineWorkerError("invalid_firmware_output", f"unsupported CPIO mode for {normalized}")
        if fmt == stat.S_IFDIR:
            if normalized != "vendorfw" and not normalized.startswith("vendorfw/"):
                raise OfflineWorkerError(
                    "invalid_firmware_output", f"CPIO directory outside vendorfw/: {normalized}"
                )
            if filesize != 0:
                raise OfflineWorkerError(
                    "invalid_firmware_output", f"CPIO directory has non-zero payload: {normalized}"
                )
        elif not normalized.startswith("vendorfw/"):
            raise OfflineWorkerError(
                "invalid_firmware_output", f"CPIO regular file outside vendorfw/: {normalized}"
            )
        if nlink < 1:
            raise OfflineWorkerError("invalid_firmware_output", f"invalid CPIO nlink for {normalized}")
        payload = data[data_start:data_end]
        digest = hashlib.sha256(payload).hexdigest() if fmt == stat.S_IFREG else None
        if normalized == "vendorfw/.vendorfw.manifest":
            if fmt != stat.S_IFREG or nlink != 1:
                raise OfflineWorkerError(
                    "invalid_firmware_output",
                    "embedded CPIO manifest must be a regular non-hardlinked file",
                )
            embedded_manifest = payload
        entry = {
            "name": normalized,
            "devmajor": devmajor,
            "devminor": devminor,
            "inode": inode,
            "mode": mode,
            "nlink": nlink,
            "size": filesize,
            "sha256": digest,
        }
        entries.append(entry)
        by_inode.setdefault((devmajor, devminor, inode), []).append(entry)
        offset = data_end

    if not saw_trailer or not entries:
        raise OfflineWorkerError("invalid_firmware_output", "CPIO archive is empty or missing TRAILER!!!")
    trailing = data[offset:]
    if len(trailing) >= 512 or any(byte != 0 for byte in trailing):
        raise OfflineWorkerError("invalid_firmware_output", "CPIO archive contains trailing garbage")

    dir_names = {e["name"] for e in entries if stat.S_IFMT(e["mode"]) == stat.S_IFDIR}
    for entry in entries:
        parts = entry["name"].split("/")
        for depth in range(1, len(parts)):
            parent = "/".join(parts[:depth])
            if parent not in dir_names:
                raise OfflineWorkerError(
                    "invalid_firmware_output",
                    f"CPIO entry {entry['name']} is missing parent directory {parent}",
                )

    for inode_key, group in by_inode.items():
        nlinks = {e["nlink"] for e in group}
        modes = {e["mode"] for e in group}
        if len(nlinks) != 1 or len(modes) != 1:
            raise OfflineWorkerError("invalid_firmware_output", f"inconsistent CPIO inode group {inode_key}")
        declared_nlink = next(iter(nlinks))
        shared_mode = next(iter(modes))
        fmt = stat.S_IFMT(shared_mode)
        if fmt == stat.S_IFREG:
            if declared_nlink != len(group):
                raise OfflineWorkerError("invalid_firmware_output", f"CPIO nlink mismatch for {inode_key}")
            data_bearing = [e for e in group if e["size"] > 0]
            if len(data_bearing) > 1:
                raise OfflineWorkerError(
                    "invalid_firmware_output",
                    f"multiple CPIO hardlink entries carry payload for {inode_key}",
                )
            primary = data_bearing[0] if data_bearing else group[0]
            canonical_sha = primary["sha256"]
            canonical_size = primary["size"]
            for member in group:
                member["sha256"] = canonical_sha
                member["size"] = canonical_size
        else:
            if len(group) != 1:
                raise OfflineWorkerError(
                    "invalid_firmware_output",
                    f"multiple CPIO directories share inode {inode_key}",
                )
    return entries, embedded_manifest


def _parse_manifest_bytes(raw: bytes) -> tuple[bytes, dict[str, tuple[str, str]]]:
    try:
        text = raw.decode("utf-8")
    except UnicodeDecodeError as error:
        raise OfflineWorkerError("invalid_firmware_output", f"cannot decode manifest.txt: {error}") from error
    entries: dict[str, tuple[str, str]] = {}
    for line in text.splitlines():
        if not line.strip():
            raise OfflineWorkerError("invalid_firmware_output", "blank line in manifest.txt")
        parts = line.split(" ")
        if len(parts) == 4 and parts[0] == "FILE" and parts[2] == "SHA256":
            name = _normalize_archive_member_path(parts[1], "manifest.txt")
            digest = parts[3]
            if SHA256_LOWER_PATTERN.fullmatch(digest) is None or name in entries:
                raise OfflineWorkerError("invalid_firmware_output", f"invalid manifest entry: {name}")
            entries[name] = ("FILE", digest)
        elif len(parts) == 3 and parts[0] == "LINK":
            name = _normalize_archive_member_path(parts[1], "manifest.txt")
            target = _normalize_archive_member_path(parts[2], "manifest.txt")
            if name in entries:
                raise OfflineWorkerError("invalid_firmware_output", f"duplicate manifest entry: {name}")
            entries[name] = ("LINK", target)
        else:
            raise OfflineWorkerError("invalid_firmware_output", f"malformed manifest line: {line}")
    if not entries:
        raise OfflineWorkerError("invalid_firmware_output", "manifest.txt is empty")
    return raw, entries


def _resolve_manifest_sha256(manifest_entries: dict[str, tuple[str, str]], name: str) -> str | None:
    seen: set[str] = set()
    cur = name
    while cur in manifest_entries and cur not in seen:
        seen.add(cur)
        kind, value = manifest_entries[cur]
        if kind == "FILE":
            return value
        cur = value
    return None


def _cross_check_firmware_archives(
    manifest_bytes: bytes,
    manifest_entries: dict[str, tuple[str, str]],
    tar_inventory: dict[str, tuple[str, str]],
    cpio_entries: list[dict[str, object]],
    cpio_manifest_bytes: bytes | None,
    *,
    asmedia_sha256: str | None = None,
) -> None:
    if cpio_manifest_bytes is None or cpio_manifest_bytes != manifest_bytes:
        raise OfflineWorkerError(
            "invalid_firmware_output",
            "firmware.cpio vendorfw/.vendorfw.manifest differs from manifest.txt",
        )
    if tar_inventory != manifest_entries:
        raise OfflineWorkerError(
            "invalid_firmware_output",
            "firmware.tar inventory does not match manifest.txt",
        )
    cpio_files: dict[str, dict[str, object]] = {}
    for entry in cpio_entries:
        if stat.S_IFMT(entry["mode"]) != stat.S_IFREG:
            continue
        name = entry["name"]
        if name == "vendorfw/.vendorfw.manifest":
            continue
        if not name.startswith("vendorfw/"):
            raise OfflineWorkerError("invalid_firmware_output", f"CPIO entry outside vendorfw/: {name}")
        cpio_files[name[len("vendorfw/") :]] = entry
    if set(cpio_files) != set(manifest_entries):
        raise OfflineWorkerError("invalid_firmware_output", "firmware.cpio file list differs from manifest.txt")
    seen_file_root_groups: dict[tuple[int, int, int], str] = {}
    for name, (kind, value) in sorted(manifest_entries.items()):
        cpio_entry = cpio_files[name]
        cpio_key = (cpio_entry["devmajor"], cpio_entry["devminor"], cpio_entry["inode"])
        if kind == "FILE":
            if cpio_entry["sha256"] != value:
                raise OfflineWorkerError("invalid_firmware_output", f"firmware.cpio digest mismatch for {name}")
            prior_file = seen_file_root_groups.get(cpio_key)
            if prior_file is not None:
                raise OfflineWorkerError(
                    "invalid_firmware_output",
                    f"distinct manifest FILE entries {prior_file} and {name} share a CPIO inode group",
                )
            seen_file_root_groups[cpio_key] = name
        else:
            target_entry = cpio_files.get(value)
            target_key = (
                (target_entry["devmajor"], target_entry["devminor"], target_entry["inode"])
                if target_entry is not None
                else None
            )
            if target_entry is None or cpio_key != target_key:
                raise OfflineWorkerError("invalid_firmware_output", f"CPIO hardlink inode mismatch for {name}")

    expected_asmedia = _resolve_manifest_sha256(manifest_entries, OPTIONAL_ASMEDIA_MANIFEST_KEY)
    if asmedia_sha256 is not None:
        if expected_asmedia != asmedia_sha256:
            raise OfflineWorkerError(
                "invalid_firmware_output",
                "u-boot/asmedia/asm2214a-apple.bin does not match manifest.txt",
            )
    elif expected_asmedia is not None:
        raise OfflineWorkerError(
            "invalid_firmware_output",
            "manifest carries asm2214a-apple.bin but u-boot/asmedia/asm2214a-apple.bin is missing",
        )


# MARK: - Core Offline Firmware Execution


def execute_offline_parse(
    bundle_dir: Path,
    output_dir: Path,
    *,
    firmware_modules: FirmwareModules | None = None,
    pinned_25g83_pins: dict[str, tuple[int, str]] | None = AUTHORITATIVE_25G83_RADIO_PINS,
    expected_manifest_sha256: str | None = None,
) -> dict[str, object]:
    """Verify bundle, run offline firmware parsers, verify outputs, and publish atomically."""
    manifest, verified_files = load_and_verify_bundle(
        bundle_dir,
        pinned_25g83_pins=pinned_25g83_pins,
        expected_manifest_sha256=expected_manifest_sha256,
    )
    fw = _load_asahi_firmware() if firmware_modules is None else firmware_modules

    output_dir_fd = _open_private_dir_fd(output_dir, "--output")
    try:
        if os.listdir(output_dir_fd):
            raise InvalidBundleError("--output must be an empty private 0700 directory")

        work_name = f".omarchy-work-{secrets.token_hex(8)}"
        os.mkdir(work_name, 0o700, dir_fd=output_dir_fd)
        work_fd = -1
        try:
            dir_flags = (
                os.O_RDONLY
                | getattr(os, "O_DIRECTORY", 0)
                | getattr(os, "O_NOFOLLOW", 0)
                | os.O_CLOEXEC
            )
            work_fd = os.open(work_name, dir_flags, dir_fd=output_dir_fd)
            os.fchmod(work_fd, 0o700)
            work_path = output_dir / work_name

            warnings: list[dict[str, str]] = []
            fallback_members: dict[str, bytes] = {}
            device_class = manifest.host.device_class
            machine = device_class[:-2] if device_class.endswith("ap") else device_class
            is_neo = device_class == "j700ap"
            required_peripherals = set(manifest.host.required_peripherals)

            # Stage verified inputs into isolated symlink-free work subdirectories.
            recovery_wifi_aliases = manifest.recovery_wifi_aliases or {}
            system_wifi_aliases = manifest.system_wifi_aliases or {}

            recovery_wifi_dir: Path | None = None
            if manifest.recovery_wifi or recovery_wifi_aliases:
                for entry in manifest.recovery_wifi:
                    sub = entry.relative_path[len("recovery_inputs/wifi/") :]
                    _write_staged_file(
                        work_fd, f"recovery/usr/share/firmware/wifi/{sub}", verified_files[entry.relative_path]
                    )
                recovery_wifi_dir = work_path / "recovery" / "usr" / "share" / "firmware" / "wifi"
                if not manifest.recovery_wifi:
                    os.close(_open_or_create_private_subdir(work_fd, "recovery", "usr", "share", "firmware", "wifi"))

            recovery_bt_dir: Path | None = None
            if manifest.recovery_bluetooth:
                for entry in manifest.recovery_bluetooth:
                    sub = entry.relative_path[len("recovery_inputs/bluetooth/") :]
                    data = verified_files[entry.relative_path]
                    _write_staged_file(work_fd, f"recovery/usr/share/firmware/bluetooth/{sub}", data)
                    fallback_members[f"firmware/bluetooth/{sub}"] = data
                recovery_bt_dir = work_path / "recovery" / "usr" / "share" / "firmware" / "bluetooth"

            recovery_usr_dir: Path | None = None
            if manifest.recovery_camera_daemons:
                for entry in manifest.recovery_camera_daemons:
                    sub = entry.relative_path[len("recovery_inputs/") :]  # usr/{sbin|libexec}/...
                    _write_staged_file(work_fd, f"recovery/{sub}", verified_files[entry.relative_path])
                recovery_usr_dir = work_path / "recovery" / "usr"

            system_wifi_dir: Path | None = None
            if (manifest.system_wifi_files or system_wifi_aliases) and manifest.system_wifi_read_only:
                for entry in manifest.system_wifi_files:
                    sub = entry.relative_path[len("installed_system_wifi/") :]
                    _write_staged_file(work_fd, f"system_wifi/{sub}", verified_files[entry.relative_path])
                system_wifi_dir = work_path / "system_wifi"
                if not manifest.system_wifi_files:
                    os.close(_open_or_create_private_subdir(work_fd, "system_wifi"))

            fud_dir: Path | None = None
            if manifest.ipsw_fud_files:
                for entry in manifest.ipsw_fud_files:
                    sub = entry.relative_path[len("ipsw_inputs/fud_firmware/") :]
                    data = verified_files[entry.relative_path]
                    _write_staged_file(work_fd, f"fud_firmware/{sub}", data)
                    fallback_members[f"fud_firmware/{sub}"] = data
                fud_dir = work_path / "fud_firmware"

            recovery_mt_dir: Path | None = None
            if manifest.recovery_multitouch:
                for entry in manifest.recovery_multitouch:
                    sub = entry.relative_path[len("recovery_inputs/multitouch/") :]
                    data = verified_files[entry.relative_path]
                    _write_staged_file(work_fd, f"recovery_multitouch/{sub}", data)
                    fallback_members[f"firmware/multitouch/{sub}"] = data
                recovery_mt_dir = work_path / "recovery_multitouch"

            kernelcache_path: Path | None = None
            if manifest.ipsw_kernelcache is not None:
                kc_name = manifest.ipsw_kernelcache.relative_path.rsplit("/", 1)[-1]
                _write_staged_file(work_fd, f"kernel/{kc_name}", verified_files[manifest.ipsw_kernelcache.relative_path])
                kernelcache_path = work_path / "kernel" / kc_name
            elif manifest.recovery_kernel:
                first_kern = manifest.recovery_kernel[0]
                kc_name = first_kern.relative_path.rsplit("/", 1)[-1]
                _write_staged_file(work_fd, f"kernel/{kc_name}", verified_files[first_kern.relative_path])
                kernelcache_path = work_path / "kernel" / kc_name

            vendorfw_work_fd = _open_or_create_private_subdir(work_fd, "vendorfw")
            os.close(vendorfw_work_fd)
            vendorfw_work_path = work_path / "vendorfw"

            pkg = fw.core.FWPackage(str(vendorfw_work_path))
            try:
                # 1. Wi-Fi (Recovery + installed-system fallback, symlink-free)
                wifi_cls = omarchy_wifi.collection_class(fw.wifi)
                radios = omarchy_wifi.Radios(machine)
                recovery_wifi_col = None
                if recovery_wifi_dir is not None:
                    recovery_wifi_col = wifi_cls(str(recovery_wifi_dir), aliases=recovery_wifi_aliases)
                    radios.wifi = omarchy_wifi.converted(recovery_wifi_col)
                    radios.sources = [radios.wifi]
                else:
                    radios.wifi = {}
                    radios.sources = [{}]

                if not is_neo and manifest.wlan_plist is not None:
                    try:
                        radios.board = _parse_wlan_broadcom_board(
                            verified_files[manifest.wlan_plist.relative_path]
                        )
                    except omarchy_wifi.WiFiError as error:
                        radios.error = omarchy_wifi.WiFiError(f"{machine}: {error}")
                elif not is_neo:
                    raise OfflineWorkerError(
                        "wifi_firmware_failed",
                        "required Broadcom wlan ioreg snapshot (wlan_plist) is missing",
                    )

                selected_wifi_col = recovery_wifi_col
                selected_wifi_from_system = False
                if radios.error is None and radios.board is not None and system_wifi_dir is not None:
                    try:
                        system_wifi_col = wifi_cls(str(system_wifi_dir), aliases=system_wifi_aliases)
                        sys_outputs = omarchy_wifi.converted(system_wifi_col)
                        radios.sources.append(sys_outputs)
                        if omarchy_wifi.wifi_source(radios.board, sys_outputs, radios.wifi) == "system":
                            radios.wifi = sys_outputs
                            radios.system = str(system_wifi_dir)
                            selected_wifi_col = system_wifi_col
                            selected_wifi_from_system = True
                    except (OSError, ValueError, AssertionError, omarchy_wifi.WiFiError) as error:
                        _record_warning(
                            warnings,
                            "installed_wifi_unreadable",
                            f"Installed macOS Wi-Fi firmware unreadable: {error}",
                        )

                if selected_wifi_col is not None:
                    pkg.add_files(sorted(selected_wifi_col.files()))
                if selected_wifi_from_system:
                    for entry in manifest.system_wifi_files:
                        sub = entry.relative_path[len("installed_system_wifi/") :]
                        fallback_members[f"firmware/wifi/{sub}"] = verified_files[entry.relative_path]
                    for alias in sorted(system_wifi_aliases.keys()):
                        resolved = _resolve_wifi_alias_subpath(
                            alias, system_wifi_aliases, section="installed_system_wifi"
                        )
                        target_key = f"installed_system_wifi/{resolved}"
                        if target_key in verified_files:
                            fallback_members[f"firmware/wifi/{alias}"] = verified_files[target_key]
                else:
                    for entry in manifest.recovery_wifi:
                        sub = entry.relative_path[len("recovery_inputs/wifi/") :]
                        fallback_members[f"firmware/wifi/{sub}"] = verified_files[entry.relative_path]
                    for alias in sorted(recovery_wifi_aliases.keys()):
                        resolved = _resolve_wifi_alias_subpath(
                            alias, recovery_wifi_aliases, section="recovery_inputs"
                        )
                        target_key = f"recovery_inputs/wifi/{resolved}"
                        if target_key in verified_files:
                            fallback_members[f"firmware/wifi/{alias}"] = verified_files[target_key]

                # 2. Bluetooth (Broadcom Recovery tree)
                if recovery_bt_dir is not None:
                    bt_col = fw.bluetooth.BluetoothFWCollection(str(recovery_bt_dir))
                    radios.bluetooth = omarchy_wifi.converted(bt_col)
                    pkg.add_files(sorted(bt_col.files()))
                else:
                    radios.bluetooth = {}

                # Enforce Broadcom Wi-Fi/BT requirement when ADT declares a Broadcom board.
                try:
                    radios.require()
                except omarchy_wifi.WiFiError as error:
                    raise OfflineWorkerError(
                        "wifi_firmware_failed",
                        f"Wi-Fi firmware collection failed: {error}",
                    ) from error

                if not is_neo and "wifi" in required_peripherals and not radios.wifi:
                    raise OfflineWorkerError("wifi_firmware_failed", "required Wi-Fi firmware is missing")
                if not is_neo and "bluetooth" in required_peripherals and not radios.bluetooth:
                    raise OfflineWorkerError("bluetooth_firmware_failed", "required Bluetooth firmware is missing")

                # 3. Multitouch (FUD IM4P + Recovery multitouch fallback, with C1FE support for MacBook Neo)
                mt_by_name: dict[str, object] = {}
                with _newer_trackpad_keys(fw.multitouch):
                    if fud_dir is not None:
                        mt_col = fw.multitouch.MultitouchFWCollection(str(fud_dir))
                        for name, fw_file in sorted(mt_col.files()):
                            mt_by_name[name] = fw_file
                    if recovery_mt_dir is not None:
                        rec_mt_col = fw.multitouch.MultitouchFWCollection(str(recovery_mt_dir))
                        for name, fw_file in sorted(rec_mt_col.files()):
                            mt_by_name.setdefault(name, fw_file)
                for entry in manifest.recovery_multitouch:
                    base = entry.relative_path.rsplit("/", 1)[-1]
                    if (base.startswith("tpmtfw-") or base.startswith("dfrmtfw-")) and base.endswith(".bin"):
                        fw_name = f"apple/{base}"
                        if fw_name not in mt_by_name:
                            mt_by_name[fw_name] = fw.core.FWFile(fw_name, verified_files[entry.relative_path])
                mt_files_collected = sorted(mt_by_name.items())
                if mt_files_collected:
                    pkg.add_files(mt_files_collected)
                if "multitouch" in required_peripherals and not mt_files_collected:
                    raise OfflineWorkerError(
                        "multitouch_firmware_failed",
                        "required multitouch firmware is missing",
                    )

                # 4. ISP Camera (both appleh13camerad and appleh16camerad in usr/sbin & usr/libexec,
                # decoupled from j700ap!)
                isp_files_collected: list[tuple[str, object]] = []
                if recovery_usr_dir is not None:
                    try:
                        isp_cls = omarchy_isp.collection_class(fw.isp)
                        isp_col = isp_cls(str(recovery_usr_dir))
                        isp_files_collected = sorted(isp_col.files())
                        pkg.add_files(isp_files_collected)
                        for daemon_name in ("appleh13camerad", "appleh16camerad"):
                            found_daemon = omarchy_isp.find_daemon(work_path / "recovery", daemon_name)
                            if found_daemon is not None:
                                fallback_members[daemon_name] = found_daemon.read_bytes()
                    except omarchy_isp.IspError as error:
                        raise OfflineWorkerError(
                            "camera_firmware_failed",
                            f"Camera firmware collection failed: {error}",
                        ) from error

                if is_neo:
                    isp_names = {name for name, _ in isp_files_collected}
                    required_neo_isp = {f"apple/isp_{s}.dat" for s in NEO_REQUIRED_ISP_SENSORS}
                    missing_neo_isp = sorted(required_neo_isp - isp_names)
                    if missing_neo_isp:
                        raise OfflineWorkerError(
                            "neo_camera_firmware_missing",
                            "MacBook Neo camera firmware is missing: " + ", ".join(missing_neo_isp),
                        )
                elif "camera" in required_peripherals and not isp_files_collected:
                    raise OfflineWorkerError(
                        "camera_firmware_failed",
                        "required ISP camera firmware is missing",
                    )

                # 5. Kernel / ASMedia (IPSW/Recovery kernelcache with recovery_asmedia fallback)
                asmedia_collected = False
                kernel_error: Exception | None = None
                if kernelcache_path is not None:
                    try:
                        kern_col = fw.kernel.KernelFWCollection(str(kernelcache_path))
                        kern_files = sorted(kern_col.files())
                        pkg.add_files(kern_files)
                        asmedia_collected = any(
                            name == OPTIONAL_ASMEDIA_MANIFEST_KEY for name, _ in kern_files
                        )
                    except Exception as error:
                        kernel_error = error
                if not asmedia_collected and manifest.recovery_asmedia:
                    for entry in manifest.recovery_asmedia:
                        if entry.relative_path.rsplit("/", 1)[-1] == "asm2214a-apple.bin":
                            blob = verified_files[entry.relative_path]
                            pkg.add_file(
                                OPTIONAL_ASMEDIA_MANIFEST_KEY,
                                fw.core.FWFile(OPTIONAL_ASMEDIA_MANIFEST_KEY, blob),
                            )
                            fallback_members[OPTIONAL_ASMEDIA_MANIFEST_KEY] = blob
                            asmedia_collected = True
                            break
                if kernel_error is not None:
                    if not asmedia_collected and (
                        "kernel" in required_peripherals or "asmedia" in required_peripherals
                    ):
                        raise OfflineWorkerError(
                            "kernel_firmware_failed",
                            f"Kernel/ASMedia firmware extraction failed: {kernel_error}",
                        ) from kernel_error
                    _record_warning(
                        warnings,
                        "kernel_firmware_optional_unavailable",
                        f"Kernel/ASMedia extraction unavailable: {kernel_error}",
                    )

                if ("kernel" in required_peripherals or "asmedia" in required_peripherals) and not asmedia_collected:
                    raise OfflineWorkerError(
                        "asmedia_firmware_failed",
                        "required ASMedia firmware is missing",
                    )

                # 6. ALS (Neo exbright LSCI vs non-Neo als plist + recovery ALS + allowlisted HmCA*)
                als_files_collected: dict[str, bytes] = {}
                if is_neo:
                    if manifest.exbright_lsci_plist is None:
                        raise OfflineWorkerError(
                            "neo_als_failed",
                            "MacBook Neo ALS calibration snapshot (exbright_lsci_plist) is missing",
                        )
                    try:
                        raw_lsci = omarchy_als.from_ioreg(
                            verified_files[manifest.exbright_lsci_plist.relative_path]
                        )
                        cal_bytes = omarchy_als.calibration(raw_lsci)
                    except (ValueError, omarchy_als.AlsError) as error:
                        raise OfflineWorkerError(
                            "neo_als_failed",
                            f"MacBook Neo ALS calibration collection failed: {error}",
                        ) from error
                    pkg.add_file(
                        omarchy_als.FIRMWARE_NAME,
                        fw.core.FWFile(omarchy_als.FIRMWARE_NAME, cal_bytes),
                    )
                    als_files_collected[omarchy_als.FIRMWARE_NAME] = cal_bytes
                    fallback_members[omarchy_als.FIRMWARE_NAME] = cal_bytes
                    fallback_members["j700-exbright-LSCI.bin"] = raw_lsci
                else:
                    if manifest.als_plist is not None:
                        cal = _parse_non_neo_als_calibration(
                            verified_files[manifest.als_plist.relative_path]
                        )
                        if cal is not None:
                            als_name = "apple/aop-als-cal.bin"
                            pkg.add_file(als_name, fw.core.FWFile(als_name, cal))
                            als_files_collected[als_name] = cal
                            fallback_members[als_name] = cal
                    for entry in manifest.recovery_als:
                        base = entry.relative_path.rsplit("/", 1)[-1]
                        if base == "aop-als-cal.bin" or _is_allowlisted_hmca(base):
                            fw_name = f"apple/{base}"
                            if fw_name not in als_files_collected:
                                blob = verified_files[entry.relative_path]
                                pkg.add_file(fw_name, fw.core.FWFile(fw_name, blob))
                                als_files_collected[fw_name] = blob
                                fallback_members[fw_name] = blob
                    for hmca in manifest.hmca_records:
                        base = hmca.relative_path.rsplit("/", 1)[-1]
                        fw_name = f"apple/{base}"
                        if fw_name not in als_files_collected:
                            hmca_bytes = verified_files[hmca.relative_path]
                            pkg.add_file(fw_name, fw.core.FWFile(fw_name, hmca_bytes))
                            als_files_collected[fw_name] = hmca_bytes
                            fallback_members[fw_name] = hmca_bytes
                    if "als" in required_peripherals and "apple/aop-als-cal.bin" not in als_files_collected:
                        raise OfflineWorkerError(
                            "als_firmware_failed",
                            "required ALS calibration firmware (apple/aop-als-cal.bin) is missing",
                        )

                # 7. Neo MT7932 Radios (strictly offline, symlink-free)
                if is_neo:
                    radio_required = bool({"radio", "wifi", "bluetooth"} & required_peripherals)
                    _collect_neo_radios_offline(
                        manifest=manifest,
                        verified_files=verified_files,
                        work_fd=work_fd,
                        work_path=work_path,
                        pkg=pkg,
                        fw=fw,
                        required=radio_required,
                        warnings=warnings,
                    )

                # 8. Neo Touch ID / Mesa (strictly offline, ZERO root-key collection)
                if is_neo:
                    touch_id_required = "touch-id" in required_peripherals
                    _collect_neo_touch_id_offline(
                        manifest=manifest,
                        verified_files=verified_files,
                        work_fd=work_fd,
                        work_path=work_path,
                        pkg=pkg,
                        fw=fw,
                        required=touch_id_required,
                        warnings=warnings,
                    )

                # 9. Neo completeness gate
                if is_neo:
                    names = {entry.split()[1] for entry in pkg.manifest if len(entry.split()) >= 2}
                    required_neo = {"apple/tpmtfw-j700.bin", omarchy_als.FIRMWARE_NAME} | {
                        f"apple/isp_{sensor}.dat" for sensor in NEO_REQUIRED_ISP_SENSORS
                    }
                    missing_neo = sorted(required_neo - names)
                    if missing_neo:
                        raise OfflineWorkerError(
                            "neo_firmware_incomplete",
                            "MacBook Neo firmware package is incomplete: " + ", ".join(missing_neo),
                        )
            finally:
                pkg.close()

            # Ensure fallback archive is non-empty even on minimal synthetic test bundles
            # where only manifest/firmware entries exist.
            if not fallback_members:
                manifest_txt_bytes = (vendorfw_work_path / "manifest.txt").read_bytes()
                fallback_members["apple/vendorfw-manifest.txt"] = manifest_txt_bytes

            fallback_bytes = _build_deterministic_fallback_tar_gz(fallback_members)
            if len(fallback_bytes) > MAX_FALLBACK_ARCHIVE_BYTES:
                raise OfflineWorkerError(
                    "invalid_firmware_output",
                    f"{FALLBACK_ARCHIVE_OUTPUT} exceeds {MAX_FALLBACK_ARCHIVE_BYTES} bytes",
                )
            fallback_sha = hashlib.sha256(fallback_bytes).hexdigest()

            # Read produced vendorfw artifacts once via descriptor-relative O_NOFOLLOW
            # and cross-verify ALL 5 artifacts BEFORE publishing anything into output_dir.
            work_dev = os.fstat(work_fd).st_dev
            vfw_fd = os.open("vendorfw", dir_flags, dir_fd=work_fd)
            try:
                def _read_work_file(parent_fd: int, fname: str, label: str, max_bytes: int) -> bytes:
                    f_fd, f_stat = _openat_regular_strict(
                        parent_fd, fname, label, expected_dev=work_dev, require_0600=False
                    )
                    try:
                        if f_stat.st_size <= 0:
                            raise OfflineWorkerError("invalid_firmware_output", f"empty output artifact: {label}")
                        if f_stat.st_size > max_bytes:
                            raise OfflineWorkerError(
                                "invalid_firmware_output",
                                f"output artifact {label} exceeds {max_bytes} bytes",
                            )
                        raw, _ = _read_bounded_fd(f_fd, max_bytes, label)
                        return raw
                    finally:
                        os.close(f_fd)

                tar_bytes = _read_work_file(
                    vfw_fd, "firmware.tar", "vendorfw/firmware.tar", MAX_VENDOR_ARCHIVE_BYTES
                )
                cpio_bytes = _read_work_file(
                    vfw_fd, "firmware.cpio", "vendorfw/firmware.cpio", MAX_VENDOR_ARCHIVE_BYTES
                )
                manifest_bytes = _read_work_file(
                    vfw_fd, "manifest.txt", "vendorfw/manifest.txt", MAX_MANIFEST_TXT_BYTES
                )
                asmedia_bytes: bytes | None = None
                try:
                    uboot_fd = os.open("u-boot", dir_flags, dir_fd=vfw_fd)
                except FileNotFoundError:
                    uboot_fd = -1
                if uboot_fd >= 0:
                    try:
                        asm_dir_fd = os.open("asmedia", dir_flags, dir_fd=uboot_fd)
                        try:
                            try:
                                os.lstat("asm2214a-apple.bin", dir_fd=asm_dir_fd)
                                has_asm = True
                            except FileNotFoundError:
                                has_asm = False
                            if has_asm:
                                asmedia_bytes = _read_work_file(
                                    asm_dir_fd,
                                    "asm2214a-apple.bin",
                                    OPTIONAL_ASMEDIA_OUTPUT,
                                    MAX_ASMEDIA_OUTPUT_BYTES,
                                )
                        finally:
                            os.close(asm_dir_fd)
                    except FileNotFoundError:
                        asmedia_bytes = None
                    finally:
                        os.close(uboot_fd)
            finally:
                os.close(vfw_fd)
            asmedia_sha = hashlib.sha256(asmedia_bytes).hexdigest() if asmedia_bytes is not None else None

            tar_inventory = _verify_firmware_tar_bytes(tar_bytes)
            cpio_entries, cpio_manifest = _parse_cpio_entries(cpio_bytes)
            parsed_manifest_bytes, manifest_entries = _parse_manifest_bytes(manifest_bytes)
            _cross_check_firmware_archives(
                parsed_manifest_bytes,
                manifest_entries,
                tar_inventory,
                cpio_entries,
                cpio_manifest,
                asmedia_sha256=asmedia_sha,
            )
            _verify_fallback_tar_gz_bytes(fallback_bytes)
        finally:
            if work_fd >= 0:
                os.close(work_fd)
            _rmtree_at(output_dir_fd, work_name)

        # Stage final verified 5-artifact output contract atomically into output_dir_fd.
        stage_name = f".omarchy-publish-{secrets.token_hex(8)}"
        os.mkdir(stage_name, 0o700, dir_fd=output_dir_fd)
        stage_fd = -1
        published_dirs: list[str] = []
        outputs: dict[str, dict[str, object]] = {}
        try:
            dir_flags = (
                os.O_RDONLY
                | getattr(os, "O_DIRECTORY", 0)
                | getattr(os, "O_NOFOLLOW", 0)
                | os.O_CLOEXEC
            )
            stage_fd = os.open(stage_name, dir_flags, dir_fd=output_dir_fd)
            os.fchmod(stage_fd, 0o700)
            stage_vendorfw_fd = _open_or_create_private_subdir(stage_fd, "vendorfw")
            try:
                stage_asahi_fd = _open_or_create_private_subdir(stage_fd, "asahi")
            except BaseException:
                os.close(stage_vendorfw_fd)
                raise
            try:
                for fname, payload in (
                    ("firmware.tar", tar_bytes),
                    ("firmware.cpio", cpio_bytes),
                    ("manifest.txt", manifest_bytes),
                ):
                    _atomic_write_at(stage_vendorfw_fd, fname, payload, mode=0o600)
                    outputs[f"vendorfw/{fname}"] = {
                        "bytes": len(payload),
                        "sha256": hashlib.sha256(payload).hexdigest(),
                    }
                if asmedia_bytes is not None and asmedia_sha is not None:
                    stage_asmedia_fd = _open_or_create_private_subdir(
                        stage_vendorfw_fd, "u-boot", "asmedia"
                    )
                    try:
                        _atomic_write_at(stage_asmedia_fd, "asm2214a-apple.bin", asmedia_bytes, mode=0o600)
                        outputs[OPTIONAL_ASMEDIA_OUTPUT] = {
                            "bytes": len(asmedia_bytes),
                            "sha256": asmedia_sha,
                        }
                    finally:
                        os.close(stage_asmedia_fd)
                _atomic_write_at(stage_asahi_fd, "all_firmware.tar.gz", fallback_bytes, mode=0o600)
                outputs[FALLBACK_ARCHIVE_OUTPUT] = {
                    "bytes": len(fallback_bytes),
                    "sha256": fallback_sha,
                }
                os.fsync(stage_vendorfw_fd)
                os.fsync(stage_asahi_fd)
            finally:
                try:
                    os.close(stage_vendorfw_fd)
                finally:
                    os.close(stage_asahi_fd)

            os.fsync(stage_fd)
            for top_dir in ("vendorfw", "asahi"):
                os.rename(top_dir, top_dir, src_dir_fd=stage_fd, dst_dir_fd=output_dir_fd)
                published_dirs.append(top_dir)
            fd_to_close, stage_fd = stage_fd, -1
            os.close(fd_to_close)
            os.rmdir(stage_name, dir_fd=output_dir_fd)
            os.fsync(output_dir_fd)
        except BaseException as error:
            rollback_errors: list[str] = []
            if stage_fd >= 0:
                fd_to_close, stage_fd = stage_fd, -1
                try:
                    os.close(fd_to_close)
                except OSError as close_error:
                    rollback_errors.append(f"close stage_dir: {sanitize_message(close_error)}")
            for pub in published_dirs:
                try:
                    _rmtree_at(output_dir_fd, pub)
                except OSError as rm_error:
                    rollback_errors.append(f"rollback {pub}: {sanitize_message(rm_error)}")
            try:
                _rmtree_at(output_dir_fd, stage_name)
            except OSError as rm_error:
                rollback_errors.append(f"rollback {stage_name}: {sanitize_message(rm_error)}")
            try:
                os.fsync(output_dir_fd)
            except OSError as sync_error:
                rollback_errors.append(f"fsync output_dir: {sanitize_message(sync_error)}")
            if rollback_errors and isinstance(error, Exception):
                base_code = error.code if isinstance(error, OfflineWorkerError) else "publish_failed"
                base_msg = (
                    error.safe_message
                    if isinstance(error, OfflineWorkerError)
                    else sanitize_message(error)
                )
                raise OfflineWorkerError(
                    base_code,
                    _format_error_with_rollback(base_msg, rollback_errors),
                ) from error
            raise

        return {
            "schema_version": SCHEMA_VERSION,
            "ok": True,
            "device_class": device_class,
            "bundle_manifest_sha256": manifest.manifest_sha256,
            "manifest_entry_count": len(manifest_entries),
            "optional_asmedia_present": asmedia_bytes is not None,
            "outputs": {k: outputs[k] for k in sorted(outputs)},
            "warnings": warnings,
        }
    finally:
        os.close(output_dir_fd)


def _collect_neo_radios_offline(
    *,
    manifest: ParsedManifest,
    verified_files: dict[str, bytes],
    work_fd: int,
    work_path: Path,
    pkg,
    fw: FirmwareModules,
    required: bool,
    warnings: list[dict[str, str]],
) -> None:
    """Offline MT7932 Wi-Fi/BT + J7RP country policy collector (ZERO symlinks, ZERO subprocesses)."""
    try:
        if not manifest.ipsw_pinned_radio_25g83:
            raise omarchy_mt7932.Mt7932Error("pinned 25G83 Neo radio inputs are missing from bundle")
        if manifest.bwc2_record is None:
            raise omarchy_mt7932.Mt7932Error("factory BWC2 record is missing from bundle")
        if manifest.chosen_plist is None:
            raise omarchy_mt7932.Mt7932Error("device-tree /chosen snapshot is missing from bundle")

        neo_root_rel = "neo_radio_root"
        for entry in manifest.ipsw_pinned_radio_25g83:
            parts = entry.relative_path.split("/")  # ipsw_inputs/radio_25g83/{sunrise|bluetooth}/<name>
            group, fname = parts[2], parts[3]
            if group == "sunrise":
                dst = f"{neo_root_rel}/{omarchy_mt7932.IZUBA}/{fname}"
            else:
                dst = f"{neo_root_rel}/{omarchy_mt7932.BLUETOOTH}/{fname}"
            _write_staged_file(work_fd, dst, verified_files[entry.relative_path])

        bwc2_name = manifest.bwc2_record.relative_path.rsplit("/", 1)[-1]
        _write_staged_file(
            work_fd,
            f"{neo_root_rel}/{omarchy_mt7932.FACTORY_DATA}/{bwc2_name}",
            verified_files[manifest.bwc2_record.relative_path],
        )

        chosen_dict = _parse_chosen_dict(verified_files[manifest.chosen_plist.relative_path])
        neo_root_str = str(work_path / neo_root_rel)

        files = omarchy_mt7932.collect(neo_root_str, chosen=chosen_dict, policy=False)
        policy_files, policy_error = _neo_country_policy(
            lambda: omarchy_mt7932.country_policy(neo_root_str)
        )

        required_files = (
            {
                "mediatek/mt7932/" + name
                for name in (
                    omarchy_mt7932.WIFI_PATCH,
                    omarchy_mt7932.WIFI_RAM,
                    "ppr.bin",
                    "oca2.bin",
                    "wcal.bin",
                    "config-original.bin",
                )
            }
            | {"mediatek/" + name for name in omarchy_mt7932.BT_FIRMWARE}
            | {
                "mediatek/" + omarchy_mt7932.BT_PTX,
                "mediatek/j700-mt7932-btcal.bin",
                "mediatek/j700-mt7932-bdaddr.bin",
            }
        )
        if required:
            if policy_error is not None:
                raise omarchy_mt7932.Mt7932Error(f"Wi-Fi country policy: {policy_error}")
            required_files |= {name for name, _country in omarchy_mt7932_policy.POLICIES}

        files = {**files, **policy_files}
        missing = sorted(name for name in required_files if not files.get(name))
        if missing:
            raise omarchy_mt7932.Mt7932Error("missing required files: " + ", ".join(missing))
    except (OSError, ValueError, omarchy_mt7932.Mt7932Error) as error:
        if required:
            raise OfflineWorkerError(
                "neo_radio_firmware_failed",
                f"MacBook Neo radio firmware collection failed: {error}",
            ) from error
        _record_warning(
            warnings,
            "neo_radio_optional_unavailable",
            f"MacBook Neo radio firmware unavailable: {error}",
        )
        return

    if policy_error is not None:
        _record_warning(
            warnings,
            "neo_wifi_policy_optional_unavailable",
            f"MacBook Neo Wi-Fi country policy unavailable: {policy_error}",
        )
    for name, data in sorted(files.items()):
        pkg.add_file(name, fw.core.FWFile(name, data))


def _collect_neo_touch_id_offline(
    *,
    manifest: ParsedManifest,
    verified_files: dict[str, bytes],
    work_fd: int,
    work_path: Path,
    pkg,
    fw: FirmwareModules,
    required: bool,
    warnings: list[dict[str, str]],
) -> None:
    """Offline Mesa FSC2/FSCl calibration collector. NEVER collects device-private root keys."""
    try:
        if manifest.arm_io_spi2_plist is None:
            raise omarchy_mesa.MesaError("arm-io spi2 snapshot is missing from bundle")
        if not _parse_arm_io_has_spi2(verified_files[manifest.arm_io_spi2_plist.relative_path]):
            return
        if manifest.mesa_calibration_record is None:
            raise omarchy_mesa.MesaError("carved Mesa FSCl/FSC2 calibration record is missing from bundle")

        cal_bytes = verified_files[manifest.mesa_calibration_record.relative_path]
        found = omarchy_mesa.calibration(cal_bytes)
        if found != cal_bytes:
            raise omarchy_mesa.MesaError(
                "mesa_calibration.der must contain only a single carved FSCl/FSC2 calibration blob"
            )

        # Stage ONLY allowlisted seal-* and validated trustobject-* records (NEVER MSRk-*).
        mesa_factory_rel = "mesa_factory"
        mesa_factory_fd = _open_or_create_private_subdir(work_fd, mesa_factory_rel)
        os.close(mesa_factory_fd)
        for record in (manifest.seal_record, manifest.trust_object, manifest.trust_object_current):
            if record is not None:
                fname = record.relative_path.rsplit("/", 1)[-1]
                _write_staged_file(
                    work_fd, f"{mesa_factory_rel}/{fname}", verified_files[record.relative_path]
                )

        sealed = omarchy_mesa.loadable_calibration(found, factory=str(work_path / mesa_factory_rel))
        if not sealed:
            raise omarchy_mesa.MesaError("sensor is present but calibration is missing")
    except (OSError, ValueError, KeyError, IndexError, omarchy_mesa.MesaError) as error:
        if required:
            raise OfflineWorkerError(
                "neo_touch_id_failed",
                f"MacBook Neo Touch ID collection failed: {error}",
            ) from error
        _record_warning(
            warnings,
            "neo_touch_id_optional_unavailable",
            f"MacBook Neo Touch ID calibration unavailable: {error}",
        )
        return

    pkg.add_file(omarchy_mesa.FIRMWARE_NAME, fw.core.FWFile(omarchy_mesa.FIRMWARE_NAME, sealed))


# MARK: - CLI & Atomic Result Rollback


class _SingleValueAction(argparse.Action):
    def __call__(self, parser, namespace, values, option_string=None):
        if getattr(namespace, self.dest, None) is not None:
            parser.error(f"argument {option_string} cannot be specified more than once")
        setattr(namespace, self.dest, values)


class _SanitizedArgumentParser(argparse.ArgumentParser):
    def error(self, message: str) -> None:
        if "cannot be specified more than once" in message:
            raise InvalidBundleError("CLI option cannot be specified more than once", result_unsafe=True)
        if "required" in message:
            raise InvalidBundleError(
                "missing required CLI arguments (--bundle, --output, and --result)", result_unsafe=True
            )
        raise InvalidBundleError(
            "invalid CLI arguments (expected --bundle <dir> --output <dir> --result <path>)",
            result_unsafe=True,
        )


def _error_payload(code: str, message: str) -> dict[str, object]:
    return {
        "schema_version": SCHEMA_VERSION,
        "ok": False,
        "error": {
            "code": code,
            "message": sanitize_message(message, MAX_ERROR_MESSAGE_CHARS),
        },
    }


def _write_result_json(
    result_dir_fd: int | None,
    result_name: str | None,
    payload: dict[str, object],
    *,
    raise_on_error: bool = False,
) -> None:
    if result_dir_fd is None or result_name is None:
        if raise_on_error:
            raise _ResultWriteError("result destination is unavailable", result_replaced=False)
        return
    try:
        encoded = (json.dumps(payload, sort_keys=True, indent=2) + "\n").encode("utf-8")
        _atomic_write_at(result_dir_fd, result_name, encoded, mode=0o600)
    except Exception as error:
        if raise_on_error:
            raise _ResultWriteError(
                f"failed to publish result JSON: {sanitize_message(error)}",
                result_replaced=isinstance(error, _PostReplaceFsyncError),
            ) from error


def _rollback_published_outputs(output_dir: Path) -> list[str]:
    errors: list[str] = []
    try:
        out_fd = _open_private_dir_fd(output_dir, "--output")
    except Exception as error:
        return [f"open output_dir: {sanitize_message(error)}"]
    try:
        for top_dir in ("vendorfw", "asahi"):
            try:
                _rmtree_at(out_fd, top_dir)
            except OSError as error:
                errors.append(f"{top_dir}: {sanitize_message(error)}")
        try:
            os.fsync(out_fd)
        except OSError as error:
            errors.append(f"fsync output_dir: {sanitize_message(error)}")
    finally:
        os.close(out_fd)
    return errors


def _rollback_published_result(
    result_dir_fd: int | None, result_name: str | None
) -> tuple[bool, list[str]]:
    """Unlink published result JSON before rolling back outputs.

    Returns `(result_removed, errors)`. Whenever `os.unlink` succeeds (or the
    file is already absent), `result_removed` is `True` even if the subsequent
    `os.fsync(result_dir_fd)` fails, so callers still roll back firmware outputs
    while surfacing the fsync error.
    """
    if result_dir_fd is None or result_name is None:
        return True, []
    errors: list[str] = []
    try:
        os.unlink(result_name, dir_fd=result_dir_fd)
    except FileNotFoundError:
        return True, []
    except OSError as error:
        return False, [f"unlink result: {sanitize_message(error)}"]
    try:
        os.fsync(result_dir_fd)
    except OSError as error:
        errors.append(f"fsync result dir: {sanitize_message(error)}")
    return True, errors


def main(
    argv: list[str] | None = None,
    *,
    firmware_modules: FirmwareModules | None = None,
    install_audit_hook: bool = True,
) -> int:
    if install_audit_hook:
        _install_offline_audit_hook()
    parser = _SanitizedArgumentParser(
        prog="omarchy_offline_firmware_worker",
        description="Minimal offline-only firmware parsing worker.",
        allow_abbrev=False,
    )
    parser.add_argument("--bundle", required=True, action=_SingleValueAction)
    parser.add_argument("--output", required=True, action=_SingleValueAction)
    parser.add_argument("--result", required=True, action=_SingleValueAction)
    parser.add_argument("--expected-manifest-sha256", required=False, action=_SingleValueAction)

    result_dir_fd: int | None = None
    result_name: str | None = None
    result_safe_to_write = False
    try:
        args = parser.parse_args(argv)
        result_dir_fd, result_name, result_canonical = _open_result_target(args.result)

        bundle_raw = _validate_raw_path_string(args.bundle, "--bundle")
        output_raw = _validate_raw_path_string(args.output, "--output")
        bundle_path = Path(bundle_raw)
        output_path = Path(output_raw)
        _reject_symlink_ancestors(bundle_path, "--bundle", leaf_must_exist=True)
        _reject_symlink_ancestors(output_path, "--output", leaf_must_exist=True)
        bundle_canonical = bundle_path.resolve(strict=True)
        output_canonical = output_path.resolve(strict=True)

        if (
            _paths_overlap(bundle_canonical, output_canonical)
            or _paths_overlap(bundle_canonical, result_canonical)
            or _paths_overlap(output_canonical, result_canonical)
        ):
            raise InvalidBundleError(
                "--bundle, --output, and --result must be pairwise disjoint paths",
                result_unsafe=True,
            )

        result_safe_to_write = True
        payload = execute_offline_parse(
            bundle_canonical,
            output_canonical,
            firmware_modules=firmware_modules,
            expected_manifest_sha256=args.expected_manifest_sha256,
        )
        try:
            _write_result_json(result_dir_fd, result_name, payload, raise_on_error=True)
        except _ResultWriteError as write_error:
            rollback_errors: list[str] = []
            # If os.replace already published "ok": true, unlink result FIRST and ONLY
            # roll back firmware outputs if removing "ok": true succeeded. If failure
            # happened before os.replace, leave any pre-existing result untouched while
            # rolling back published firmware outputs.
            if write_error.result_replaced:
                result_removed, result_cleanup_errors = _rollback_published_result(
                    result_dir_fd, result_name
                )
                rollback_errors.extend(result_cleanup_errors)
                if result_removed:
                    rollback_errors.extend(_rollback_published_outputs(output_canonical))
            else:
                rollback_errors.extend(_rollback_published_outputs(output_canonical))
            if rollback_errors:
                raise OfflineWorkerError(
                    "result_write_failed",
                    _format_error_with_rollback(write_error.safe_message, rollback_errors),
                ) from write_error
            raise
        return 0
    except InvalidBundleError as error:
        if result_safe_to_write and not error.result_unsafe:
            _write_result_json(
                result_dir_fd,
                result_name,
                _error_payload(error.code, error.safe_message),
                raise_on_error=False,
            )
        print(f"omarchy_offline_firmware_worker: {error.code}: {error.safe_message}", file=sys.stderr)
        return 2
    except OfflineWorkerError as error:
        if result_safe_to_write and error.code != "result_write_failed":
            _write_result_json(
                result_dir_fd,
                result_name,
                _error_payload(error.code, error.safe_message),
                raise_on_error=False,
            )
        print(f"omarchy_offline_firmware_worker: {error.code}: {error.safe_message}", file=sys.stderr)
        return 1
    except Exception as error:
        safe = sanitize_message(error, MAX_ERROR_MESSAGE_CHARS)
        if result_safe_to_write:
            _write_result_json(
                result_dir_fd,
                result_name,
                _error_payload("worker_failed", safe),
                raise_on_error=False,
            )
        print(f"omarchy_offline_firmware_worker: worker_failed: {safe}", file=sys.stderr)
        return 1
    finally:
        if result_dir_fd is not None:
            os.close(result_dir_fd)


if __name__ == "__main__":
    raise SystemExit(main())
